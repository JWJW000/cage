import AppKit
import ApplicationServices
import CoreGraphics
import CoreMedia
import CoreVideo
import CryptoKit
import Darwin
import Foundation
import IOKit.pwr_mgt
import ScreenCaptureKit
import VideoToolbox

let AGENT_VERSION = "1.4.0"

// Wire frame tags (encrypted inside AES-256-GCM envelopes)
let TAG_HELLO: UInt8 = 0x00
let TAG_VIDEO_CONFIG: UInt8 = 0x01
let TAG_VIDEO_CHUNK: UInt8 = 0x02
let TAG_CLIPBOARD: UInt8 = 0x03
let TAG_STATUS: UInt8 = 0x04
let TAG_VIDEO_CONFIG_HEVC: UInt8 = 0x05

let TAG_MOUSE_MOVE: UInt8 = 0x10
let TAG_MOUSE_BUTTON: UInt8 = 0x11
let TAG_MOUSE_WHEEL: UInt8 = 0x12
let TAG_KEY: UInt8 = 0x13
let TAG_UNICODE_TEXT: UInt8 = 0x14
let TAG_CLIPBOARD_SET: UInt8 = 0x15
let TAG_REQUEST_KEYFRAME: UInt8 = 0x16
let TAG_FRAME_ACK: UInt8 = 0x17
let TAG_RESIZE: UInt8 = 0x18

let DIR_CLIENT_TO_SERVER: UInt8 = 0x01
let DIR_SERVER_TO_CLIENT: UInt8 = 0x02

// MARK: - Low-level POSIX socket helpers

func makeNonce(direction: UInt8, seq: UInt64) -> AES.GCM.Nonce {
    var bytes = [UInt8](repeating: 0, count: 12)
    bytes[0] = direction
    var be = seq.bigEndian
    withUnsafeBytes(of: &be) { src in
        for i in 0..<8 {
            bytes[4 + i] = src[i]
        }
    }
    return try! AES.GCM.Nonce(data: bytes)
}

func readExact(fd: Int32, count: Int) -> Data? {
    if count == 0 { return Data() }
    var buf = Data(count: count)
    var offset = 0
    while offset < count {
        let n = buf.withUnsafeMutableBytes { ptr -> Int in
            let base = ptr.baseAddress!.advanced(by: offset)
            return Darwin.recv(fd, base, count - offset, 0)
        }
        if n < 0 {
            if errno == EINTR { continue }
            return nil
        }
        if n == 0 { return nil }
        offset += n
    }
    return buf
}

func writeExact(fd: Int32, data: Data) -> Bool {
    var offset = 0
    let total = data.count
    while offset < total {
        let n = data.withUnsafeBytes { ptr -> Int in
            let base = ptr.baseAddress!.advanced(by: offset)
            return Darwin.send(fd, base, total - offset, 0)
        }
        if n < 0 {
            if errno == EINTR { continue }
            return false
        }
        if n == 0 { return false }
        offset += n
    }
    return true
}

func parseHexKey(_ hex: String) -> SymmetricKey? {
    let chars = Array(hex.utf8)
    guard chars.count == 64 else { return nil }
    var out = Data(capacity: 32)
    func nibble(_ c: UInt8) -> UInt8? {
        switch c {
        case 48...57: return c - 48
        case 65...70: return c - 55
        case 97...102: return c - 87
        default: return nil
        }
    }
    for i in stride(from: 0, to: 64, by: 2) {
        guard let hi = nibble(chars[i]), let lo = nibble(chars[i + 1]) else { return nil }
        out.append((hi << 4) | lo)
    }
    return SymmetricKey(data: out)
}

func setSocketTimeout(_ fd: Int32, option: Int32, seconds: Int) {
    var tv = timeval(tv_sec: seconds, tv_usec: 0)
    setsockopt(fd, SOL_SOCKET, option, &tv, socklen_t(MemoryLayout<timeval>.size))
}

func configureSocket(_ fd: Int32, rcvTimeoutSec: Int) {
    var one: Int32 = 1
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, socklen_t(MemoryLayout<Int32>.size))
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
    // Enable TCP keepalive so half-open peer drops terminate cleanly instead of leaking SCStream/power assertions
    setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, socklen_t(MemoryLayout<Int32>.size))
    var keepIdle: Int32 = 10
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPALIVE, &keepIdle, socklen_t(MemoryLayout<Int32>.size))
    var keepIntvl: Int32 = 5
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &keepIntvl, socklen_t(MemoryLayout<Int32>.size))
    var keepCnt: Int32 = 3
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, &keepCnt, socklen_t(MemoryLayout<Int32>.size))
    // Keep socket buffers tight (64 KB) so backpressure propagates immediately without multi-second bufferbloat
    var bufSize: Int32 = 64 * 1024
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &bufSize, socklen_t(MemoryLayout<Int32>.size))
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &bufSize, socklen_t(MemoryLayout<Int32>.size))
    setSocketTimeout(fd, option: SO_RCVTIMEO, seconds: rcvTimeoutSec)
    setSocketTimeout(fd, option: SO_SNDTIMEO, seconds: 10)
}

func createListenerSocket(bindHost: String) -> (Int32, UInt16)? {
    let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
    guard fd >= 0 else { return nil }
    var one: Int32 = 1
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))

    var addr = sockaddr_in()
    addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    addr.sin_family = sa_family_t(AF_INET)
    addr.sin_port = 0

    let trimmed = bindHost.trimmingCharacters(in: .whitespacesAndNewlines)
    if trimmed.isEmpty || trimmed == "0.0.0.0" {
        addr.sin_addr = in_addr(s_addr: INADDR_ANY.bigEndian)
    } else if trimmed == "localhost" || trimmed == "127.0.0.1" {
        addr.sin_addr = in_addr(s_addr: INADDR_LOOPBACK.bigEndian)
    } else {
        var parsed = in_addr()
        if Darwin.inet_pton(AF_INET, trimmed, &parsed) == 1 {
            addr.sin_addr = parsed
        } else {
            addr.sin_addr = in_addr(s_addr: INADDR_LOOPBACK.bigEndian)
        }
    }

    let bindRes = withUnsafePointer(to: &addr) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
        }
    }
    guard bindRes == 0 else {
        Darwin.close(fd)
        return nil
    }
    guard Darwin.listen(fd, 8) == 0 else {
        Darwin.close(fd)
        return nil
    }

    var bound = sockaddr_in()
    var len = socklen_t(MemoryLayout<sockaddr_in>.size)
    let nameRes = withUnsafeMutablePointer(to: &bound) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            Darwin.getsockname(fd, $0, &len)
        }
    }
    guard nameRes == 0 else {
        Darwin.close(fd)
        return nil
    }
    return (fd, UInt16(bigEndian: bound.sin_port))
}

func acceptWithTimeout(listenFd: Int32, timeoutMs: Int32) -> Int32 {
    if timeoutMs <= 0 { return -1 }
    var pfd = pollfd(fd: listenFd, events: Int16(POLLIN), revents: 0)
    let ready = Darwin.poll(&pfd, 1, timeoutMs)
    guard ready > 0 && (pfd.revents & Int16(POLLIN)) != 0 else { return -1 }
    var clientAddr = sockaddr_in()
    var clientLen = socklen_t(MemoryLayout<sockaddr_in>.size)
    return withUnsafeMutablePointer(to: &clientAddr) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            Darwin.accept(listenFd, $0, &clientLen)
        }
    }
}

// MARK: - Encrypted Frame Channel (FD-safe lifecycle & zero-lag video queue)

final class EncryptedChannel: @unchecked Sendable {
    private let fd: Int32
    private let key: SymmetricKey
    private let sendQueue = DispatchQueue(label: "dev.bastionapp.stream.send", qos: .userInteractive)
    private let stateLock = NSLock()
    private var sendSeq: UInt64 = 0
    private var recvSeq: UInt64 = 0
    private var pendingVideoFrames: Int = 0
    private var activeIoOps: Int = 0
    private var closed: Bool = false
    private var fdClosed: Bool = false
    var onNeedsKeyframe: (() -> Void)?
    var onDisconnect: (() -> Void)?

    init(fd: Int32, key: SymmetricKey) {
        self.fd = fd
        self.key = key
    }

    deinit {
        stateLock.lock()
        if !fdClosed {
            fdClosed = true
            Darwin.close(fd)
        }
        stateLock.unlock()
    }

    var isClosed: Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return closed
    }

    var pendingVideoCount: Int {
        stateLock.lock()
        defer { stateLock.unlock() }
        return pendingVideoFrames
    }

    private func beginIo() -> Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        guard !closed && !fdClosed else { return false }
        activeIoOps += 1
        return true
    }

    private func endIo() {
        stateLock.lock()
        activeIoOps = max(0, activeIoOps - 1)
        if closed && activeIoOps == 0 && !fdClosed {
            fdClosed = true
            Darwin.close(fd)
        }
        stateLock.unlock()
    }

    func close() {
        var shouldNotify = false
        stateLock.lock()
        if !closed {
            closed = true
            shouldNotify = true
            // Wake blocked recv/send immediately; only close fd once active I/O refcount hits 0
            Darwin.shutdown(fd, SHUT_RDWR)
            if activeIoOps == 0 && !fdClosed {
                fdClosed = true
                Darwin.close(fd)
            }
        }
        stateLock.unlock()
        if shouldNotify {
            onDisconnect?()
        }
    }

    func sendControl(_ payload: Data) {
        if isClosed { return }
        sendQueue.async { [weak self] in
            self?.sendSync(payload)
        }
    }

    func sendVideo(_ payload: Data, isKeyframe: Bool) {
        let _ = isKeyframe
        stateLock.lock()
        if closed {
            stateLock.unlock()
            return
        }
        // Never drop an already-encoded H.264/HEVC frame (which breaks the P-frame chain).
        // Backpressure is enforced BEFORE VideoToolbox encoding via pendingVideoCount + E2E TAG_FRAME_ACK.
        pendingVideoFrames += 1
        stateLock.unlock()

        sendQueue.async { [weak self] in
            guard let self = self else { return }
            defer {
                self.stateLock.lock()
                self.pendingVideoFrames = max(0, self.pendingVideoFrames - 1)
                self.stateLock.unlock()
            }
            self.sendSync(payload)
        }
    }

    private func sendSync(_ plaintext: Data) {
        guard beginIo() else { return }
        defer { endIo() }
        let seq = sendSeq
        sendSeq += 1
        let nonce = makeNonce(direction: DIR_SERVER_TO_CLIENT, seq: seq)
        guard let sealed = try? AES.GCM.seal(plaintext, using: key, nonce: nonce) else {
            close()
            return
        }
        let bodyLen = UInt32(sealed.ciphertext.count + sealed.tag.count)
        var frame = Data(capacity: 4 + Int(bodyLen))
        var beLen = bodyLen.bigEndian
        withUnsafeBytes(of: &beLen) { frame.append(contentsOf: $0) }
        frame.append(sealed.ciphertext)
        frame.append(sealed.tag)
        if !writeExact(fd: fd, data: frame) {
            close()
        }
    }

    func readFrame(maxBytes: Int = 4 * 1024 * 1024) -> Data? {
        guard beginIo() else { return nil }
        defer { endIo() }
        guard let lenData = readExact(fd: fd, count: 4) else { return nil }
        let bodyLen = Int(
            (UInt32(lenData[0]) << 24) |
            (UInt32(lenData[1]) << 16) |
            (UInt32(lenData[2]) << 8) |
            UInt32(lenData[3])
        )
        guard bodyLen >= 16 && bodyLen <= maxBytes else { return nil }
        guard let encrypted = readExact(fd: fd, count: bodyLen) else { return nil }
        let ctEnd = encrypted.count - 16
        let nonce = makeNonce(direction: DIR_CLIENT_TO_SERVER, seq: recvSeq)
        recvSeq += 1
        guard let box = try? AES.GCM.SealedBox(
            nonce: nonce,
            ciphertext: encrypted.prefix(ctEnd),
            tag: encrypted.suffix(16)
        ), let plain = try? AES.GCM.open(box, using: key) else {
            return nil
        }
        return plain
    }
}

// MARK: - Main-thread helper for AppKit NSPasteboard

private func onMainSync<T>(_ work: () -> T) -> T {
    if Thread.isMainThread {
        return work()
    }
    return DispatchQueue.main.sync(execute: work)
}

// MARK: - Pure Coordinate & Geometry Helpers (shared with --self-test)

func parseResizeFrame(_ frame: Data) -> (width: Int, height: Int)? {
    guard frame.count >= 5, frame[frame.startIndex] == TAG_RESIZE else { return nil }
    let b1 = frame[frame.index(frame.startIndex, offsetBy: 1)]
    let b2 = frame[frame.index(frame.startIndex, offsetBy: 2)]
    let b3 = frame[frame.index(frame.startIndex, offsetBy: 3)]
    let b4 = frame[frame.index(frame.startIndex, offsetBy: 4)]
    let rawW = Int(UInt16(b1) | (UInt16(b2) << 8))
    let rawH = Int(UInt16(b3) | (UInt16(b4) << 8))
    let clampedW = (max(640, min(3840, rawW)) / 2) * 2
    let clampedH = (max(480, min(2160, rawH)) / 2) * 2
    return (clampedW, clampedH)
}

func computeEncodedDimensions(
    nativeWidth: Int,
    nativeHeight: Int,
    maxWidth: Int,
    maxHeight: Int
) -> (width: Int, height: Int) {
    let nw = max(640, nativeWidth)
    let nh = max(480, nativeHeight)
    let mw = max(640, min(3840, maxWidth))
    let mh = max(480, min(2160, maxHeight))
    let scale = min(1.0, min(Double(mw) / Double(nw), Double(mh) / Double(nh)))
    let encW = max(640, (Int(Double(nw) * scale) / 2) * 2)
    let encH = max(480, (Int(Double(nh) * scale) / 2) * 2)
    return (encW, encH)
}

func mapEncodedPoint(
    x: UInt16,
    y: UInt16,
    encWidth: Int,
    encHeight: Int,
    displayBounds: CGRect
) -> CGPoint {
    let safeEncW = max(1.0, CGFloat(encWidth))
    let safeEncH = max(1.0, CGFloat(encHeight))
    let dispW = max(1.0, displayBounds.size.width)
    let dispH = max(1.0, displayBounds.size.height)
    let normX = min(1.0, max(0.0, CGFloat(x) / max(1.0, safeEncW - 1.0)))
    let normY = min(1.0, max(0.0, CGFloat(y) / max(1.0, safeEncH - 1.0)))
    let px = displayBounds.origin.x + normX * max(0.0, dispW - 1.0)
    let py = displayBounds.origin.y + normY * max(0.0, dispH - 1.0)
    return CGPoint(x: px, y: py)
}

// MARK: - Input Injection (CGEvent) & Clipboard Sync

final class InputInjector: @unchecked Sendable {
    private static let trackedModifierMask: CGEventFlags = [
        .maskCommand, .maskShift, .maskAlternate, .maskControl,
    ]
    private static let modifierKeycodes: Set<UInt16> = [54, 55, 56, 58, 59, 60, 61, 62]

    private var displayBounds: CGRect
    private var encWidth: Int
    private var encHeight: Int
    private let inputLock = NSLock()
    private var pressedButtons: UInt8 = 0
    private var pressedModifiers: Set<UInt16> = []
    private var pressedKeys: Set<UInt16> = []
    private var lastCursorPos: CGPoint = .zero
    private var lastClickTime: TimeInterval = 0
    private var lastClickPos: CGPoint = .zero
    private var lastClickButton: UInt8 = 255
    private var clickState: Int64 = 1
    private var lastClipboardChangeCount: Int
    private let clipLock = NSLock()

    init(displayBounds: CGRect, encWidth: Int, encHeight: Int) {
        self.displayBounds = displayBounds
        self.encWidth = max(1, encWidth)
        self.encHeight = max(1, encHeight)
        self.lastCursorPos = CGPoint(x: displayBounds.midX, y: displayBounds.midY)
        self.lastClipboardChangeCount = onMainSync { NSPasteboard.general.changeCount }
    }

    func updateGeometry(displayBounds: CGRect, encWidth: Int, encHeight: Int) {
        inputLock.lock()
        self.displayBounds = displayBounds
        self.encWidth = max(1, encWidth)
        self.encHeight = max(1, encHeight)
        inputLock.unlock()
    }

    private func mapPoint(x: UInt16, y: UInt16) -> CGPoint {
        inputLock.lock()
        let bounds = displayBounds
        let ew = encWidth
        let eh = encHeight
        inputLock.unlock()
        return mapEncodedPoint(x: x, y: y, encWidth: ew, encHeight: eh, displayBounds: bounds)
    }

    private func currentModifierFlagsLocked() -> CGEventFlags {
        var flags: CGEventFlags = []
        if pressedModifiers.contains(55) || pressedModifiers.contains(54) {
            flags.insert(.maskCommand)
        }
        if pressedModifiers.contains(56) || pressedModifiers.contains(60) {
            flags.insert(.maskShift)
        }
        if pressedModifiers.contains(58) || pressedModifiers.contains(61) {
            flags.insert(.maskAlternate)
        }
        if pressedModifiers.contains(59) || pressedModifiers.contains(62) {
            flags.insert(.maskControl)
        }
        return flags
    }

    func handleMouseMove(x: UInt16, y: UInt16) {
        guard AXIsProcessTrusted() else { return }
        let pt = mapPoint(x: x, y: y)
        inputLock.lock()
        lastCursorPos = pt
        let buttons = pressedButtons
        let modFlags = currentModifierFlagsLocked()
        inputLock.unlock()

        let evType: CGEventType
        let btn: CGMouseButton
        if (buttons & (1 << 0)) != 0 {
            evType = .leftMouseDragged
            btn = .left
        } else if (buttons & (1 << 2)) != 0 {
            evType = .rightMouseDragged
            btn = .right
        } else if (buttons & (1 << 1)) != 0 {
            evType = .otherMouseDragged
            btn = .center
        } else {
            evType = .mouseMoved
            btn = .left
        }
        if let ev = CGEvent(mouseEventSource: nil, mouseType: evType, mouseCursorPosition: pt, mouseButton: btn) {
            ev.flags = ev.flags.subtracting(Self.trackedModifierMask).union(modFlags)
            ev.post(tap: .cghidEventTap)
        }
    }

    func handleMouseButton(x: UInt16, y: UInt16, button: UInt8, pressed: Bool) {
        guard AXIsProcessTrusted() else { return }
        let pt = mapPoint(x: x, y: y)
        let bit: UInt8 = (button < 3) ? (1 << button) : 0
        inputLock.lock()
        lastCursorPos = pt
        if pressed {
            pressedButtons |= bit
        } else {
            pressedButtons &= ~bit
        }
        if pressed {
            let now = Date().timeIntervalSinceReferenceDate
            let dist = hypot(pt.x - lastClickPos.x, pt.y - lastClickPos.y)
            if button == lastClickButton && (now - lastClickTime) < 0.45 && dist < 8.0 {
                clickState = min(clickState + 1, 3)
            } else {
                clickState = 1
            }
            lastClickTime = now
            lastClickPos = pt
            lastClickButton = button
        }
        let currentClickState = clickState
        let modFlags = currentModifierFlagsLocked()
        inputLock.unlock()

        let (evType, cgBtn): (CGEventType, CGMouseButton) = {
            switch button {
            case 0: return (pressed ? .leftMouseDown : .leftMouseUp, .left)
            case 2: return (pressed ? .rightMouseDown : .rightMouseUp, .right)
            default: return (pressed ? .otherMouseDown : .otherMouseUp, .center)
            }
        }()
        if let ev = CGEvent(mouseEventSource: nil, mouseType: evType, mouseCursorPosition: pt, mouseButton: cgBtn) {
            ev.setIntegerValueField(.mouseEventClickState, value: currentClickState)
            ev.flags = ev.flags.subtracting(Self.trackedModifierMask).union(modFlags)
            ev.post(tap: .cghidEventTap)
        }
    }

    func handleMouseWheel(x: UInt16, y: UInt16, dx: Int16, dy: Int16) {
        guard AXIsProcessTrusted() else { return }
        let pt = mapPoint(x: x, y: y)
        inputLock.lock()
        lastCursorPos = pt
        let modFlags = currentModifierFlagsLocked()
        inputLock.unlock()

        if let move = CGEvent(mouseEventSource: nil, mouseType: .mouseMoved, mouseCursorPosition: pt, mouseButton: .left) {
            move.post(tap: .cghidEventTap)
        }
        // Negate browser deltaY/deltaX so trackpad scrolling matches macOS visual direction
        let wheelY = Int32(-dy)
        let wheelX = Int32(-dx)
        if let ev = CGEvent(
            scrollWheelEvent2Source: nil,
            units: .pixel,
            wheelCount: 2,
            wheel1: wheelY,
            wheel2: wheelX,
            wheel3: 0
        ) {
            ev.flags = ev.flags.subtracting(Self.trackedModifierMask).union(modFlags)
            ev.post(tap: .cghidEventTap)
        }
    }

    func handleKey(macKeycode: UInt16, pressed: Bool) {
        guard AXIsProcessTrusted() else { return }
        inputLock.lock()
        if Self.modifierKeycodes.contains(macKeycode) {
            if pressed {
                pressedModifiers.insert(macKeycode)
            } else {
                pressedModifiers.remove(macKeycode)
            }
        } else {
            if pressed {
                pressedKeys.insert(macKeycode)
            } else {
                pressedKeys.remove(macKeycode)
            }
        }
        let modFlags = currentModifierFlagsLocked()
        inputLock.unlock()

        if let ev = CGEvent(keyboardEventSource: nil, virtualKey: CGKeyCode(macKeycode), keyDown: pressed) {
            // Preserve base CGEvent flags (e.g. .maskNumericPad / .maskSecondaryFn on arrow & F-keys)
            ev.flags = ev.flags.subtracting(Self.trackedModifierMask).union(modFlags)
            ev.post(tap: .cghidEventTap)
        }
    }

    func releaseAllInputs() {
        guard AXIsProcessTrusted() else { return }
        inputLock.lock()
        let buttons = pressedButtons
        let keys = Array(pressedKeys)
        let mods = Array(pressedModifiers)
        let pt = lastCursorPos
        pressedButtons = 0
        pressedKeys.removeAll()
        pressedModifiers.removeAll()
        inputLock.unlock()

        for kc in keys {
            if let ev = CGEvent(keyboardEventSource: nil, virtualKey: CGKeyCode(kc), keyDown: false) {
                ev.flags = ev.flags.subtracting(Self.trackedModifierMask)
                ev.post(tap: .cghidEventTap)
            }
        }
        for kc in mods {
            if let ev = CGEvent(keyboardEventSource: nil, virtualKey: CGKeyCode(kc), keyDown: false) {
                ev.flags = ev.flags.subtracting(Self.trackedModifierMask)
                ev.post(tap: .cghidEventTap)
            }
        }
        let buttonDefs: [(UInt8, CGEventType, CGMouseButton)] = [
            (1 << 0, .leftMouseUp, .left),
            (1 << 1, .otherMouseUp, .center),
            (1 << 2, .rightMouseUp, .right),
        ]
        for (bit, evType, cgBtn) in buttonDefs where (buttons & bit) != 0 {
            if let ev = CGEvent(mouseEventSource: nil, mouseType: evType, mouseCursorPosition: pt, mouseButton: cgBtn) {
                ev.flags = ev.flags.subtracting(Self.trackedModifierMask)
                ev.post(tap: .cghidEventTap)
            }
        }
    }

    func handleUnicodeText(_ text: String) {
        guard AXIsProcessTrusted(), !text.isEmpty else { return }
        let utf16 = Array(text.utf16)
        if let down = CGEvent(keyboardEventSource: nil, virtualKey: 0, keyDown: true),
           let up = CGEvent(keyboardEventSource: nil, virtualKey: 0, keyDown: false) {
            utf16.withUnsafeBufferPointer { ptr in
                guard let base = ptr.baseAddress else { return }
                down.keyboardSetUnicodeString(stringLength: utf16.count, unicodeString: base)
                up.keyboardSetUnicodeString(stringLength: utf16.count, unicodeString: base)
            }
            down.post(tap: .cghidEventTap)
            up.post(tap: .cghidEventTap)
        }
    }

    func setRemoteClipboard(_ text: String) {
        clipLock.lock()
        defer { clipLock.unlock() }
        let nextCount: Int = onMainSync {
            let pb = NSPasteboard.general
            pb.clearContents()
            pb.setString(text, forType: .string)
            return pb.changeCount
        }
        lastClipboardChangeCount = nextCount
    }

    func pollRemoteClipboardChange() -> String? {
        clipLock.lock()
        defer { clipLock.unlock() }
        let prev = lastClipboardChangeCount
        let result: (Int, String?) = onMainSync {
            let pb = NSPasteboard.general
            let current = pb.changeCount
            if current == prev {
                return (current, nil)
            }
            guard let text = pb.string(forType: .string), !text.isEmpty, text.utf8.count <= 256 * 1024 else {
                return (current, nil)
            }
            return (current, text)
        }
        lastClipboardChangeCount = result.0
        return result.1
    }
}

// MARK: - Display Wake & Idle Sleep Prevention (IOKit)

final class DisplayPowerGuard {
    private var assertionId: IOPMAssertionID = 0
    private var active: Bool = false

    func beginSession() {
        var wakeId: IOPMAssertionID = 0
        if IOPMAssertionDeclareUserActivity(
            "Bastion remote desktop session" as CFString,
            kIOPMUserActiveLocal,
            &wakeId
        ) == kIOReturnSuccess {
            IOPMAssertionRelease(wakeId)
        }
        guard !active else { return }
        var id: IOPMAssertionID = 0
        if IOPMAssertionCreateWithName(
            kIOPMAssertionTypePreventUserIdleDisplaySleep as CFString,
            IOPMAssertionLevel(kIOPMAssertionLevelOn),
            "Bastion active remote desktop session" as CFString,
            &id
        ) == kIOReturnSuccess {
            assertionId = id
            active = true
        }
    }

    func endSession() {
        guard active else { return }
        IOPMAssertionRelease(assertionId)
        assertionId = 0
        active = false
    }

    deinit {
        endSession()
    }
}

func isRemoteScreenLocked() -> Bool {
    guard let dict = CGSessionCopyCurrentDictionary() as? [String: Any] else {
        return false
    }
    return (dict["CGSSessionScreenIsLocked"] as? Bool) ?? false
}

// MARK: - VideoToolbox Hardware HEVC / H.264 Encoder + ScreenCaptureKit Stream

enum StreamVideoCodec {
    case h264
    case hevc
}

final class VideoEncoder: @unchecked Sendable {
    private static let minRttWindowUs: UInt64 = 15_000_000

    private var session: VTCompressionSession?
    private var invalidated: Bool = false
    private var reconfiguring: Bool = false
    private var activeEncodes: Int = 0
    private var width: Int32
    private var height: Int32
    private let fps: Int
    private let preferredCodec: StreamVideoCodec
    private var codec: StreamVideoCodec = .h264
    private var isLowLatencyRateControl: Bool = false
    private let channel: EncryptedChannel
    private let configCond = NSCondition()
    private var lastConfigAtom: Data?
    private var forceNextKeyframe: Bool = true
    private var currentBitrate: Int
    private var currentMaxQp: Int = 36
    private let minBitrate: Int = 600_000
    private let maxBitrate: Int
    private var inFlight: [(tsUs: UInt64, bytes: Int)] = []
    private var inFlightBytes: Int = 0
    private var hasReceivedAck: Bool = false
    private var ewmaRttMs: Double = 40.0
    private var minRttMs: Double = 10_000.0
    private var rttWindow: [(tsUs: UInt64, rttMs: Double)] = []
    private var lastEncodeUs: UInt64 = 0
    private var lastAdaptUs: UInt64 = 0
    private var skippedInWindow: Int = 0
    private var encodedInWindow: Int = 0

    private static func nowMonotonicUs() -> UInt64 {
        DispatchTime.now().uptimeNanoseconds / 1_000
    }

    private static let outputCallback: VTCompressionOutputCallback = { refcon, _, status, _, sampleBuffer in
        guard status == noErr, let refcon = refcon, let sb = sampleBuffer else { return }
        let encoder = Unmanaged<VideoEncoder>.fromOpaque(refcon).takeUnretainedValue()
        encoder.handleEncodedSample(sb)
    }

    private static func createCompressionSession(
        width: Int32,
        height: Int32,
        fps: Int,
        bitrate: Int,
        maxQp: Int,
        preferredCodec: StreamVideoCodec,
        refcon: UnsafeMutableRawPointer
    ) -> (VTCompressionSession, StreamVideoCodec, Bool)? {
        let candidates: [(StreamVideoCodec, CMVideoCodecType, CFString)] = preferredCodec == .hevc
            ? [
                (.hevc, kCMVideoCodecType_HEVC, kVTProfileLevel_HEVC_Main_AutoLevel),
                (.h264, kCMVideoCodecType_H264, kVTProfileLevel_H264_High_AutoLevel),
            ]
            : [
                (.h264, kCMVideoCodecType_H264, kVTProfileLevel_H264_High_AutoLevel),
            ]

        var createdSession: VTCompressionSession?
        var resolvedCodec: StreamVideoCodec = .h264
        var resolvedProfile: CFString = kVTProfileLevel_H264_High_AutoLevel
        var usedLowLatencyRC = false

        for (candCodec, codecType, profileLevel) in candidates {
            for tryLowLatency in [true, false] {
                var spec: [CFString: Any] = [
                    kVTVideoEncoderSpecification_EnableHardwareAcceleratedVideoEncoder: true,
                ]
                if tryLowLatency {
                    spec[kVTVideoEncoderSpecification_EnableLowLatencyRateControl] = true
                }
                var vtSession: VTCompressionSession?
                let st = VTCompressionSessionCreate(
                    allocator: kCFAllocatorDefault,
                    width: width,
                    height: height,
                    codecType: codecType,
                    encoderSpecification: spec as CFDictionary,
                    imageBufferAttributes: nil,
                    compressedDataAllocator: nil,
                    outputCallback: VideoEncoder.outputCallback,
                    refcon: refcon,
                    compressionSessionOut: &vtSession
                )
                if st == noErr, let s = vtSession {
                    createdSession = s
                    resolvedCodec = candCodec
                    resolvedProfile = profileLevel
                    usedLowLatencyRC = tryLowLatency
                    break
                }
            }
            if createdSession != nil {
                break
            }
        }

        guard let s = createdSession else { return nil }

        VTSessionSetProperty(s, key: kVTCompressionPropertyKey_RealTime, value: kCFBooleanTrue)
        VTSessionSetProperty(s, key: kVTCompressionPropertyKey_AllowFrameReordering, value: kCFBooleanFalse)
        VTSessionSetProperty(s, key: kVTCompressionPropertyKey_ProfileLevel, value: resolvedProfile)
        VTSessionSetProperty(s, key: kVTCompressionPropertyKey_ColorPrimaries, value: kCVImageBufferColorPrimaries_ITU_R_709_2)
        // Align VUI TransferFunction with ScreenCaptureKit's CGColorSpace.sRGB capture to prevent dark-theme gamma shift
        VTSessionSetProperty(s, key: kVTCompressionPropertyKey_TransferFunction, value: kCVImageBufferTransferFunction_sRGB)
        VTSessionSetProperty(s, key: kVTCompressionPropertyKey_YCbCrMatrix, value: kCVImageBufferYCbCrMatrix_ITU_R_709_2)
        VTSessionSetProperty(s, key: kVTCompressionPropertyKey_ExpectedFrameRate, value: NSNumber(value: fps))
        // On reliable ordered TCP, avoid frequent periodic IDR keyframes that cause multi-hundred-KB WAN spikes
        VTSessionSetProperty(s, key: kVTCompressionPropertyKey_MaxKeyFrameInterval, value: NSNumber(value: fps * 30))
        VTSessionSetProperty(s, key: kVTCompressionPropertyKey_MaxKeyFrameIntervalDuration, value: NSNumber(value: 30.0))
        VTSessionSetProperty(s, key: kVTCompressionPropertyKey_MaxFrameDelayCount, value: NSNumber(value: 0))
        VTSessionSetProperty(s, key: kVTCompressionPropertyKey_PrioritizeEncodingSpeedOverQuality, value: kCFBooleanTrue)
        if #available(macOS 12.0, *) {
            VTSessionSetProperty(s, key: kVTCompressionPropertyKey_MaxAllowedFrameQP, value: NSNumber(value: maxQp))
        }
        VideoEncoder.applyBitrate(session: s, bitrate: bitrate, lowLatencyRC: usedLowLatencyRC)
        VTCompressionSessionPrepareToEncodeFrames(s)
        return (s, resolvedCodec, usedLowLatencyRC)
    }

    init?(width: Int, height: Int, fps: Int, bitrate: Int, preferredCodec: StreamVideoCodec, channel: EncryptedChannel) {
        self.width = Int32(width)
        self.height = Int32(height)
        self.fps = fps
        self.preferredCodec = preferredCodec
        self.channel = channel
        self.currentBitrate = max(600_000, min(40_000_000, bitrate))
        self.maxBitrate = min(40_000_000, max(self.currentBitrate, 14_000_000))
        self.lastAdaptUs = VideoEncoder.nowMonotonicUs()

        let refcon = Unmanaged.passUnretained(self).toOpaque()
        guard let (s, resolvedCodec, usedLowLatencyRC) = VideoEncoder.createCompressionSession(
            width: self.width,
            height: self.height,
            fps: fps,
            bitrate: self.currentBitrate,
            maxQp: self.currentMaxQp,
            preferredCodec: preferredCodec,
            refcon: refcon
        ) else {
            return nil
        }
        self.codec = resolvedCodec
        self.isLowLatencyRateControl = usedLowLatencyRC
        self.session = s
    }

    func reconfigure(width newWidth: Int, height newHeight: Int) -> Bool {
        let targetW = Int32((max(640, min(3840, newWidth)) / 2) * 2)
        let targetH = Int32((max(480, min(2160, newHeight)) / 2) * 2)

        configCond.lock()
        while reconfiguring && !invalidated {
            configCond.wait()
        }
        if invalidated {
            configCond.unlock()
            return false
        }
        if self.width == targetW && self.height == targetH && self.session != nil {
            forceNextKeyframe = true
            lastConfigAtom = nil
            configCond.unlock()
            return true
        }
        reconfiguring = true
        while activeEncodes > 0 {
            configCond.wait()
        }
        if invalidated {
            reconfiguring = false
            configCond.broadcast()
            configCond.unlock()
            return false
        }
        let oldSession = self.session
        self.session = nil
        let savedBitrate = self.currentBitrate
        let savedMaxQp = self.currentMaxQp
        configCond.unlock()

        // Complete & invalidate old session outside configCond so outputCallback cannot deadlock
        if let oldSession = oldSession {
            VTCompressionSessionCompleteFrames(oldSession, untilPresentationTimeStamp: .invalid)
            VTCompressionSessionInvalidate(oldSession)
        }

        let refcon = Unmanaged.passUnretained(self).toOpaque()
        let created = VideoEncoder.createCompressionSession(
            width: targetW,
            height: targetH,
            fps: self.fps,
            bitrate: savedBitrate,
            maxQp: savedMaxQp,
            preferredCodec: self.preferredCodec,
            refcon: refcon
        )

        configCond.lock()
        defer {
            reconfiguring = false
            configCond.broadcast()
            configCond.unlock()
        }
        if invalidated {
            if let (newSess, _, _) = created {
                VTCompressionSessionInvalidate(newSess)
            }
            return false
        }
        guard let (newSess, resolvedCodec, usedLowLatencyRC) = created else {
            return false
        }
        self.width = targetW
        self.height = targetH
        self.codec = resolvedCodec
        self.isLowLatencyRateControl = usedLowLatencyRC
        self.session = newSess
        self.lastConfigAtom = nil
        self.forceNextKeyframe = true
        self.inFlight.removeAll()
        self.inFlightBytes = 0
        self.lastEncodeUs = 0
        return true
    }

    deinit {
        invalidate()
    }

    private static func applyBitrate(session: VTCompressionSession, bitrate: Int, lowLatencyRC: Bool) {
        VTSessionSetProperty(session, key: kVTCompressionPropertyKey_AverageBitRate, value: NSNumber(value: bitrate))
        if !lowLatencyRC {
            let byteLimit = max(bitrate / 7, 120_000)
            VTSessionSetProperty(
                session,
                key: kVTCompressionPropertyKey_DataRateLimits,
                value: [NSNumber(value: byteLimit), NSNumber(value: 1.0)] as CFArray
            )
        }
    }

    func requestKeyframe() {
        configCond.lock()
        forceNextKeyframe = true
        lastConfigAtom = nil
        configCond.unlock()
    }

    func handleFrameAck(ackedTsUs: UInt64) {
        let nowUs = VideoEncoder.nowMonotonicUs()
        configCond.lock()
        var poppedBytes = 0
        while let first = inFlight.first, first.tsUs <= ackedTsUs {
            poppedBytes += first.bytes
            inFlight.removeFirst()
        }
        inFlightBytes = max(0, inFlightBytes - poppedBytes)
        if nowUs >= ackedTsUs {
            let sampleMs = max(1.0, min(5000.0, Double(nowUs - ackedTsUs) / 1000.0))
            if !hasReceivedAck {
                ewmaRttMs = sampleMs
            } else {
                ewmaRttMs = ewmaRttMs * 0.8 + sampleMs * 0.2
            }
            // Maintain a 15s sliding window for minRttMs so transient/permanent route shifts age out
            rttWindow.append((tsUs: nowUs, rttMs: sampleMs))
            let cutoff = nowUs > Self.minRttWindowUs ? (nowUs - Self.minRttWindowUs) : 0
            while let first = rttWindow.first, first.tsUs < cutoff {
                rttWindow.removeFirst()
            }
            if rttWindow.count > 1024 {
                rttWindow.removeFirst(rttWindow.count - 1024)
            }
            minRttMs = rttWindow.reduce(sampleMs) { min($0, $1.rttMs) }
            hasReceivedAck = true
        }
        configCond.unlock()
    }

    private func maybeAdaptBitrateLocked(nowUs: UInt64, session: VTCompressionSession) {
        guard nowUs >= lastAdaptUs + 1_000_000 else { return }
        lastAdaptUs = nowUs
        let skipped = skippedInWindow
        let encoded = encodedInWindow
        skippedInWindow = 0
        encodedInWindow = 0
        guard hasReceivedAck, encoded + skipped > 0 else { return }

        let queueDelayMs = max(0.0, ewmaRttMs - minRttMs)
        var nextBitrate = currentBitrate
        var targetQp = currentMaxQp
        if skipped >= 3 || queueDelayMs > 90.0 {
            nextBitrate = max(minBitrate, Int(Double(currentBitrate) * 0.75))
            targetQp = 42
        } else if skipped == 0 && queueDelayMs < 35.0 && encoded >= 10 {
            nextBitrate = min(maxBitrate, currentBitrate + 300_000)
            targetQp = 36
        }
        let minBitrateDelta = max(250_000, currentBitrate / 10)
        if abs(nextBitrate - currentBitrate) >= minBitrateDelta {
            currentBitrate = nextBitrate
            VideoEncoder.applyBitrate(session: session, bitrate: nextBitrate, lowLatencyRC: isLowLatencyRateControl)
        }
        if targetQp != currentMaxQp {
            currentMaxQp = targetQp
            if #available(macOS 12.0, *) {
                VTSessionSetProperty(session, key: kVTCompressionPropertyKey_MaxAllowedFrameQP, value: NSNumber(value: targetQp))
            }
        }
    }

    func encode(pixelBuffer: CVPixelBuffer, pts: CMTime, duration: CMTime, isSettle: Bool = false) {
        guard !channel.isClosed else { return }
        let nowUs = VideoEncoder.nowMonotonicUs()
        let sockQueued = channel.pendingVideoCount
        let pbW = CVPixelBufferGetWidth(pixelBuffer)
        let pbH = CVPixelBufferGetHeight(pixelBuffer)

        configCond.lock()
        guard !invalidated, !reconfiguring, let s = session else {
            configCond.unlock()
            return
        }
        if pbW != Int(self.width) || pbH != Int(self.height) {
            configCond.unlock()
            return
        }
        // Only adapt bitrate during live motion frames; avoid toggling AverageBitRate on motion->idle settle passes
        if !isSettle {
            maybeAdaptBitrateLocked(nowUs: nowUs, session: s)
        }

        let forceKey = forceNextKeyframe
        // Only allow staleProbe when socket send queue is completely drained
        let staleProbe = (lastEncodeUs == 0 || (nowUs > lastEncodeUs + 400_000)) && sockQueued == 0
        if isSettle && !forceKey {
            if sockQueued >= 1 || inFlight.count >= 2 {
                configCond.unlock()
                return
            }
        } else if !forceKey && !staleProbe {
            if sockQueued >= 2 {
                skippedInWindow += 1
                configCond.unlock()
                return
            }
            if hasReceivedAck {
                let targetRtt = max(16.0, ewmaRttMs)
                let maxFrames = max(3, min(10, Int(ceil(targetRtt / 22.0)) + 2))
                let bdpBytes = Int(Double(currentBitrate) / 8.0 * (targetRtt / 1000.0) * 1.8)
                let maxBytes = max(120_000, bdpBytes)
                if inFlight.count >= maxFrames || inFlightBytes >= maxBytes {
                    skippedInWindow += 1
                    configCond.unlock()
                    return
                }
            } else if inFlight.count >= 12 {
                skippedInWindow += 1
                configCond.unlock()
                return
            }
        }

        forceNextKeyframe = false
        lastEncodeUs = nowUs
        if !isSettle {
            encodedInWindow += 1
        }
        activeEncodes += 1
        configCond.unlock()

        defer {
            configCond.lock()
            activeEncodes = max(0, activeEncodes - 1)
            if activeEncodes == 0 {
                configCond.broadcast()
            }
            configCond.unlock()
        }

        var props: CFDictionary? = nil
        if forceKey {
            props = [kVTEncodeFrameOptionKey_ForceKeyFrame: kCFBooleanTrue!] as CFDictionary
        }
        VTCompressionSessionEncodeFrame(
            s,
            imageBuffer: pixelBuffer,
            presentationTimeStamp: pts,
            duration: duration,
            frameProperties: props,
            sourceFrameRefcon: nil,
            infoFlagsOut: nil
        )
    }

    func invalidate() {
        configCond.lock()
        invalidated = true
        while activeEncodes > 0 || reconfiguring {
            configCond.wait()
        }
        let s = session
        session = nil
        configCond.unlock()

        if let s = s {
            VTCompressionSessionCompleteFrames(s, untilPresentationTimeStamp: .invalid)
            VTCompressionSessionInvalidate(s)
        }
    }

    private func handleEncodedSample(_ sampleBuffer: CMSampleBuffer) {
        guard CMSampleBufferDataIsReady(sampleBuffer), !channel.isClosed else { return }
        let attachments = CMSampleBufferGetSampleAttachmentsArray(sampleBuffer, createIfNecessary: false) as? [[CFString: Any]]
        let notSync = (attachments?.first?[kCMSampleAttachmentKey_NotSync] as? Bool) ?? false
        let isKeyframe = !notSync

        configCond.lock()
        let curW = width
        let curH = height
        let curCodec = codec
        let isInvalid = invalidated || reconfiguring
        configCond.unlock()
        if isInvalid { return }

        if let fmt = CMSampleBufferGetFormatDescription(sampleBuffer) {
            let dims = CMVideoFormatDescriptionGetDimensions(fmt)
            if dims.width != curW || dims.height != curH {
                return
            }
            if isKeyframe, let atom = extractConfigAtom(from: fmt, codec: curCodec) {
                configCond.lock()
                let changed = (lastConfigAtom != atom)
                if changed { lastConfigAtom = atom }
                configCond.unlock()
                if changed {
                    let configTag: UInt8 = (curCodec == .hevc) ? TAG_VIDEO_CONFIG_HEVC : TAG_VIDEO_CONFIG
                    var cfg = Data(capacity: 5 + atom.count)
                    cfg.append(configTag)
                    var w = UInt16(curW).littleEndian
                    var h = UInt16(curH).littleEndian
                    withUnsafeBytes(of: &w) { cfg.append(contentsOf: $0) }
                    withUnsafeBytes(of: &h) { cfg.append(contentsOf: $0) }
                    cfg.append(atom)
                    channel.sendControl(cfg)
                }
            }
        }

        guard let blockBuffer = CMSampleBufferGetDataBuffer(sampleBuffer) else { return }
        let totalLen = CMBlockBufferGetDataLength(blockBuffer)
        guard totalLen > 0 else { return }

        let tsUs = VideoEncoder.nowMonotonicUs()

        // Single allocation: copy CMBlockBuffer directly at offset 10 after the chunk header
        var payload = Data(count: 10 + totalLen)
        let copyStatus: OSStatus = payload.withUnsafeMutableBytes { ptr in
            guard let base = ptr.baseAddress else { return kCMBlockBufferBadPointerParameterErr }
            base.storeBytes(of: TAG_VIDEO_CHUNK, toByteOffset: 0, as: UInt8.self)
            base.storeBytes(of: UInt8(isKeyframe ? 1 : 0), toByteOffset: 1, as: UInt8.self)
            var leTs = tsUs.littleEndian
            withUnsafeBytes(of: &leTs) { tsBytes in
                base.advanced(by: 2).copyMemory(from: tsBytes.baseAddress!, byteCount: 8)
            }
            return CMBlockBufferCopyDataBytes(
                blockBuffer,
                atOffset: 0,
                dataLength: totalLen,
                destination: base.advanced(by: 10)
            )
        }
        guard copyStatus == kCMBlockBufferNoErr else { return }

        configCond.lock()
        inFlight.append((tsUs: tsUs, bytes: totalLen))
        inFlightBytes += totalLen
        if inFlight.count > 64 {
            let dropped = inFlight.removeFirst()
            inFlightBytes = max(0, inFlightBytes - dropped.bytes)
        }
        configCond.unlock()

        channel.sendVideo(payload, isKeyframe: isKeyframe)
    }

    private func extractConfigAtom(from formatDesc: CMFormatDescription, codec: StreamVideoCodec) -> Data? {
        let atomKey = (codec == .hevc) ? "hvcC" : "avcC"
        guard let exts = CMFormatDescriptionGetExtensions(formatDesc) as? [CFString: Any],
              let atoms = exts[kCMFormatDescriptionExtension_SampleDescriptionExtensionAtoms] as? [String: Any],
              let atom = atoms[atomKey] as? Data,
              !atom.isEmpty else {
            return nil
        }
        return atom
    }
}

final class ScreenCaptureOutput: NSObject, SCStreamOutput, SCStreamDelegate, @unchecked Sendable {
    private static let settleDelaysMs = [50, 130, 260]
    private let encoder: VideoEncoder
    private let queue: DispatchQueue
    private let onError: (String) -> Void
    private var lastPixelBuffer: CVPixelBuffer?
    private var lastPtsNs: Int64 = 0
    private let settleTimer: DispatchSourceTimer
    private var timerCancelled: Bool = false
    private var stopped: Bool = false
    private var settleStep: Int = 0

    init(encoder: VideoEncoder, queue: DispatchQueue, onError: @escaping (String) -> Void) {
        self.encoder = encoder
        self.queue = queue
        self.onError = onError
        self.settleTimer = DispatchSource.makeTimerSource(queue: queue)
        super.init()

        // Single reusable timer disarmed to .distantFuture until scheduled on captureQueue
        self.settleTimer.schedule(deadline: .distantFuture)
        self.settleTimer.setEventHandler { [weak self] in
            self?.handleSettleTickOnQueue()
        }
        self.settleTimer.resume()
    }

    deinit {
        if !timerCancelled {
            settleTimer.cancel()
        }
    }

    private static func nowHostNs() -> Int64 {
        CMTimeConvertScale(CMClockGetTime(CMClockGetHostTimeClock()), timescale: 1_000_000_000, method: .default).value
    }

    private func disarmSettleOnQueue() {
        guard !timerCancelled else { return }
        settleTimer.schedule(deadline: .distantFuture)
    }

    private func scheduleNextSettleOnQueue() {
        guard !stopped, !timerCancelled, settleStep < Self.settleDelaysMs.count, lastPixelBuffer != nil else {
            disarmSettleOnQueue()
            return
        }
        let delayMs = Self.settleDelaysMs[settleStep]
        settleTimer.schedule(deadline: .now() + .milliseconds(delayMs), leeway: .milliseconds(8))
    }

    private func handleSettleTickOnQueue() {
        disarmSettleOnQueue()
        guard !stopped, let buf = lastPixelBuffer else { return }
        settleStep += 1
        let nextNs = max(lastPtsNs + 1_000_000, Self.nowHostNs())
        lastPtsNs = nextNs
        let pts = CMTime(value: nextNs, timescale: 1_000_000_000)
        encoder.encode(pixelBuffer: buf, pts: pts, duration: .invalid, isSettle: true)
        scheduleNextSettleOnQueue()
    }

    /// Re-encodes the last captured screen frame immediately as a keyframe when the screen is idle.
    func triggerImmediateKeyframe() {
        encoder.requestKeyframe()
        queue.async { [weak self] in
            guard let self, !self.stopped, let buf = self.lastPixelBuffer else { return }
            let nextNs = max(self.lastPtsNs + 1_000_000, Self.nowHostNs())
            self.lastPtsNs = nextNs
            let pts = CMTime(value: nextNs, timescale: 1_000_000_000)
            self.encoder.encode(pixelBuffer: buf, pts: pts, duration: .invalid, isSettle: false)
        }
    }

    /// Drops the cached pixel buffer on captureQueue before a dynamic resize/reconfiguration so
    /// settle passes never feed a stale pre-resize buffer into the rebuilt VTCompressionSession.
    func clearCachedFrame() {
        queue.sync {
            disarmSettleOnQueue()
            settleStep = 0
            lastPixelBuffer = nil
        }
    }

    /// Synchronously drains captureQueue before scStream.stopCapture() & encoder.invalidate().
    func stop() {
        queue.sync {
            stopped = true
            if !timerCancelled {
                timerCancelled = true
                settleTimer.cancel()
            }
            lastPixelBuffer = nil
        }
    }

    func stream(_ stream: SCStream, didOutputSampleBuffer sampleBuffer: CMSampleBuffer, of outputType: SCStreamOutputType) {
        guard !stopped, outputType == .screen else { return }
        guard let attachments = CMSampleBufferGetSampleAttachmentsArray(sampleBuffer, createIfNecessary: false) as? [[SCStreamFrameInfo: Any]],
              let rawStatus = attachments.first?[.status] as? Int,
              let status = SCFrameStatus(rawValue: rawStatus),
              status == .complete else {
            return
        }
        guard let pixelBuffer = CMSampleBufferGetImageBuffer(sampleBuffer) else { return }
        disarmSettleOnQueue()
        lastPixelBuffer = pixelBuffer
        let rawPts = CMSampleBufferGetPresentationTimeStamp(sampleBuffer)
        let ptsNs = rawPts.isValid && rawPts.timescale > 0
            ? CMTimeConvertScale(rawPts, timescale: 1_000_000_000, method: .default).value
            : Self.nowHostNs()
        let monotonicNs = max(lastPtsNs + 1_000_000, ptsNs)
        lastPtsNs = monotonicNs
        let pts = CMTime(value: monotonicNs, timescale: 1_000_000_000)
        let dur = CMSampleBufferGetDuration(sampleBuffer)
        encoder.encode(pixelBuffer: pixelBuffer, pts: pts, duration: dur, isSettle: false)
        settleStep = 0
        scheduleNextSettleOnQueue()
    }

    func stream(_ stream: SCStream, didStopWithError error: Error) {
        onError(error.localizedDescription)
    }
}

// MARK: - Main Session Orchestrator

struct SessionConfig {
    let key: SymmetricKey
    let fps: Int
    let bitrate: Int
    let maxW: Int
    let maxH: Int
    let codec: StreamVideoCodec
    let showCursor: Bool
    let bindHost: String?
}

func parseSessionConfigLine(_ line: String) -> SessionConfig? {
    var keyHex = ""
    var fps = 60
    var bitrate = 14_000_000
    var maxW = 1920
    var maxH = 1080
    var codec: StreamVideoCodec = .h264
    var showCursor = false
    var bindHost: String? = nil
    for token in line.split(whereSeparator: { $0.isWhitespace }) {
        let parts = token.split(separator: "=", maxSplits: 1)
        guard parts.count == 2 else { continue }
        let k = String(parts[0])
        let v = String(parts[1])
        switch k {
        case "KEY": keyHex = v
        case "FPS": if let n = Int(v) { fps = max(15, min(60, n)) }
        case "BITRATE": if let n = Int(v) { bitrate = max(500_000, min(40_000_000, n)) }
        case "WIDTH": if let n = Int(v) { maxW = max(640, min(3840, n)) }
        case "HEIGHT": if let n = Int(v) { maxH = max(480, min(2160, n)) }
        case "CODEC":
            let upper = v.uppercased()
            if upper == "HEVC" || upper == "H265" {
                codec = .hevc
            } else {
                codec = .h264
            }
        case "CURSOR":
            showCursor = (v == "1" || v.lowercased() == "true")
        case "BIND":
            if !v.isEmpty { bindHost = v }
        default: break
        }
    }
    guard let key = parseHexKey(keyHex) else { return nil }
    return SessionConfig(
        key: key,
        fps: fps,
        bitrate: bitrate,
        maxW: maxW,
        maxH: maxH,
        codec: codec,
        showCursor: showCursor,
        bindHost: bindHost
    )
}

/// Writes READY / ERR status to either a FIFO (using O_NONBLOCK + 5s poll timeout so a dead reader
/// never hangs BastionStream.app) or a regular file / stdout.
func emitReady(_ msg: String, readyFilePath: String?) {
    if let path = readyFilePath, !path.isEmpty {
        let data = Data((msg + "\n").utf8)
        var st = stat()
        let exists = path.withCString { Darwin.lstat($0, &st) == 0 }
        let isFifo = exists && ((st.st_mode & S_IFMT) == S_IFIFO)

        if isFifo {
            let deadlineNs = DispatchTime.now().uptimeNanoseconds + 5_000_000_000
            var fd: Int32 = -1
            while DispatchTime.now().uptimeNanoseconds < deadlineNs {
                fd = Darwin.open(path, O_WRONLY | O_NONBLOCK)
                if fd >= 0 { break }
                if errno != ENXIO && errno != EINTR { break }
                usleep(25_000)
            }
            guard fd >= 0 else { return }
            defer { Darwin.close(fd) }

            var offset = 0
            while offset < data.count {
                let nowNs = DispatchTime.now().uptimeNanoseconds
                if nowNs >= deadlineNs { break }
                let remMs = Int32(max(1, min(5_000, Int((deadlineNs - nowNs) / 1_000_000))))
                var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
                let ready = Darwin.poll(&pfd, 1, remMs)
                if ready < 0 {
                    if errno == EINTR { continue }
                    break
                }
                if ready == 0 || (pfd.revents & Int16(POLLERR | POLLHUP | POLLNVAL)) != 0 {
                    break
                }
                let n = data.withUnsafeBytes { ptr -> Int in
                    Darwin.write(fd, ptr.baseAddress!.advanced(by: offset), data.count - offset)
                }
                if n < 0 {
                    if errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK { continue }
                    break
                }
                if n == 0 { break }
                offset += n
            }
            return
        }

        let fd = Darwin.open(path, O_WRONLY | O_CREAT | O_TRUNC, 0o600)
        if fd >= 0 {
            defer { Darwin.close(fd) }
            var offset = 0
            while offset < data.count {
                let n = data.withUnsafeBytes { ptr -> Int in
                    Darwin.write(fd, ptr.baseAddress!.advanced(by: offset), data.count - offset)
                }
                if n < 0 {
                    if errno == EINTR { continue }
                    break
                }
                if n == 0 { break }
                offset += n
            }
            return
        }
    }
    print(msg)
    fflush(stdout)
}

func argValue(after flag: String, in args: [String]) -> String? {
    guard let idx = args.firstIndex(of: flag), idx + 1 < args.count else { return nil }
    return args[idx + 1]
}

func sendStatusFrame(_ channel: EncryptedChannel, _ text: String) {
    var data = Data([TAG_STATUS])
    data.append(Data(text.utf8))
    channel.sendControl(data)
}

func buildStreamConfiguration(width: Int, height: Int, cfg: SessionConfig) -> SCStreamConfiguration {
    let streamCfg = SCStreamConfiguration()
    streamCfg.width = width
    streamCfg.height = height
    streamCfg.minimumFrameInterval = CMTime(value: 1, timescale: Int32(cfg.fps))
    streamCfg.pixelFormat = kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange
    streamCfg.colorSpaceName = CGColorSpace.sRGB
    streamCfg.colorMatrix = CGDisplayStream.yCbCrMatrix_ITU_R_709_2
    streamCfg.showsCursor = cfg.showCursor
    streamCfg.queueDepth = 5
    return streamCfg
}

func resolveDisplayNativePixels(display: SCDisplay, filter: SCContentFilter) -> (width: Int, height: Int) {
    if #available(macOS 14.0, *) {
        let w = max(640, Int((filter.contentRect.width * CGFloat(filter.pointPixelScale)).rounded()))
        let h = max(480, Int((filter.contentRect.height * CGFloat(filter.pointPixelScale)).rounded()))
        return (w, h)
    } else if let mode = CGDisplayCopyDisplayMode(display.displayID) {
        return (max(640, mode.pixelWidth), max(480, mode.pixelHeight))
    } else {
        return (max(640, Int(display.width)), max(480, Int(display.height)))
    }
}

func currentDisplayModePixels(_ displayID: CGDirectDisplayID) -> (width: Int, height: Int) {
    if let mode = CGDisplayCopyDisplayMode(displayID) {
        return (mode.pixelWidth, mode.pixelHeight)
    }
    return (0, 0)
}

final class StreamReconfigurator: @unchecked Sendable {
    private let scStream: SCStream
    private let cfg: SessionConfig
    private let encoder: VideoEncoder
    private let injector: InputInjector
    private let captureOutput: ScreenCaptureOutput
    private let channel: EncryptedChannel

    private let lock = NSLock()
    private var displayID: CGDirectDisplayID
    private var requestedMaxW: Int
    private var requestedMaxH: Int
    private var appliedEncW: Int
    private var appliedEncH: Int
    private var appliedNativeW: Int
    private var appliedNativeH: Int
    private var appliedBounds: CGRect
    private var lastObservedBounds: CGRect
    private var lastObservedModePixels: (width: Int, height: Int)
    private var pendingResize: Bool = false
    private var pendingDisplayRefresh: Bool = false
    private var workerRunning: Bool = false
    private var stopped: Bool = false

    init(
        scStream: SCStream,
        displayID: CGDirectDisplayID,
        cfg: SessionConfig,
        encoder: VideoEncoder,
        injector: InputInjector,
        captureOutput: ScreenCaptureOutput,
        channel: EncryptedChannel,
        encW: Int,
        encH: Int,
        nativeW: Int,
        nativeH: Int,
        displayBounds: CGRect
    ) {
        self.scStream = scStream
        self.displayID = displayID
        self.cfg = cfg
        self.encoder = encoder
        self.injector = injector
        self.captureOutput = captureOutput
        self.channel = channel
        self.requestedMaxW = cfg.maxW
        self.requestedMaxH = cfg.maxH
        self.appliedEncW = encW
        self.appliedEncH = encH
        self.appliedNativeW = nativeW
        self.appliedNativeH = nativeH
        self.appliedBounds = displayBounds
        self.lastObservedBounds = displayBounds
        self.lastObservedModePixels = currentDisplayModePixels(displayID)
    }

    func handlesDisplay(_ id: CGDirectDisplayID) -> Bool {
        lock.lock()
        let cur = displayID
        lock.unlock()
        return id == cur || id == CGMainDisplayID()
    }

    func requestResize(maxW: Int, maxH: Int) {
        lock.lock()
        guard !stopped else {
            lock.unlock()
            return
        }
        requestedMaxW = max(640, min(3840, maxW))
        requestedMaxH = max(480, min(2160, maxH))
        pendingResize = true
        let shouldLaunch = !workerRunning
        if shouldLaunch { workerRunning = true }
        lock.unlock()

        if shouldLaunch {
            Task.detached(priority: .userInitiated) { [weak self] in
                await self?.drainPendingReconfigurations(initialDebounceNs: 0)
            }
        }
    }

    func notifyDisplayReconfiguration() {
        lock.lock()
        guard !stopped else {
            lock.unlock()
            return
        }
        pendingDisplayRefresh = true
        let shouldLaunch = !workerRunning
        if shouldLaunch { workerRunning = true }
        lock.unlock()

        if shouldLaunch {
            Task.detached(priority: .userInitiated) { [weak self] in
                await self?.drainPendingReconfigurations(initialDebounceNs: 150_000_000)
            }
        }
    }

    func checkDisplayGeometryIfChanged() {
        lock.lock()
        if stopped {
            lock.unlock()
            return
        }
        let curID = displayID
        let prevBounds = lastObservedBounds
        let prevMode = lastObservedModePixels
        lock.unlock()

        let activeID = CGDisplayBounds(curID).isEmpty ? CGMainDisplayID() : curID
        let curBounds = CGDisplayBounds(activeID)
        let curMode = currentDisplayModePixels(activeID)
        if activeID != curID || curBounds != prevBounds || curMode.width != prevMode.width || curMode.height != prevMode.height {
            lock.lock()
            lastObservedBounds = curBounds
            lastObservedModePixels = curMode
            lock.unlock()
            notifyDisplayReconfiguration()
        }
    }

    func stop() {
        lock.lock()
        stopped = true
        pendingResize = false
        pendingDisplayRefresh = false
        lock.unlock()
    }

    private struct PendingReconfigWork {
        let reqW: Int
        let reqH: Int
        let refreshDisplay: Bool
        let curDisplayID: CGDirectDisplayID
        let prevEncW: Int
        let prevEncH: Int
        let prevNativeW: Int
        let prevNativeH: Int
        let prevBounds: CGRect
    }

    private func takePendingWork() -> PendingReconfigWork? {
        lock.withLock {
            if stopped || channel.isClosed || (!pendingResize && !pendingDisplayRefresh) {
                workerRunning = false
                return nil
            }
            let work = PendingReconfigWork(
                reqW: requestedMaxW,
                reqH: requestedMaxH,
                refreshDisplay: pendingDisplayRefresh,
                curDisplayID: displayID,
                prevEncW: appliedEncW,
                prevEncH: appliedEncH,
                prevNativeW: appliedNativeW,
                prevNativeH: appliedNativeH,
                prevBounds: appliedBounds
            )
            pendingResize = false
            pendingDisplayRefresh = false
            return work
        }
    }

    private func commitApplied(
        displayID nextDisplayID: CGDirectDisplayID,
        encW: Int,
        encH: Int,
        nativeW: Int,
        nativeH: Int,
        bounds: CGRect
    ) {
        let modePixels = currentDisplayModePixels(nextDisplayID)
        lock.withLock {
            self.displayID = nextDisplayID
            self.appliedEncW = encW
            self.appliedEncH = encH
            self.appliedNativeW = nativeW
            self.appliedNativeH = nativeH
            self.appliedBounds = bounds
            self.lastObservedBounds = bounds
            self.lastObservedModePixels = modePixels
        }
    }

    private func drainPendingReconfigurations(initialDebounceNs: UInt64) async {
        if initialDebounceNs > 0 {
            try? await Task.sleep(nanoseconds: initialDebounceNs)
        }
        while let work = takePendingWork() {
            var nextDisplayID = work.curDisplayID
            var nextNativeW = work.prevNativeW
            var nextNativeH = work.prevNativeH
            var nextBounds = work.prevBounds
            var refreshedFilter: SCContentFilter? = nil

            if work.refreshDisplay {
                if let shareable = try? await SCShareableContent.excludingDesktopWindows(false, onScreenWindowsOnly: true) {
                    let mainId = CGMainDisplayID()
                    if let disp = shareable.displays.first(where: { $0.displayID == work.curDisplayID })
                        ?? shareable.displays.first(where: { $0.displayID == mainId })
                        ?? shareable.displays.first
                    {
                        nextDisplayID = disp.displayID
                        let filter = SCContentFilter(display: disp, excludingWindows: [])
                        let native = resolveDisplayNativePixels(display: disp, filter: filter)
                        nextNativeW = native.width
                        nextNativeH = native.height
                        nextBounds = CGDisplayBounds(disp.displayID)
                        refreshedFilter = filter
                    }
                }
            }

            let target = computeEncodedDimensions(
                nativeWidth: nextNativeW,
                nativeHeight: nextNativeH,
                maxWidth: work.reqW,
                maxHeight: work.reqH
            )
            let encChanged = (target.width != work.prevEncW || target.height != work.prevEncH)
            let displayChanged = (
                nextDisplayID != work.curDisplayID
                    || nextBounds != work.prevBounds
                    || nextNativeW != work.prevNativeW
                    || nextNativeH != work.prevNativeH
            )

            if !encChanged && !displayChanged {
                continue
            }

            do {
                if let filter = refreshedFilter {
                    try await scStream.updateContentFilter(filter)
                }
                if encChanged || refreshedFilter != nil {
                    let nextCfg = buildStreamConfiguration(width: target.width, height: target.height, cfg: cfg)
                    try await scStream.updateConfiguration(nextCfg)
                    captureOutput.clearCachedFrame()
                    if encoder.reconfigure(width: target.width, height: target.height) {
                        injector.updateGeometry(displayBounds: nextBounds, encWidth: target.width, encHeight: target.height)
                    } else {
                        continue
                    }
                } else {
                    injector.updateGeometry(displayBounds: nextBounds, encWidth: target.width, encHeight: target.height)
                    captureOutput.triggerImmediateKeyframe()
                }

                commitApplied(
                    displayID: nextDisplayID,
                    encW: target.width,
                    encH: target.height,
                    nativeW: nextNativeW,
                    nativeH: nextNativeH,
                    bounds: nextBounds
                )
            } catch {
                // Keep current stream running if macOS rejects a transient reconfiguration
            }
        }
    }
}

private func displayReconfigCallback(
    _ displayID: CGDirectDisplayID,
    _ flags: CGDisplayChangeSummaryFlags,
    _ userInfo: UnsafeMutableRawPointer?
) {
    guard !flags.contains(.beginConfigurationFlag), let userInfo = userInfo else { return }
    let ctrl = Unmanaged<StreamReconfigurator>.fromOpaque(userInfo).takeUnretainedValue()
    if ctrl.handlesDisplay(displayID)
        || flags.contains(.desktopShapeChangedFlag)
        || flags.contains(.setModeFlag)
    {
        ctrl.notifyDisplayReconfiguration()
    }
}

// MARK: - Headless --self-test Suite (zero GUI / ScreenCaptureKit permissions required)

func runSelfTests() -> Int32 {
    func fail(_ msg: String) -> Int32 {
        fputs("SELF_TEST_FAIL: \(msg)\n", stderr)
        return 1
    }

    // 1. Wire tag uniqueness check
    let controlTags: [UInt8] = [
        TAG_MOUSE_MOVE, TAG_MOUSE_BUTTON, TAG_MOUSE_WHEEL, TAG_KEY,
        TAG_UNICODE_TEXT, TAG_CLIPBOARD_SET, TAG_REQUEST_KEYFRAME, TAG_FRAME_ACK, TAG_RESIZE,
    ]
    if Set(controlTags).count != controlTags.count {
        return fail("duplicate client-to-server wire tag detected")
    }
    if TAG_RESIZE != 0x18 {
        return fail("expected TAG_RESIZE == 0x18, got \(TAG_RESIZE)")
    }

    // 2. TAG_RESIZE parsing & computeEncodedDimensions bounds/aspect clamping
    let validResize = Data([TAG_RESIZE, 0x00, 0x0A, 0xA0, 0x05]) // 2560x1440 LE
    guard let parsed = parseResizeFrame(validResize), parsed.width == 2560, parsed.height == 1440 else {
        return fail("parseResizeFrame failed for 2560x1440")
    }
    let tinyResize = Data([TAG_RESIZE, 0x01, 0x00, 0x01, 0x00]) // 1x1 -> clamps to 640x480
    guard let clampedMin = parseResizeFrame(tinyResize), clampedMin.width == 640, clampedMin.height == 480 else {
        return fail("parseResizeFrame min clamp failed")
    }
    let hugeOddResize = Data([TAG_RESIZE, 0xA1, 0x0F, 0xB9, 0x0B]) // 4001x3001 -> 3840x2160
    guard let clampedMax = parseResizeFrame(hugeOddResize), clampedMax.width == 3840, clampedMax.height == 2160 else {
        return fail("parseResizeFrame max even clamp failed")
    }
    if parseResizeFrame(Data([TAG_RESIZE, 0x00, 0x05])) != nil {
        return fail("truncated TAG_RESIZE must return nil")
    }
    if parseResizeFrame(Data([TAG_REQUEST_KEYFRAME, 0x00, 0x05, 0xD0, 0x02])) != nil {
        return fail("wrong tag must return nil in parseResizeFrame")
    }
    let scaledDown = computeEncodedDimensions(nativeWidth: 2880, nativeHeight: 1800, maxWidth: 1920, maxHeight: 1200)
    guard scaledDown.width == 1920 && scaledDown.height == 1200 else {
        return fail("computeEncodedDimensions downscale expected 1920x1200, got \(scaledDown)")
    }
    let noUpscale = computeEncodedDimensions(nativeWidth: 1920, nativeHeight: 1080, maxWidth: 3840, maxHeight: 2160)
    guard noUpscale.width == 1920 && noUpscale.height == 1080 else {
        return fail("computeEncodedDimensions must not upscale above native display, got \(noUpscale)")
    }

    // 3. Pointer coordinate edge mapping (0,0) & (encWidth-1, encHeight-1) including multi-monitor origin
    let retinaBounds = CGRect(x: 0, y: 0, width: 1440, height: 900)
    let topLeft = mapEncodedPoint(x: 0, y: 0, encWidth: 2880, encHeight: 1800, displayBounds: retinaBounds)
    let botRight = mapEncodedPoint(x: 2879, y: 1799, encWidth: 2880, encHeight: 1800, displayBounds: retinaBounds)
    guard abs(topLeft.x - 0.0) < 0.001 && abs(topLeft.y - 0.0) < 0.001 else {
        return fail("pointer (0,0) expected (0,0), got \(topLeft)")
    }
    guard abs(botRight.x - 1439.0) < 0.001 && abs(botRight.y - 899.0) < 0.001 else {
        return fail("pointer (encW-1,encH-1) expected (1439,899), got \(botRight)")
    }
    let secondaryBounds = CGRect(x: 1920, y: -200, width: 2560, height: 1440)
    let secOrigin = mapEncodedPoint(x: 0, y: 0, encWidth: 1920, encHeight: 1080, displayBounds: secondaryBounds)
    let secEdge = mapEncodedPoint(x: 1919, y: 1079, encWidth: 1920, encHeight: 1080, displayBounds: secondaryBounds)
    guard abs(secOrigin.x - 1920.0) < 0.001 && abs(secOrigin.y - (-200.0)) < 0.001 else {
        return fail("secondary display (0,0) expected (1920,-200), got \(secOrigin)")
    }
    guard abs(secEdge.x - 4479.0) < 0.001 && abs(secEdge.y - 1239.0) < 0.001 else {
        return fail("secondary display bottom-right expected (4479,1239), got \(secEdge)")
    }
    let degenerate = mapEncodedPoint(x: 0, y: 0, encWidth: 1, encHeight: 1, displayBounds: retinaBounds)
    guard degenerate.x.isFinite && degenerate.y.isFinite else {
        return fail("degenerate 1x1 pointer mapping produced non-finite value")
    }

    // 4. EncryptedChannel AES-256-GCM nonce/framing roundtrip & tamper rejection over socketpair
    let keyHex = String(repeating: "42", count: 32)
    guard let symKey = parseHexKey(keyHex) else {
        return fail("parseHexKey failed for valid 64-hex key")
    }
    var fds: [Int32] = [-1, -1]
    guard Darwin.socketpair(AF_UNIX, SOCK_STREAM, 0, &fds) == 0 else {
        return fail("socketpair failed")
    }
    let serverFd = fds[0]
    let peerFd = fds[1]
    defer { Darwin.close(peerFd) }

    let channel = EncryptedChannel(fd: serverFd, key: symKey)
    defer { channel.close() }

    // 4a. Server -> Client sendControl roundtrip across seq 0 and seq 1
    let s2cPayloads: [Data] = [
        Data([TAG_STATUS]) + Data("ready".utf8),
        Data([TAG_VIDEO_CONFIG, 0x80, 0x07, 0x38, 0x04, 0x01, 0x64, 0x00, 0x28]),
    ]
    for (idx, expectedPlain) in s2cPayloads.enumerated() {
        channel.sendControl(expectedPlain)
        guard let lenBytes = readExact(fd: peerFd, count: 4) else {
            return fail("failed reading encrypted length header for seq \(idx)")
        }
        let bodyLen = Int(
            (UInt32(lenBytes[0]) << 24) |
            (UInt32(lenBytes[1]) << 16) |
            (UInt32(lenBytes[2]) << 8) |
            UInt32(lenBytes[3])
        )
        guard bodyLen == expectedPlain.count + 16,
              let body = readExact(fd: peerFd, count: bodyLen) else {
            return fail("unexpected encrypted body length \(bodyLen) for seq \(idx)")
        }
        let nonce = makeNonce(direction: DIR_SERVER_TO_CLIENT, seq: UInt64(idx))
        guard let box = try? AES.GCM.SealedBox(
            nonce: nonce,
            ciphertext: body.prefix(body.count - 16),
            tag: body.suffix(16)
        ), let opened = try? AES.GCM.open(box, using: symKey), opened == expectedPlain else {
            return fail("AES-GCM server->client decrypt mismatch for seq \(idx)")
        }
    }

    // 4b. Client -> Server readFrame roundtrip across seq 0 (TAG_HELLO) and seq 1 (TAG_RESIZE)
    func writeClientFrame(_ plain: Data, seq: UInt64, tamper: Bool = false) -> Bool {
        let nonce = makeNonce(direction: DIR_CLIENT_TO_SERVER, seq: seq)
        guard let sealed = try? AES.GCM.seal(plain, using: symKey, nonce: nonce) else { return false }
        var ct = sealed.ciphertext
        if tamper && !ct.isEmpty {
            ct[ct.startIndex] ^= 0xFF
        }
        var pkt = Data(capacity: 4 + ct.count + sealed.tag.count)
        var beLen = UInt32(ct.count + sealed.tag.count).bigEndian
        withUnsafeBytes(of: &beLen) { pkt.append(contentsOf: $0) }
        pkt.append(ct)
        pkt.append(sealed.tag)
        return writeExact(fd: peerFd, data: pkt)
    }

    let c2sPayloads: [Data] = [Data([TAG_HELLO]), validResize]
    for (idx, expectedPlain) in c2sPayloads.enumerated() {
        guard writeClientFrame(expectedPlain, seq: UInt64(idx)) else {
            return fail("failed writing client->server frame seq \(idx)")
        }
        guard let got = channel.readFrame(), got == expectedPlain else {
            return fail("EncryptedChannel.readFrame mismatch for seq \(idx)")
        }
    }

    // 4c. Tampered ciphertext must be rejected (readFrame returns nil)
    guard writeClientFrame(Data([TAG_REQUEST_KEYFRAME]), seq: 2, tamper: true) else {
        return fail("failed writing tampered frame")
    }
    if channel.readFrame() != nil {
        return fail("EncryptedChannel accepted tampered AES-GCM ciphertext")
    }

    print("SELF_TEST_OK: version=\(AGENT_VERSION) channel_roundtrip=ok tamper_reject=ok pointer_edges=ok tag_resize=ok")
    fflush(stdout)
    return 0
}

@main
struct BastionStreamMain {
    static func main() async {
        signal(SIGPIPE, SIG_IGN)
        let args = CommandLine.arguments
        let env = ProcessInfo.processInfo.environment

        let sessionFilePath = argValue(after: "--session-file", in: args)
        let readyFilePath = argValue(after: "--ready-file", in: args) ?? env["BASTION_STREAM_READY_FIFO"]

        if args.contains("--version") {
            emitReady("bastion-stream \(AGENT_VERSION)", readyFilePath: readyFilePath)
            exit(0)
        }

        if args.contains("--self-test") {
            exit(runSelfTests())
        }

        if args.contains("--request-permissions") {
            _ = CGRequestScreenCaptureAccess()
            let opts = [kAXTrustedCheckOptionPrompt.takeUnretainedValue() as String: true] as CFDictionary
            let ax = AXIsProcessTrustedWithOptions(opts) ? 1 : 0
            let sr = CGPreflightScreenCaptureAccess() ? 1 : 0
            emitReady("SCREEN_RECORDING=\(sr) ACCESSIBILITY=\(ax)", readyFilePath: readyFilePath)
            exit(0)
        }

        if args.contains("--check-permissions") {
            let sr = CGPreflightScreenCaptureAccess() ? 1 : 0
            let ax = AXIsProcessTrusted() ? 1 : 0
            emitReady("SCREEN_RECORDING=\(sr) ACCESSIBILITY=\(ax)", readyFilePath: readyFilePath)
            exit(0)
        }

        let rawConfigLine: String?
        if let path = sessionFilePath {
            rawConfigLine = (try? String(contentsOfFile: path, encoding: .utf8))?
                .trimmingCharacters(in: .whitespacesAndNewlines)
            // Unlink ephemeral session key file immediately after reading
            Darwin.unlink(path)
        } else {
            rawConfigLine = readLine(strippingNewline: true)
        }

        guard let configLine = rawConfigLine,
              let cfg = parseSessionConfigLine(configLine) else {
            emitReady("ERR_CONFIG:INVALID_SESSION_CONFIG", readyFilePath: readyFilePath)
            exit(2)
        }

        if !CGPreflightScreenCaptureAccess() {
            _ = CGRequestScreenCaptureAccess()
            emitReady("ERR_PERMISSION:SCREEN_RECORDING", readyFilePath: readyFilePath)
            exit(3)
        }

        // Wake sleeping displays BEFORE SCShareableContent discovery so sleeping Macs do not fail with NO_DISPLAY
        let powerGuard = DisplayPowerGuard()
        powerGuard.beginSession()
        for _ in 0..<15 {
            if CGDisplayIsAsleep(CGMainDisplayID()) == 0 {
                break
            }
            try? await Task.sleep(nanoseconds: 100_000_000)
        }

        // Discover primary display via ScreenCaptureKit
        let shareable: SCShareableContent
        do {
            shareable = try await SCShareableContent.excludingDesktopWindows(false, onScreenWindowsOnly: true)
        } catch {
            powerGuard.endSession()
            emitReady("ERR_CAPTURE:\(error.localizedDescription)", readyFilePath: readyFilePath)
            exit(4)
        }

        let mainId = CGMainDisplayID()
        guard let display = shareable.displays.first(where: { $0.displayID == mainId }) ?? shareable.displays.first else {
            powerGuard.endSession()
            emitReady("ERR_CAPTURE:NO_DISPLAY", readyFilePath: readyFilePath)
            exit(4)
        }

        let displayBounds = CGDisplayBounds(display.displayID)
        let filter = SCContentFilter(display: display, excludingWindows: [])
        let nativeDims = resolveDisplayNativePixels(display: display, filter: filter)
        let nativeW = nativeDims.width
        let nativeH = nativeDims.height
        let initialEnc = computeEncodedDimensions(
            nativeWidth: nativeW,
            nativeHeight: nativeH,
            maxWidth: cfg.maxW,
            maxHeight: cfg.maxH
        )
        let encW = initialEnc.width
        let encH = initialEnc.height

        let bindHost = argValue(after: "--bind", in: args)
            ?? env["BASTION_STREAM_BIND"]
            ?? cfg.bindHost
            ?? "0.0.0.0"

        guard let (listenFd, listenPort) = createListenerSocket(bindHost: bindHost) else {
            powerGuard.endSession()
            emitReady("ERR_SOCKET:BIND_FAILED", readyFilePath: readyFilePath)
            exit(5)
        }

        emitReady(
            "READY \(listenPort) \(encW) \(encH) \(nativeW) \(nativeH) \(getpid())",
            readyFilePath: readyFilePath
        )

        // Loop accept() until an authenticated TAG_HELLO arrives or the 15s deadline expires
        // (eliminating single-packet LAN probe DoS while bounding pre-HELLO recv via SO_RCVTIMEO=5s)
        let acceptDeadlineNs = DispatchTime.now().uptimeNanoseconds + 15_000_000_000
        var authedChannel: EncryptedChannel? = nil
        var authedFd: Int32 = -1
        while DispatchTime.now().uptimeNanoseconds < acceptDeadlineNs {
            let nowNs = DispatchTime.now().uptimeNanoseconds
            let remMs = Int32(max(1, min(15_000, Int((acceptDeadlineNs - nowNs) / 1_000_000))))
            let clientFd = acceptWithTimeout(listenFd: listenFd, timeoutMs: remMs)
            if clientFd < 0 {
                break
            }
            configureSocket(clientFd, rcvTimeoutSec: 5)
            let candidate = EncryptedChannel(fd: clientFd, key: cfg.key)
            if let hello = candidate.readFrame(maxBytes: 1024),
               let tag = hello.first, tag == TAG_HELLO {
                authedChannel = candidate
                authedFd = clientFd
                break
            }
            candidate.close()
        }
        Darwin.close(listenFd)

        guard let channel = authedChannel else {
            powerGuard.endSession()
            exit(6)
        }
        // Clear short pre-HELLO recv timeout after auth; TCP_KEEPALIVE reaps half-open peers
        setSocketTimeout(authedFd, option: SO_RCVTIMEO, seconds: 0)

        guard let encoder = VideoEncoder(
            width: encW,
            height: encH,
            fps: cfg.fps,
            bitrate: cfg.bitrate,
            preferredCodec: cfg.codec,
            channel: channel
        ) else {
            powerGuard.endSession()
            channel.close()
            exit(8)
        }

        let injector = InputInjector(displayBounds: displayBounds, encWidth: encW, encHeight: encH)

        var axGranted = AXIsProcessTrusted()
        if isRemoteScreenLocked() {
            sendStatusFrame(channel, "远端 Mac 当前处于锁屏状态，请先解锁后查看画面")
        } else if !axGranted {
            sendStatusFrame(
                channel,
                "远端 Mac 尚未授予辅助功能权限，当前仅查看（系统设置 → 隐私与安全性 → 辅助功能 → 允许 BastionStream）"
            )
        }
        let axLock = NSLock()

        let streamCfg = buildStreamConfiguration(width: encW, height: encH, cfg: cfg)

        let captureQueue = DispatchQueue(label: "dev.bastionapp.stream.capture", qos: .userInteractive)
        let captureOutput = ScreenCaptureOutput(encoder: encoder, queue: captureQueue) { _ in
            channel.close()
        }
        channel.onNeedsKeyframe = { [weak captureOutput] in
            captureOutput?.triggerImmediateKeyframe()
        }
        let scStream = SCStream(filter: filter, configuration: streamCfg, delegate: captureOutput)

        do {
            try scStream.addStreamOutput(captureOutput, type: .screen, sampleHandlerQueue: captureQueue)
            try await scStream.startCapture()
        } catch {
            captureOutput.stop()
            encoder.invalidate()
            powerGuard.endSession()
            channel.close()
            exit(9)
        }

        let reconfigurator = StreamReconfigurator(
            scStream: scStream,
            displayID: display.displayID,
            cfg: cfg,
            encoder: encoder,
            injector: injector,
            captureOutput: captureOutput,
            channel: channel,
            encW: encW,
            encH: encH,
            nativeW: nativeW,
            nativeH: nativeH,
            displayBounds: displayBounds
        )
        let reconfigUserInfo = Unmanaged.passUnretained(reconfigurator).toOpaque()
        CGDisplayRegisterReconfigurationCallback(displayReconfigCallback, reconfigUserInfo)

        // Only watch stdin EOF when running in direct stdin mode (non-LaunchServices)
        if sessionFilePath == nil {
            let stdinWatch = DispatchQueue(label: "dev.bastionapp.stream.stdin")
            stdinWatch.async {
                while readLine() != nil {}
                channel.close()
            }
        }

        // Poll remote macOS clipboard, Accessibility state, and fallback display-geometry checks
        let clipTimer = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .utility))
        clipTimer.schedule(deadline: .now() + 0.5, repeating: 0.4)
        clipTimer.setEventHandler {
            if channel.isClosed { return }
            reconfigurator.checkDisplayGeometryIfChanged()
            if let text = injector.pollRemoteClipboardChange() {
                var pkt = Data([TAG_CLIPBOARD])
                pkt.append(Data(text.utf8))
                channel.sendControl(pkt)
            }
            axLock.lock()
            let needCheckAx = !axGranted
            axLock.unlock()
            if needCheckAx && AXIsProcessTrusted() {
                axLock.lock()
                axGranted = true
                axLock.unlock()
                sendStatusFrame(channel, "")
            }
        }
        clipTimer.resume()

        // Blocking input loop on current async context via background thread
        await withCheckedContinuation { (cont: CheckedContinuation<Void, Never>) in
            DispatchQueue.global(qos: .userInteractive).async {
                while let frame = channel.readFrame() {
                    guard let op = frame.first else { continue }
                    switch op {
                    case TAG_MOUSE_MOVE where frame.count >= 5:
                        let x = UInt16(frame[1]) | (UInt16(frame[2]) << 8)
                        let y = UInt16(frame[3]) | (UInt16(frame[4]) << 8)
                        injector.handleMouseMove(x: x, y: y)
                    case TAG_MOUSE_BUTTON where frame.count >= 7:
                        let x = UInt16(frame[1]) | (UInt16(frame[2]) << 8)
                        let y = UInt16(frame[3]) | (UInt16(frame[4]) << 8)
                        let btn = frame[5]
                        let pressed = frame[6] != 0
                        injector.handleMouseButton(x: x, y: y, button: btn, pressed: pressed)
                    case TAG_MOUSE_WHEEL where frame.count >= 9:
                        let x = UInt16(frame[1]) | (UInt16(frame[2]) << 8)
                        let y = UInt16(frame[3]) | (UInt16(frame[4]) << 8)
                        let dx = Int16(bitPattern: UInt16(frame[5]) | (UInt16(frame[6]) << 8))
                        let dy = Int16(bitPattern: UInt16(frame[7]) | (UInt16(frame[8]) << 8))
                        injector.handleMouseWheel(x: x, y: y, dx: dx, dy: dy)
                    case TAG_KEY where frame.count >= 4:
                        let kc = UInt16(frame[1]) | (UInt16(frame[2]) << 8)
                        let pressed = frame[3] != 0
                        injector.handleKey(macKeycode: kc, pressed: pressed)
                    case TAG_UNICODE_TEXT where frame.count > 1:
                        if let text = String(data: frame.subarray(from: 1), encoding: .utf8) {
                            injector.handleUnicodeText(text)
                        }
                    case TAG_CLIPBOARD_SET where frame.count > 1:
                        if let text = String(data: frame.subarray(from: 1), encoding: .utf8) {
                            injector.setRemoteClipboard(text)
                        }
                    case TAG_REQUEST_KEYFRAME:
                        captureOutput.triggerImmediateKeyframe()
                    case TAG_FRAME_ACK where frame.count >= 9:
                        var ackTs: UInt64 = 0
                        for i in 0..<8 {
                            ackTs |= UInt64(frame[1 + i]) << (UInt64(i) * 8)
                        }
                        encoder.handleFrameAck(ackedTsUs: ackTs)
                    case TAG_RESIZE where frame.count >= 5:
                        if let dims = parseResizeFrame(frame) {
                            reconfigurator.requestResize(maxW: dims.width, maxH: dims.height)
                        }
                    default:
                        break
                    }
                }
                cont.resume()
            }
        }

        CGDisplayRemoveReconfigurationCallback(displayReconfigCallback, reconfigUserInfo)
        reconfigurator.stop()
        clipTimer.cancel()
        injector.releaseAllInputs()
        captureOutput.stop()
        try? await scStream.stopCapture()
        encoder.invalidate()
        powerGuard.endSession()
        channel.close()
        exit(0)
    }
}

private extension Data {
    func subarray(from index: Int) -> Data {
        guard index < count else { return Data() }
        return self[self.index(startIndex, offsetBy: index)..<endIndex]
    }
}
