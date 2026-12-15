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

let AGENT_VERSION = "1.3.0"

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

func configureSocket(_ fd: Int32) {
    var one: Int32 = 1
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, socklen_t(MemoryLayout<Int32>.size))
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
    // Keep socket buffers tight (64 KB) so backpressure propagates immediately without multi-second bufferbloat
    var bufSize: Int32 = 64 * 1024
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &bufSize, socklen_t(MemoryLayout<Int32>.size))
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &bufSize, socklen_t(MemoryLayout<Int32>.size))
}

func createListenerSocket() -> (Int32, UInt16)? {
    let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
    guard fd >= 0 else { return nil }
    var one: Int32 = 1
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))

    var addr = sockaddr_in()
    addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    addr.sin_family = sa_family_t(AF_INET)
    addr.sin_port = 0
    addr.sin_addr = in_addr(s_addr: INADDR_ANY.bigEndian)

    let bindRes = withUnsafePointer(to: &addr) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
        }
    }
    guard bindRes == 0 else {
        Darwin.close(fd)
        return nil
    }
    guard Darwin.listen(fd, 1) == 0 else {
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

// MARK: - Encrypted Frame Channel (zero-lag video queue)

final class EncryptedChannel: @unchecked Sendable {
    private let fd: Int32
    private let key: SymmetricKey
    private let sendQueue = DispatchQueue(label: "dev.bastionapp.stream.send", qos: .userInteractive)
    private let stateLock = NSLock()
    private var sendSeq: UInt64 = 0
    private var recvSeq: UInt64 = 0
    private var pendingVideoFrames: Int = 0
    private var closed: Bool = false
    var onNeedsKeyframe: (() -> Void)?
    var onDisconnect: (() -> Void)?

    init(fd: Int32, key: SymmetricKey) {
        self.fd = fd
        self.key = key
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

    func close() {
        stateLock.lock()
        let wasClosed = closed
        closed = true
        stateLock.unlock()
        if !wasClosed {
            Darwin.shutdown(fd, SHUT_RDWR)
            Darwin.close(fd)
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
        // Never drop an already-encoded H.264 frame (which breaks the P-frame chain and triggers keyframe storms).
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
        if isClosed { return }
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

// MARK: - Input Injection (CGEvent) & Clipboard Sync

final class InputInjector: @unchecked Sendable {
    private let displayOriginX: CGFloat
    private let displayOriginY: CGFloat
    private let displayWidth: CGFloat
    private let displayHeight: CGFloat
    private let encWidth: CGFloat
    private let encHeight: CGFloat
    private var pressedButtons: UInt8 = 0
    private var activeFlags: CGEventFlags = []
    private var lastClickTime: TimeInterval = 0
    private var lastClickPos: CGPoint = .zero
    private var lastClickButton: UInt8 = 255
    private var clickState: Int64 = 1
    private var lastClipboardChangeCount: Int
    private let clipLock = NSLock()

    init(displayBounds: CGRect, encWidth: Int, encHeight: Int) {
        self.displayOriginX = displayBounds.origin.x
        self.displayOriginY = displayBounds.origin.y
        self.displayWidth = max(1, displayBounds.size.width)
        self.displayHeight = max(1, displayBounds.size.height)
        self.encWidth = max(1, CGFloat(encWidth))
        self.encHeight = max(1, CGFloat(encHeight))
        self.lastClipboardChangeCount = NSPasteboard.general.changeCount
    }

    private func mapPoint(x: UInt16, y: UInt16) -> CGPoint {
        let px = displayOriginX + (CGFloat(x) / encWidth) * displayWidth
        let py = displayOriginY + (CGFloat(y) / encHeight) * displayHeight
        return CGPoint(x: px, y: py)
    }

    func handleMouseMove(x: UInt16, y: UInt16) {
        guard AXIsProcessTrusted() else { return }
        let pt = mapPoint(x: x, y: y)
        let evType: CGEventType
        let btn: CGMouseButton
        if (pressedButtons & (1 << 0)) != 0 {
            evType = .leftMouseDragged
            btn = .left
        } else if (pressedButtons & (1 << 2)) != 0 {
            evType = .rightMouseDragged
            btn = .right
        } else if (pressedButtons & (1 << 1)) != 0 {
            evType = .otherMouseDragged
            btn = .center
        } else {
            evType = .mouseMoved
            btn = .left
        }
        if let ev = CGEvent(mouseEventSource: nil, mouseType: evType, mouseCursorPosition: pt, mouseButton: btn) {
            ev.flags = activeFlags
            ev.post(tap: .cghidEventTap)
        }
    }

    func handleMouseButton(x: UInt16, y: UInt16, button: UInt8, pressed: Bool) {
        guard AXIsProcessTrusted() else { return }
        let pt = mapPoint(x: x, y: y)
        let bit: UInt8 = (button < 3) ? (1 << button) : 0
        if pressed {
            pressedButtons |= bit
        } else {
            pressedButtons &= ~bit
        }
        let (evType, cgBtn): (CGEventType, CGMouseButton) = {
            switch button {
            case 0: return (pressed ? .leftMouseDown : .leftMouseUp, .left)
            case 2: return (pressed ? .rightMouseDown : .rightMouseUp, .right)
            default: return (pressed ? .otherMouseDown : .otherMouseUp, .center)
            }
        }()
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
        if let ev = CGEvent(mouseEventSource: nil, mouseType: evType, mouseCursorPosition: pt, mouseButton: cgBtn) {
            ev.setIntegerValueField(.mouseEventClickState, value: clickState)
            ev.flags = activeFlags
            ev.post(tap: .cghidEventTap)
        }
    }

    func handleMouseWheel(x: UInt16, y: UInt16, dx: Int16, dy: Int16) {
        guard AXIsProcessTrusted() else { return }
        let pt = mapPoint(x: x, y: y)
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
            ev.flags = activeFlags
            ev.post(tap: .cghidEventTap)
        }
    }

    func handleKey(macKeycode: UInt16, pressed: Bool) {
        guard AXIsProcessTrusted() else { return }
        switch macKeycode {
        case 55, 54: // Command Left / Right
            if pressed { activeFlags.insert(.maskCommand) } else { activeFlags.remove(.maskCommand) }
        case 56, 60: // Shift Left / Right
            if pressed { activeFlags.insert(.maskShift) } else { activeFlags.remove(.maskShift) }
        case 58, 61: // Option Left / Right
            if pressed { activeFlags.insert(.maskAlternate) } else { activeFlags.remove(.maskAlternate) }
        case 59, 62: // Control Left / Right
            if pressed { activeFlags.insert(.maskControl) } else { activeFlags.remove(.maskControl) }
        default:
            break
        }
        if let ev = CGEvent(keyboardEventSource: nil, virtualKey: CGKeyCode(macKeycode), keyDown: pressed) {
            ev.flags = activeFlags
            ev.post(tap: .cghidEventTap)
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
        let pb = NSPasteboard.general
        pb.clearContents()
        pb.setString(text, forType: .string)
        lastClipboardChangeCount = pb.changeCount
    }

    func pollRemoteClipboardChange() -> String? {
        clipLock.lock()
        defer { clipLock.unlock() }
        let pb = NSPasteboard.general
        let current = pb.changeCount
        if current == lastClipboardChangeCount {
            return nil
        }
        lastClipboardChangeCount = current
        guard let text = pb.string(forType: .string), !text.isEmpty, text.utf8.count <= 256 * 1024 else {
            return nil
        }
        return text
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

// MARK: - VideoToolbox Hardware HEVC / H.264 Encoder + ScreenCaptureKit Stream

enum StreamVideoCodec {
    case h264
    case hevc
}

final class VideoEncoder: @unchecked Sendable {
    private var session: VTCompressionSession?
    private let width: Int32
    private let height: Int32
    private var codec: StreamVideoCodec = .h264
    private var isLowLatencyRateControl: Bool = false
    private let channel: EncryptedChannel
    private let configLock = NSLock()
    private var lastConfigAtom: Data?
    private var forceNextKeyframe: Bool = true
    private var currentBitrate: Int
    private var appliedSettleBitrate: Bool = false
    private let minBitrate: Int
    private let maxBitrate: Int
    private var inFlight: [(tsUs: UInt64, bytes: Int)] = []
    private var inFlightBytes: Int = 0
    private var hasReceivedAck: Bool = false
    private var ewmaRttMs: Double = 40.0
    private var minRttMs: Double = 10_000.0
    private var lastEncodeUs: UInt64 = 0
    private var lastAdaptUs: UInt64 = 0
    private var skippedInWindow: Int = 0
    private var encodedInWindow: Int = 0

    private static func nowMonotonicUs() -> UInt64 {
        DispatchTime.now().uptimeNanoseconds / 1_000
    }

    init?(width: Int, height: Int, fps: Int, bitrate: Int, preferredCodec: StreamVideoCodec, channel: EncryptedChannel) {
        self.width = Int32(width)
        self.height = Int32(height)
        self.channel = channel
        self.currentBitrate = bitrate
        self.minBitrate = max(600_000, bitrate / 3)
        self.maxBitrate = min(14_000_000, max(bitrate * 2, 6_000_000))
        self.lastAdaptUs = VideoEncoder.nowMonotonicUs()

        let refcon = Unmanaged.passUnretained(self).toOpaque()
        let outputCb: VTCompressionOutputCallback = { refcon, _, status, _, sampleBuffer in
            guard status == noErr, let refcon = refcon, let sb = sampleBuffer else { return }
            let encoder = Unmanaged<VideoEncoder>.fromOpaque(refcon).takeUnretainedValue()
            encoder.handleEncodedSample(sb)
        }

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
                    width: self.width,
                    height: self.height,
                    codecType: codecType,
                    encoderSpecification: spec as CFDictionary,
                    imageBufferAttributes: nil,
                    compressedDataAllocator: nil,
                    outputCallback: outputCb,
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
        self.codec = resolvedCodec
        self.isLowLatencyRateControl = usedLowLatencyRC

        VTSessionSetProperty(s, key: kVTCompressionPropertyKey_RealTime, value: kCFBooleanTrue)
        VTSessionSetProperty(s, key: kVTCompressionPropertyKey_AllowFrameReordering, value: kCFBooleanFalse)
        VTSessionSetProperty(s, key: kVTCompressionPropertyKey_ProfileLevel, value: resolvedProfile)
        VTSessionSetProperty(s, key: kVTCompressionPropertyKey_ColorPrimaries, value: kCVImageBufferColorPrimaries_ITU_R_709_2)
        VTSessionSetProperty(s, key: kVTCompressionPropertyKey_TransferFunction, value: kCVImageBufferTransferFunction_ITU_R_709_2)
        VTSessionSetProperty(s, key: kVTCompressionPropertyKey_YCbCrMatrix, value: kCVImageBufferYCbCrMatrix_ITU_R_709_2)
        VTSessionSetProperty(s, key: kVTCompressionPropertyKey_ExpectedFrameRate, value: NSNumber(value: fps))
        // On reliable ordered TCP, avoid frequent periodic IDR keyframes that cause multi-hundred-KB WAN spikes
        VTSessionSetProperty(s, key: kVTCompressionPropertyKey_MaxKeyFrameInterval, value: NSNumber(value: fps * 30))
        VTSessionSetProperty(s, key: kVTCompressionPropertyKey_MaxKeyFrameIntervalDuration, value: NSNumber(value: 30.0))
        VTSessionSetProperty(s, key: kVTCompressionPropertyKey_MaxFrameDelayCount, value: NSNumber(value: 0))
        VTSessionSetProperty(s, key: kVTCompressionPropertyKey_PrioritizeEncodingSpeedOverQuality, value: kCFBooleanTrue)
        if #available(macOS 12.0, *) {
            // Bound worst-case quantization so fine code/UI text never smears into macroblock blur
            VTSessionSetProperty(s, key: kVTCompressionPropertyKey_MaxAllowedFrameQP, value: NSNumber(value: 36))
        }
        VideoEncoder.applyBitrate(session: s, bitrate: bitrate, lowLatencyRC: usedLowLatencyRC)
        VTCompressionSessionPrepareToEncodeFrames(s)
        self.session = s
    }

    private static func applyBitrate(session: VTCompressionSession, bitrate: Int, lowLatencyRC: Bool) {
        VTSessionSetProperty(session, key: kVTCompressionPropertyKey_AverageBitRate, value: NSNumber(value: bitrate))
        if !lowLatencyRC {
            // Cap 1-second burst strictly to ~1.15x target bitrate (bytes/sec) when hardware low-latency RC is unavailable
            let byteLimit = max(bitrate / 7, 120_000)
            VTSessionSetProperty(
                session,
                key: kVTCompressionPropertyKey_DataRateLimits,
                value: [NSNumber(value: byteLimit), NSNumber(value: 1.0)] as CFArray
            )
        }
    }

    func requestKeyframe() {
        configLock.lock()
        forceNextKeyframe = true
        lastConfigAtom = nil
        configLock.unlock()
    }

    func handleFrameAck(ackedTsUs: UInt64) {
        let nowUs = VideoEncoder.nowMonotonicUs()
        configLock.lock()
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
                minRttMs = sampleMs
            } else {
                ewmaRttMs = ewmaRttMs * 0.8 + sampleMs * 0.2
                minRttMs = min(minRttMs, sampleMs)
            }
            hasReceivedAck = true
        }
        configLock.unlock()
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
        if skipped >= 3 || queueDelayMs > 90.0 {
            nextBitrate = max(minBitrate, Int(Double(currentBitrate) * 0.75))
        } else if skipped == 0 && queueDelayMs < 35.0 && encoded >= 10 {
            nextBitrate = min(maxBitrate, currentBitrate + 300_000)
        }
        if abs(nextBitrate - currentBitrate) >= 150_000 {
            currentBitrate = nextBitrate
            appliedSettleBitrate = false
            VideoEncoder.applyBitrate(session: session, bitrate: nextBitrate, lowLatencyRC: isLowLatencyRateControl)
        }
    }

    func encode(pixelBuffer: CVPixelBuffer, pts: CMTime, duration: CMTime, isSettle: Bool = false) {
        guard let s = session, !channel.isClosed else { return }
        let nowUs = VideoEncoder.nowMonotonicUs()
        let sockQueued = channel.pendingVideoCount

        configLock.lock()
        maybeAdaptBitrateLocked(nowUs: nowUs, session: s)

        let forceKey = forceNextKeyframe
        let staleProbe = lastEncodeUs == 0 || (nowUs > lastEncodeUs + 400_000)
        if isSettle && !forceKey {
            // Only emit crisp-text settle frames when the link is completely uncongested
            if sockQueued >= 1 || inFlight.count >= 2 {
                configLock.unlock()
                return
            }
        } else if !forceKey && !staleProbe {
            if sockQueued >= 2 {
                skippedInWindow += 1
                configLock.unlock()
                return
            }
            if hasReceivedAck {
                let targetRtt = max(16.0, ewmaRttMs)
                let maxFrames = max(3, min(10, Int(ceil(targetRtt / 22.0)) + 2))
                let bdpBytes = Int(Double(currentBitrate) / 8.0 * (targetRtt / 1000.0) * 1.8)
                let maxBytes = max(120_000, bdpBytes)
                if inFlight.count >= maxFrames || inFlightBytes >= maxBytes {
                    skippedInWindow += 1
                    configLock.unlock()
                    return
                }
            } else if inFlight.count >= 12 {
                skippedInWindow += 1
                configLock.unlock()
                return
            }
        }

        // Briefly lift the bitrate floor during static post-stop settle frames to sharpen text cleanly
        if isSettle && !appliedSettleBitrate {
            let pixels = Int(width) * Int(height)
            let floorTarget = pixels > 1920 * 1080 ? 8_000_000 : 6_000_000
            let settleTarget = min(maxBitrate, max(currentBitrate, floorTarget))
            if settleTarget > currentBitrate {
                VideoEncoder.applyBitrate(session: s, bitrate: settleTarget, lowLatencyRC: isLowLatencyRateControl)
                appliedSettleBitrate = true
            }
        } else if !isSettle && appliedSettleBitrate {
            VideoEncoder.applyBitrate(session: s, bitrate: currentBitrate, lowLatencyRC: isLowLatencyRateControl)
            appliedSettleBitrate = false
        }

        forceNextKeyframe = false
        lastEncodeUs = nowUs
        if !isSettle {
            encodedInWindow += 1
        }
        configLock.unlock()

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
        if let s = session {
            VTCompressionSessionCompleteFrames(s, untilPresentationTimeStamp: .invalid)
            VTCompressionSessionInvalidate(s)
            session = nil
        }
    }

    private func handleEncodedSample(_ sampleBuffer: CMSampleBuffer) {
        guard CMSampleBufferDataIsReady(sampleBuffer), !channel.isClosed else { return }
        let attachments = CMSampleBufferGetSampleAttachmentsArray(sampleBuffer, createIfNecessary: false) as? [[CFString: Any]]
        let notSync = (attachments?.first?[kCMSampleAttachmentKey_NotSync] as? Bool) ?? false
        let isKeyframe = !notSync

        if isKeyframe, let fmt = CMSampleBufferGetFormatDescription(sampleBuffer) {
            if let atom = extractConfigAtom(from: fmt) {
                configLock.lock()
                let changed = (lastConfigAtom != atom)
                if changed { lastConfigAtom = atom }
                configLock.unlock()
                if changed {
                    let configTag: UInt8 = (codec == .hevc) ? TAG_VIDEO_CONFIG_HEVC : TAG_VIDEO_CONFIG
                    var cfg = Data(capacity: 5 + atom.count)
                    cfg.append(configTag)
                    var w = UInt16(width).littleEndian
                    var h = UInt16(height).littleEndian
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

        var payload = Data(capacity: 10 + totalLen)
        payload.append(TAG_VIDEO_CHUNK)
        payload.append(isKeyframe ? 1 : 0)
        var leTs = tsUs.littleEndian
        withUnsafeBytes(of: &leTs) { payload.append(contentsOf: $0) }

        var rawData = Data(count: totalLen)
        let copyStatus = rawData.withUnsafeMutableBytes { ptr in
            CMBlockBufferCopyDataBytes(blockBuffer, atOffset: 0, dataLength: totalLen, destination: ptr.baseAddress!)
        }
        guard copyStatus == kCMBlockBufferNoErr else { return }
        payload.append(rawData)

        configLock.lock()
        inFlight.append((tsUs: tsUs, bytes: totalLen))
        inFlightBytes += totalLen
        if inFlight.count > 64 {
            let dropped = inFlight.removeFirst()
            inFlightBytes = max(0, inFlightBytes - dropped.bytes)
        }
        configLock.unlock()

        channel.sendVideo(payload, isKeyframe: isKeyframe)
    }

    private func extractConfigAtom(from formatDesc: CMFormatDescription) -> Data? {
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
    private var settleTimer: DispatchSourceTimer?
    private var settleStep: Int = 0

    init(encoder: VideoEncoder, queue: DispatchQueue, onError: @escaping (String) -> Void) {
        self.encoder = encoder
        self.queue = queue
        self.onError = onError
    }

    deinit {
        settleTimer?.cancel()
    }

    private static func nowHostNs() -> Int64 {
        CMTimeConvertScale(CMClockGetTime(CMClockGetHostTimeClock()), timescale: 1_000_000_000, method: .default).value
    }

    private func cancelSettleLocked() {
        settleTimer?.cancel()
        settleTimer = nil
    }

    private func scheduleNextSettleLocked() {
        cancelSettleLocked()
        guard settleStep < Self.settleDelaysMs.count, lastPixelBuffer != nil else { return }
        let delayMs = Self.settleDelaysMs[settleStep]
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + .milliseconds(delayMs), leeway: .milliseconds(8))
        timer.setEventHandler { [weak self] in
            guard let self else { return }
            self.settleTimer = nil
            guard let buf = self.lastPixelBuffer else { return }
            self.settleStep += 1
            let nextNs = max(self.lastPtsNs + 1_000_000, Self.nowHostNs())
            self.lastPtsNs = nextNs
            let pts = CMTime(value: nextNs, timescale: 1_000_000_000)
            self.encoder.encode(pixelBuffer: buf, pts: pts, duration: .invalid, isSettle: true)
            self.scheduleNextSettleLocked()
        }
        settleTimer = timer
        timer.resume()
    }

    /// Re-encodes the last captured screen frame immediately as a keyframe when the screen is idle.
    func triggerImmediateKeyframe() {
        encoder.requestKeyframe()
        queue.async { [weak self] in
            guard let self, let buf = self.lastPixelBuffer else { return }
            let nextNs = max(self.lastPtsNs + 1_000_000, Self.nowHostNs())
            self.lastPtsNs = nextNs
            let pts = CMTime(value: nextNs, timescale: 1_000_000_000)
            self.encoder.encode(pixelBuffer: buf, pts: pts, duration: .invalid, isSettle: false)
        }
    }

    func stop() {
        queue.async { [weak self] in
            self?.cancelSettleLocked()
            self?.lastPixelBuffer = nil
        }
    }

    func stream(_ stream: SCStream, didOutputSampleBuffer sampleBuffer: CMSampleBuffer, of outputType: SCStreamOutputType) {
        guard outputType == .screen else { return }
        guard let attachments = CMSampleBufferGetSampleAttachmentsArray(sampleBuffer, createIfNecessary: false) as? [[SCStreamFrameInfo: Any]],
              let rawStatus = attachments.first?[.status] as? Int,
              let status = SCFrameStatus(rawValue: rawStatus),
              status == .complete else {
            return
        }
        guard let pixelBuffer = CMSampleBufferGetImageBuffer(sampleBuffer) else { return }
        cancelSettleLocked()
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
        scheduleNextSettleLocked()
    }

    func stream(_ stream: SCStream, didStopWithError error: Error) {
        onError(error.localizedDescription)
    }
}

// MARK: - Main Session Orchestrator

func parseSessionConfigLine(_ line: String) -> (key: SymmetricKey, fps: Int, bitrate: Int, maxW: Int, maxH: Int, codec: StreamVideoCodec, showCursor: Bool)? {
    var keyHex = ""
    var fps = 60
    var bitrate = 14_000_000
    var maxW = 1920
    var maxH = 1080
    var codec: StreamVideoCodec = .h264
    var showCursor = false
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
        default: break
        }
    }
    guard let key = parseHexKey(keyHex) else { return nil }
    return (key, fps, bitrate, maxW, maxH, codec, showCursor)
}

func emitReady(_ msg: String, readyFilePath: String?) {
    if let path = readyFilePath {
        let line = msg + "\n"
        var fd = Darwin.open(path, O_WRONLY)
        if fd < 0 {
            fd = Darwin.open(path, O_WRONLY | O_CREAT | O_TRUNC, 0o600)
        }
        if fd >= 0 {
            let data = Data(line.utf8)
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
            Darwin.close(fd)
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

@main
struct BastionStreamMain {
    static func main() async {
        signal(SIGPIPE, SIG_IGN)
        let args = CommandLine.arguments

        let sessionFilePath = argValue(after: "--session-file", in: args)
        let readyFilePath = argValue(after: "--ready-file", in: args)

        if args.contains("--version") {
            emitReady("bastion-stream \(AGENT_VERSION)", readyFilePath: readyFilePath)
            exit(0)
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

        // Discover primary display via ScreenCaptureKit
        let shareable: SCShareableContent
        do {
            shareable = try await SCShareableContent.excludingDesktopWindows(false, onScreenWindowsOnly: true)
        } catch {
            emitReady("ERR_CAPTURE:\(error.localizedDescription)", readyFilePath: readyFilePath)
            exit(4)
        }

        let mainId = CGMainDisplayID()
        guard let display = shareable.displays.first(where: { $0.displayID == mainId }) ?? shareable.displays.first else {
            emitReady("ERR_CAPTURE:NO_DISPLAY", readyFilePath: readyFilePath)
            exit(4)
        }

        let displayBounds = CGDisplayBounds(display.displayID)
        let filter = SCContentFilter(display: display, excludingWindows: [])
        let nativeW: Int
        let nativeH: Int
        if #available(macOS 14.0, *) {
            nativeW = max(640, Int((filter.contentRect.width * CGFloat(filter.pointPixelScale)).rounded()))
            nativeH = max(480, Int((filter.contentRect.height * CGFloat(filter.pointPixelScale)).rounded()))
        } else if let mode = CGDisplayCopyDisplayMode(display.displayID) {
            nativeW = max(640, mode.pixelWidth)
            nativeH = max(480, mode.pixelHeight)
        } else {
            nativeW = max(640, Int(display.width))
            nativeH = max(480, Int(display.height))
        }
        let scale = min(1.0, min(Double(cfg.maxW) / Double(nativeW), Double(cfg.maxH) / Double(nativeH)))
        let encW = max(640, (Int(Double(nativeW) * scale) / 2) * 2)
        let encH = max(480, (Int(Double(nativeH) * scale) / 2) * 2)

        guard let (listenFd, listenPort) = createListenerSocket() else {
            emitReady("ERR_SOCKET:BIND_FAILED", readyFilePath: readyFilePath)
            exit(5)
        }

        emitReady(
            "READY \(listenPort) \(encW) \(encH) \(nativeW) \(nativeH) \(getpid())",
            readyFilePath: readyFilePath
        )

        let clientFd = acceptWithTimeout(listenFd: listenFd, timeoutMs: 15_000)
        Darwin.close(listenFd)
        guard clientFd >= 0 else {
            exit(6)
        }
        configureSocket(clientFd)

        let channel = EncryptedChannel(fd: clientFd, key: cfg.key)

        // Require authenticated HELLO frame before waking display & starting capture
        guard let hello = channel.readFrame(maxBytes: 1024),
              let tag = hello.first, tag == TAG_HELLO else {
            channel.close()
            exit(7)
        }

        let powerGuard = DisplayPowerGuard()
        powerGuard.beginSession()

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
        if !axGranted {
            sendStatusFrame(
                channel,
                "远端 Mac 尚未授予辅助功能权限，当前仅查看（系统设置 → 隐私与安全性 → 辅助功能 → 允许 BastionStream）"
            )
        }
        let axLock = NSLock()

        let streamCfg = SCStreamConfiguration()
        streamCfg.width = encW
        streamCfg.height = encH
        streamCfg.minimumFrameInterval = CMTime(value: 1, timescale: Int32(cfg.fps))
        streamCfg.pixelFormat = kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange
        streamCfg.colorSpaceName = CGColorSpace.sRGB
        streamCfg.colorMatrix = CGDisplayStream.yCbCrMatrix_ITU_R_709_2
        streamCfg.showsCursor = cfg.showCursor
        streamCfg.queueDepth = 3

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

        // Only watch stdin EOF when running in direct stdin mode (non-LaunchServices)
        if sessionFilePath == nil {
            let stdinWatch = DispatchQueue(label: "dev.bastionapp.stream.stdin")
            stdinWatch.async {
                while readLine() != nil {}
                channel.close()
            }
        }

        // Poll remote macOS clipboard + Accessibility state cleanly
        let clipTimer = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .utility))
        clipTimer.schedule(deadline: .now() + 0.5, repeating: 0.4)
        clipTimer.setEventHandler {
            if channel.isClosed { return }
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
                    default:
                        break
                    }
                }
                cont.resume()
            }
        }

        clipTimer.cancel()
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
