use ironrdp::input::Scancode;

/// Maps browser `KeyboardEvent.code` to an RDP PS/2 Set-1 `Scancode`.
pub fn dom_code_to_scancode(code: &str) -> Option<Scancode> {
    let pair: (bool, u8) = match code {
        "Escape" => (false, 0x01),
        "Digit1" => (false, 0x02),
        "Digit2" => (false, 0x03),
        "Digit3" => (false, 0x04),
        "Digit4" => (false, 0x05),
        "Digit5" => (false, 0x06),
        "Digit6" => (false, 0x07),
        "Digit7" => (false, 0x08),
        "Digit8" => (false, 0x09),
        "Digit9" => (false, 0x0A),
        "Digit0" => (false, 0x0B),
        "Minus" => (false, 0x0C),
        "Equal" => (false, 0x0D),
        "Backspace" => (false, 0x0E),
        "Tab" => (false, 0x0F),
        "KeyQ" => (false, 0x10),
        "KeyW" => (false, 0x11),
        "KeyE" => (false, 0x12),
        "KeyR" => (false, 0x13),
        "KeyT" => (false, 0x14),
        "KeyY" => (false, 0x15),
        "KeyU" => (false, 0x16),
        "KeyI" => (false, 0x17),
        "KeyO" => (false, 0x18),
        "KeyP" => (false, 0x19),
        "BracketLeft" => (false, 0x1A),
        "BracketRight" => (false, 0x1B),
        "Enter" => (false, 0x1C),
        "ControlLeft" => (false, 0x1D),
        "KeyA" => (false, 0x1E),
        "KeyS" => (false, 0x1F),
        "KeyD" => (false, 0x20),
        "KeyF" => (false, 0x21),
        "KeyG" => (false, 0x22),
        "KeyH" => (false, 0x23),
        "KeyJ" => (false, 0x24),
        "KeyK" => (false, 0x25),
        "KeyL" => (false, 0x26),
        "Semicolon" => (false, 0x27),
        "Quote" => (false, 0x28),
        "Backquote" => (false, 0x29),
        "ShiftLeft" => (false, 0x2A),
        "Backslash" => (false, 0x2B),
        "KeyZ" => (false, 0x2C),
        "KeyX" => (false, 0x2D),
        "KeyC" => (false, 0x2E),
        "KeyV" => (false, 0x2F),
        "KeyB" => (false, 0x30),
        "KeyN" => (false, 0x31),
        "KeyM" => (false, 0x32),
        "Comma" => (false, 0x33),
        "Period" => (false, 0x34),
        "Slash" => (false, 0x35),
        "ShiftRight" => (false, 0x36),
        "NumpadMultiply" => (false, 0x37),
        "AltLeft" => (false, 0x38),
        "Space" => (false, 0x39),
        "CapsLock" => (false, 0x3A),
        "F1" => (false, 0x3B),
        "F2" => (false, 0x3C),
        "F3" => (false, 0x3D),
        "F4" => (false, 0x3E),
        "F5" => (false, 0x3F),
        "F6" => (false, 0x40),
        "F7" => (false, 0x41),
        "F8" => (false, 0x42),
        "F9" => (false, 0x43),
        "F10" => (false, 0x44),
        "NumLock" => (false, 0x45),
        "ScrollLock" => (false, 0x46),
        "Numpad7" => (false, 0x47),
        "Numpad8" => (false, 0x48),
        "Numpad9" => (false, 0x49),
        "NumpadSubtract" => (false, 0x4A),
        "Numpad4" => (false, 0x4B),
        "Numpad5" => (false, 0x4C),
        "Numpad6" => (false, 0x4D),
        "NumpadAdd" => (false, 0x4E),
        "Numpad1" => (false, 0x4F),
        "Numpad2" => (false, 0x50),
        "Numpad3" => (false, 0x51),
        "Numpad0" => (false, 0x52),
        "NumpadDecimal" => (false, 0x53),
        "IntlBackslash" => (false, 0x56),
        "F11" => (false, 0x57),
        "F12" => (false, 0x58),
        // Extended (E0) scancodes
        "NumpadEnter" => (true, 0x1C),
        "ControlRight" => (true, 0x1D),
        "NumpadDivide" => (true, 0x35),
        "PrintScreen" => (true, 0x37),
        "AltRight" => (true, 0x38),
        "Home" => (true, 0x47),
        "ArrowUp" => (true, 0x48),
        "PageUp" => (true, 0x49),
        "ArrowLeft" => (true, 0x4B),
        "ArrowRight" => (true, 0x4D),
        "End" => (true, 0x4F),
        "ArrowDown" => (true, 0x50),
        "PageDown" => (true, 0x51),
        "Insert" => (true, 0x52),
        "Delete" => (true, 0x53),
        "MetaLeft" | "OSLeft" => (true, 0x5B),
        "MetaRight" | "OSRight" => (true, 0x5C),
        "ContextMenu" => (true, 0x5D),
        _ => return None,
    };
    Some(Scancode::from_u8(pair.0, pair.1))
}

/// Maps browser `KeyboardEvent.code` + `KeyboardEvent.key` to an X11 Keysym for VNC (RFC 6143).
pub fn dom_key_to_x11_keysym(code: &str, key: &str) -> Option<u32> {
    let special = match key {
        "Backspace" => Some(0xFF08),
        "Tab" => Some(0xFF09),
        "Enter" => Some(if code == "NumpadEnter" { 0xFF8D } else { 0xFF0D }),
        "Escape" => Some(0xFF1B),
        "Insert" => Some(0xFF63),
        "Delete" => Some(0xFFFF),
        "Home" => Some(0xFF50),
        "End" => Some(0xFF57),
        "PageUp" => Some(0xFF55),
        "PageDown" => Some(0xFF56),
        "ArrowLeft" => Some(0xFF51),
        "ArrowUp" => Some(0xFF52),
        "ArrowRight" => Some(0xFF53),
        "ArrowDown" => Some(0xFF54),
        "F1" => Some(0xFFBE),
        "F2" => Some(0xFFBF),
        "F3" => Some(0xFFC0),
        "F4" => Some(0xFFC1),
        "F5" => Some(0xFFC2),
        "F6" => Some(0xFFC3),
        "F7" => Some(0xFFC4),
        "F8" => Some(0xFFC5),
        "F9" => Some(0xFFC6),
        "F10" => Some(0xFFC7),
        "F11" => Some(0xFFC8),
        "F12" => Some(0xFFC9),
        "Shift" => Some(if code == "ShiftRight" { 0xFFE2 } else { 0xFFE1 }),
        "Control" => Some(if code == "ControlRight" { 0xFFE4 } else { 0xFFE3 }),
        "Alt" => Some(if code == "AltRight" { 0xFFEA } else { 0xFFE9 }),
        "Meta" | "OS" => Some(if code == "MetaRight" || code == "OSRight" {
            0xFFEC
        } else {
            0xFFEB
        }),
        "CapsLock" => Some(0xFFE5),
        "NumLock" => Some(0xFF7F),
        "ScrollLock" => Some(0xFF14),
        "Pause" => Some(0xFF13),
        "PrintScreen" => Some(0xFF61),
        "ContextMenu" => Some(0xFF67),
        _ => None,
    };
    if special.is_some() {
        return special;
    }

    let mut chars = key.chars();
    if let (Some(ch), None) = (chars.next(), chars.next()) {
        return char_to_x11_keysym(ch);
    }

    // Fallback when key is "Dead"/"Unidentified" using physical code
    match code {
        "Space" => Some(0x0020),
        "Enter" => Some(0xFF0D),
        "Backspace" => Some(0xFF08),
        "Tab" => Some(0xFF09),
        "Escape" => Some(0xFF1B),
        _ => None,
    }
}

pub fn char_to_x11_keysym(ch: char) -> Option<u32> {
    let cp = ch as u32;
    if (0x0020..=0x007E).contains(&cp) || (0x00A0..=0x00FF).contains(&cp) {
        Some(cp)
    } else if cp == 0x0A || cp == 0x0D {
        Some(0xFF0D)
    } else if cp == 0x09 {
        Some(0xFF09)
    } else if cp >= 0x0100 {
        // X11 Unicode keysym convention (0x01000000 + UCS codepoint)
        Some(0x0100_0000 | cp)
    } else {
        None
    }
}

/// Map browser `KeyboardEvent.code` to macOS Carbon/CGEvent ANSI virtual keycodes (`kVK_*`).
pub fn dom_code_to_mac_keycode(code: &str) -> Option<u16> {
    let kc = match code {
        "KeyA" => 0x00,
        "KeyS" => 0x01,
        "KeyD" => 0x02,
        "KeyF" => 0x03,
        "KeyH" => 0x04,
        "KeyG" => 0x05,
        "KeyZ" => 0x06,
        "KeyX" => 0x07,
        "KeyC" => 0x08,
        "KeyV" => 0x09,
        "IntlBackslash" => 0x0A,
        "KeyB" => 0x0B,
        "KeyQ" => 0x0C,
        "KeyW" => 0x0D,
        "KeyE" => 0x0E,
        "KeyR" => 0x0F,
        "KeyY" => 0x10,
        "KeyT" => 0x11,
        "Digit1" => 0x12,
        "Digit2" => 0x13,
        "Digit3" => 0x14,
        "Digit4" => 0x15,
        "Digit6" => 0x16,
        "Digit5" => 0x17,
        "Equal" => 0x18,
        "Digit9" => 0x19,
        "Digit7" => 0x1A,
        "Minus" => 0x1B,
        "Digit8" => 0x1C,
        "Digit0" => 0x1D,
        "BracketRight" => 0x1E,
        "KeyO" => 0x1F,
        "KeyU" => 0x20,
        "BracketLeft" => 0x21,
        "KeyI" => 0x22,
        "KeyP" => 0x23,
        "Enter" => 0x24,
        "KeyL" => 0x25,
        "KeyJ" => 0x26,
        "Quote" => 0x27,
        "KeyK" => 0x28,
        "Semicolon" => 0x29,
        "Backslash" => 0x2A,
        "Comma" => 0x2B,
        "Slash" => 0x2C,
        "KeyN" => 0x2D,
        "KeyM" => 0x2E,
        "Period" => 0x2F,
        "Tab" => 0x30,
        "Space" => 0x31,
        "Backquote" => 0x32,
        "Backspace" => 0x33,
        "Escape" => 0x35,
        "MetaRight" | "OSRight" => 0x36,
        "MetaLeft" | "OSLeft" => 0x37,
        "ShiftLeft" => 0x38,
        "CapsLock" => 0x39,
        "AltLeft" => 0x3A,
        "ControlLeft" => 0x3B,
        "ShiftRight" => 0x3C,
        "AltRight" => 0x3D,
        "ControlRight" => 0x3E,
        "F17" => 0x40,
        "NumpadDecimal" => 0x41,
        "NumpadMultiply" => 0x43,
        "NumpadAdd" => 0x45,
        "NumpadDivide" => 0x4B,
        "NumpadEnter" => 0x4C,
        "NumpadSubtract" => 0x4E,
        "F18" => 0x4F,
        "F19" => 0x50,
        "NumpadEqual" => 0x51,
        "Numpad0" => 0x52,
        "Numpad1" => 0x53,
        "Numpad2" => 0x54,
        "Numpad3" => 0x55,
        "Numpad4" => 0x56,
        "Numpad5" => 0x57,
        "Numpad6" => 0x58,
        "Numpad7" => 0x59,
        "F20" => 0x5A,
        "Numpad8" => 0x5B,
        "Numpad9" => 0x5C,
        "F5" => 0x60,
        "F6" => 0x61,
        "F7" => 0x62,
        "F3" => 0x63,
        "F8" => 0x64,
        "F9" => 0x65,
        "F11" => 0x67,
        "F13" => 0x69,
        "F16" => 0x6A,
        "F14" => 0x6B,
        "F10" => 0x6D,
        "F12" => 0x6F,
        "F15" => 0x71,
        "Home" => 0x73,
        "PageUp" => 0x74,
        "Delete" => 0x75,
        "F4" => 0x76,
        "End" => 0x77,
        "F2" => 0x78,
        "PageDown" => 0x79,
        "F1" => 0x7A,
        "ArrowLeft" => 0x7B,
        "ArrowRight" => 0x7C,
        "ArrowDown" => 0x7D,
        "ArrowUp" => 0x7E,
        _ => return None,
    };
    Some(kc)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_common_and_extended_scancodes() {
        assert_eq!(dom_code_to_scancode("KeyA"), Some(Scancode::from_u8(false, 0x1E)));
        assert_eq!(dom_code_to_scancode("ControlLeft"), Some(Scancode::from_u8(false, 0x1D)));
        assert_eq!(dom_code_to_scancode("Delete"), Some(Scancode::from_u8(true, 0x53)));
        assert_eq!(dom_code_to_scancode("ArrowUp"), Some(Scancode::from_u8(true, 0x48)));
        assert_eq!(dom_code_to_scancode("MetaLeft"), Some(Scancode::from_u8(true, 0x5B)));
    }

    #[test]
    fn maps_ascii_special_and_unicode_x11_keysyms() {
        assert_eq!(dom_key_to_x11_keysym("KeyA", "a"), Some(0x61));
        assert_eq!(dom_key_to_x11_keysym("KeyA", "A"), Some(0x41));
        assert_eq!(dom_key_to_x11_keysym("Delete", "Delete"), Some(0xFFFF));
        assert_eq!(dom_key_to_x11_keysym("ArrowLeft", "ArrowLeft"), Some(0xFF51));
        assert_eq!(dom_key_to_x11_keysym("ShiftRight", "Shift"), Some(0xFFE2));
        assert_eq!(char_to_x11_keysym('中'), Some(0x0100_4E2D));
    }

    #[test]
    fn maps_dom_codes_to_macos_virtual_keycodes() {
        assert_eq!(dom_code_to_mac_keycode("KeyA"), Some(0x00));
        assert_eq!(dom_code_to_mac_keycode("Enter"), Some(0x24));
        assert_eq!(dom_code_to_mac_keycode("Space"), Some(0x31));
        assert_eq!(dom_code_to_mac_keycode("MetaLeft"), Some(0x37));
        assert_eq!(dom_code_to_mac_keycode("OSLeft"), Some(0x37));
        assert_eq!(dom_code_to_mac_keycode("OSRight"), Some(0x36));
        assert_eq!(dom_code_to_mac_keycode("IntlBackslash"), Some(0x0A));
        assert_eq!(dom_code_to_mac_keycode("NumpadEqual"), Some(0x51));
        assert_eq!(dom_code_to_mac_keycode("F13"), Some(0x69));
        assert_eq!(dom_code_to_mac_keycode("F20"), Some(0x5A));
        assert_eq!(dom_code_to_mac_keycode("ArrowUp"), Some(0x7E));
        assert_eq!(dom_code_to_mac_keycode("Delete"), Some(0x75));
    }
}
