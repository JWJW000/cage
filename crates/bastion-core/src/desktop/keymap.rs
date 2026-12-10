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
}
