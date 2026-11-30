use crate::error::{Error, Result};

const MODIFIED_BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+,";

/// Encode a Unicode mailbox name using IMAP4rev1 modified UTF-7.
pub fn encode(input: &str) -> String {
    let mut output = String::new();
    let mut shifted_bytes = Vec::new();

    for ch in input.chars() {
        if is_direct_ascii(ch) {
            append_shifted(&mut output, &shifted_bytes);
            shifted_bytes.clear();
            output.push(ch);
        } else if ch == '&' {
            append_shifted(&mut output, &shifted_bytes);
            shifted_bytes.clear();
            output.push_str("&-");
        } else {
            let mut utf16 = [0; 2];
            for unit in ch.encode_utf16(&mut utf16) {
                shifted_bytes.extend_from_slice(&unit.to_be_bytes());
            }
        }
    }

    append_shifted(&mut output, &shifted_bytes);
    output
}

/// Decode an IMAP4rev1 modified UTF-7 mailbox name into Unicode.
pub fn decode(input: &str) -> Result<String> {
    let bytes = input.as_bytes();
    let mut output = String::new();
    let mut index = 0;

    while index < bytes.len() {
        match bytes[index] {
            b'&' => {
                if bytes.get(index + 1) == Some(&b'-') {
                    output.push('&');
                    index += 2;
                    continue;
                }

                index += 1;
                let payload_start = index;
                while index < bytes.len() && bytes[index] != b'-' {
                    if modified_base64_value(bytes[index]).is_none() {
                        return Err(Error::InvalidInput(format!(
                            "invalid modified base64 byte 0x{:02x} at offset {index} in shift sequence",
                            bytes[index]
                        )));
                    }
                    index += 1;
                }

                if index == bytes.len() {
                    return Err(Error::InvalidInput(
                        "unterminated modified UTF-7 shift sequence".to_string(),
                    ));
                }

                let decoded = decode_modified_base64(&bytes[payload_start..index])?;
                if decoded.len() % 2 != 0 {
                    return Err(Error::InvalidInput(
                        "shift sequence contains an incomplete UTF-16 code unit".to_string(),
                    ));
                }

                let units = decoded
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|chunk| u16::from_be_bytes(*chunk));
                for unit in std::char::decode_utf16(units) {
                    let ch = unit.map_err(|_| {
                        Error::InvalidInput(
                            "shift sequence contains an isolated UTF-16 surrogate".to_string(),
                        )
                    })?;
                    if is_printable_ascii(ch) {
                        return Err(Error::InvalidInput(
                            "printable ASCII must not be encoded in a shift sequence".to_string(),
                        ));
                    }
                    output.push(ch);
                }

                index += 1;
            }
            0x20..=0x7e => {
                output.push(bytes[index] as char);
                index += 1;
            }
            byte => {
                return Err(Error::InvalidInput(format!(
                    "byte 0x{byte:02x} at offset {index} must be encoded in a shift sequence"
                )));
            }
        }
    }

    Ok(output)
}

fn is_direct_ascii(ch: char) -> bool {
    is_printable_ascii(ch) && ch != '&'
}

fn is_printable_ascii(ch: char) -> bool {
    ch.is_ascii() && !ch.is_ascii_control()
}

fn append_shifted(output: &mut String, bytes: &[u8]) {
    if bytes.is_empty() {
        return;
    }

    output.push('&');
    output.push_str(&encode_modified_base64(bytes));
    output.push('-');
}

fn encode_modified_base64(bytes: &[u8]) -> String {
    let mut output = String::with_capacity(bytes.len().div_ceil(3) * 4);
    let (chunks, remainder) = bytes.as_chunks::<3>();

    for chunk in chunks {
        let value = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
        push_base64_chars(&mut output, value, 4);
    }

    match remainder {
        [first] => {
            let value = u32::from(*first) << 16;
            push_base64_chars(&mut output, value, 2);
        }
        [first, second] => {
            let value = (u32::from(*first) << 16) | (u32::from(*second) << 8);
            push_base64_chars(&mut output, value, 3);
        }
        [] => {}
        _ => unreachable!(),
    }

    output
}

fn push_base64_chars(output: &mut String, value: u32, count: usize) {
    for index in 0..count {
        let shift = 18 - index * 6;
        output.push(MODIFIED_BASE64_ALPHABET[((value >> shift) & 0x3f) as usize] as char);
    }
}

fn decode_modified_base64(input: &[u8]) -> Result<Vec<u8>> {
    if input.len() % 4 == 1 {
        return Err(Error::InvalidInput(
            "modified base64 shift sequence has an invalid length".to_string(),
        ));
    }

    let mut output = Vec::with_capacity(input.len() / 4 * 3 + 2);
    let (chunks, remainder) = input.as_chunks::<4>();

    for chunk in chunks {
        let value = validated_base64_value(chunk[0])? << 18
            | validated_base64_value(chunk[1])? << 12
            | validated_base64_value(chunk[2])? << 6
            | validated_base64_value(chunk[3])?;
        output.extend_from_slice(&[(value >> 16) as u8, (value >> 8) as u8, value as u8]);
    }

    match remainder {
        [first, second] => {
            let first = validated_base64_value(*first)?;
            let second = validated_base64_value(*second)?;
            if second & 0x0f != 0 {
                return Err(Error::InvalidInput(
                    "modified base64 shift sequence has non-zero trailing bits".to_string(),
                ));
            }
            output.push(((first << 2) | (second >> 4)) as u8);
        }
        [first, second, third] => {
            let first = validated_base64_value(*first)?;
            let second = validated_base64_value(*second)?;
            let third = validated_base64_value(*third)?;
            if third & 0x03 != 0 {
                return Err(Error::InvalidInput(
                    "modified base64 shift sequence has non-zero trailing bits".to_string(),
                ));
            }
            output.push(((first << 2) | (second >> 4)) as u8);
            output.push((((second & 0x0f) << 4) | (third >> 2)) as u8);
        }
        [] => {}
        _ => unreachable!(),
    }

    Ok(output)
}

fn validated_base64_value(byte: u8) -> Result<u32> {
    modified_base64_value(byte).ok_or_else(|| {
        Error::InvalidInput(format!(
            "invalid modified base64 byte 0x{byte:02x} in shift sequence"
        ))
    })
}

fn modified_base64_value(byte: u8) -> Option<u32> {
    match byte {
        b'A'..=b'Z' => Some(u32::from(byte - b'A')),
        b'a'..=b'z' => Some(u32::from(byte - b'a') + 26),
        b'0'..=b'9' => Some(u32::from(byte - b'0') + 52),
        b'+' => Some(62),
        b',' => Some(63),
        _ => None,
    }
}
