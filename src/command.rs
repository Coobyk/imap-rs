use crate::error::{Error, Result};
use crate::types::{SequenceSet, StatusItem};

fn invalid_input(message: &str) -> Error {
    Error::InvalidInput(message.to_owned())
}

pub fn validate_sequence_set(input: &str) -> Result<()> {
    if input.is_empty() {
        return Err(invalid_input("sequence sets must not be empty"));
    }
    if !input.is_ascii() {
        return Err(invalid_input("sequence sets must be ASCII"));
    }

    for part in input.split(',') {
        validate_sequence_part(part)?;
    }
    Ok(())
}

fn validate_sequence_part(part: &str) -> Result<()> {
    if part.is_empty() {
        return Err(invalid_input(
            "sequence sets must not contain empty entries",
        ));
    }

    let mut endpoints = part.split(':');
    validate_sequence_endpoint(endpoints.next().expect("split always yields one item"))?;

    if let Some(endpoint) = endpoints.next() {
        validate_sequence_endpoint(endpoint)?;
        if endpoints.next().is_some() {
            return Err(invalid_input("sequence ranges may contain only one ':'"));
        }
    }

    Ok(())
}

fn validate_sequence_endpoint(endpoint: &str) -> Result<()> {
    if endpoint == "*" {
        return Ok(());
    }
    if endpoint.is_empty() {
        return Err(invalid_input(
            "sequence numbers and ranges must not have empty endpoints",
        ));
    }
    if !endpoint.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(invalid_input(
            "sequence endpoints must be non-zero numbers or '*'",
        ));
    }
    if endpoint.len() > 1 && endpoint.starts_with('0') {
        return Err(invalid_input(
            "sequence numbers must not have leading zeroes",
        ));
    }

    let value = endpoint
        .parse::<u32>()
        .map_err(|_| invalid_input("sequence numbers must fit in an unsigned 32-bit integer"))?;
    if value == 0 {
        return Err(invalid_input("sequence numbers must be non-zero"));
    }
    Ok(())
}

pub fn quote_astring(input: &str) -> Result<String> {
    let mut quoted = String::with_capacity(input.len() + 2);
    quoted.push('"');

    for character in input.chars() {
        if !character.is_ascii() {
            return Err(invalid_input(
                "strings containing non-ASCII characters cannot be represented without literals",
            ));
        }
        match character {
            '"' | '\\' => {
                quoted.push('\\');
                quoted.push(character);
            }
            '\x00'..='\x1f' | '\x7f' => {
                return Err(invalid_input(
                    "strings containing control characters cannot be represented without literals",
                ));
            }
            _ => quoted.push(character),
        }
    }

    quoted.push('"');
    Ok(quoted)
}

fn is_atom_byte(byte: u8) -> bool {
    byte.is_ascii_graphic()
        && !matches!(byte, b'(' | b')' | b'{' | b'%' | b'*' | b'"' | b'\\' | b']')
}

fn validate_atom(value: &str, description: &str) -> Result<()> {
    if value.is_empty() {
        return Err(invalid_input(description));
    }
    if !value.bytes().all(is_atom_byte) {
        return Err(invalid_input(description));
    }
    Ok(())
}

fn validate_initial_response(response: &str) -> Result<&str> {
    if response.is_empty() || response == "=" {
        return Ok("=");
    }

    if !response.len().is_multiple_of(4) {
        return Err(invalid_input(
            "SASL initial responses must be padded base64 or '='",
        ));
    }

    let padding = response
        .bytes()
        .rev()
        .take_while(|byte| *byte == b'=')
        .count();
    if padding > 2 {
        return Err(invalid_input(
            "SASL initial responses must not have more than two base64 padding characters",
        ));
    }

    let data_len = response.len() - padding;
    if data_len == 0
        || !response
            .bytes()
            .take(data_len)
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/'))
        || response.bytes().take(data_len).any(|byte| byte == b'=')
    {
        return Err(invalid_input(
            "SASL initial responses must contain only valid base64 characters",
        ));
    }

    Ok(response)
}

fn validate_protocol_fragment(input: &str, description: &str) -> Result<()> {
    if input.is_empty() || input.trim().is_empty() {
        return Err(invalid_input(description));
    }
    if input != input.trim() {
        return Err(invalid_input(description));
    }

    let mut in_quotes = false;
    let mut escaped = false;
    let mut parentheses = 0usize;
    let mut brackets = 0usize;

    for character in input.chars() {
        if !character.is_ascii() || matches!(character, '\x00'..='\x1f' | '\x7f') {
            return Err(invalid_input(description));
        }

        if in_quotes {
            if escaped {
                if !matches!(character, '"' | '\\') {
                    return Err(invalid_input(description));
                }
                escaped = false;
                continue;
            }

            match character {
                '\\' => escaped = true,
                '"' => in_quotes = false,
                _ => {}
            }
            continue;
        }

        match character {
            '"' => in_quotes = true,
            '(' => parentheses += 1,
            ')' => {
                parentheses = parentheses
                    .checked_sub(1)
                    .ok_or_else(|| invalid_input(description))?;
            }
            '[' => brackets += 1,
            ']' => {
                brackets = brackets
                    .checked_sub(1)
                    .ok_or_else(|| invalid_input(description))?;
            }
            '{' | '}' => return Err(invalid_input(description)),
            _ => {}
        }
    }

    if in_quotes || escaped || parentheses != 0 || brackets != 0 {
        return Err(invalid_input(description));
    }

    Ok(())
}

fn validate_flag(flag: &str) -> Result<()> {
    let atom = flag.strip_prefix('\\').unwrap_or(flag);
    if atom.is_empty() || !atom.bytes().all(is_atom_byte) {
        return Err(invalid_input(
            "flags must be system flags or non-empty IMAP atoms",
        ));
    }
    Ok(())
}

fn normalize_store_operation(operation: &str) -> Result<&'static str> {
    if operation.eq_ignore_ascii_case("FLAGS") {
        Ok("FLAGS")
    } else if operation.eq_ignore_ascii_case("+FLAGS") {
        Ok("+FLAGS")
    } else if operation.eq_ignore_ascii_case("-FLAGS") {
        Ok("-FLAGS")
    } else if operation.eq_ignore_ascii_case("FLAGS.SILENT") {
        Ok("FLAGS.SILENT")
    } else if operation.eq_ignore_ascii_case("+FLAGS.SILENT") {
        Ok("+FLAGS.SILENT")
    } else if operation.eq_ignore_ascii_case("-FLAGS.SILENT") {
        Ok("-FLAGS.SILENT")
    } else {
        Err(invalid_input(
            "STORE operations must be FLAGS, +FLAGS, or -FLAGS, optionally with .SILENT",
        ))
    }
}

pub fn login(username: &str, password: &str) -> Result<String> {
    Ok(format!(
        "LOGIN {} {}",
        quote_astring(username)?,
        quote_astring(password)?
    ))
}

pub fn authenticate(mechanism: &str, initial_response: Option<&str>) -> Result<String> {
    validate_atom(mechanism, "SASL mechanisms must be non-empty IMAP atoms")?;

    match initial_response {
        Some(response) => Ok(format!(
            "AUTHENTICATE {} {}",
            mechanism,
            validate_initial_response(response)?
        )),
        None => Ok(format!("AUTHENTICATE {mechanism}")),
    }
}

pub fn select(mailbox: &str) -> Result<String> {
    Ok(format!("SELECT {}", quote_astring(mailbox)?))
}

pub fn examine(mailbox: &str) -> Result<String> {
    Ok(format!("EXAMINE {}", quote_astring(mailbox)?))
}

pub fn list(reference: &str, pattern: &str) -> Result<String> {
    Ok(format!(
        "LIST {} {}",
        quote_astring(reference)?,
        quote_astring(pattern)?
    ))
}

pub fn status(mailbox: &str, items: &[StatusItem]) -> Result<String> {
    if items.is_empty() {
        return Err(invalid_input("STATUS requires at least one status item"));
    }

    let items = items
        .iter()
        .map(|item| item.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    Ok(format!("STATUS {} ({items})", quote_astring(mailbox)?))
}

pub fn search(criteria: &str) -> Result<String> {
    validate_protocol_fragment(
        criteria,
        "SEARCH criteria must be valid single-line ASCII protocol text",
    )?;
    Ok(format!("SEARCH {criteria}"))
}

pub fn uid_search(criteria: &str) -> Result<String> {
    validate_protocol_fragment(
        criteria,
        "UID SEARCH criteria must be valid single-line ASCII protocol text",
    )?;
    Ok(format!("UID SEARCH {criteria}"))
}

pub fn fetch(sequence: &SequenceSet, items: &str) -> Result<String> {
    validate_protocol_fragment(
        items,
        "FETCH items must be valid single-line ASCII protocol text",
    )?;
    Ok(format!("FETCH {} {items}", sequence.as_str()))
}

pub fn uid_fetch(sequence: &SequenceSet, items: &str) -> Result<String> {
    validate_protocol_fragment(
        items,
        "UID FETCH items must be valid single-line ASCII protocol text",
    )?;
    Ok(format!("UID FETCH {} {items}", sequence.as_str()))
}

pub fn store(sequence: &SequenceSet, operation: &str, flags: &[&str]) -> Result<String> {
    if flags.is_empty() {
        return Err(invalid_input("STORE requires at least one flag"));
    }
    for flag in flags {
        validate_flag(flag)?;
    }

    Ok(format!(
        "STORE {} {} ({})",
        sequence.as_str(),
        normalize_store_operation(operation)?,
        flags.join(" ")
    ))
}

pub fn copy(sequence: &SequenceSet, mailbox: &str) -> Result<String> {
    Ok(format!(
        "COPY {} {}",
        sequence.as_str(),
        quote_astring(mailbox)?
    ))
}

pub fn uid_copy(sequence: &SequenceSet, mailbox: &str) -> Result<String> {
    Ok(format!(
        "UID COPY {} {}",
        sequence.as_str(),
        quote_astring(mailbox)?
    ))
}

pub fn move_messages(sequence: &SequenceSet, mailbox: &str) -> Result<String> {
    Ok(format!(
        "MOVE {} {}",
        sequence.as_str(),
        quote_astring(mailbox)?
    ))
}

pub fn uid_move(sequence: &SequenceSet, mailbox: &str) -> Result<String> {
    Ok(format!(
        "UID MOVE {} {}",
        sequence.as_str(),
        quote_astring(mailbox)?
    ))
}
