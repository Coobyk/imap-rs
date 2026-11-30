use crate::error::{Error, Result};

const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn base64_encode(input: &[u8]) -> String {
    let output_len = input.len().div_ceil(3) * 4;
    let mut output = String::with_capacity(output_len);

    for chunk in input.chunks(3) {
        let first = u32::from(chunk[0]);
        let second = u32::from(*chunk.get(1).unwrap_or(&0));
        let third = u32::from(*chunk.get(2).unwrap_or(&0));
        let bits = (first << 16) | (second << 8) | third;

        output.push(BASE64_ALPHABET[(bits >> 18) as usize & 0x3f] as char);
        output.push(BASE64_ALPHABET[(bits >> 12) as usize & 0x3f] as char);

        if chunk.len() > 1 {
            output.push(BASE64_ALPHABET[(bits >> 6) as usize & 0x3f] as char);
        } else {
            output.push('=');
        }

        if chunk.len() > 2 {
            output.push(BASE64_ALPHABET[bits as usize & 0x3f] as char);
        } else {
            output.push('=');
        }
    }

    output
}

fn validate_sasl_text(value: &str, field: &str) -> Result<()> {
    if value.is_empty() {
        return Err(Error::InvalidInput(format!("{field} must not be empty")));
    }
    if value.chars().any(|character| character.is_control()) {
        return Err(Error::InvalidInput(format!(
            "{field} must not contain control characters"
        )));
    }
    Ok(())
}

fn validate_bearer_token(access_token: &str, mechanism: &str) -> Result<()> {
    if access_token.is_empty() {
        return Err(Error::InvalidInput(format!(
            "{mechanism} access tokens must not be empty"
        )));
    }

    let mut has_token_byte = false;
    let mut padding_started = false;
    for byte in access_token.bytes() {
        if byte == b'=' {
            padding_started = true;
            continue;
        }
        if padding_started
            || !(byte.is_ascii_alphanumeric()
                || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'+' | b'/'))
        {
            return Err(Error::InvalidInput(format!(
                "{mechanism} access tokens must use the RFC 6750 bearer token character set with padding only at the end"
            )));
        }
        has_token_byte = true;
    }

    if !has_token_byte {
        return Err(Error::InvalidInput(format!(
            "{mechanism} access tokens must contain at least one non-padding character"
        )));
    }
    Ok(())
}

fn escape_gs2_saslname(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            ',' => escaped.push_str("=2C"),
            '=' => escaped.push_str("=3D"),
            _ => escaped.push(character),
        }
    }
    escaped
}

fn validate_xoauth2_user(user: &str) -> Result<()> {
    validate_sasl_text(user, "XOAUTH2 users")?;
    if user.contains('=') {
        return Err(Error::InvalidInput(
            "XOAUTH2 users must not contain '=' because the mechanism does not define escaping"
                .into(),
        ));
    }
    Ok(())
}

pub fn plain_sasl_initial_response(
    authzid: Option<&str>,
    authcid: &str,
    password: &str,
) -> Result<String> {
    if let Some(authzid) = authzid {
        validate_sasl_text(authzid, "PLAIN authorization identities")?;
    }
    validate_sasl_text(authcid, "PLAIN authentication identities")?;
    validate_sasl_text(password, "PLAIN passwords")?;

    let mut response =
        Vec::with_capacity(authzid.map_or(0, str::len) + authcid.len() + password.len() + 2);
    if let Some(authzid) = authzid {
        response.extend_from_slice(authzid.as_bytes());
    }
    response.push(0);
    response.extend_from_slice(authcid.as_bytes());
    response.push(0);
    response.extend_from_slice(password.as_bytes());
    Ok(base64_encode(&response))
}

pub fn oauthbearer_initial_response(user: &str, access_token: &str) -> Result<String> {
    validate_sasl_text(user, "OAUTHBEARER users")?;
    validate_bearer_token(access_token, "OAUTHBEARER")?;

    let user = escape_gs2_saslname(user);
    Ok(base64_encode(
        format!("n,a={user},\x01auth=Bearer {access_token}\x01\x01").as_bytes(),
    ))
}

pub fn xoauth2_initial_response(user: &str, access_token: &str) -> Result<String> {
    validate_xoauth2_user(user)?;
    validate_bearer_token(access_token, "XOAUTH2")?;

    Ok(base64_encode(
        format!("user={user}\x01auth=Bearer {access_token}\x01\x01").as_bytes(),
    ))
}
