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

pub fn plain_sasl_initial_response(authzid: Option<&str>, authcid: &str, password: &str) -> String {
    let mut response =
        Vec::with_capacity(authzid.map_or(0, str::len) + authcid.len() + password.len() + 2);
    if let Some(authzid) = authzid {
        response.extend_from_slice(authzid.as_bytes());
    }
    response.push(0);
    response.extend_from_slice(authcid.as_bytes());
    response.push(0);
    response.extend_from_slice(password.as_bytes());
    base64_encode(&response)
}

pub fn oauthbearer_initial_response(user: &str, access_token: &str) -> String {
    base64_encode(format!("n,a={user},\x01auth=Bearer {access_token}\x01\x01").as_bytes())
}

pub fn xoauth2_initial_response(user: &str, access_token: &str) -> String {
    base64_encode(format!("user={user}\x01auth=Bearer {access_token}\x01\x01").as_bytes())
}
