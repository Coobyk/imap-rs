pub fn base64_encode(input: &[u8]) -> String {
    let _ = input;
    todo!("implemented by the command/auth workstream")
}

pub fn plain_sasl_initial_response(authzid: Option<&str>, authcid: &str, password: &str) -> String {
    let _ = (authzid, authcid, password);
    todo!("implemented by the command/auth workstream")
}

pub fn oauthbearer_initial_response(user: &str, access_token: &str) -> String {
    let _ = (user, access_token);
    todo!("implemented by the command/auth workstream")
}

pub fn xoauth2_initial_response(user: &str, access_token: &str) -> String {
    let _ = (user, access_token);
    todo!("implemented by the command/auth workstream")
}
