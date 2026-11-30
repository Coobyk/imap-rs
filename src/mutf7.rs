use crate::error::Result;

/// Encode a Unicode mailbox name using IMAP4rev1 modified UTF-7.
pub fn encode(input: &str) -> String {
    let _ = input;
    todo!("implemented by the modified UTF-7 workstream")
}

/// Decode an IMAP4rev1 modified UTF-7 mailbox name into Unicode.
pub fn decode(input: &str) -> Result<String> {
    let _ = input;
    todo!("implemented by the modified UTF-7 workstream")
}
