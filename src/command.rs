use crate::error::Result;
use crate::types::{SequenceSet, StatusItem};

pub fn validate_sequence_set(input: &str) -> Result<()> {
    let _ = input;
    todo!("implemented by the command/auth workstream")
}

pub fn quote_astring(input: &str) -> Result<String> {
    let _ = input;
    todo!("implemented by the command/auth workstream")
}

pub fn login(username: &str, password: &str) -> Result<String> {
    let _ = (username, password);
    todo!("implemented by the command/auth workstream")
}

pub fn authenticate(mechanism: &str, initial_response: Option<&str>) -> Result<String> {
    let _ = (mechanism, initial_response);
    todo!("implemented by the command/auth workstream")
}

pub fn select(mailbox: &str) -> Result<String> {
    let _ = mailbox;
    todo!("implemented by the command/auth workstream")
}

pub fn examine(mailbox: &str) -> Result<String> {
    let _ = mailbox;
    todo!("implemented by the command/auth workstream")
}

pub fn list(reference: &str, pattern: &str) -> Result<String> {
    let _ = (reference, pattern);
    todo!("implemented by the command/auth workstream")
}

pub fn status(mailbox: &str, items: &[StatusItem]) -> Result<String> {
    let _ = (mailbox, items);
    todo!("implemented by the command/auth workstream")
}

pub fn search(criteria: &str) -> Result<String> {
    let _ = criteria;
    todo!("implemented by the command/auth workstream")
}

pub fn uid_search(criteria: &str) -> Result<String> {
    let _ = criteria;
    todo!("implemented by the command/auth workstream")
}

pub fn fetch(sequence: &SequenceSet, items: &str) -> Result<String> {
    let _ = (sequence, items);
    todo!("implemented by the command/auth workstream")
}

pub fn uid_fetch(sequence: &SequenceSet, items: &str) -> Result<String> {
    let _ = (sequence, items);
    todo!("implemented by the command/auth workstream")
}

pub fn store(sequence: &SequenceSet, operation: &str, flags: &[&str]) -> Result<String> {
    let _ = (sequence, operation, flags);
    todo!("implemented by the command/auth workstream")
}

pub fn copy(sequence: &SequenceSet, mailbox: &str) -> Result<String> {
    let _ = (sequence, mailbox);
    todo!("implemented by the command/auth workstream")
}

pub fn uid_copy(sequence: &SequenceSet, mailbox: &str) -> Result<String> {
    let _ = (sequence, mailbox);
    todo!("implemented by the command/auth workstream")
}

pub fn move_messages(sequence: &SequenceSet, mailbox: &str) -> Result<String> {
    let _ = (sequence, mailbox);
    todo!("implemented by the command/auth workstream")
}

pub fn uid_move(sequence: &SequenceSet, mailbox: &str) -> Result<String> {
    let _ = (sequence, mailbox);
    todo!("implemented by the command/auth workstream")
}
