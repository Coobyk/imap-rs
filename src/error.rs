use crate::types::ResponseCode;
use std::fmt;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug)]
pub enum Error {
    Io(std::io::Error),
    Tls(String),
    Protocol(String),
    AuthenticationFailed(String),
    CommandFailed {
        status: String,
        text: String,
        response_code: Option<ResponseCode>,
    },
    UnexpectedResponse(String),
    InvalidInput(String),
    Timeout(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(err) => write!(f, "I/O error: {err}"),
            Error::Tls(msg) => write!(f, "TLS error: {msg}"),
            Error::Protocol(msg) => write!(f, "protocol error: {msg}"),
            Error::AuthenticationFailed(msg) => write!(f, "authentication failed: {msg}"),
            Error::CommandFailed { status, text, .. } => {
                write!(f, "command failed with {status}: {text}")
            }
            Error::UnexpectedResponse(msg) => write!(f, "unexpected response: {msg}"),
            Error::InvalidInput(msg) => write!(f, "invalid input: {msg}"),
            Error::Timeout(msg) => write!(f, "timeout: {msg}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(value: std::io::Error) -> Self {
        Error::Io(value)
    }
}
