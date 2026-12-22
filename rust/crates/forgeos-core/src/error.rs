use thiserror::Error;

pub type DomainResult<T> = Result<T, DomainError>;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum DomainError {
    #[error("invalid identifier: {0}")]
    InvalidIdentifier(&'static str),
    #[error("invalid SHA-256 digest")]
    InvalidDigest,
    #[error("invalid source pin: {0}")]
    InvalidSourcePin(&'static str),
    #[error("invalid source lockfile: {0}")]
    InvalidSourceLockfile(&'static str),
    #[error("duplicate source path: {0}")]
    DuplicateSourcePath(String),
}
