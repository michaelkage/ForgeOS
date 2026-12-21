//! Shared, runtime-independent ForgeOS domain primitives.

mod digest;
mod error;
mod identifiers;
mod snapshot;

pub use digest::Sha256Digest;
pub use error::{DomainError, DomainResult};
pub use identifiers::{BuildId, DeviceId, WorkerId};
pub use snapshot::{BuildSnapshot, SourcePin};

