//! Shared, runtime-independent ForgeOS domain primitives.

mod canonical;
mod digest;
mod error;
mod identifiers;
mod snapshot;

pub use canonical::{canonical_json, canonical_json_sha256};
pub use digest::Sha256Digest;
pub use error::{DomainError, DomainResult};
pub use identifiers::{BuildId, DeviceId, WorkerId};
pub use snapshot::{BuildSnapshot, LockedProject, SourceLockfile, SourcePin};
