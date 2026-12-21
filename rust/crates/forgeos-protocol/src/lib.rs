//! Versioned wire contracts shared by the platform, host and guest agents.

use forgeos_core::{BuildId, WorkerId};
use serde::{Deserialize, Serialize};

pub const PROTOCOL_VERSION: u16 = 1;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "payload", rename_all = "snake_case")]
pub enum HostRequest {
    Health,
    Provision(ProvisionRequest),
    Terminate { build_id: BuildId },
    Inspect { build_id: BuildId },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProvisionRequest {
    pub protocol_version: u16,
    pub build_id: BuildId,
    pub worker_id: WorkerId,
    pub cpu_count: u16,
    pub memory_mib: u32,
    pub disk_mib: u64,
    pub source_snapshot_sha256: String,
}

impl ProvisionRequest {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.protocol_version != PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion(self.protocol_version));
        }
        if !(1..=128).contains(&self.cpu_count) {
            return Err(ProtocolError::InvalidResource("cpu_count"));
        }
        if !(512..=1_048_576).contains(&self.memory_mib) {
            return Err(ProtocolError::InvalidResource("memory_mib"));
        }
        if !(1_024..=4_194_304).contains(&self.disk_mib) {
            return Err(ProtocolError::InvalidResource("disk_mib"));
        }
        if self.source_snapshot_sha256.len() != 64
            || !self.source_snapshot_sha256.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(ProtocolError::InvalidDigest);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum HostResponse {
    Healthy { protocol_version: u16 },
    Accepted { build_id: BuildId },
    Terminated { build_id: BuildId, teardown_verified: bool },
    State { build_id: BuildId, lifecycle: String },
    Rejected { code: String },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProtocolError {
    UnsupportedVersion(u16),
    InvalidResource(&'static str),
    InvalidDigest,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provision_request_validates_bounds_and_digest() {
        let request = ProvisionRequest {
            protocol_version: PROTOCOL_VERSION,
            build_id: BuildId::new(),
            worker_id: WorkerId::new(),
            cpu_count: 8,
            memory_mib: 8192,
            disk_mib: 65_536,
            source_snapshot_sha256: "a".repeat(64),
        };
        assert!(request.validate().is_ok());
        let invalid = ProvisionRequest { cpu_count: 0, ..request };
        assert_eq!(invalid.validate(), Err(ProtocolError::InvalidResource("cpu_count")));
    }
}
