use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{DomainError, DomainResult};

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Sha256Digest([u8; 32]);

impl Sha256Digest {
    pub fn hash(bytes: &[u8]) -> Self {
        Self(Sha256::digest(bytes).into())
    }

    pub fn from_hex(value: &str) -> DomainResult<Self> {
        if value.len() != 64 {
            return Err(DomainError::InvalidDigest);
        }
        let decoded = hex::decode(value).map_err(|_| DomainError::InvalidDigest)?;
        let bytes: [u8; 32] = decoded.try_into().map_err(|_| DomainError::InvalidDigest)?;
        Ok(Self(bytes))
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_hex(self) -> String {
        hex::encode(self.0)
    }
}

impl std::fmt::Display for Sha256Digest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_round_trips_and_rejects_malformed_input() {
        let digest = Sha256Digest::hash(b"forgeos");
        assert_eq!(Sha256Digest::from_hex(&digest.to_hex()).unwrap(), digest);
        assert_eq!(Sha256Digest::from_hex("not-a-digest"), Err(DomainError::InvalidDigest));
    }
}
