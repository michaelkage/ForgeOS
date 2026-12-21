use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use crate::{BuildId, DeviceId, DomainError, DomainResult, Sha256Digest};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SourcePin {
    pub path: String,
    pub repository: String,
    pub commit: String,
}

impl SourcePin {
    pub fn validate(&self) -> DomainResult<()> {
        if self.path.is_empty()
            || self.path.starts_with('/')
            || self.path.split('/').any(|part| part.is_empty() || part == "." || part == "..")
            || self.path.contains('\\')
        {
            return Err(DomainError::InvalidSourcePin("unsafe relative path"));
        }
        if !(self.commit.len() == 40 || self.commit.len() == 64)
            || !self.commit.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(DomainError::InvalidSourcePin("commit must be a full hexadecimal object id"));
        }
        if !(self.repository.starts_with("https://") || self.repository.starts_with("ssh://") || self.repository.starts_with("git@")) {
            return Err(DomainError::InvalidSourcePin("repository must use an explicit supported transport"));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BuildSnapshot {
    pub schema_version: u32,
    pub build_id: BuildId,
    pub device_id: DeviceId,
    pub manifest_digest: Sha256Digest,
    pub sources: Vec<SourcePin>,
}

impl BuildSnapshot {
    pub fn validate(&self) -> DomainResult<()> {
        if self.schema_version != 1 {
            return Err(DomainError::InvalidSourcePin("unsupported snapshot schema version"));
        }

        let mut paths = HashSet::with_capacity(self.sources.len());
        for source in &self.sources {
            source.validate()?;
            if !paths.insert(source.path.as_str()) {
                return Err(DomainError::DuplicateSourcePath(source.path.clone()));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pin(path: &str) -> SourcePin {
        SourcePin {
            path: path.into(),
            repository: "https://github.com/example/project.git".into(),
            commit: "0123456789abcdef0123456789abcdef01234567".into(),
        }
    }

    #[test]
    fn rejects_path_traversal() {
        assert!(pin("../outside").validate().is_err());
        assert!(pin("device/../outside").validate().is_err());
    }

    #[test]
    fn rejects_duplicate_source_paths() {
        let snapshot = BuildSnapshot {
            schema_version: 1,
            build_id: BuildId::new(),
            device_id: DeviceId::new(),
            manifest_digest: Sha256Digest::hash(b"manifest"),
            sources: vec![pin("device/tree"), pin("device/tree")],
        };
        assert_eq!(
            snapshot.validate(),
            Err(DomainError::DuplicateSourcePath("device/tree".into()))
        );
    }
}
