use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use serde_json::Value;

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
            || self.path.len() > 512
            || self.path.starts_with('/')
            || self.path.bytes().any(|b| b < 0x20 || b == 0x7f)
            || self.path.split('/').any(|part| part.is_empty() || part == "." || part == "..")
            || self.path.contains('\\')
        {
            return Err(DomainError::InvalidSourcePin("unsafe relative path"));
        }
        if self.commit.len() != 40 || !self.commit.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(DomainError::InvalidSourcePin("Git commit must be a full 40-character hexadecimal object id"));
        }
        if !(self.repository.starts_with("https://") || self.repository.starts_with("ssh://") || self.repository.starts_with("git@")) {
            return Err(DomainError::InvalidSourcePin("repository must use an explicit supported transport"));
        }
        Ok(())
    }
}

/// The worker's source-lockfile wire format (platform/src/build-queue.ts).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SourceLockfile {
    pub schema_version: u32,
    pub projects: Vec<LockedProject>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LockedProject {
    pub path: String,
    pub name: String,
    pub revision: String,
}

impl SourceLockfile {
    pub fn validate(&self) -> DomainResult<()> {
        if self.schema_version != 1 || self.projects.is_empty() || self.projects.len() > 2_000 {
            return Err(DomainError::InvalidSourceLockfile("unsupported schema or project count"));
        }
        let mut previous: Option<&str> = None;
        let mut paths = HashSet::with_capacity(self.projects.len());
        for project in &self.projects {
            let path = project.path.as_str();
            if path.is_empty() || path.len() > 512 || path.starts_with('/')
                || path.bytes().any(|b| b < 0x20 || b == 0x7f || b == b'\\')
                || path.split('/').any(|part| part.is_empty() || part == "." || part == "..")
            {
                return Err(DomainError::InvalidSourceLockfile("unsafe project path"));
            }
            if project.name.is_empty() || project.name.len() > 512
                || project.name.bytes().any(|b| b < 0x20 || b == 0x7f)
            {
                return Err(DomainError::InvalidSourceLockfile("invalid project name"));
            }
            if project.revision.len() != 40
                || !project.revision.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return Err(DomainError::InvalidSourceLockfile("revision must be a lowercase full Git commit id"));
            }
            if !paths.insert(path) {
                return Err(DomainError::DuplicateSourcePath(path.to_owned()));
            }
            if previous.is_some_and(|prior| prior >= path) {
                return Err(DomainError::InvalidSourceLockfile("projects must be strictly sorted by path"));
            }
            previous = Some(path);
        }
        Ok(())
    }

    /// Parse, validate, and verify the canonical digest of a source lockfile.
    pub fn verify_json(raw: &[u8], expected_sha256: &str) -> DomainResult<Self> {
        let expected = Sha256Digest::from_hex(expected_sha256)?;
        let value: Value = serde_json::from_slice(raw)
            .map_err(|_| DomainError::InvalidSourceLockfile("malformed JSON"))?;
        let actual = crate::canonical_json_sha256(&value)
            .map_err(|_| DomainError::InvalidSourceLockfile("cannot canonicalize JSON"))?;
        if !constant_time_hex_eq(&actual, &expected.to_hex()) {
            return Err(DomainError::InvalidDigest);
        }
        let lockfile: Self = serde_json::from_value(value)
            .map_err(|_| DomainError::InvalidSourceLockfile("JSON does not match the strict lockfile schema"))?;
        lockfile.validate()?;
        Ok(lockfile)
    }
}

fn constant_time_hex_eq(left: &str, right: &str) -> bool {
    if left.len() != right.len() { return false; }
    left.bytes().zip(right.bytes()).fold(0u8, |diff, (a, b)| diff | (a ^ b)) == 0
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

    fn locked(path: &str, revision: &str) -> LockedProject {
        LockedProject { path: path.into(), name: "example/project".into(), revision: revision.into() }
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
        assert_eq!(snapshot.validate(), Err(DomainError::DuplicateSourcePath("device/tree".into())));
    }

    #[test]
    fn source_lockfile_enforces_strict_sorted_unique_commit_pins() {
        let valid = SourceLockfile { schema_version: 1, projects: vec![
            locked("device/tree", "0123456789abcdef0123456789abcdef01234567"),
            locked("kernel/tree", "abcdef0123456789abcdef0123456789abcdef01"),
        ]};
        assert!(valid.validate().is_ok());
        let reversed = SourceLockfile { schema_version: 1, projects: vec![
            locked("kernel/tree", "abcdef0123456789abcdef0123456789abcdef01"),
            locked("device/tree", "0123456789abcdef0123456789abcdef01234567"),
        ]};
        assert!(reversed.validate().is_err());
    }

    #[test]
    fn source_lockfile_digest_detects_tampering_and_unknown_fields() {
        let raw = br#"{"projects":[{"revision":"0123456789abcdef0123456789abcdef01234567","name":"device/tree","path":"device/tree"}],"schemaVersion":1}"#;
        let value: Value = serde_json::from_slice(raw).unwrap();
        let digest = crate::canonical_json_sha256(&value).unwrap();
        assert!(SourceLockfile::verify_json(raw, &digest).is_ok());
        let tampered = br#"{"schemaVersion":1,"projects":[{"path":"device/tree","name":"device/tree","revision":"1123456789abcdef0123456789abcdef01234567"}]}"#;
        assert_eq!(SourceLockfile::verify_json(tampered, &digest), Err(DomainError::InvalidDigest));
        let unknown = br#"{"schemaVersion":1,"projects":[{"path":"device/tree","name":"device/tree","revision":"0123456789abcdef0123456789abcdef01234567","extra":true}]}"#;
        let value: Value = serde_json::from_slice(unknown).unwrap();
        let digest = crate::canonical_json_sha256(&value).unwrap();
        assert!(SourceLockfile::verify_json(unknown, &digest).is_err());
    }
}
