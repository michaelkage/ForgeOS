//! Bounded Android repo-manifest loading and immutable project resolution.
use std::{collections::{BTreeMap, BTreeSet, HashMap, HashSet}, fs, path::{Component, Path}};
use quick_xml::de::from_str;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use thiserror::Error;
use url::Url;

const MAX_BYTES: usize = 2 * 1024 * 1024;
const MAX_FILES: usize = 10;
const MAX_PROJECTS: usize = 2_000;
const ALLOWED: &[&str] = &["default.xml", "snippets/crdroid.xml", "snippets/lineage.xml"];

#[derive(Debug, Error)]
pub enum ManifestError {
    #[error("manifest path is not allowlisted: {0}")] Disallowed(String),
    #[error("manifest include cycle: {0}")] IncludeCycle(String),
    #[error("invalid manifest include: {0}")] InvalidInclude(String),
    #[error("manifest snapshot exceeds configured limits")] Limit,
    #[error("manifest I/O: {0}")] Io(#[from] std::io::Error),
    #[error("malformed manifest XML: {0}")] Xml(String),
    #[error("unsupported manifest directive: {0}")] Unsupported(&'static str),
    #[error("invalid remote: {0}")] Remote(String),
    #[error("invalid project: {0}")] Project(String),
    #[error("duplicate project path: {0}")] DuplicatePath(String),
    #[error("manifest project count is invalid")] ProjectCount,
    #[error("cannot resolve revision: {0}")] Revision(String),
}
pub type Result<T> = std::result::Result<T, ManifestError>;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManifestFile { pub path: String, pub content: String, pub sha256: String }
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResolvedProject { pub path: String, pub name: String, pub repository_url: String, pub revision: String }

#[derive(Debug, Deserialize, Default)]
struct Document {
    #[serde(default)] remote: Vec<RemoteNode>,
    #[serde(default)] default: Option<DefaultNode>,
    #[serde(default)] project: Vec<ProjectNode>,
    #[serde(default)] include: Vec<IncludeNode>,
    #[serde(default)] submanifest: Vec<serde::de::IgnoredAny>,
    #[serde(default, rename="remove-project")] remove_project: Vec<serde::de::IgnoredAny>,
    #[serde(default, rename="extend-project")] extend_project: Vec<serde::de::IgnoredAny>,
    #[serde(default, rename="manifest-server")] manifest_server: Vec<serde::de::IgnoredAny>,
    #[serde(default)] superproject: Vec<serde::de::IgnoredAny>,
}
#[derive(Debug, Deserialize)]
struct RemoteNode { #[serde(rename="@name")] name: String, #[serde(rename="@fetch")] fetch: String, #[serde(rename="@revision")] revision: Option<String> }
#[derive(Debug, Deserialize, Default)]
struct DefaultNode { #[serde(rename="@remote")] remote: Option<String>, #[serde(rename="@revision")] revision: Option<String> }
#[derive(Debug, Deserialize)]
struct ProjectNode { #[serde(rename="@name")] name: String, #[serde(rename="@path")] path: Option<String>, #[serde(rename="@remote")] remote: Option<String>, #[serde(rename="@revision")] revision: Option<String> }
#[derive(Debug, Deserialize)]
struct IncludeNode { #[serde(rename="@name")] name: String }
#[derive(Clone, Debug)]
struct Remote { fetch: String, revision: Option<String> }
#[derive(Debug)]
struct Project { name: String, path: String, fetch: String, revision: String }

fn parse(xml: &str) -> Result<Document> { from_str(xml).map_err(|e| ManifestError::Xml(e.to_string())) }
fn safe_path(value: &str) -> bool {
    !value.is_empty() && value.len() <= 512 && !value.starts_with('/') && !value.contains('\\')
        && !value.chars().any(char::is_control)
        && Path::new(value).components().all(|c| matches!(c, Component::Normal(_)))
        && Path::new(value).to_string_lossy() == value
}

fn read_graph(root: &Path, name: &str, active: &mut HashSet<String>, done: &mut HashSet<String>, files: &mut BTreeMap<String, ManifestFile>, total: &mut usize) -> Result<()> {
    if !ALLOWED.contains(&name) { return Err(ManifestError::Disallowed(name.into())); }
    if !active.insert(name.into()) || done.contains(name) { return Err(ManifestError::IncludeCycle(name.into())); }
    let base = root.canonicalize()?;
    let target = root.join(name).canonicalize()?;
    if !target.starts_with(&base) { return Err(ManifestError::InvalidInclude(name.into())); }
    let bytes = fs::read(target)?;
    *total = total.saturating_add(bytes.len());
    if *total > MAX_BYTES || files.len() >= MAX_FILES { return Err(ManifestError::Limit); }
    let content = String::from_utf8(bytes.clone()).map_err(|e| ManifestError::Xml(e.to_string()))?;
    let document = parse(&content)?;
    files.insert(name.into(), ManifestFile { path:name.into(), content, sha256:hex::encode(Sha256::digest(&bytes)) });
    done.insert(name.into());
    for include in document.include {
        if !safe_path(&include.name) { return Err(ManifestError::InvalidInclude(include.name)); }
        read_graph(root, &include.name, active, done, files, total)?;
    }
    active.remove(name);
    Ok(())
}

/// Read only allowlisted manifest files and recursively capture their include graph.
pub fn read_manifest_files(root: impl AsRef<Path>, path: &str) -> Result<Vec<ManifestFile>> {
    if !ALLOWED.contains(&path) { return Err(ManifestError::Disallowed(path.into())); }
    let mut files = BTreeMap::new();
    read_graph(root.as_ref(), path, &mut HashSet::new(), &mut HashSet::new(), &mut files, &mut 0)?;
    Ok(files.into_values().collect())
}

fn revision(value: &str) -> Result<String> {
    if value.len() == 40 && value.bytes().all(|b| b.is_ascii_hexdigit()) { return Ok(value.to_ascii_lowercase()); }
    let valid = !value.is_empty() && value.len() <= 200 && value.as_bytes()[0].is_ascii_alphanumeric()
        && value.bytes().all(|b| b.is_ascii_alphanumeric() || b"._/-".contains(&b))
        && !value.contains("..") && !value.contains("//") && !value.contains("@{")
        && !value.ends_with('/') && !value.ends_with('.');
    if valid { Ok(value.into()) } else { Err(ManifestError::Project("invalid Git revision".into())) }
}

fn repository_url(fetch: &str, project: &str, base: &str) -> Result<String> {
    if project.is_empty() || project.len() > 512 || project.starts_with('/') || project.contains("..") || project.contains("//")
        || !project.bytes().all(|b| b.is_ascii_alphanumeric() || b"._/-".contains(&b)) {
        return Err(ManifestError::Project("unsafe repository path".into()));
    }
    let base = Url::parse(base).map_err(|_| ManifestError::Remote(base.into()))?;
    let remote = base.join(fetch).map_err(|_| ManifestError::Remote(fetch.into()))?;
    if remote.scheme() != "https" || !remote.username().is_empty() || remote.password().is_some()
        || remote.query().is_some() || remote.fragment().is_some()
        || !matches!(remote.host_str(), Some("github.com" | "android.googlesource.com" | "gitlab.com")) {
        return Err(ManifestError::Remote(fetch.into()));
    }
    let mut root = remote;
    if !root.path().ends_with('/') { root.set_path(&format!("{}/", root.path())); }
    let joined = root.join(project).map_err(|_| ManifestError::Remote(project.into()))?;
    if joined.host_str() != root.host_str() || joined.scheme() != "https" || joined.query().is_some() || joined.fragment().is_some() {
        return Err(ManifestError::Remote(project.into()));
    }
    let mut result = joined.to_string();
    while result.ends_with('/') { result.pop(); }
    if result.ends_with(".git") { result.truncate(result.len()-4); }
    Ok(result)
}

/// Resolve a branch or tag using refs returned by git ls-remote. Annotated tags prefer peeled refs.
pub fn resolve_immutable_revision(value: &str, refs: &HashMap<String, String>) -> Result<String> {
    let value = revision(value)?;
    if value.len() == 40 { return Ok(value); }
    let candidates = if value.starts_with("refs/heads/") || value.starts_with("refs/tags/") {
        let mut refs = vec![value.clone()];
        if value.starts_with("refs/tags/") { refs.insert(0, format!("{value}^{{}}")); }
        refs
    } else {
        vec![format!("refs/heads/{value}"), format!("refs/tags/{value}^{{}}"), format!("refs/tags/{value}")]
    };
    for candidate in candidates {
        if let Some(sha) = refs.get(&candidate) {
            if sha.len() == 40 && sha.bytes().all(|b| b.is_ascii_hexdigit()) { return Ok(sha.to_ascii_lowercase()); }
        }
    }
    Err(ManifestError::Revision(value))
}

fn collect(name: &str, files: &BTreeMap<String, ManifestFile>, inherited: &HashMap<String, Remote>, inherited_remote: Option<String>, inherited_rev: Option<String>, out: &mut Vec<Project>, visited: &mut HashSet<String>) -> Result<()> {
    if !visited.insert(name.into()) { return Err(ManifestError::IncludeCycle(name.into())); }
    let doc = parse(&files.get(name).ok_or_else(|| ManifestError::InvalidInclude(name.into()))?.content)?;
    if !doc.submanifest.is_empty() { return Err(ManifestError::Unsupported("submanifest")); }
    if !doc.remove_project.is_empty() { return Err(ManifestError::Unsupported("remove-project")); }
    if !doc.extend_project.is_empty() { return Err(ManifestError::Unsupported("extend-project")); }
    if !doc.manifest_server.is_empty() { return Err(ManifestError::Unsupported("manifest-server")); }
    if !doc.superproject.is_empty() { return Err(ManifestError::Unsupported("superproject")); }
    let mut remotes = inherited.clone();
    for item in doc.remote {
        if item.name.is_empty() || item.fetch.is_empty() || remotes.contains_key(&item.name) { return Err(ManifestError::Remote(item.name)); }
        remotes.insert(item.name, Remote { fetch:item.fetch, revision:item.revision });
    }
    let default = doc.default.unwrap_or_default();
    let default_remote = default.remote.or(inherited_remote).or_else(|| remotes.keys().min().cloned());
    let default_rev = default.revision.or(inherited_rev);
    for item in doc.project {
        let path = item.path.unwrap_or_else(|| item.name.clone());
        if item.name.is_empty() || !safe_path(&path) { return Err(ManifestError::Project(item.name)); }
        let remote_name = item.remote.or_else(|| default_remote.clone()).ok_or_else(|| ManifestError::Project("missing default remote".into()))?;
        let remote = remotes.get(&remote_name).ok_or_else(|| ManifestError::Remote(remote_name.clone()))?;
        let rev = item.revision.or_else(|| remote.revision.clone()).or_else(|| default_rev.clone())
            .ok_or_else(|| ManifestError::Project(format!("{} has no revision", item.name)))?;
        out.push(Project { name:item.name, path, fetch:remote.fetch.clone(), revision:revision(&rev)? });
    }
    for include in doc.include { collect(&include.name, files, &remotes, default_remote.clone(), default_rev.clone(), out, visited)?; }
    Ok(())
}

/// Resolve manifest projects using a pre-fetched map of repository URLs to Git refs.
pub fn resolve_manifest_projects(files: &[ManifestFile], path: &str, base: &str, refs_by_repo: &HashMap<String, HashMap<String,String>>) -> Result<Vec<ResolvedProject>> {
    if files.is_empty() || files.len() > MAX_FILES { return Err(ManifestError::Limit); }
    let by_path: BTreeMap<_,_> = files.iter().cloned().map(|f|(f.path.clone(),f)).collect();
    let mut projects = Vec::new();
    collect(path, &by_path, &HashMap::new(), None, None, &mut projects, &mut HashSet::new())?;
    if projects.is_empty() || projects.len() > MAX_PROJECTS { return Err(ManifestError::ProjectCount); }
    let mut paths = BTreeSet::new();
    let mut resolved = Vec::with_capacity(projects.len());
    for p in projects {
        if !paths.insert(p.path.clone()) { return Err(ManifestError::DuplicatePath(p.path)); }
        let root = if path == "snippets/crdroid.xml" { "https://github.com/crdroidandroid/android" } else { base };
        let url = repository_url(&p.fetch, &p.name, root)?;
        let refs = refs_by_repo.get(&url).ok_or_else(|| ManifestError::Revision(p.revision.clone()))?;
        resolved.push(ResolvedProject { path:p.path, name:p.name, repository_url:url, revision:resolve_immutable_revision(&p.revision, refs)? });
    }
    resolved.sort_by(|a,b|a.path.cmp(&b.path));
    Ok(resolved)
}



#[derive(Debug, Error)]
pub enum RemoteLookupError {
    #[error("unsafe repository URL: {0}")]
    UnsafeUrl(String),
    #[error("git ls-remote failed: {0}")]
    Git(String),
    #[error("git ls-remote exceeded its 30-second deadline")]
    Timeout,
    #[error("git ls-remote returned invalid output")]
    InvalidOutput,
}

/// Fetch only the refs needed to resolve a manifest. No shell is involved and
/// the child process is killed if its deadline expires or the future is dropped.
pub async fn fetch_remote_refs(repository: &str, revisions: &[String]) -> std::result::Result<HashMap<String, String>, RemoteLookupError> {
    use std::{process::Stdio, time::Duration};
    use tokio::{process::Command, time::timeout};

    let url = Url::parse(repository).map_err(|_| RemoteLookupError::UnsafeUrl(repository.into()))?;
    if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some()
        || url.query().is_some() || url.fragment().is_some()
        || !matches!(url.host_str(), Some("github.com" | "android.googlesource.com" | "gitlab.com")) {
        return Err(RemoteLookupError::UnsafeUrl(repository.into()));
    }

    let mut queries = BTreeSet::new();
    for raw in revisions {
        let value = revision(raw).map_err(|_| RemoteLookupError::Git("invalid requested revision".into()))?;
        if value.len() == 40 { continue; }
        if value.starts_with("refs/heads/") || value.starts_with("refs/tags/") {
            queries.insert(value.clone());
            if value.starts_with("refs/tags/") { queries.insert(format!("{value}^{{}}")); }
        } else {
            queries.insert(format!("refs/heads/{value}"));
            queries.insert(format!("refs/tags/{value}"));
            queries.insert(format!("refs/tags/{value}^{{}}"));
        }
    }
    if queries.is_empty() { return Ok(HashMap::new()); }

    let mut command = Command::new("git");
    command.arg("ls-remote").arg("--").arg(repository);
    command.args(&queries);
    command.env_clear()
        .env("HOME", "/nonexistent")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    if let Some(path) = std::env::var_os("PATH") { command.env("PATH", path); }
    let child = command.spawn().map_err(|error| RemoteLookupError::Git(error.to_string()))?;
    let output = timeout(Duration::from_secs(30), child.wait_with_output())
        .await.map_err(|_| RemoteLookupError::Timeout)?
        .map_err(|error| RemoteLookupError::Git(error.to_string()))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(RemoteLookupError::Git(stderr.chars().take(512).collect()));
    }
    let stdout = std::str::from_utf8(&output.stdout).map_err(|_| RemoteLookupError::InvalidOutput)?;
    let mut refs = HashMap::new();
    for line in stdout.lines() {
        let mut fields = line.split_whitespace();
        let Some(sha) = fields.next() else { continue };
        let Some(name) = fields.next() else { return Err(RemoteLookupError::InvalidOutput) };
        if fields.next().is_some() || sha.len() != 40 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(RemoteLookupError::InvalidOutput);
        }
        if queries.contains(name) { refs.insert(name.to_owned(), sha.to_ascii_lowercase()); }
    }
    Ok(refs)
}


#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn resolves_immutable_branch_and_annotated_tag() {
        let refs = HashMap::from([("refs/heads/main".into(),"a".repeat(40)),("refs/tags/v1^{}".into(),"b".repeat(40))]);
        assert_eq!(resolve_immutable_revision("main",&refs).unwrap(),"a".repeat(40));
        assert_eq!(resolve_immutable_revision("v1",&refs).unwrap(),"b".repeat(40));
    }
    #[test]
    fn resolves_projects_with_inherited_defaults() {
        let xml = r#"<manifest><remote name="origin" fetch="https://github.com/LineageOS/"/><default remote="origin" revision="main"/><project name="android/frameworks/base"/></manifest>"#;
        let file = ManifestFile { path:"default.xml".into(), content:xml.into(), sha256:String::new() };
        let url = "https://github.com/LineageOS/android/frameworks/base";
        let refs = HashMap::from([(url.into(),HashMap::from([("refs/heads/main".into(),"c".repeat(40))]))]);
        let projects = resolve_manifest_projects(&[file],"default.xml","https://github.com/LineageOS/android",&refs).unwrap();
        assert_eq!(projects[0].path,"android/frameworks/base");
        assert_eq!(projects[0].revision,"c".repeat(40));
    }
    #[test]
    fn rejects_traversal_and_bad_revisions() {
        assert!(!safe_path("../outside"));
        assert!(revision("main@{1}").is_err());
        assert!(repository_url("https://github.com/","../../attacker","https://github.com/LineageOS/android").is_err());
    }
    #[test]
    fn reads_include_graph_and_rejects_outside_allowlist() {
        let dir=tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("snippets")).unwrap();
        fs::write(dir.path().join("default.xml"),r#"<manifest><include name="snippets/lineage.xml"/></manifest>"#).unwrap();
        fs::write(dir.path().join("snippets/lineage.xml"),"<manifest/>").unwrap();
        assert_eq!(read_manifest_files(dir.path(),"default.xml").unwrap().len(),2);
        assert!(read_manifest_files(dir.path(),"../outside.xml").is_err());
    }
    #[test]
    fn detects_include_cycle() {
        let dir=tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("snippets")).unwrap();
        fs::write(dir.path().join("default.xml"),r#"<manifest><include name="snippets/crdroid.xml"/></manifest>"#).unwrap();
        fs::write(dir.path().join("snippets/crdroid.xml"),r#"<manifest><include name="default.xml"/></manifest>"#).unwrap();
        assert!(matches!(read_manifest_files(dir.path(),"default.xml"),Err(ManifestError::IncludeCycle(_))));
    }
}

