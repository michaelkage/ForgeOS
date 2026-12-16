import { createHash } from "node:crypto";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { resolve, relative, isAbsolute } from "node:path";
import { readFile } from "node:fs/promises";
import { XMLParser, XMLValidator } from "fast-xml-parser";

const execFileAsync = promisify(execFile);
const parser = new XMLParser({ ignoreAttributes: false, attributeNamePrefix: "@", allowBooleanAttributes: true });
const allowedManifestFiles = new Set(["default.xml", "snippets/crdroid.xml", "snippets/lineage.xml"]);
const shaPattern = /^[a-f0-9]{40}$/i;
const safePath = (value: string) => value.length > 0 && value.length <= 512 && !value.startsWith("/") &&
  !/[\x00-\x1f\x7f\\]/.test(value) && value.split("/").every(part => part.length > 0 && part !== "." && part !== "..");
const asList = <T>(value: T | T[] | undefined): T[] => value === undefined ? [] : Array.isArray(value) ? value : [value];
type XmlRecord = Record<string, unknown>;
type Remote = { name: string; fetch: string; revision?: string };
type Project = { name: string; path: string; remote: string; revision: string };

export type ResolvedManifestProject = { path: string; name: string; repositoryUrl: string; revision: string };

export type ResolvedManifestFile = { path: string; content: string; sha256: string };

export async function readManifestFiles(manifestRoot: string, manifestPath: string): Promise<ResolvedManifestFile[]> {
  const files: ResolvedManifestFile[] = [];
  const seen = new Set<string>();
  let totalBytes = 0;
  const visit = async (path: string): Promise<void> => {
    if (!allowedManifestFiles.has(path) || seen.has(path)) {
      if (seen.has(path)) throw new Error("Manifest include cycle detected");
      throw new Error("Manifest includes a file outside the platform allowlist");
    }
    seen.add(path);
    const target = resolve(manifestRoot, path), rel = relative(resolve(manifestRoot), target);
    if (rel.startsWith("..") || isAbsolute(rel)) throw new Error("Manifest include escapes the configured root");
    const buffer = await readFile(target);
    totalBytes += buffer.byteLength;
    if (totalBytes > 2 * 1024 * 1024) throw new Error("Combined manifest files exceed the 2 MiB snapshot limit");
    const content = buffer.toString("utf8");
    if (XMLValidator.validate(content) !== true) throw new Error("Included manifest XML is malformed: " + path);
    const doc = attrs(parser.parse(content).manifest);
    if (Object.keys(doc).length === 0) throw new Error("Included manifest has no manifest root: " + path);
    files.push({ path, content, sha256: createHash("sha256").update(buffer).digest("hex") });
    for (const raw of asList(doc.include as XmlRecord | XmlRecord[] | undefined)) {
      const name = attrs(raw)["@name"];
      if (typeof name !== "string") throw new Error("Manifest include has no name");
      await visit(name);
    }
    if (doc.submanifest !== undefined) throw new Error("External submanifests are not supported by the immutable resolver");
  };
  await visit(manifestPath);
  files.sort((a, b) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0);
  return files;
}

function attrs(value: unknown): XmlRecord {
  return value && typeof value === "object" && !Array.isArray(value) ? value as XmlRecord : {};
}
function normalizeFetch(fetch: string, name: string, manifestBaseUrl: string): string {
  if (!/^[A-Za-z0-9._/-]+$/.test(name) || name.includes("..") || name.includes("//") || name.startsWith("/")) {
    throw new Error("Manifest project name is not a safe repository-relative path");
  }
  const base = new URL(fetch, manifestBaseUrl);
  if (base.protocol !== "https:" || base.username || base.password || base.search || base.hash ||
      !["github.com", "android.googlesource.com", "gitlab.com"].includes(base.hostname.toLowerCase())) {
    throw new Error("Manifest remote uses an unsupported or unsafe HTTPS host");
  }
  const baseUrl = base.toString();
  const joined = new URL(name.replace(/^\/+/, ""), baseUrl.endsWith("/") ? baseUrl : baseUrl + "/");
  if (joined.protocol !== "https:" || joined.hostname !== base.hostname || joined.search || joined.hash || joined.pathname.split("/").includes("..")) {
    throw new Error("Manifest project resolves outside its declared remote");
  }
  return joined.toString().replace(/\/$/, "").replace(/\.git$/, "");
}
function normalizeRevision(value: string): string {
  if (shaPattern.test(value)) return value.toLowerCase();
  if (!/^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$/.test(value) || value.includes("..") ||
      value.includes("//") || value.includes("@{") || value.endsWith("/") || value.endsWith(".")) {
    throw new Error("Manifest contains an invalid Git revision");
  }
  return value;
}

async function readManifestTree(root: string, manifestPath: string, seen: Set<string>, output: Project[], filesByPath: Map<string, ResolvedManifestFile>, inheritedRemotes = new Map<string, Remote>(), inheritedDefaultRemote = "", inheritedDefaultRevision = "", manifestBaseUrl = "https://github.com/LineageOS/android"): Promise<void> {
  if (!allowedManifestFiles.has(manifestPath) || seen.has(manifestPath)) {
    if (seen.has(manifestPath)) throw new Error("Manifest include cycle detected");
    throw new Error("Manifest includes a file outside the platform allowlist");
  }
  seen.add(manifestPath);
  const target = resolve(root, manifestPath), rel = relative(resolve(root), target);
  if (rel.startsWith("..") || isAbsolute(rel)) throw new Error("Manifest include escapes the configured root");
  const file = filesByPath.get(manifestPath);
  if (!file) throw new Error("Manifest snapshot omits included file: " + manifestPath);
  const doc = attrs(parser.parse(file.content).manifest);
  if (Object.keys(doc).length === 0) throw new Error("Included manifest has no manifest root");
  for (const directive of ["remove-project", "extend-project", "submanifest", "manifest-server", "superproject"]) {
    if (doc[directive] !== undefined) {
      throw new Error("Manifest directive requires unsupported project-resolution semantics: " + directive);
    }
  }

  const remotes = new Map<string, Remote>(inheritedRemotes);
  for (const raw of asList(doc.remote as XmlRecord | XmlRecord[] | undefined)) {
    const item = attrs(raw), name = item["@name"], fetch = item["@fetch"], revision = item["@revision"];
    if (typeof name !== "string" || typeof fetch !== "string" || remotes.has(name)) throw new Error("Manifest contains an invalid or duplicate remote");
    remotes.set(name, { name, fetch, ...(typeof revision === "string" ? { revision } : {}) });
  }
  const defaultNode = attrs(doc.default);
  const defaultRemote = typeof defaultNode["@remote"] === "string" ? defaultNode["@remote"] as string : inheritedDefaultRemote || remotes.keys().next().value || "";
  const defaultRevision = typeof defaultNode["@revision"] === "string" ? defaultNode["@revision"] as string : inheritedDefaultRevision;

  for (const raw of asList(doc.project as XmlRecord | XmlRecord[] | undefined)) {
    const item = attrs(raw);
    const name = item["@name"], projectPath = item["@path"];
    if (typeof name !== "string" || !name || (projectPath !== undefined && typeof projectPath !== "string")) throw new Error("Manifest project identity is incomplete");
    const resolvedPath = typeof projectPath === "string" ? projectPath : name;
    if (!safePath(resolvedPath)) throw new Error("Manifest contains an unsafe project path");
    const remoteName = typeof item["@remote"] === "string" ? item["@remote"] as string : defaultRemote;
    const remote = remotes.get(remoteName);
    if (!remote) throw new Error("Manifest project references an undefined remote: " + remoteName);
    const revision = typeof item["@revision"] === "string" ? item["@revision"] as string :
      typeof remote.revision === "string" ? remote.revision : defaultRevision;
    if (!revision) throw new Error("Manifest project has no effective revision");
    output.push({ name, path: resolvedPath, remote: remote.fetch, revision: normalizeRevision(revision) });
  }
  for (const raw of asList(doc.include as XmlRecord | XmlRecord[] | undefined)) {
    const name = attrs(raw)["@name"];
    if (typeof name !== "string") throw new Error("Manifest include has no name");
    await readManifestTree(root, name, seen, output, filesByPath, remotes, defaultRemote, defaultRevision, manifestBaseUrl);
  }
  if (doc.submanifest !== undefined) throw new Error("External submanifests are not supported by the immutable resolver");
}

export function resolveImmutableRevision(revision: string, refs: Map<string, string>): string {
  if (shaPattern.test(revision)) return revision.toLowerCase();
  const candidates = revision.startsWith("refs/heads/") || revision.startsWith("refs/tags/") ? [revision] :
    ["refs/heads/" + revision, "refs/tags/" + revision];
  for (const candidate of candidates) {
    const sha = refs.get(candidate + "^{}") ?? refs.get(candidate);
    if (sha) return sha;
  }
  throw new Error("Manifest revision could not be resolved: " + revision);
}

async function resolveRemoteRefs(repositoryUrl: string, revisions: string[]): Promise<Map<string, string>> {
  const queries = new Set<string>();
  for (const revision of revisions) {
    if (shaPattern.test(revision)) continue;
    if (revision.startsWith("refs/heads/") || revision.startsWith("refs/tags/")) {
      queries.add(revision);
      if (revision.startsWith("refs/tags/")) queries.add(revision + "^{}");
    } else {
      queries.add("refs/heads/" + revision);
      queries.add("refs/tags/" + revision);
      queries.add("refs/tags/" + revision + "^{}");
    }
  }
  const result = new Map<string, string>();
  if (queries.size === 0) return result;
  const args = ["ls-remote", repositoryUrl, ...queries];
  const { stdout } = await execFileAsync("git", args, {
    timeout: 30000, maxBuffer: 16 * 1024 * 1024,
    env: { PATH: process.env.PATH, HOME: "/nonexistent", GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "/dev/null", GIT_TERMINAL_PROMPT: "0" }
  });
  for (const line of stdout.split("\n")) {
    if (!line) continue;
    const [sha, ref] = line.trim().split(/\s+/);
    if (typeof sha === "string" && shaPattern.test(sha) && ref) result.set(ref, sha.toLowerCase());
  }
  return result;
}

export async function resolveManifestProjects(manifestRoot: string, manifestPath: string, lookup = resolveRemoteRefs, manifestFiles?: ResolvedManifestFile[]): Promise<ResolvedManifestProject[]> {
  const files = manifestFiles ?? await readManifestFiles(manifestRoot, manifestPath);
  const filesByPath = new Map<string, ResolvedManifestFile>(files.map(file => [file.path, file] as const));
  const projects: Project[] = [];
  await readManifestTree(manifestRoot, manifestPath, new Set(), projects, filesByPath);
  const byPath = new Map<string, Project>();
  for (const project of projects) {
    if (byPath.has(project.path)) throw new Error("Manifest contains duplicate project path: " + project.path);
    byPath.set(project.path, project);
  }
  if (byPath.size === 0 || byPath.size > 2000) throw new Error("Manifest project count is outside the supported range");

  const groups = new Map<string, Project[]>();
  for (const project of byPath.values()) {
    const url = normalizeFetch(project.remote, project.name, manifestPath === "snippets/crdroid.xml" ? "https://github.com/crdroidandroid/android" : "https://github.com/LineageOS/android");
    const group = groups.get(url) ?? [];
    group.push(project);
    groups.set(url, group);
  }
  const resolved: ResolvedManifestProject[] = [];
  const batches = [...groups.entries()];
  const concurrency = 8;
  for (let offset = 0; offset < batches.length; offset += concurrency) {
    const batch = batches.slice(offset, offset + concurrency);
    const results = await Promise.all(batch.map(async ([repositoryUrl, entries]) => {
      const refs = await lookup(repositoryUrl, entries.map(entry => entry.revision));
      return entries.map(entry => {
        let revision: string;
        try { revision = resolveImmutableRevision(entry.revision, refs); }
        catch { throw new Error("Unable to resolve manifest revision " + entry.revision + " for " + repositoryUrl); }
        return { path: entry.path, name: entry.name, repositoryUrl, revision };
      });
    }));
    resolved.push(...results.flat());
  }
  resolved.sort((a, b) => a.path < b.path ? -1 : a.path > b.path ? 1 : 0);
  return resolved;
}
