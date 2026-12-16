import assert from "node:assert/strict";
import test from "node:test";
import { mkdtemp, mkdir, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { readManifestFiles, resolveImmutableRevision, resolveManifestProjects } from "./manifest-resolver.js";

test("resolves mutable branch names to immutable commit IDs", () => {
  const refs = new Map([["refs/heads/17.0", "a".repeat(40)]]);
  assert.equal(resolveImmutableRevision("17.0", refs), "a".repeat(40));
});

test("prefers peeled commit IDs for annotated tags", () => {
  const refs = new Map([
    ["refs/tags/v1.2", "b".repeat(40)],
    ["refs/tags/v1.2^{}", "c".repeat(40)]
  ]);
  assert.equal(resolveImmutableRevision("v1.2", refs), "c".repeat(40));
});

test("resolves explicit refs and preserves already immutable commit IDs", () => {
  assert.equal(resolveImmutableRevision("refs/heads/main", new Map([["refs/heads/main", "d".repeat(40)]])), "d".repeat(40));
  assert.equal(resolveImmutableRevision("E".repeat(40), new Map()), "e".repeat(40));
});

test("fails closed when an upstream branch or tag no longer exists", () => {
  assert.throws(() => resolveImmutableRevision("removed-branch", new Map()), /could not be resolved/);
});

test("resolves included projects using inherited remotes and immutable refs", async () => {
  const root = await mkdtemp(join(tmpdir(), "forgeos-manifest-"));
  try {
    await mkdir(join(root, "snippets"), { recursive: true });
    await writeFile(join(root, "default.xml"), `<manifest>
      <remote name="github" fetch=".."/>
      <default remote="github" revision="refs/heads/main"/>
      <project name="LineageOS/android_build" path="build/make"/>
      <include name="snippets/lineage.xml"/>
    </manifest>`);
    await writeFile(join(root, "snippets/lineage.xml"), `<manifest>
      <project name="LineageOS/android_frameworks_base" path="frameworks/base"/>
    </manifest>`);
    const manifestFiles = await readManifestFiles(root, "default.xml");
    assert.deepEqual(manifestFiles.map(file => file.path), ["default.xml", "snippets/lineage.xml"]);
    assert.ok(manifestFiles.every(file => /^[a-f0-9]{64}$/.test(file.sha256)));
    const lookedUp: string[] = [];
    const resolved = await resolveManifestProjects(root, "default.xml", async (url, revisions) => {
      lookedUp.push(url);
      assert.deepEqual(revisions, ["refs/heads/main"]);
      return new Map([["refs/heads/main", "f".repeat(40)]]);
    });
    assert.deepEqual(lookedUp, ["https://github.com/LineageOS/android_build", "https://github.com/LineageOS/android_frameworks_base"]);
    assert.deepEqual(resolved.map(project => project.path), ["build/make", "frameworks/base"]);
    assert.ok(resolved.every(project => project.revision === "f".repeat(40)));
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test("rejects duplicate project paths across included manifests", async () => {
  const root = await mkdtemp(join(tmpdir(), "forgeos-manifest-"));
  try {
    await mkdir(join(root, "snippets"), { recursive: true });
    await writeFile(join(root, "default.xml"), `<manifest>
      <remote name="github" fetch="https://github.com/"/>
      <default remote="github" revision="main"/>
      <project name="LineageOS/android_build" path="build/make"/>
      <include name="snippets/lineage.xml"/>
    </manifest>`);
    await writeFile(join(root, "snippets/lineage.xml"), `<manifest>
      <project name="LineageOS/another_build" path="build/make"/>
    </manifest>`);
    await assert.rejects(() => resolveManifestProjects(root, "default.xml", async () => new Map()), /duplicate project path/);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});


test("resolves Gitiles and GitLab remotes without provider-specific URL rewriting", async () => {
  const root = await mkdtemp(join(tmpdir(), "forgeos-manifest-providers-"));
  try {
    await writeFile(join(root, "default.xml"), `<manifest>
      <remote name="aosp" fetch="https://android.googlesource.com" revision="refs/heads/main"/>
      <remote name="gitlab" fetch="https://gitlab.com/" revision="refs/heads/stable"/>
      <default remote="aosp"/>
      <project name="platform/frameworks/base" path="frameworks/base"/>
      <project name="mobile/face-unlock" path="packages/apps/FaceUnlock" remote="gitlab"/>
    </manifest>`);
    const calls: string[] = [];
    const result = await resolveManifestProjects(root, "default.xml", async (url, revisions) => {
      calls.push(url);
      const revision = revisions[0]!;
      return new Map([[revision, "a".repeat(40)]]);
    });
    assert.deepEqual(calls.sort(), [
      "https://android.googlesource.com/platform/frameworks/base",
      "https://gitlab.com/mobile/face-unlock"
    ]);
    assert.equal(result.length, 2);
    assert.ok(result.every(project => project.revision === "a".repeat(40)));
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test("fails the complete resolution when any repository lookup fails", async () => {
  const root = await mkdtemp(join(tmpdir(), "forgeos-manifest-missing-"));
  try {
    await writeFile(join(root, "default.xml"), `<manifest>
      <remote name="github" fetch="https://github.com/"/>
      <default remote="github" revision="refs/heads/main"/>
      <project name="LineageOS/android_build" path="build/make"/>
      <project name="LineageOS/missing_project" path="frameworks/missing"/>
    </manifest>`);
    await assert.rejects(
      () => resolveManifestProjects(root, "default.xml", async (url) => {
        if (url.endsWith("missing_project")) throw new Error("repository not found");
        return new Map([["refs/heads/main", "b".repeat(40)]]);
      }),
      /repository not found/
    );
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test("rejects non-HTTPS and unapproved upstream hosts", async () => {
  const root = await mkdtemp(join(tmpdir(), "forgeos-manifest-unsafe-"));
  try {
    await writeFile(join(root, "default.xml"), `<manifest>
      <remote name="unsafe" fetch="https://example.invalid/"/>
      <default remote="unsafe" revision="refs/heads/main"/>
      <project name="attacker/repository" path="frameworks/unsafe"/>
    </manifest>`);
    await assert.rejects(() => resolveManifestProjects(root, "default.xml", async () => new Map()), /unsupported or unsafe HTTPS host/);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});


test("rejects manifest directives whose project mutations are not implemented", async () => {
  const root = await mkdtemp(join(tmpdir(), "forgeos-manifest-directive-"));
  try {
    await writeFile(join(root, "default.xml"), `<manifest>
      <remote name="github" fetch="https://github.com/"/>
      <default remote="github" revision="refs/heads/main"/>
      <project name="LineageOS/android_build" path="build/make"/>
      <remove-project name="LineageOS/android_build"/>
    </manifest>`);
    await assert.rejects(
      () => resolveManifestProjects(root, "default.xml", async () => new Map()),
      /unsupported project-resolution semantics: remove-project/
    );
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});
