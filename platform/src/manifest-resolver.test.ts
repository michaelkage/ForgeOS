import assert from "node:assert/strict";
import test from "node:test";
import { resolveImmutableRevision } from "./manifest-resolver.js";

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
