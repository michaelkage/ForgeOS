# Canonical JSON compatibility contract

These fixtures are the shared byte-for-byte contract for the TypeScript platform, Go worker-host snapshot parser, and Rust core.

- Object keys must be ASCII and are sorted in ascending byte order.
- Arrays preserve their original order.
- Strings use compact JSON escaping compatible with ECMAScript `JSON.stringify`; HTML-sensitive characters and U+2028/U+2029 remain literal Unicode.
- Numbers must resolve to JavaScript safe integers (absolute value at most 9,007,199,254,740,991). Integer-valued decimal and exponent forms are normalized to base-10 integer notation; negative zero becomes `0`.
- Fractional values, non-safe integers, and non-ASCII object keys are rejected rather than hashed ambiguously.
- Every accepted fixture includes both its exact canonical UTF-8 JSON and its SHA-256 digest.

This is intentionally narrower than arbitrary JSON. It matches the immutable ForgeOS snapshot schema, whose object keys are fixed ASCII identifiers and whose numeric fields are integer-valued. No worker or API integration should rely on a wider JSON domain without extending this contract and all three implementations together.
