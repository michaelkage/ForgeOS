//! JavaScript-compatible canonical JSON used for immutable build snapshot digests.
//!
//! The signed snapshot schema uses ASCII object keys and integer-valued numbers.
//! This deliberately rejects non-finite values (which JSON cannot represent) and
//! relies on serde_json's shortest-round-trip number formatting for JSON numbers.

use serde_json::Value;
use sha2::{Digest, Sha256};

/// Serialize a JSON value with recursively sorted object keys and compact separators.
pub fn canonical_json(value: &Value) -> serde_json::Result<Vec<u8>> {
    fn write(value: &Value, output: &mut Vec<u8>) -> serde_json::Result<()> {
        match value {
            Value::Null | Value::Bool(_) | Value::String(_) => {
                output.extend_from_slice(&serde_json::to_vec(value)?);
            }
            Value::Number(number) => {
                let numeric = number.as_f64().ok_or_else(|| <serde_json::Error as serde::ser::Error>::custom("number is outside the supported range"))?;
                if !numeric.is_finite() || numeric.fract() != 0.0 || numeric.abs() > 9_007_199_254_740_991.0 {
                    return Err(<serde_json::Error as serde::ser::Error>::custom("snapshot numbers must be safe integers"));
                }
                if numeric == 0.0 {
                    output.push(b'0');
                } else {
                    output.extend_from_slice(format!("{numeric:.0}").as_bytes());
                }
            }
            Value::Array(items) => {
                output.push(b'[');
                for (index, item) in items.iter().enumerate() {
                    if index != 0 { output.push(b','); }
                    write(item, output)?;
                }
                output.push(b']');
            }
            Value::Object(object) => {
                let mut keys: Vec<_> = object.keys().collect();
                if keys.iter().any(|key| !key.is_ascii()) {
                    return Err(<serde_json::Error as serde::ser::Error>::custom("snapshot object keys must be ASCII"));
                }
                keys.sort_unstable();
                output.push(b'{');
                for (index, key) in keys.into_iter().enumerate() {
                    if index != 0 { output.push(b','); }
                    output.extend_from_slice(&serde_json::to_vec(key)?);
                    output.push(b':');
                    write(&object[key], output)?;
                }
                output.push(b'}');
            }
        }
        Ok(())
    }

    let mut output = Vec::new();
    write(value, &mut output)?;
    Ok(output)
}

/// SHA-256 of the canonical JSON representation, returned as lowercase hex.
pub fn canonical_json_sha256(value: &Value) -> serde_json::Result<String> {
    Ok(hex::encode(Sha256::digest(canonical_json(value)?)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recursively_sorts_keys_without_reordering_arrays() {
        let value: Value = serde_json::from_str(
            r#"{"z":1,"nested":{"b":2,"a":3},"items":[{"y":true,"x":null},4]}"#,
        ).unwrap();
        assert_eq!(
            canonical_json(&value).unwrap(),
            br#"{"items":[{"x":null,"y":true},4],"nested":{"a":3,"b":2},"z":1}"#,
        );
    }

    #[test]
    fn canonical_digest_matches_known_sha256_vector() {
        let value: Value = serde_json::from_str(r#"{"b":2,"a":1}"#).unwrap();
        assert_eq!(
            canonical_json_sha256(&value).unwrap(),
            "43258cff783fe7036d8a43033f830adfc60ec037382473548ac742b888292777",
        );
    }
}

#[cfg(test)]
mod shared_fixture_tests {
    use super::*;

    #[test]
    fn shared_canonical_json_fixtures_match_the_cross_language_safe_integer_contract() {
        #[derive(serde::Deserialize)]
        struct Fixture { name: String, input: String, canonical: Option<String>, sha256: Option<String> }
        let fixtures: Vec<Fixture> = serde_json::from_str(include_str!("../../../../testdata/canonical-json/fixtures.json")).unwrap();
        for fixture in fixtures {
            let parsed: Value = serde_json::from_str(&fixture.input).unwrap();
            match fixture.canonical {
                Some(expected) => {
                    let canonical = canonical_json(&parsed).unwrap();
                    assert_eq!(canonical, expected.as_bytes(), "{}", fixture.name);
                    assert_eq!(canonical_json_sha256(&parsed).unwrap(), fixture.sha256.unwrap(), "{}", fixture.name);
                },
                None => assert!(canonical_json(&parsed).is_err(), "{}", fixture.name),
            }
        }
    }
}
