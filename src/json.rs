//! JSON that is the same each time. The keys of a `HashMap` come in another order each time, and a
//! `serde_json::Value` keeps the one they come in: the SDK of the Claude API turns on the feature
//! `preserve_order` of serde_json for everybody.

use serde::{Serialize, Serializer};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};

/// For `#[serde(serialize_with)]`: a map with its keys in order.
pub fn sorted<S, V>(map: &HashMap<String, V>, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
    V: Serialize,
{
    serializer.collect_map(map.iter().collect::<BTreeMap<_, _>>())
}

/// Two values with the same content have the same hash.
pub fn sha256(mut value: Value) -> String {
    value.sort_all_objects();
    let digest = Sha256::digest(value.to_string());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[derive(Serialize)]
    struct Labelled {
        #[serde(serialize_with = "sorted")]
        labels: HashMap<String, u8>,
    }

    #[test]
    fn a_map_is_written_with_its_keys_in_order() {
        let text = r#"{"labels":{"a":0,"b":1,"c":2,"d":3,"e":4,"f":5,"g":6,"h":7}}"#;
        for _ in 0..10 {
            let labels = ('a'..='h').zip(0..).map(|(key, n)| (key.to_string(), n));
            let labelled = Labelled {
                labels: labels.collect(),
            };
            assert_eq!(serde_json::to_string(&labelled).unwrap(), text);
            assert_eq!(json!(labelled).to_string(), text);
        }
    }

    #[test]
    fn the_hash_is_of_what_there_is_and_not_of_its_order() {
        let one = sha256(json!({"a": 1, "b": [{"c": 2, "d": 3}]}));
        // `echo -n '{"a":1,"b":[{"c":2,"d":3}]}' | sha256sum`
        let known = "6869a8ab5c887029ff4d86a46a7f24d05d0139caedce03f30c94cf205a91b055";
        assert_eq!(one, known);
        assert_eq!(sha256(json!({"b": [{"d": 3, "c": 2}], "a": 1})), known);
        assert_ne!(sha256(json!({"a": 1, "b": [{"c": 3, "d": 2}]})), known);
    }
}
