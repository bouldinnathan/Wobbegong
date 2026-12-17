use std::collections::BTreeMap;
use std::fmt::Formatter;

use serde::de::{Deserialize, Deserializer, Error as _, MapAccess, SeqAccess, Visitor};

use crate::{
    HostError, HostErrorCode, MAX_COLLECTION_ITEMS, MAX_INTEGER, MAX_JSON_DEPTH, MAX_KEY_BYTES,
    MAX_OBJECT_KEYS, MAX_STRING_BYTES,
};

#[derive(Debug)]
pub(crate) enum StrictValue {
    Bool(bool),
    Integer(u64),
    String(String),
    Array(Vec<Self>),
    Object(BTreeMap<String, Self>),
}

impl StrictValue {
    pub(crate) fn into_integer(self) -> Result<u64, HostError> {
        match self {
            Self::Integer(value) => Ok(value),
            _ => Err(protocol_violation()),
        }
    }

    pub(crate) fn into_string(self) -> Result<String, HostError> {
        match self {
            Self::String(value) => Ok(value),
            _ => Err(protocol_violation()),
        }
    }

    pub(crate) fn into_array(self) -> Result<Vec<Self>, HostError> {
        match self {
            Self::Array(value) => Ok(value),
            _ => Err(protocol_violation()),
        }
    }

    pub(crate) fn into_object(self) -> Result<BTreeMap<String, Self>, HostError> {
        match self {
            Self::Object(value) => Ok(value),
            _ => Err(protocol_violation()),
        }
    }
}

struct StrictValueVisitor;

impl<'de> Visitor<'de> for StrictValueVisitor {
    type Value = StrictValue;

    fn expecting(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a bounded JSON boolean, nonnegative integer, string, array, or object")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        Ok(StrictValue::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        u64::try_from(value)
            .ok()
            .filter(|value| *value <= MAX_INTEGER)
            .map(StrictValue::Integer)
            .ok_or_else(|| E::custom("integer outside fixed bound"))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        if value <= MAX_INTEGER {
            Ok(StrictValue::Integer(value))
        } else {
            Err(E::custom("integer outside fixed bound"))
        }
    }

    fn visit_i128<E>(self, value: i128) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        u64::try_from(value)
            .ok()
            .filter(|value| *value <= MAX_INTEGER)
            .map(StrictValue::Integer)
            .ok_or_else(|| E::custom("integer outside fixed bound"))
    }

    fn visit_u128<E>(self, value: u128) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        u64::try_from(value)
            .ok()
            .filter(|value| *value <= MAX_INTEGER)
            .map(StrictValue::Integer)
            .ok_or_else(|| E::custom("integer outside fixed bound"))
    }

    fn visit_f32<E>(self, _value: f32) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        Err(E::custom("non-integer number"))
    }

    fn visit_f64<E>(self, _value: f64) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        Err(E::custom("non-integer number"))
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        checked_string(value).map(StrictValue::String)
    }

    fn visit_borrowed_str<E>(self, value: &'de str) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        self.visit_str(value)
    }

    fn visit_string<E>(self, value: String) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        if value.len() > MAX_STRING_BYTES || value.as_bytes().contains(&0) {
            Err(E::custom("string outside fixed bound"))
        } else {
            Ok(StrictValue::String(value))
        }
    }

    fn visit_none<E>(self) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        Err(E::custom("null is not supported"))
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        Err(E::custom("null is not supported"))
    }

    fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        if sequence
            .size_hint()
            .is_some_and(|size| size > MAX_COLLECTION_ITEMS)
        {
            return Err(A::Error::custom("array outside fixed bound"));
        }
        let mut values = Vec::new();
        while let Some(value) = sequence.next_element::<StrictValue>()? {
            if values.len() == MAX_COLLECTION_ITEMS {
                return Err(A::Error::custom("array outside fixed bound"));
            }
            values.push(value);
        }
        Ok(StrictValue::Array(values))
    }

    fn visit_map<A>(self, mut object: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        if object
            .size_hint()
            .is_some_and(|size| size > MAX_OBJECT_KEYS)
        {
            return Err(A::Error::custom("object outside fixed bound"));
        }
        let mut values = BTreeMap::new();
        while let Some(key) = object.next_key::<String>()? {
            if values.len() == MAX_OBJECT_KEYS {
                return Err(A::Error::custom("object outside fixed bound"));
            }
            if !valid_key(&key) {
                return Err(A::Error::custom("invalid protocol object key"));
            }
            if values.contains_key(&key) {
                return Err(A::Error::custom("duplicate protocol object key"));
            }
            let value = object.next_value::<StrictValue>()?;
            values.insert(key, value);
        }
        Ok(StrictValue::Object(values))
    }
}

impl<'de> Deserialize<'de> for StrictValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(StrictValueVisitor)
    }
}

fn checked_string<E>(value: &str) -> Result<String, E>
where
    E: serde::de::Error,
{
    if value.len() > MAX_STRING_BYTES || value.as_bytes().contains(&0) {
        Err(E::custom("string outside fixed bound"))
    } else {
        Ok(value.to_owned())
    }
}

fn valid_key(key: &str) -> bool {
    let bytes = key.as_bytes();
    let Some((&first, remaining)) = bytes.split_first() else {
        return false;
    };
    bytes.len() <= MAX_KEY_BYTES
        && first.is_ascii_lowercase()
        && remaining
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'_')
}

fn precheck_container_nesting(payload: &[u8]) -> Result<(), HostError> {
    let mut depth = 0_usize;
    let mut in_string = false;
    let mut escaped = false;
    for byte in payload {
        if in_string {
            if escaped {
                escaped = false;
            } else if *byte == b'\\' {
                escaped = true;
            } else if *byte == b'"' {
                in_string = false;
            }
            continue;
        }
        match *byte {
            b'"' => in_string = true,
            // The frozen Python integer parser rejects every signed spelling,
            // including JSON's otherwise-valid `-0`.
            b'-' => return Err(invalid_json()),
            b'{' | b'[' => {
                depth = depth.checked_add(1).ok_or_else(invalid_json)?;
                // Python's frozen validator numbers the root at depth zero.
                if depth > MAX_JSON_DEPTH + 1 {
                    return Err(invalid_json());
                }
            }
            b'}' | b']' => {
                depth = depth.checked_sub(1).ok_or_else(invalid_json)?;
            }
            _ => {}
        }
    }
    Ok(())
}

fn validate_shape(value: &StrictValue, depth: usize) -> Result<(), HostError> {
    if depth > MAX_JSON_DEPTH {
        return Err(invalid_json());
    }
    match value {
        StrictValue::Bool(value) => {
            let _ = value;
        }
        StrictValue::Integer(value) => {
            let _ = value;
        }
        StrictValue::String(value) => {
            let _ = value;
        }
        StrictValue::Array(values) => {
            for value in values {
                validate_shape(value, depth + 1)?;
            }
        }
        StrictValue::Object(values) => {
            for value in values.values() {
                validate_shape(value, depth + 1)?;
            }
        }
    }
    Ok(())
}

pub(crate) fn parse_object(payload: &[u8]) -> Result<BTreeMap<String, StrictValue>, HostError> {
    precheck_container_nesting(payload)?;
    let mut deserializer = serde_json::Deserializer::from_slice(payload);
    let value = StrictValue::deserialize(&mut deserializer).map_err(|_| invalid_json())?;
    deserializer.end().map_err(|_| invalid_json())?;
    validate_shape(&value, 0)?;
    match value {
        StrictValue::Object(object) => Ok(object),
        _ => Err(invalid_json()),
    }
}

pub(crate) fn exact_keys(
    object: &BTreeMap<String, StrictValue>,
    expected: &[&str],
) -> Result<(), HostError> {
    if object.len() == expected.len() && expected.iter().all(|key| object.contains_key(*key)) {
        Ok(())
    } else {
        Err(protocol_violation())
    }
}

pub(crate) fn take(
    object: &mut BTreeMap<String, StrictValue>,
    key: &str,
) -> Result<StrictValue, HostError> {
    object.remove(key).ok_or_else(protocol_violation)
}

const fn invalid_json() -> HostError {
    HostError::new(HostErrorCode::InvalidJson)
}

pub(crate) const fn protocol_violation() -> HostError {
    HostError::new(HostErrorCode::ProtocolViolation)
}

#[cfg(test)]
mod tests {
    use super::parse_object;
    use crate::HostErrorCode;

    #[test]
    fn rejects_every_frozen_hostile_json_class() {
        let long_string = format!("{{\"value\":\"{}\"}}", "x".repeat(4_097));
        let long_array = format!(
            "{{\"value\":[{}]}}",
            (0..129)
                .map(|value| value.to_string())
                .collect::<Vec<_>>()
                .join(",")
        );
        let many_keys = format!(
            "{{{}}}",
            (0..33)
                .map(|value| format!("\"k{value}\":true"))
                .collect::<Vec<_>>()
                .join(",")
        );
        let mut too_deep = String::new();
        for _ in 0..10 {
            too_deep.push_str("{\"value\":");
        }
        too_deep.push_str("true");
        too_deep.push_str(&"}".repeat(10));
        let hostile = [
            "{\"value\":true,\"value\":false}",
            "{\"value\":null}",
            "{\"value\":1.5}",
            "{\"value\":1e1}",
            "{\"value\":-1}",
            "{\"value\":-0}",
            "{\"value\":9223372036854775808}",
            "{\"Value\":true}",
            "{\"bad-key\":true}",
            "{\"value\":\"a\\u0000b\"}",
            "{\"value\":true} false",
            &long_string,
            &long_array,
            &many_keys,
            &too_deep,
        ];
        for payload in hostile {
            let error = parse_object(payload.as_bytes()).expect_err(payload);
            assert_eq!(error.code(), HostErrorCode::InvalidJson, "{payload}");
        }
        assert_eq!(
            parse_object(b"{\"value\":\xff}")
                .expect_err("invalid UTF-8")
                .code(),
            HostErrorCode::InvalidJson
        );
    }

    #[test]
    fn braces_inside_strings_do_not_affect_depth_precheck() {
        let parsed = parse_object(br#"{"value":"[[[[[[[[[[{{{{{{{{{{"}"#)
            .expect("braces in a string are data");
        assert_eq!(parsed.len(), 1);
    }
}
