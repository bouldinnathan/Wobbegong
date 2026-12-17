//! Compact CBOR byte-string `serde` helpers for `Vec<u8>` and `Option<Vec<u8>>` fields.
//!
//! Standard `serde` derives serialize `Vec<u8>` as a sequence of individual integers,
//! inflating random encrypted payloads by ~90% in CBOR (`0x18 <u8>` for values `>= 24`).
//! Emitting `serialize_bytes` encodes CBOR major type 2 byte strings with 1-5 bytes total overhead.

use core::fmt;

use serde::de::{SeqAccess, Visitor};
use serde::{Deserializer, Serializer};

/// Serializes a byte slice as a compact CBOR byte string (`serialize_bytes`).
pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_bytes(bytes)
}

/// Deserializes a `Vec<u8>` from either a CBOR byte string or an integer sequence.
pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
    struct ByteVecVisitor;

    impl<'de> Visitor<'de> for ByteVecVisitor {
        type Value = Vec<u8>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a byte string or sequence of u8")
        }

        fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
            Ok(v.to_vec())
        }

        fn visit_byte_buf<E: serde::de::Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
            Ok(v)
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(131_072));
            while let Some(byte) = seq.next_element::<u8>()? {
                out.push(byte);
            }
            Ok(out)
        }
    }

    deserializer.deserialize_byte_buf(ByteVecVisitor)
}

/// `serde(with = ...)` adapter for `Option<Vec<u8>>`.
pub mod option {
    use serde::{Deserialize, Deserializer, Serializer};

    #[derive(serde::Serialize)]
    struct BorrowedBytes<'a>(#[serde(with = "super")] &'a [u8]);

    #[derive(Deserialize)]
    struct OwnedBytes(#[serde(with = "super")] Vec<u8>);

    #[allow(clippy::ref_option)]
    pub fn serialize<S: Serializer>(
        opt: &Option<Vec<u8>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match opt {
            Some(bytes) => serializer.serialize_some(&BorrowedBytes(bytes)),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Vec<u8>>, D::Error> {
        Option::<OwnedBytes>::deserialize(deserializer).map(|opt| opt.map(|b| b.0))
    }
}

/// `serde(with = ...)` adapter for `Vec<Vec<u8>>`.
pub mod vec_of_bytes {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    #[derive(Serialize)]
    struct BorrowedBytes<'a>(#[serde(with = "super")] &'a [u8]);

    #[derive(Deserialize)]
    struct OwnedBytes(#[serde(with = "super")] Vec<u8>);

    pub fn serialize<S: Serializer>(items: &[Vec<u8>], serializer: S) -> Result<S::Ok, S::Error> {
        let wrapped: Vec<BorrowedBytes<'_>> = items.iter().map(|b| BorrowedBytes(b)).collect();
        wrapped.serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<Vec<u8>>, D::Error> {
        let wrapped = Vec::<OwnedBytes>::deserialize(deserializer)?;
        Ok(wrapped.into_iter().map(|b| b.0).collect())
    }
}
