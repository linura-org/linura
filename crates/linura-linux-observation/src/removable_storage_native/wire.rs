//! D-Bus dictionaries may contain duplicate keys on the wire. Reject them
//! while decoding, before building the inventory or reviewing a peer.
use linura_provider_sdk::ProviderError;
use serde::de::{DeserializeOwned, MapAccess, Visitor};
use std::collections::HashMap;
use std::hash::Hash;
use std::marker::PhantomData;
use zbus::zvariant::{OwnedObjectPath, OwnedValue, Type};

pub(super) struct Unique<K, V, const N: usize>(pub(super) HashMap<K, V>);
impl<K: Type, V: Type, const N: usize> Type for Unique<K, V, N>
where
    HashMap<K, V>: Type,
{
    const SIGNATURE: &'static zbus::zvariant::Signature = <HashMap<K, V>>::SIGNATURE;
}

impl<'de, K, V, const N: usize> serde::Deserialize<'de> for Unique<K, V, N>
where
    K: serde::Deserialize<'de> + Eq + Hash,
    V: serde::Deserialize<'de>,
{
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Dictionary<K, V, const N: usize>(PhantomData<(K, V)>);
        impl<'de, K, V, const N: usize> Visitor<'de> for Dictionary<K, V, N>
        where
            K: serde::Deserialize<'de> + Eq + Hash,
            V: serde::Deserialize<'de>,
        {
            type Value = Unique<K, V, N>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("bounded dictionary with unique keys")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut input: A) -> Result<Self::Value, A::Error> {
                let mut values = HashMap::new();
                while let Some(key) = input.next_key::<K>()? {
                    if values.len() >= N || values.contains_key(&key) {
                        return Err(serde::de::Error::custom("invalid storage dictionary"));
                    }
                    values.insert(key, input.next_value::<V>()?);
                }
                Ok(Unique(values))
            }
        }
        d.deserialize_map(Dictionary::<K, V, N>(PhantomData))
    }
}

pub(super) type Properties = Unique<String, OwnedValue, 128>;
type Interfaces = Unique<String, Properties, 32>;
type Objects = Unique<OwnedObjectPath, Interfaces, { super::MAX_OBJECTS }>;

pub(super) fn inventory(
    reply: &zbus::Message,
    owner: &str,
) -> Result<super::ManagedObjects, ProviderError> {
    let objects: Objects = checked(reply, owner, super::MAX_REPLY_BYTES)?;
    Ok(objects
        .0
        .into_iter()
        .map(|(path, interfaces)| {
            (
                path,
                interfaces
                    .0
                    .into_iter()
                    .map(|(name, properties)| (name, properties.0))
                    .collect(),
            )
        })
        .collect())
}

pub(crate) fn checked<T: DeserializeOwned + Type>(
    reply: &zbus::Message,
    owner: &str,
    max: usize,
) -> Result<T, ProviderError> {
    let body = reply.body();
    if reply.message_type() != zbus::message::Type::MethodReturn
        || reply
            .header()
            .sender()
            .is_none_or(|sender| sender.as_str() != owner)
        || body.len() > max
        || !body.data().fds().is_empty()
        || body.signature() != T::SIGNATURE
    {
        return Err(ProviderError::InvalidState(
            "invalid native storage reply".into(),
        ));
    }
    body.deserialize().map_err(crate::provider_bus_error)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_storage_dictionaries_reject_duplicates_at_each_depth() {
        type Sample = Unique<String, Unique<String, bool, 1>, 2>;
        assert!(serde_json::from_str::<Sample>(r#"{"a":{"x":true},"b":{}}"#).is_ok());
        for malformed in [
            r#"{"a":{},"a":{}}"#,
            r#"{"a":{"x":true,"x":false}}"#,
            r#"{"a":{"x":true,"y":false}}"#,
            r#"{"a":{},"b":{},"c":{}}"#,
        ] {
            assert!(serde_json::from_str::<Sample>(malformed).is_err());
        }
    }

    #[test]
    fn return_requires_original_owner_exact_type_and_body_bound() -> zbus::Result<()> {
        let request = zbus::Message::method_call("/org/freedesktop/UDisks2", "GetManagedObjects")?
            .build(&())?;
        let reply = zbus::Message::method_return(&request.header())?
            .sender(":1.23")?
            .build(&42u32)?;
        assert_eq!(checked::<u32>(&reply, ":1.23", 4).ok(), Some(42));
        assert!(checked::<u32>(&reply, ":1.24", 4).is_err());
        assert!(checked::<u32>(&reply, ":1.23", 3).is_err());
        assert!(checked::<i32>(&reply, ":1.23", 4).is_err());
        assert!(checked::<()>(&request, ":1.23", 4).is_err());
        assert_eq!(Objects::SIGNATURE, super::super::ManagedObjects::SIGNATURE);
        Ok(())
    }
}
