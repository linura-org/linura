//! Exact multi-output signatures for private DisplayProtection1 replies.
//!
//! zvariant normalizes both the argument list `ayb` and the single struct
//! `(ayb)` to the same Signature. Inspect the signature field of the actual
//! D-Bus header through zvariant before decoding the body. Never search the
//! payload for a signature or infer argument grouping from Display output.

use serde::Deserialize;
use zbus::message::{PrimaryHeader, Type};
use zbus::zvariant::Type as VariantType;

#[derive(Deserialize)]
#[serde(untagged)]
enum HeaderPayload<'a> {
    Text(&'a str),
    Other(serde::de::IgnoredAny),
}

#[derive(Deserialize, VariantType)]
#[zvariant(signature = "v")]
struct HeaderValue<'a>(&'a str, #[serde(borrow)] HeaderPayload<'a>);

type ReplyHeader<'a> = (PrimaryHeader, Vec<(u8, HeaderValue<'a>)>);

pub(crate) fn has_output_signature(reply: &zbus::Message, expected: &str) -> bool {
    const SIGNATURE_FIELD: u8 = 8;
    // Private method returns only carry bounded bus names and scalar metadata.
    const MAX_HEADER_BYTES: usize = 4096;
    let data = reply.data();
    let Some(header_len) = data.len().checked_sub(reply.body().len()) else {
        return false;
    };
    if reply.message_type() != Type::MethodReturn
        || reply.primary_header().body_len() as usize != reply.body().len()
        || !data.fds().is_empty()
        || header_len > MAX_HEADER_BYTES
    {
        return false;
    }
    let header = data.slice(..header_len);
    let Ok(((_, fields), used)) = header.deserialize::<ReplyHeader<'_>>() else {
        return false;
    };
    if used.next_multiple_of(8) != header_len {
        return false;
    }
    let mut signatures = fields
        .into_iter()
        .filter(|(code, _)| *code == SIGNATURE_FIELD);
    matches!(signatures.next(), Some((_, HeaderValue("g", HeaderPayload::Text(actual)))) if actual == expected)
        && signatures.next().is_none()
}

#[cfg(test)]
mod tests {
    use super::*;
    use zbus::Message;

    #[test]
    fn protection_replies_require_exact_top_level_output_lists() -> zbus::Result<()> {
        let call = Message::method_call("/org/linura/DisplayProtection1", "ReadOrdinaryRelease")?
            .sender(":1.2")?
            .build(&("scope",))?;
        let data = vec![0_u8, 1, 2];
        macro_rules! check {
            ($signature:literal, $outputs:expr) => {{
                let flat = Message::method_return(&call.header())?
                    .sender(":1.3")?
                    .build(&$outputs)?;
                let nested = Message::method_return(&call.header())?
                    .sender(":1.3")?
                    .build(&($outputs,))?;
                // Both normalize to the same semantic signature on receipt.
                assert_eq!(flat.body().signature(), nested.body().signature());
                assert!(has_output_signature(&flat, $signature));
                assert!(!has_output_signature(&nested, $signature));
                assert!(!has_output_signature(&flat, "u"));
            }};
        }
        check!(
            "ssstssb",
            (
                "lock",
                "compositor",
                "seat",
                12_u64,
                "topology",
                "monitors",
                false
            )
        );
        check!("ayb", (&data, true));
        check!("ayu", (&data, 1_u32));
        check!("ayuay", (&data, 1_u32, &data));
        check!("ayayayb", (&data, &data, &data, false));
        check!("sb", ("scope", true));
        check!("sss", ("a", "b", "c"));
        check!("ssss", ("a", "b", "c", "d"));
        Ok(())
    }

    #[test]
    fn payload_bytes_and_non_returns_never_satisfy_the_header_check() -> zbus::Result<()> {
        let spoof = b"\x08\x01g\0\x03ayb\0".to_vec();
        let call = Message::method_call("/org/linura/DisplayProtection1", "ReadOrdinaryRelease")?
            .build(&(&spoof, true))?;
        let wrong = Message::method_return(&call.header())?.build(&(&spoof, 1_u32))?;
        let empty = Message::method_return(&call.header())?.build(&())?;
        let error = Message::error(&call.header(), "org.freedesktop.DBus.Error.AccessDenied")?
            .build(&(&spoof, true))?;
        for message in [call, wrong, empty, error] {
            assert!(!has_output_signature(&message, "ayb"));
        }
        Ok(())
    }
}
