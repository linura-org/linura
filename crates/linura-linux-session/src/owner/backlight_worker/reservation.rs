//! Single-use acknowledgement of reserved effect *data*. The worker never
//! receives a transferable Control permit. Dispatch is a separate exchange.
use super::{
    ComponentDigest, Digest, Peer, SessionEpoch, Sha256, Window, challenge, require, unavailable,
};
use crate::owner::unix_ms;
use linura_core::{BacklightDeviceGeneration, BacklightResourceId};

use linura_provider_sdk::{EffectDescriptor, ExecutionBinding};

const BINDING: &str = "linura.backlight.binding.v2 ";
const SOLICIT: &str = "linura.backlight.ready-to-review.v2 ";
const REVIEW: &str = "linura.backlight.review.v2 ";
const RECEIPT: &str = "linura.backlight.reviewed.v2 ";

// Keep both packets inside the existing 320-byte credential-checked limit.
// The challenge-bound review includes the dispatch digest. Reconstruct that
// exact digest locally from the second packet and the independent effect.
pub(super) fn binding_packet(binding: &ExecutionBinding) -> Result<String, String> {
    let transaction = binding
        .transaction_id
        .strip_prefix("transaction:v1:")
        .ok_or_else(unavailable)?;
    let nonzero = |digest: ComponentDigest| digest != ComponentDigest::from_bytes([0; 32]);
    require(
        ComponentDigest::parse_hex(transaction)
            .is_ok_and(|digest| nonzero(digest) && digest.to_hex() == transaction)
            && binding.state_version != 0
            && nonzero(binding.authority_binding_digest)
            && nonzero(binding.authority_use_digest),
    )?;
    Ok(format!(
        "{BINDING}{} {} {} {} {}",
        binding.transaction_id,
        binding.generation,
        binding.state_version,
        binding.authority_binding_digest,
        binding.authority_use_digest
    ))
}

pub(super) fn check_binding(
    packet: &str,
    dispatch: ComponentDigest,
    effect: &EffectDescriptor,
) -> Result<(), String> {
    let mut fields = packet
        .strip_prefix(BINDING)
        .ok_or_else(unavailable)?
        .split(' ');
    let mut next = || fields.next().ok_or_else(unavailable);
    let binding = ExecutionBinding::new(
        next()?,
        next()?.parse().map_err(|_| unavailable())?,
        next()?.parse().map_err(|_| unavailable())?,
        ComponentDigest::parse_hex(next()?).map_err(|_| unavailable())?,
        ComponentDigest::parse_hex(next()?).map_err(|_| unavailable())?,
        effect,
    )
    .map_err(|_| unavailable())?;
    require(binding.dispatch_digest == dispatch && binding_packet(&binding)? == packet)
}

/// Correlation only. The session epoch is taken from the authenticated
/// invocation. The dispatch digest covers the transaction, generation,
/// state version, durable binding, authority use and exact effect.
pub struct BacklightReservationReview {
    pub target: BacklightResourceId,
    pub original: u32,
    pub desired: u32,
    pub minimum: u32,
    pub maximum: u32,
    pub expires_unix_ms: u64,
    pub dispatch: ComponentDigest,
}

impl std::fmt::Debug for BacklightReservationReview {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BacklightReservationReview")
            .finish_non_exhaustive()
    }
}

impl BacklightReservationReview {
    pub(super) fn check(&self, epoch: &SessionEpoch, now: u64) -> Result<(), String> {
        require(
            self.target.epoch() == epoch
                && self.minimum > 0
                && self.original != self.desired
                && (self.minimum..=self.maximum).contains(&self.original)
                && (self.minimum..=self.maximum).contains(&self.desired)
                && (1..=2000).contains(&self.expires_unix_ms.saturating_sub(now))
                && self.dispatch != ComponentDigest::from_bytes([0; 32]),
        )
    }

    fn packet(&self, challenge: &str) -> String {
        format!(
            "{REVIEW}{challenge} {} {} {} {} {} {} {}",
            self.target.device_generation().as_str(),
            self.original,
            self.desired,
            self.minimum,
            self.maximum,
            self.expires_unix_ms,
            self.dispatch
        )
    }

    fn parse(
        packet: &str,
        challenge: &str,
        epoch: &SessionEpoch,
        now: u64,
    ) -> Result<Self, String> {
        let mut fields = packet
            .strip_prefix(REVIEW)
            .ok_or_else(unavailable)?
            .split(' ');
        let mut next = || fields.next().ok_or_else(unavailable);
        require(next()? == challenge)?;
        let target = BacklightResourceId::new(
            epoch.clone(),
            BacklightDeviceGeneration::new(next()?).map_err(|_| unavailable())?,
        )
        .map_err(|_| unavailable())?;
        let review = Self {
            target,
            original: next()?.parse().map_err(|_| unavailable())?,
            desired: next()?.parse().map_err(|_| unavailable())?,
            minimum: next()?.parse().map_err(|_| unavailable())?,
            maximum: next()?.parse().map_err(|_| unavailable())?,
            expires_unix_ms: next()?.parse().map_err(|_| unavailable())?,
            dispatch: ComponentDigest::parse_hex(next()?).map_err(|_| unavailable())?,
        };
        review.check(epoch, now)?;
        require(review.packet(challenge) == packet)?;
        Ok(review)
    }
}

/// Both ends independently bind the same kernel peer pair, bus sender,
/// panel observation and canonical effect to both fresh challenges.
pub(super) struct Exchange<'a> {
    pub(super) epoch: &'a SessionEpoch,
    pub(super) sender: &'a str,
    pub(super) control: u32,
    pub(super) worker: u32,
    pub(super) nonce: &'a str,
    pub(super) panel: ComponentDigest,
}

impl Exchange<'_> {
    pub(super) fn storage_review(self) -> Result<ComponentDigest, String> {
        self.receipt(super::STORAGE, self.panel)
    }

    pub(super) fn absence(self) -> Result<ComponentDigest, String> {
        self.receipt(super::ABSENCE, self.panel)
    }

    pub(super) fn receipt(
        &self,
        packet: &str,
        effect: ComponentDigest,
    ) -> Result<ComponentDigest, String> {
        let epoch = self.epoch.resource_id().map_err(|_| unavailable())?;
        let mut hash = Sha256::new();
        for field in [
            RECEIPT.as_bytes(),
            epoch.as_str().as_bytes(),
            self.sender.as_bytes(),
            &self.control.to_be_bytes(),
            &self.worker.to_be_bytes(),
            self.nonce.as_bytes(),
            self.panel.to_hex().as_bytes(),
            packet.as_bytes(),
            effect.to_hex().as_bytes(),
        ] {
            hash.update((field.len() as u64).to_be_bytes());
            hash.update(field);
        }
        Ok(ComponentDigest::from_bytes(hash.finalize().into()))
    }

    pub(super) fn submit(
        self,
        worker: &Peer,
        window: &Window,
        review: &BacklightReservationReview,
        binding: &ExecutionBinding,
    ) -> Result<ComponentDigest, String> {
        window.restrict(review.expires_unix_ms)?;
        require(binding.dispatch_digest == review.dispatch)?;
        let material = binding_packet(binding)?;
        let message = worker.receive(window)?;
        let fresh = message.strip_prefix(SOLICIT).ok_or_else(unavailable)?;
        require(
            ComponentDigest::parse_hex(fresh).is_ok_and(|d| d.to_hex() == fresh)
                && fresh != self.nonce,
        )?;
        review.check(self.epoch, unix_ms()?)?;
        let packet = review.packet(fresh);
        worker.send(window, &packet)?;
        worker.send(window, &material)?;
        let receipt = self.receipt(&packet, binding.effect_digest)?;
        require(worker.receive(window)? == format!("{RECEIPT}{receipt}"))?;
        review.check(self.epoch, unix_ms()?)?;
        Ok(receipt)
    }

    pub(super) fn accept(
        self,
        control: &Peer,
        window: &Window,
        verify: impl FnOnce(&BacklightReservationReview) -> Result<EffectDescriptor, String>,
    ) -> Result<(ComponentDigest, BacklightReservationReview), String> {
        let fresh = challenge()?;
        require(fresh != self.nonce)?;
        control.send(window, &format!("{SOLICIT}{fresh}"))?;
        let packet = control.receive(window)?;
        let review = BacklightReservationReview::parse(&packet, &fresh, self.epoch, unix_ms()?)?;
        window.restrict(review.expires_unix_ms)?;
        let material = control.receive(window)?;
        review.check(self.epoch, unix_ms()?)?;
        let effect = verify(&review)?;
        check_binding(&material, review.dispatch, &effect)?;
        review.check(self.epoch, unix_ms()?)?;
        let receipt = self.receipt(&packet, effect.digest())?;
        control.send(window, &format!("{RECEIPT}{receipt}"))?;
        Ok((receipt, review))
    }
}

#[cfg(test)]
mod tests {
    use super::super::dispatch;
    use super::*;
    use crate::owner::session_worker::{FLAGS, socket};
    use rustix::{net, process};
    use std::{
        process::Command,
        time::{Duration, Instant},
    };

    fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
        r.unwrap_or_else(|e| unreachable!("{e:?}"))
    }

    fn epoch() -> SessionEpoch {
        ok(SessionEpoch::new(
            ok(linura_core::BootId::new(
                "abcd1234-1234-4567-89ab-0123456789ab",
            )),
            1000,
            "c2",
            42,
        ))
    }

    fn effect(level: u32) -> EffectDescriptor {
        let resource = ok(review().target.resource_id());
        let payload = format!("resource={}\nnative_value={level}\n", resource.as_str());
        ok(EffectDescriptor::new(
            ok(linura_core::ProviderId::new("logind-backlight")),
            resource,
            "set-native-brightness",
            payload.into_bytes(),
        ))
    }

    fn binding() -> ExecutionBinding {
        ok(ExecutionBinding::new(
            format!("transaction:v1:{}", "a".repeat(64)),
            0,
            2,
            ComponentDigest::from_bytes([1; 32]),
            ComponentDigest::from_bytes([2; 32]),
            &effect(70),
        ))
    }

    #[test]
    fn backlight_binding_is_bounded_canonical_and_recomputed_from_the_received_effect() {
        let original = binding();
        let packet = ok(binding_packet(&original));
        let check = |text: &str| check_binding(text, original.dispatch_digest, &effect(70));
        ok(check(&packet));
        assert!(check_binding(&packet, original.dispatch_digest, &effect(71)).is_err());
        for malformed in [
            packet.replace(" 0 2 ", " 0 0 "),
            packet.replace(" 0 2 ", " 00 2 "),
            packet.replace(" 0 2 ", " 0 3 "),
            packet.replace(" 0 2 ", " 1 2 "),
            packet.replace("transaction:v1:", "transaction:v2:"),
            packet.replace(&"a".repeat(64), &"b".repeat(64)),
            packet.replace(&original.authority_use_digest.to_hex(), &"3".repeat(64)),
            packet.replace(&original.authority_binding_digest.to_hex(), &"4".repeat(64)),
            format!("{packet} extra"),
        ] {
            assert!(check(&malformed).is_err());
        }
        let mut largest = binding();
        largest.generation = u64::MAX;
        largest.state_version = u64::MAX;
        assert!(ok(binding_packet(&largest)).len() <= 320);
        largest.authority_use_digest = ComponentDigest::from_bytes([0; 32]);
        assert!(binding_packet(&largest).is_err());
    }

    fn review() -> BacklightReservationReview {
        BacklightReservationReview {
            target: ok(BacklightResourceId::new(
                epoch(),
                ok(BacklightDeviceGeneration::new(
                    "98765432-1234-4567-89ab-0123456789ab",
                )),
            )),
            original: 30,
            desired: 70,
            minimum: 20,
            maximum: 100,
            expires_unix_ms: 2100,
            dispatch: ComponentDigest::from_bytes([7; 32]),
        }
    }

    #[test]
    fn exact_packet_requires_the_fresh_worker_challenge_and_safe_levels() {
        let nonce = ok(challenge());
        let data = review();
        let packet = data.packet(&nonce);
        let parse =
            |text: &str, now| BacklightReservationReview::parse(text, &nonce, &epoch(), now);
        assert!(parse(&packet, 100).is_ok());
        assert!(parse(&packet, 2099).is_ok());
        assert!(parse(&packet, 99).is_err());
        assert!(parse(&packet, 2100).is_err());
        for malformed in [
            data.packet(&ok(challenge())),
            packet.replace(" 30 ", " 030 "),
            packet.replace(" 70 ", " +70 "),
            packet.replace(" 70 ", " 30 "),
            packet.replace(" 70 ", " 101 "),
            packet.replace(" 30 ", " 19 "),
            packet.replace(" 20 ", " 0 "),
            packet.replace(" 20 ", " 31 "),
            packet.replace(" 70 ", " 4294967296 "),
            packet.replace("98765432", "bad"),
            packet.replace(&data.dispatch.to_hex(), &"0".repeat(64)),
            packet.replace(REVIEW, RECEIPT),
            format!("{packet} extra"),
            format!("{packet}\0"),
            format!("{packet}\n"),
            super::super::DONE.to_owned(),
        ] {
            assert!(parse(&malformed, 100).is_err());
        }
    }

    fn exchange(epoch: &SessionEpoch, control: u32, worker: u32) -> Exchange<'_> {
        Exchange {
            epoch,
            sender: ":1.21",
            control,
            worker,
            nonce: "original-challenge",
            panel: ComponentDigest::from_bytes([3; 32]),
        }
    }

    #[test]
    fn receipt_rejects_rebinding_either_peer_panel_subject_or_reservation() {
        let e = epoch();
        let data = review();
        let effect = ComponentDigest::from_bytes([4; 32]);
        let packet = data.packet(&ok(challenge()));
        let same = || exchange(&e, 45, 46);
        let receipt = ok(same().receipt(&packet, effect));
        assert_ne!(receipt, ok(same().absence()));
        for other in [
            exchange(&e, 44, 46),
            exchange(&e, 45, 47),
            Exchange {
                sender: ":1.22",
                ..same()
            },
            Exchange {
                nonce: "replacement",
                ..same()
            },
            Exchange {
                panel: ComponentDigest::from_bytes([9; 32]),
                ..same()
            },
        ] {
            assert_ne!(receipt, ok(other.receipt(&packet, effect)));
        }
        let changed = packet.replace(&data.dispatch.to_hex(), &"e".repeat(64));
        assert_ne!(receipt, ok(same().receipt(&changed, effect)));
        assert_ne!(receipt, ok(same().receipt(&packet, data.dispatch)));
    }

    fn address(parent: u32) -> net::SocketAddrUnix {
        ok(net::SocketAddrUnix::new_abstract_name(
            format!("linura.worker.review.test.{parent}").as_bytes(),
        ))
    }

    fn window() -> Window {
        ok(Window::new(Instant::now() + Duration::from_secs(2)))
    }

    #[test]
    #[ignore = "spawned only by the two-process reservation test"]
    fn reservation_peer_child() {
        let parent = process::getppid()
            .unwrap_or_else(|| unreachable!())
            .as_raw_nonzero()
            .get() as u32;
        let fd = ok(socket());
        ok(net::connect(&fd, &address(parent)));
        let control = ok(Peer::test_process(fd, parent));
        let window = window();
        let mode = ok(control.receive(&window));
        let e = epoch();
        let session = exchange(&e, parent, std::process::id());
        if mode.starts_with("storage-mount") {
            let ack = ComponentDigest::from_bytes([31; 32]);
            let result = super::super::StorageMountReply::respond(
                &control,
                &window,
                ack,
                "/run/media/user/usb",
                || require(mode != "storage-mount-replaced"),
            );
            if mode == "storage-mount" {
                assert_eq!(
                    ok(control.receive(&window)),
                    super::super::close(ok(result))
                );
            } else {
                assert!(result.is_err());
            }
            return;
        }
        if mode.starts_with("inventory") {
            let mut observed = false;
            let response = dispatch::accept_inventory(
                &control,
                &window,
                ok(session.absence()),
                || Ok(()),
                || {
                    assert!(!observed);
                    observed = true;
                    require(mode != "inventory-lost")
                },
            );
            assert_eq!(
                observed,
                matches!(mode.as_str(), "inventory" | "inventory-lost")
            );
            if mode == "inventory" {
                assert_eq!(
                    ok(control.receive(&window)),
                    super::super::close(ok(response))
                );
            } else {
                assert!(response.is_err());
            }
            return;
        }
        let result = session.accept(&control, &window, |r| {
            assert_eq!(r.target, review().target);
            assert_eq!((r.original, r.desired), (30, 70));
            match mode.as_str() {
                "accepted" | "stale-close" => Ok(effect(70)),
                mode if mode.starts_with("dispatch") => Ok(effect(70)),
                "substituted" => Ok(effect(71)),
                "lost" => Err(unavailable()),
                _ => unreachable!(),
            }
        });
        if mode == "lost" || mode == "substituted" {
            assert!(result.is_err());
            return;
        }
        let (receipt, review) = ok(result);
        let receipt = if mode.starts_with("dispatch") {
            // No native image or hardware in this harness. Count only the
            // invocations that pass the actual worker release protocol.
            let mut attempts = 0;
            let response = dispatch::accept(
                &control,
                &window,
                &review,
                receipt,
                || Ok(()),
                |review, enrollment, authorize, check| {
                    require(enrollment == ComponentDigest::from_bytes([6; 32]))?;
                    require(review.dispatch == binding().dispatch_digest)?;
                    if mode == "dispatch-skip" {
                        return unix_ms();
                    }
                    authorize()?;
                    assert!(authorize().is_err());
                    check()?;
                    attempts += 1;
                    match mode.as_str() {
                        "dispatch-lost" => Err(unavailable()),
                        "dispatch-late" => Ok(review.expires_unix_ms),
                        "dispatch" => unix_ms(),
                        _ => unreachable!(),
                    }
                },
            );
            assert_eq!(
                attempts,
                usize::from(matches!(
                    mode.as_str(),
                    "dispatch" | "dispatch-lost" | "dispatch-late"
                ))
            );
            if mode != "dispatch" {
                assert!(response.is_err());
                return;
            }
            ok(response)
        } else {
            receipt
        };
        let closed = control
            .receive(&window)
            .is_ok_and(|s| s == super::super::close(receipt));
        assert_eq!(closed, matches!(mode.as_str(), "accepted" | "dispatch"));
    }

    #[test]
    fn two_process_backlight_reservation_rejects_lost_and_substituted_receipts() {
        let parent = std::process::id();
        let listen = ok(socket());
        ok(net::bind(&listen, &address(parent)));
        ok(net::listen(&listen, 1));
        for mode in [
            "storage-mount",
            "storage-mount-replaced",
            "storage-mount-stale",
            "inventory",
            "inventory-lost",
            "inventory-denied",
            "inventory-substituted",
            "inventory-dispatch",
            "accepted",
            "substituted",
            "lost",
            "stale-close",
            "dispatch",
            "dispatch-denied",
            "dispatch-expired",
            "dispatch-skip",
            "dispatch-replaced",
            "dispatch-stale",
            "dispatch-lost",
            "dispatch-late",
        ] {
            let mut child = ok(Command::new(ok(std::env::current_exe()))
                .args([
                    "--exact",
                    "--ignored",
                    "owner::backlight_worker::reservation::tests::reservation_peer_child",
                ])
                .spawn());
            let window = window();
            ok(window.readable(&listen));
            let peer = ok(Peer::test_process(
                ok(net::accept_with(&listen, FLAGS)),
                child.id(),
            ));
            ok(peer.send(&window, mode));
            let e = epoch();
            let session = exchange(&e, parent, child.id());
            let mut data = review();
            data.expires_unix_ms = ok(unix_ms()) + 1800;
            let binding = binding();
            data.dispatch = binding.dispatch_digest;
            if mode.starts_with("storage-mount") {
                let tag = if mode == "storage-mount-stale" {
                    32
                } else {
                    31
                };
                let ack = ComponentDigest::from_bytes([tag; 32]);
                let response = super::super::StorageMountReply::receive(&peer, &window, ack);
                assert_eq!(response.is_ok(), mode == "storage-mount");
                if let Ok(reply) = response {
                    assert!(reply.agrees_with(&["/run/media/user/usb".into()]));
                    ok(peer.send(&window, &super::super::close(reply.close_digest())));
                }
                drop(peer);
                assert!(ok(child.wait()).success());
                continue;
            }
            if mode.starts_with("inventory") {
                let receipt = ok(session.absence());
                let response = if mode == "inventory-dispatch" {
                    dispatch::submit(&peer, &window, &data, receipt, data.dispatch, || Ok(()))
                        .map(|pair| pair.0)
                } else {
                    dispatch::submit_inventory(
                        &peer,
                        &window,
                        if mode == "inventory-substituted" {
                            data.dispatch
                        } else {
                            receipt
                        },
                        || require(mode != "inventory-denied"),
                    )
                };
                assert_eq!(response.is_ok(), mode == "inventory");
                if let Ok(value) = response {
                    assert_ne!(receipt, value);
                    ok(peer.send(&window, &super::super::close(value)));
                }
                drop(peer);
                assert!(ok(child.wait()).success());
                continue;
            }
            let response = session.submit(&peer, &window, &data, &binding);
            let response = if mode.starts_with("dispatch") {
                let receipt = ok(response);
                let scope = if mode == "dispatch-stale" {
                    data.dispatch
                } else {
                    receipt
                };
                let record = if mode == "dispatch-replaced" { 5 } else { 6 };
                dispatch::submit(
                    &peer,
                    &window,
                    &data,
                    scope,
                    ComponentDigest::from_bytes([record; 32]),
                    || match mode {
                        "dispatch-denied" => Err(unavailable()),
                        "dispatch-expired" => window.restrict(0),
                        _ => Ok(()),
                    },
                )
                .map(|(receipt, _)| receipt)
            } else {
                response
            };
            assert_eq!(
                response.is_ok(),
                matches!(mode, "accepted" | "stale-close" | "dispatch")
            );
            if let Ok(receipt) = response {
                let close = if mode == "stale-close" {
                    super::super::DONE.into()
                } else {
                    super::super::close(receipt)
                };
                ok(peer.send(&window, &close));
            } else {
                drop(peer);
                assert!(ok(child.wait()).success());
                continue;
            }
            assert!(ok(child.wait()).success());
            assert!(peer.send(&window, mode).is_err());
        }
    }
}
