//! One shot, on the same credential-checked connection as the reservation.
//! A review receipt by itself cannot advance either endpoint. The worker
//! obtains a final release after its own qualification and native probes.
//! Digests bind the transcript. Only the pinned peers authenticate messages.
use super::{
    BacklightReservationReview, ComponentDigest, Digest, Peer, Sha256, Window, challenge, require,
    unavailable,
};
use crate::owner::unix_ms;
use std::cell::Cell;

const OFFER: &str = "linura.backlight.offer.v1 ";
const READY: &str = "linura.backlight.prepared.v1 ";
const SPEND: &str = "linura.backlight.spend.v1 ";
const ACK: &str = "linura.backlight.ack.v1 ";

fn digest(value: &str) -> Result<ComponentDigest, String> {
    let d = ComponentDigest::parse_hex(value).map_err(|_| unavailable())?;
    require(d.to_hex() == value && d != ComponentDigest::from_bytes([0; 32]))?;
    Ok(d)
}

fn hash(packet: &str) -> ComponentDigest {
    ComponentDigest::from_bytes(Sha256::digest(packet.as_bytes()).into())
}

fn offer(receipt: ComponentDigest, enrollment: ComponentDigest) -> String {
    format!("{OFFER}{receipt} {enrollment}")
}

fn ready(offer: &str, nonce: ComponentDigest) -> String {
    format!("{READY}{} {nonce}", hash(offer))
}

fn spend(ready: &str) -> String {
    format!("{SPEND}{}", hash(ready))
}

fn ack(spend: &str, at: u64) -> String {
    format!("{ACK}{} {at}", hash(spend))
}

fn result(message: &str, spend: &str, earliest: u64, now: u64) -> Result<u64, String> {
    let (_, value) = message.rsplit_once(' ').ok_or_else(unavailable)?;
    let at = value.parse::<u64>().map_err(|_| unavailable())?;
    require((earliest..=now).contains(&at) && message == ack(spend, at))?;
    Ok(at)
}

pub(super) fn submit(
    worker: &Peer,
    window: &Window,
    review: &BacklightReservationReview,
    receipt: ComponentDigest,
    enrollment: ComponentDigest,
    revalidate: impl FnOnce() -> Result<(), String>,
) -> Result<(ComponentDigest, u64), String> {
    window.restrict(review.expires_unix_ms)?;
    require(enrollment != ComponentDigest::from_bytes([0; 32]))?;
    submit_once(worker, window, offer(receipt, enrollment), revalidate)
}

// The diagnostic uses the same one-use release and acknowledgement as
// dispatch. Its request has a disjoint domain and carries no enrollment,
// target, brightness value, authority or executable operation.
fn inventory_request(receipt: ComponentDigest) -> String {
    format!("linura.backlight.inventory.v1 {receipt}")
}

pub(super) fn submit_inventory(
    worker: &Peer,
    window: &Window,
    receipt: ComponentDigest,
    check: impl FnOnce() -> Result<(), String>,
) -> Result<ComponentDigest, String> {
    submit_once(worker, window, inventory_request(receipt), check).map(|(digest, _)| digest)
}

pub(super) fn submit_once(
    worker: &Peer,
    window: &Window,
    request: String,
    revalidate: impl FnOnce() -> Result<(), String>,
) -> Result<(ComponentDigest, u64), String> {
    submit_interlocked(worker, window, request, revalidate, |()| Ok(()))
}

pub(super) fn submit_interlocked<T>(
    worker: &Peer,
    window: &Window,
    request: String,
    revalidate: impl FnOnce() -> Result<T, String>,
    interlock: impl FnOnce(T) -> Result<(), String>,
) -> Result<(ComponentDigest, u64), String> {
    worker.require_waiting(window)?;
    worker.send(window, &request)?;
    let prepared = worker.receive(window)?;
    let (_, raw) = prepared.rsplit_once(' ').ok_or_else(unavailable)?;
    require(prepared == ready(&request, digest(raw)?))?;
    let pending = revalidate()?;
    worker.require_waiting(window)?;
    let release = spend(&prepared);
    let earliest = unix_ms()?;
    worker.send(window, &release)?;
    interlock(pending)?;
    let reply = worker.receive(window)?;
    let at = result(&reply, &release, earliest, unix_ms()?)?;
    worker.require_waiting(window)?;
    Ok((hash(&reply), at))
}

pub(super) fn accept(
    control: &Peer,
    window: &Window,
    review: &BacklightReservationReview,
    receipt: ComponentDigest,
    revalidate: impl Fn() -> Result<(), String>,
    dispatch: impl FnOnce(
        &BacklightReservationReview,
        ComponentDigest,
        &dyn Fn() -> Result<(), String>,
        &dyn Fn() -> Result<(), String>,
    ) -> Result<u64, String>,
) -> Result<ComponentDigest, String> {
    window.restrict(review.expires_unix_ms)?;
    let request = control.receive(window)?;
    let (_, raw) = request.rsplit_once(' ').ok_or_else(unavailable)?;
    let enrollment = digest(raw)?;
    require(request == offer(receipt, enrollment))?;
    accept_once(control, window, &request, revalidate, |authorize, check| {
        dispatch(review, enrollment, authorize, check)
    })
}

pub(super) fn accept_inventory(
    control: &Peer,
    window: &Window,
    receipt: ComponentDigest,
    revalidate: impl Fn() -> Result<(), String>,
    observe: impl FnOnce() -> Result<(), String>,
) -> Result<ComponentDigest, String> {
    let request = inventory_request(receipt);
    require(control.receive(window)? == request)?;
    accept_once(control, window, &request, revalidate, |release, check| {
        release()?;
        observe()?;
        check()?;
        unix_ms()
    })
}

pub(super) fn accept_once(
    control: &Peer,
    window: &Window,
    request: &str,
    revalidate: impl Fn() -> Result<(), String>,
    execute: impl FnOnce(
        &dyn Fn() -> Result<(), String>,
        &dyn Fn() -> Result<(), String>,
    ) -> Result<u64, String>,
) -> Result<ComponentDigest, String> {
    let prepared = ready(request, digest(&challenge()?)?);
    let release = spend(&prepared);
    let check = || {
        revalidate()?;
        control.require_waiting(window)
    };
    check()?;
    let consumed = Cell::new(false);
    let released = Cell::new(None);
    let authorize = || {
        require(!consumed.replace(true))?;
        check()?;
        control.send(window, &prepared)?;
        require(control.receive(window)? == release)?;
        check()?;
        released.set(Some(unix_ms()?));
        Ok(())
    };
    let at = execute(&authorize, &check)?;
    let earliest = released.get().ok_or_else(unavailable)?;
    require((earliest..=unix_ms()?).contains(&at))?;
    check()?;
    let reply = ack(&release, at);
    control.send(window, &reply)?;
    Ok(hash(&reply))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn result_binds_the_exact_enrollment_challenge_and_dispatch_instant() {
        let receipt = ComponentDigest::from_bytes([3; 32]);
        let enrollment = ComponentDigest::from_bytes([4; 32]);
        let nonce = ComponentDigest::from_bytes([5; 32]);
        let original = offer(receipt, enrollment);
        let release = spend(&ready(&original, nonce));
        let reply = ack(&release, 10);
        assert_eq!(result(&reply, &release, 10, 10), Ok(10));
        for other in [
            spend(&ready(&offer(receipt, nonce), nonce)),
            spend(&ready(&offer(nonce, enrollment), nonce)),
            spend(&ready(&original, receipt)),
            original,
        ] {
            assert!(result(&reply, &other, 10, 10).is_err());
        }
        for malformed in [
            ack(&release, 9),
            ack(&release, 11),
            reply.replace(" 10", " 010"),
            format!("{reply} 10"),
            format!("{reply}\n"),
            format!("{reply}\0"),
        ] {
            assert!(result(&malformed, &release, 10, 10).is_err());
        }
        for bad in ["0".repeat(64), "A".repeat(64), "f".repeat(63), "".into()] {
            assert!(digest(&bad).is_err());
        }
    }
}
