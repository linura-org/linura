//! Guest-only, ordinary-user observation. No execution endpoint, policy
//! interaction, private worker credentials, device I/O or activation switch.
#![forbid(unsafe_code)]
use linura_linux_observation::removable_storage_kernel_device::{
    QuarantinedStorage, StorageAccessWatch, StorageLockObservation, UsbDefaults,
    observe_storage_locks, observe_usb_defaults,
};
use linura_linux_observation::removable_storage_namespace::{
    MountNamespaceIdentity, inspect_inventory_namespace, inspect_same_mount_namespace,
};
use linura_linux_observation::removable_storage_native::{
    ReadOnlyStorageInventory, observe_native_udisks_inventory,
};
use linura_linux_session::{OriginalStorageBus, StoragePolicyAction, StoragePolicyObservation};
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

const BUDGET: Duration = Duration::from_secs(2);
const CHANNEL: &str = "/run/linura-s21-storage";

fn receive<const N: usize>(peer: &mut UnixStream) -> Result<[u8; N], String> {
    let mut bytes = [0; N];
    peer.read_exact(&mut bytes)
        .map_err(|_| "incomplete guest request")?;
    Ok(bytes)
}
fn send(peer: &mut UnixStream, data: &[u8]) -> Result<(), String> {
    peer.write_all(data)
        .map_err(|_| "guest observer disconnected".into())
}
fn owner(peer: &mut UnixStream) -> Result<String, String> {
    let n = usize::from(receive::<1>(peer)?[0]);
    if !(4..=128).contains(&n) {
        return Err("invalid owner length".into());
    }
    let mut bytes = vec![0; n];
    peer.read_exact(&mut bytes)
        .map_err(|_| "incomplete owner")?;
    String::from_utf8(bytes).map_err(|_| "invalid owner".into())
}

fn sender(peer: &mut UnixStream, bus: &OriginalStorageBus) -> Result<(), String> {
    let name = bus.sender().as_bytes();
    send(
        peer,
        &[u8::try_from(name.len()).map_err(|_| "invalid subject")?],
    )?;
    send(peer, name)
}

// The guest supervisor selects by kernel USB serial. The ordinary login
// receives no device number, object path or namespace hint. Require one
// unconfigured blank disk on the USB drive, even if a sibling looks harmless.
fn disposable(inventory: &ReadOnlyStorageInventory) -> Result<(u64, u64, &str, &str), String> {
    let mut drives = inventory
        .drives
        .iter()
        .filter(|d| d.connection_bus == "usb" && d.removable && d.media_available);
    let drive = drives.next().ok_or("missing disposable drive")?;
    let mut blocks = inventory
        .blocks
        .iter()
        .filter(|b| b.drive.as_ref() == Some(&drive.path));
    let block = blocks.next().ok_or("missing disposable disk")?;
    if drives.next().is_some()
        || blocks.next().is_some()
        || block.extent.size != 67108864
        || block.extent.offset.is_some()
        || block.partition_table.is_some()
        || block.partition_number.is_some()
        || block.content_identity.is_none()
        || block.has_filesystem
        || !block.mount_points.is_empty()
        || block.crypto_backing_device.is_some()
        || block.mdraid.is_some()
        || block.mdraid_member.is_some()
        || block.device_number == 0
    {
        return Err("unverified blank USB inventory".into());
    }
    Ok((
        block.device_number,
        block.extent.size,
        &block.path,
        &drive.path,
    ))
}

fn inventory_binding(
    inventory: &ReadOnlyStorageInventory,
    subject: &str,
    (device, size, block, drive): (u64, u64, &str, &str),
    ns: MountNamespaceIdentity,
) -> linura_transaction::ContentDigest {
    linura_transaction::digest_parts(
        "linura.s21.guest.inventory.v1",
        [
            inventory.unique_owner.as_bytes(),
            subject.as_bytes(),
            block.as_bytes(),
            drive.as_bytes(),
            &device.to_be_bytes(),
            &size.to_be_bytes(),
            &ns.device.to_be_bytes(),
            &ns.inode.to_be_bytes(),
        ],
    )
}

fn inventory_sample(
    peer: &mut UnixStream,
    bus: &OriginalStorageBus,
    expected_owner: &str,
) -> Result<(u64, MountNamespaceIdentity), String> {
    let view =
        || inspect_inventory_namespace().map_err(|_| "unverified observer inventory namespace");
    let before = view()?;
    let inventory = observe_native_udisks_inventory()
        .map_err(|_| "unavailable native ObjectManager inventory")?;
    let (device, size, block, drive) = disposable(&inventory)?;
    // Independently exercise the unchanged strict observer. A systemd
    // automount stack must be denied for managed use even if unrelated.
    let mode = match inspect_same_mount_namespace(std::process::id()) {
        Ok(strict)
            if !before.stacked()
                && strict.namespace == before.namespace
                && strict.mount_view.mount_points(device).is_none() =>
        {
            b'U'
        }
        Err(linura_provider_sdk::ProviderError::InvalidState(reason))
            if before.stacked() && reason == "ambiguous stacked mount point" =>
        {
            b'S'
        }
        _ => return Err("unexpected strict namespace disposition".into()),
    };
    // The boot-attached fixture lacks pre-admission. Require a positive
    // automatic-policy observation, never a generic failure reading sysfs.
    if observe_usb_defaults(device) != Ok(UsbDefaults::Automatic)
        || inventory.unique_owner != expected_owner
        || before.contains_device(device)
        || before != view()?
    {
        return Err("disposable inventory or namespace changed".into());
    }
    let ns = before.namespace;
    let digest = inventory_binding(&inventory, bus.sender(), (device, size, block, drive), ns);
    sender(peer, bus)?;
    send(peer, digest.hex().as_bytes())?;
    send(peer, &[mode])?;
    Ok((device, ns))
}

fn policies(
    bus: &OriginalStorageBus,
    target: &str,
) -> Result<[StoragePolicyObservation; 3], String> {
    use StoragePolicyAction::{Eject, Mount, PowerOff, Unmount};
    // One acquisition budget for the complete advisory matrix. Do not query
    // unmount-others as a substitute for missing ownership.
    let deadline = Instant::now() + BUDGET;
    let mount = bus.inspect_before(Mount, target, deadline)?;
    let eject = bus.inspect_before(Eject, target, deadline)?;
    let power = bus.inspect_before(PowerOff, target, deadline)?;
    if !matches!(bus.inspect_before(Unmount, target, deadline),Err(e) if e == "unmount requires independent native mount ownership")
        || Instant::now() >= deadline
    {
        return Err("unproven unmount ownership was not refused".into());
    }
    Ok([mount, eject, power])
}

fn access_challenges(peer: &mut UnixStream, device: u64, samples: usize) -> Result<(), String> {
    let mut access = StorageAccessWatch::pin(device, Instant::now() + Duration::from_secs(20))
        .map_err(|_| "unavailable raw device watch")?;
    for _ in 0..samples {
        if receive::<1>(peer)? != *b"?" {
            return Err("invalid lock challenge".into());
        }
        let result = observe_storage_locks(device).map_err(|_| "unavailable lock evidence")?;
        let lock = match result {
            StorageLockObservation::NoConflictObserved => b'0',
            StorageLockObservation::DeviceNode => b'D',
            StorageLockObservation::Filesystem => b'F',
        };
        let opened = access
            .observed_open()
            .map_err(|_| "lost raw access evidence")?;
        send(peer, &[lock, if opened { b'B' } else { b'0' }])?;
    }
    Ok(())
}

fn main() -> Result<(), String> {
    let uid = rustix::process::getuid().as_raw();
    if uid == 0 || uid != rustix::process::geteuid().as_raw() {
        return Err("requires ordinary graphical login".into());
    }
    let mut args = std::env::args_os().skip(1);
    if let Some(mode) = args.next() {
        let bus = args.next().and_then(|b| b.to_str()?.parse::<u16>().ok());
        if args.next().is_some() {
            return Err("unsupported observation".into());
        }
        let bus = bus.ok_or("invalid USB bus")?;
        if mode == "--review-quarantine" {
            let deadline = Instant::now() + BUDGET;
            let (held, generation) =
                linura_linux_observation::removable_storage_native::QuarantineReview::begin(
                    bus, 1, deadline,
                )
                .and_then(|(first, _)| first.review(deadline))
                .map_err(|_| "quarantine observer unavailable")?;
            held.finish(deadline)
                .map_err(|_| "quarantine review changed")?;
            println!("{generation}");
            return Ok(());
        }
        if mode != "--quarantine" {
            return Err("unsupported observation".into());
        }
        let (held, generation) = QuarantinedStorage::observe(bus, 1, Instant::now() + BUDGET)
            .and_then(QuarantinedStorage::review)
            .map_err(|_| "quarantined attachment unavailable")?;
        held.finish_review(bus, 1, Instant::now() + BUDGET)
            .map_err(|_| "quarantined attachment changed")?;
        println!("{generation}");
        return Ok(());
    }
    let mut peer = UnixStream::connect(CHANNEL).map_err(|_| "missing guest observer")?;
    let timeout = Some(Duration::from_secs(20));
    peer.set_read_timeout(timeout)
        .and_then(|()| peer.set_write_timeout(timeout))
        .map_err(|_| "missing guest deadline")?;
    let first = owner(&mut peer)?;
    let bus = OriginalStorageBus::connect(uid, Instant::now() + BUDGET)?;
    let original = policies(&bus, &first)?;
    let (device, namespace) = inventory_sample(&mut peer, &bus, &first)?;
    // The guest sends the same challenge each time. It checks the observed
    // state, and never tells us which lock outcome to return.
    access_challenges(&mut peer, device, 4)?;
    // A new watch must be clear before a short open in a separate
    // namespace. Reusing the first veto would hide a missed event.
    access_challenges(&mut peer, device, 2)?;
    if policies(&bus, &first)? != original {
        return Err("policy observation changed".into());
    }
    send(&mut peer, b"=")?;
    let second = owner(&mut peer)?;
    if second == first
        || !matches!(policies(&bus, &second), Err(e) if e == "pinned UDisks2 invocation replaced")
    {
        return Err("missing specific replacement refusal".into());
    }
    let fresh = OriginalStorageBus::connect(uid, Instant::now() + BUDGET)?;
    if fresh.sender() == bus.sender()
        || fresh.bus_guid() != bus.bus_guid()
        || policies(&fresh, &second)?[0].provider_generation() == original[0].provider_generation()
    {
        return Err("new observation inherited stale service".into());
    }
    if inventory_sample(&mut peer, &fresh, &second)? != (device, namespace) {
        return Err("replaced device or login namespace".into());
    }
    // Both connections stay alive until their kernel credentials have
    // been verified by the guest and the original PAM session rechecked.
    if receive::<1>(&mut peer)? != *b"+" {
        return Err("guest rejected login".into());
    }
    send(&mut peer, b"+")
}

#[cfg(test)]
mod tests {
    use super::*;
    use linura_linux_observation::removable_storage_native::{
        BlockExtent, ReadOnlyBlock, ReadOnlyDrive,
    };

    #[test]
    fn guest_inventory_requires_one_blank_device_and_matches_supervisor_encoding()
    -> Result<(), String> {
        let drive = ReadOnlyDrive {
            media_detected: 1,
            path: "/org/freedesktop/UDisks2/drives/usb".into(),
            removable: true,
            media_available: true,
            ejectable: false,
            can_power_off: false,
            seat: "seat0".into(),
            connection_bus: "usb".into(),
            sibling_id: "test".into(),
        };
        let block = ReadOnlyBlock {
            extent: BlockExtent {
                size: 67108864,
                offset: None,
                read_only: false,
            },
            filesystem_type: None,
            content_identity: Some([1; 32]),
            path: "/org/freedesktop/UDisks2/block_devices/sdb".into(),
            drive: Some(drive.path.clone()),
            device_number: 2064,
            hint_system: false,
            hint_ignore: false,
            crypto_backing_device: None,
            mdraid: None,
            mdraid_member: None,
            partition_table: None,
            mount_points: vec![],
            has_filesystem: false,
            partition_number: None,
        };
        let mut inventory = ReadOnlyStorageInventory {
            unique_owner: ":1.23".into(),
            drives: vec![drive],
            blocks: vec![block.clone()],
        };
        let ns = MountNamespaceIdentity {
            device: 4,
            inode: 4026531841,
        };
        let digest = inventory_binding(&inventory, ":1.81", disposable(&inventory)?, ns);
        // Shared known-answer vector with the independent Python guest check.
        assert_eq!(
            digest.hex(),
            "aba2273cf82365a5482209804d187eed7558f5a85b59eec20a4270b3ea9fae2c"
        );
        inventory.blocks.push(block.clone());
        assert!(disposable(&inventory).is_err());
        for other in [
            ReadOnlyBlock {
                content_identity: None,
                ..block.clone()
            },
            ReadOnlyBlock {
                has_filesystem: true,
                ..block.clone()
            },
            ReadOnlyBlock {
                mount_points: vec!["/".into()],
                ..block.clone()
            },
            ReadOnlyBlock {
                partition_number: Some(1),
                ..block.clone()
            },
            ReadOnlyBlock {
                drive: None,
                ..block
            },
        ] {
            inventory.blocks = vec![other];
            assert!(disposable(&inventory).is_err());
        }
        Ok(())
    }
}
