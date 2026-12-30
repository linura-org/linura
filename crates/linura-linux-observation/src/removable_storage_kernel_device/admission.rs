//! Current USB defaults are a veto only. Even two closed reads cannot
//! establish what happened before insertion or exclude a transient change.
use super::{PinnedAttribute, ProviderError, canonical_sysfs, invalid, read_bounded};
use crate::removable_storage_usb_group::usb_device_parent;
use std::path::Path;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UsbDefaults {
    Automatic,
    Closed,
}

fn unavailable() -> ProviderError {
    invalid("no verified direct USB admission policy")
}

impl UsbDefaults {
    fn parse(device: &str, interface: &str) -> Result<Self, ProviderError> {
        match (device, interface) {
            ("0\n", "0\n") => Ok(Self::Closed),
            ("1\n", "1\n") => Ok(Self::Automatic),
            _ => Err(unavailable()),
        }
    }

    pub(super) fn require_closed(self) -> Result<(), ProviderError> {
        (self == Self::Closed).then_some(()).ok_or_else(unavailable)
    }
}

// The profile requires default denial in usbcore itself. A current hub
// value written after enumeration cannot satisfy the boot prerequisite.
// Treat boot inputs as vetoes. They cannot authenticate the boot chain.
fn boot_policy(raw: &str) -> Result<(), ProviderError> {
    let line = raw.strip_suffix('\n').ok_or_else(unavailable)?;
    if line.len() >= 2048
        || line
            .bytes()
            .any(|b| !matches!(b, b' '..=b'~') || matches!(b, b'"' | b'\\' | b'\''))
    {
        return Err(unavailable());
    }
    let mut deny = false;
    let mut profile = false;
    for arg in line.split_ascii_whitespace() {
        if arg == "--" {
            return Err(unavailable());
        }
        let name = arg.split_once('=').map_or(arg, |(key, _)| key);
        match name.replace('-', "_").as_str() {
            "usbcore.authorized_default" if !deny && arg == "usbcore.authorized_default=0" => {
                deny = true
            }
            "linura.storage_guard" if !profile && arg == "linura.storage_guard=quarantine-v1" => {
                profile = true
            }
            "usbcore.authorized_default"
            | "linura.storage_guard"
            | "rd.linura.storage_guard"
            | "rd.usbcore.authorized_default" => return Err(unavailable()),
            _ => {}
        }
    }
    (deny && profile).then_some(()).ok_or_else(unavailable)
}

pub(super) fn pin_boot_policy() -> Result<PinnedAttribute, ProviderError> {
    boot_policy(&read_bounded(Path::new("/proc/cmdline"), 2048)?)?;
    PinnedAttribute::pin(
        "/sys/module/usbcore/parameters/authorized_default".into(),
        "0\n".into(),
    )
}

fn direct_hub(device: &Path) -> Result<(&Path, u16), ProviderError> {
    let hub = device.parent().ok_or_else(unavailable)?;
    let name = |p: &Path| p.file_name().and_then(|n| n.to_str()).map(str::to_owned);
    let bus = name(hub)
        .and_then(|h| h.strip_prefix("usb")?.parse::<u16>().ok())
        .filter(|n| *n != 0)
        .ok_or_else(unavailable)?;
    let node = name(device).ok_or_else(unavailable)?;
    let port = node
        .strip_prefix(&format!("{bus}-"))
        .and_then(|s| s.parse::<u8>().ok())
        .filter(|n| (1..=31).contains(n))
        .ok_or_else(unavailable)?;
    if !hub.starts_with("/sys/devices")
        || !hub.ends_with(format!("usb{bus}"))
        || node != format!("{bus}-{port}")
    {
        return Err(unavailable());
    }
    Ok((hub, bus))
}

// xHCI exposes separate USB 2 and USB 3 root hubs. Checking only the
// selected bus would miss both a permissive peer and unrelated input on
// the same controller. Never infer an empty bus from a failed enumeration.
pub(super) fn children(
    root: &Path,
    relevant: impl Fn(&str) -> bool,
) -> Result<Vec<String>, ProviderError> {
    use rustix::fs::{Dir, FileType};
    let file = super::open_kernel_entry(root, true)?;
    let mut entries = Dir::read_from(&file).map_err(|_| unavailable())?;
    let mut result = Vec::new();
    for _ in 0..256 {
        let Some(entry) = entries.read() else {
            result.sort_unstable();
            return Ok(result);
        };
        let entry = entry.map_err(|_| unavailable())?;
        let name = entry.file_name().to_str().map_err(|_| unavailable())?;
        if !matches!(name, "." | "..") && relevant(name) {
            if entry.file_type() != FileType::Directory {
                return Err(unavailable());
            }
            result.push(name.to_owned());
        }
    }
    Err(unavailable())
}

fn buses(names: &[String], selected: u16) -> Result<[u16; 2], ProviderError> {
    let [a, b] = names else {
        return Err(unavailable());
    };
    let bus = |name: &str| {
        name.strip_prefix("usb")
            .and_then(|v| v.parse::<u16>().ok())
            .filter(|&n| n > 0 && name == format!("usb{n}"))
            .ok_or_else(unavailable)
    };
    let pair = [bus(a)?, bus(b)?];
    if pair[0] == pair[1] || !pair.contains(&selected) {
        return Err(unavailable());
    }
    Ok(pair)
}

fn only_selected(names: &[String], bus: u16, device: Option<&str>) -> bool {
    let interface = format!("{bus}-0:1.0");
    match (names, device) {
        ([root], None) => root == &interface,
        ([root, child], Some(expected)) => root == &interface && child == expected,
        _ => false,
    }
}

fn inventory(device: &Path) -> Result<[u16; 2], ProviderError> {
    let (selected, bus) = direct_hub(device)?;
    let controller = selected.parent().ok_or_else(unavailable)?;
    let names = children(controller, |n| n.starts_with("usb"))?;
    let pair = buses(&names, bus)?;
    let child = device
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(unavailable)?;
    for hub in pair {
        let root = controller.join(format!("usb{hub}"));
        let nodes = children(&root, |n| {
            n.as_bytes().first().is_some_and(u8::is_ascii_digit)
        })?;
        if !only_selected(&nodes, hub, (hub == bus).then_some(child)) {
            return Err(unavailable());
        }
    }
    Ok(pair)
}

pub(super) struct Controller {
    pub(super) buses: [u16; 2],
    pins: Vec<PinnedAttribute>,
}
impl Controller {
    pub(super) fn monitor(
        &self,
        writes: &super::activity::PolicyWrites,
    ) -> Result<(), ProviderError> {
        for pin in &self.pins {
            pin.monitor(writes)?;
        }
        Ok(())
    }

    pub(super) fn check(&self, device: &Path) -> Result<(), ProviderError> {
        for pin in &self.pins {
            pin.check()?;
        }
        if inventory(device)? != self.buses {
            return Err(unavailable());
        }
        Ok(())
    }
}

pub(super) fn sample(device: &Path) -> Result<(UsbDefaults, Controller), ProviderError> {
    let (defaults, mut controller) = sample_controller(device)?;
    controller.pins.push(PinnedAttribute::pin(
        device.join("authorized"),
        "1\n".into(),
    )?);
    controller.check(device)?;
    Ok((defaults, controller))
}

pub(super) fn sample_controller(device: &Path) -> Result<(UsbDefaults, Controller), ProviderError> {
    let (hub, bus) = direct_hub(device)?;
    let controller = hub.parent().ok_or_else(unavailable)?;
    let buses = inventory(device)?;
    let mut pins = vec![
        PinnedAttribute::pin(controller.join("class"), "0x0c0330\n".into())?,
        PinnedAttribute::pin(device.join("busnum"), format!("{bus}\n"))?,
    ];
    let mut defaults = None;
    for n in buses {
        let root = controller.join(format!("usb{n}"));
        let dev = root.join("authorized_default");
        let iface = root.join("interface_authorized_default");
        let d = read_bounded(&dev, 2)?;
        let i = read_bounded(&iface, 2)?;
        let policy = UsbDefaults::parse(&d, &i)?;
        if defaults
            .replace(policy)
            .is_some_and(|other| other != policy)
        {
            return Err(unavailable());
        }
        pins.push(PinnedAttribute::pin(root.join("busnum"), format!("{n}\n"))?);
        pins.push(PinnedAttribute::pin(dev, d)?);
        pins.push(PinnedAttribute::pin(iface, i)?);
    }
    let held = Controller { buses, pins };
    held.check(device)?;
    Ok((defaults.ok_or_else(unavailable)?, held))
}

/// Inspect both root hubs of a dedicated xHCI controller for a kernel disk.
/// This is neither historical admission evidence nor authority to release.
pub fn observe_usb_defaults(device: u64) -> Result<UsbDefaults, ProviderError> {
    let disk = canonical_sysfs(device)?;
    let seq = read_bounded(&disk.join("diskseq"), 24)?;
    let held = PinnedAttribute::whole_disk(device, super::number(&seq)?)?;
    let (defaults, _pins) = sample(&usb_device_parent(&disk)?)?;
    held.check()?;
    Ok(defaults)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn managed_storage_requires_unambiguous_kernel_and_profile_defaults() {
        let args = include_str!(
            "../../../../packaging/arch/archiso/airootfs/usr/lib/linura/storage/quarantine.cmdline"
        );
        assert!(boot_policy(&format!("root=UUID=123 rw {args}")).is_ok());
        let valid = args.trim_end();
        for bad in [
            "usbcore.authorized_default=0\n".into(),
            "linura.storage_guard=quarantine-v1\n".into(),
            format!("{valid} usbcore.authorized-default=1\n"),
            format!("usbcore.authorized_default=0 {args}"),
            format!("{valid} linura.storage-guard=off\n"),
            format!("rd.linura.storage_guard=off {args}"),
            format!("init=\"{valid}\"\n"),
            format!("-- {args}"),
            format!("{} {args}", "x".repeat(2048)),
            format!("{valid}\n\n"),
            valid.to_owned(),
        ] {
            assert!(boot_policy(&bad).is_err());
        }
    }

    #[test]
    fn both_root_hubs_must_be_accounted_for_without_foreign_children() {
        let pair =
            |items: &[&str]| buses(&items.iter().map(|n| n.to_string()).collect::<Vec<_>>(), 2);
        assert_eq!(pair(&["usb1", "usb2"]).ok(), Some([1, 2]));
        for bad in [
            &["usb2"][..],
            &["usb1", "usb3"],
            &["usb2", "usb2"],
            &["usb2", "usb03"],
            &["usb1", "usb2", "usb3"],
        ] {
            assert!(pair(bad).is_err());
        }
        let root = "2-0:1.0".to_owned();
        let disk = "2-1".to_owned();
        assert!(only_selected(std::slice::from_ref(&root), 2, None));
        assert!(only_selected(&[root.clone(), disk.clone()], 2, Some("2-1")));
        assert!(!only_selected(&[root.clone(), disk.clone()], 2, None));
        assert!(!only_selected(
            &[root.clone(), disk.clone()],
            2,
            Some("2-2")
        ));
        assert!(!only_selected(&[root, disk, "2-2".into()], 2, Some("2-1")));
        assert!(!only_selected(&[], 2, None));
    }

    #[test]
    fn only_explicit_device_and_interface_deny_survive_the_veto() {
        for d in ["0\n", "1\n", "2\n", "0", "00\n", "0\n1\n", ""] {
            for i in ["0\n", "1\n", "2\n", "", " 0\n"] {
                let observed = UsbDefaults::parse(d, i);
                assert_eq!(
                    observed == Ok(UsbDefaults::Automatic),
                    (d, i) == ("1\n", "1\n")
                );
                assert_eq!(
                    observed.and_then(UsbDefaults::require_closed).is_ok(),
                    (d, i) == ("0\n", "0\n")
                );
            }
        }
    }
    #[test]
    fn reject_hubs_compound_paths_and_ambiguous_controller_names() {
        let root = Path::new("/sys/devices/pci0000:00/usb2");
        assert_eq!(direct_hub(&root.join("2-1")), Ok((root, 2)));
        for name in [
            "1-1",
            "2-0",
            "2-01",
            "2-32",
            "2-1.2",
            "2-1:1.0",
            "2-1/2-1.1",
            "usb2",
        ] {
            assert!(direct_hub(&root.join(name)).is_err());
        }
        assert!(direct_hub(Path::new("/sys/devices/usb02/2-1")).is_err());
    }
}
