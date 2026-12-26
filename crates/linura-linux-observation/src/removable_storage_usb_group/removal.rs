//! A block inventory misses other functions of the same USB device. The
//! kernel port and its companion also have independent attachment lifetimes.
//! These observations can veto removal. They cannot establish electrical
//! isolation or prove that a port lost power.
use super::{KernelBlockIdentity, Path, ProviderError, fs, invalid, read_bounded};
use sha2::{Digest, Sha256};
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;

#[derive(Clone, Eq, PartialEq)]
pub(super) struct RemovalTopology {
    interface: Option<[u8; 32]>,
    ports: Option<[u8; 32]>,
}

impl RemovalTopology {
    pub(super) fn observe(root: &Path, selected: &[KernelBlockIdentity]) -> Self {
        // Unavailable facts are explicit vetoes for the operations needing
        // them. They must not be interpreted as an empty companion port.
        Self {
            interface: interface(root, selected).ok(),
            ports: ports(root).ok(),
        }
    }

    pub(super) fn complete_for(&self, power_off: bool) -> bool {
        self.interface.is_some() && (!power_off || self.ports.is_some())
    }

    pub(super) fn bind(&self, hash: &mut Sha256) {
        for fact in [self.interface, self.ports] {
            hash.update([u8::from(fact.is_some())]);
            if let Some(value) = fact {
                hash.update(value);
            }
        }
    }

    #[cfg(test)]
    pub(super) fn sample() -> Self {
        Self {
            interface: Some([1; 32]),
            ports: Some([2; 32]),
        }
    }
}

fn unknown() -> ProviderError {
    invalid("incomplete or shared USB removal scope")
}

fn attribute(root: &Path, name: &str) -> Result<String, ProviderError> {
    let value = read_bounded(&root.join(name), 32)?;
    let line = value.strip_suffix('\n').ok_or_else(unknown)?;
    if line.is_empty() || line.chars().any(char::is_control) {
        return Err(unknown());
    }
    Ok(line.to_owned())
}

fn link(parent: &Path, name: &str) -> Result<PathBuf, ProviderError> {
    let path = parent.join(name);
    if !fs::symlink_metadata(&path)
        .map_err(|_| unknown())?
        .is_symlink()
    {
        return Err(unknown());
    }
    let target = fs::canonicalize(path).map_err(|_| unknown())?;
    if !target.starts_with("/sys/devices") {
        return Err(unknown());
    }
    Ok(target)
}

fn bind_dir(hash: &mut Sha256, path: &Path) -> Result<(), ProviderError> {
    let meta = fs::symlink_metadata(path).map_err(|_| unknown())?;
    if !meta.is_dir() || meta.uid() != 0 || meta.mode() & 0o022 != 0 || meta.ino() == 0 {
        return Err(unknown());
    }
    let name = path.as_os_str().as_encoded_bytes();
    hash.update((name.len() as u64).to_be_bytes());
    hash.update(name);
    hash.update(meta.ino().to_be_bytes());
    Ok(())
}

fn storage_only(count: &str, class: &str, driver: &Path) -> bool {
    matches!(count, " 1" | "1")
        && class == "08"
        && (driver == Path::new("/sys/bus/usb/drivers/usb-storage")
            || driver == Path::new("/sys/bus/usb/drivers/uas"))
}

fn interface(root: &Path, selected: &[KernelBlockIdentity]) -> Result<[u8; 32], ProviderError> {
    let config = attribute(root, "bConfigurationValue")?;
    let value = config.parse::<u8>().map_err(|_| unknown())?;
    if value == 0 || value.to_string() != config || attribute(root, "maxchild")? != "0" {
        return Err(unknown());
    }
    let device = root
        .file_name()
        .and_then(|v| v.to_str())
        .ok_or_else(unknown)?;
    let interface = root.join(format!("{device}:{config}.0"));
    let driver = fs::canonicalize(interface.join("driver")).map_err(|_| unknown())?;
    if selected.is_empty()
        || !selected
            .iter()
            .all(|block| block.canonical_sysfs.starts_with(&interface))
        || attribute(&interface, "authorized")? != "1"
        || attribute(&interface, "bInterfaceNumber")? != "00"
        || !storage_only(
            &attribute(root, "bNumInterfaces")?,
            &attribute(&interface, "bInterfaceClass")?,
            &driver,
        )
    {
        return Err(unknown());
    }
    let mut hash = Sha256::new();
    hash.update(b"linura.storage.usb-function.v1\0");
    bind_dir(&mut hash, &interface)?;
    hash.update(driver.as_os_str().as_encoded_bytes());
    for name in [
        "bInterfaceSubClass",
        "bInterfaceProtocol",
        "bAlternateSetting",
    ] {
        let field = attribute(&interface, name)?;
        hash.update([field.len() as u8]);
        hash.update(field.as_bytes());
    }
    Ok(hash.finalize().into())
}

fn companion_clear(link_status: std::io::Result<()>, state: &str) -> bool {
    matches!(link_status, Err(e) if e.kind() == std::io::ErrorKind::NotFound)
        && state == "not attached"
}

fn unoccupied(port: &Path) -> Result<(), ProviderError> {
    // A broken link is a changing device, never an empty slot.
    let link_status = fs::symlink_metadata(port.join("device")).map(|_| ());
    if !companion_clear(link_status, &attribute(port, "state")?) {
        return Err(unknown());
    }
    Ok(())
}

fn shared_location(primary: &str, companion: &str) -> Result<u32, ProviderError> {
    if primary != companion || primary.len() != 10 {
        return Err(unknown());
    }
    let hex = primary.strip_prefix("0x").ok_or_else(unknown)?;
    if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(unknown());
    }
    u32::from_str_radix(hex, 16)
        .ok()
        .filter(|v| *v != 0)
        .ok_or_else(unknown)
}

fn ports(root: &Path) -> Result<[u8; 32], ProviderError> {
    let port = link(root, "port")?;
    let companion = link(&port, "peer")?;
    if port == companion || link(&companion, "peer")? != port || link(&port, "device")? != root {
        return Err(unknown());
    }
    unoccupied(&companion)?;
    let mut hash = Sha256::new();
    hash.update(b"linura.storage.usb-ports.v1\0");
    for path in [&port, &companion] {
        bind_dir(&mut hash, path)?;
        if attribute(path, "connect_type")? != "hotplug"
            || attribute(path, "over_current_count")? != "0"
        {
            return Err(unknown());
        }
    }
    let location = shared_location(
        &attribute(&port, "location")?,
        &attribute(&companion, "location")?,
    )?;
    hash.update(location.to_be_bytes());
    unoccupied(&companion)?;
    if link(root, "port")? != port
        || link(&port, "device")? != root
        || link(&port, "peer")? != companion
        || link(&companion, "peer")? != port
    {
        return Err(unknown());
    }
    Ok(hash.finalize().into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_single_kernel_storage_function_can_be_reviewed() {
        let driver = Path::new("/sys/bus/usb/drivers/usb-storage");
        assert!(storage_only(" 1", "08", driver));
        assert!(storage_only(
            "1",
            "08",
            Path::new("/sys/bus/usb/drivers/uas")
        ));
        for other in [" 0", " 2", "10", "01", "1\n", ""] {
            assert!(!storage_only(other, "08", driver));
        }
        for other in ["03", "09", "ff", "8", "00"] {
            assert!(!storage_only(" 1", other, driver));
        }
        assert!(!storage_only(" 1", "08", Path::new("/tmp/usb-storage")));
    }

    #[test]
    fn companion_requires_matching_physical_location_and_a_positive_empty_state() {
        use std::io::ErrorKind;
        let absent = || Err(ErrorKind::NotFound.into());
        assert!(companion_clear(absent(), "not attached"));
        assert!(!companion_clear(Ok(()), "not attached"));
        assert!(!companion_clear(
            Err(ErrorKind::PermissionDenied.into()),
            "not attached"
        ));
        for state in ["configured", "suspended", "attached", ""] {
            assert!(!companion_clear(absent(), state));
        }
        let location = "0x00000011";
        assert_eq!(shared_location(location, location), Ok(17));
        assert!(shared_location(location, "0x00000012").is_err());
        for omitted in ["0x00000000", "", "11", "0x+0000011", "0x000000xx"] {
            assert!(shared_location(omitted, omitted).is_err());
        }
    }

    #[test]
    fn missing_companion_scope_blocks_power_and_changes_generation() {
        let mut sample = RemovalTopology::sample();
        let digest = |v: &RemovalTopology| {
            let mut h = Sha256::new();
            v.bind(&mut h);
            h.finalize()
        };
        let original = digest(&sample);
        assert!(sample.complete_for(true));
        sample.ports = None;
        assert_ne!(digest(&sample), original);
        assert!(!sample.complete_for(true));
        assert!(sample.complete_for(false));
        sample.interface = None;
        assert!(!sample.complete_for(false));
        assert!(!sample.complete_for(true));
    }
}
