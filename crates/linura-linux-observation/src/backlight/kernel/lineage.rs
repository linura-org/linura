//! Additional native continuity requirements for the protected worker.
//! The kernel's PCI and EDID data can detect substitutions. Neither supplies
//! a unique device generation, seat assignment or calibrated visibility floor.
use super::panel::{Attribute, CHANGED};
use super::{File, KernelBacklightError as Error, parse_native_value};
use std::path::{Path, PathBuf};

pub(super) struct Lineage {
    nodes: Vec<(Attribute, Vec<u8>)>,
    driver: Driver,
}

// The PCI uevent carries a name, which can survive driver replacement.
// Bind the loaded module itself, including its reverse PCI registration.
// A build ID identifies an image, never package authenticity or calibration.
struct Driver {
    gpu: PathBuf,
    name: String,
    module: PathBuf,
}

impl Driver {
    fn capture(gpu: &Path, name: &str) -> Result<Self, Error> {
        let module = gpu
            .join("driver/module")
            .canonicalize()
            .map_err(|_| CHANGED)?;
        let driver = Self {
            gpu: gpu.to_owned(),
            name: name.to_owned(),
            module,
        };
        driver.verify()?;
        Ok(driver)
    }

    fn verify(&self) -> Result<(), Error> {
        let driver = Path::new("/sys/bus/pci/drivers").join(&self.name);
        let canonical = |path: PathBuf| path.canonicalize().map_err(|_| CHANGED);
        let slot = self.gpu.file_name().ok_or(CHANGED)?;
        if self.module.parent() != Some(Path::new("/sys/module"))
            || !self
                .module
                .file_name()
                .and_then(|v| v.to_str())
                .is_some_and(super::valid_device_name)
            || canonical(self.gpu.join("driver"))? != driver
            || canonical(driver.join(slot))? != self.gpu
            || canonical(driver.join("module"))? != self.module
            || canonical(
                self.module
                    .join("drivers")
                    .join(format!("pci:{}", self.name)),
            )? != driver
        {
            return Err(CHANGED);
        }
        Ok(())
    }
}

fn check_build_id(note: &[u8]) -> Result<(), Error> {
    // Exactly one native-endian GNU NT_GNU_BUILD_ID note. The supported
    // kernel module formats have a 16, 20 or 32 byte opaque identifier.
    let word = |offset| -> Result<u32, Error> {
        let bytes = note.get(offset..offset + 4).ok_or(CHANGED)?;
        Ok(u32::from_ne_bytes(bytes.try_into().map_err(|_| CHANGED)?))
    };
    if !matches!(note.len(), 32 | 36 | 48)
        || word(0)? != 4
        || word(4)? as usize != note.len() - 16
        || word(8)? != 3
        || &note[12..16] != b"GNU\0"
        || note[16..].iter().all(|&b| b == 0)
    {
        return Err(CHANGED);
    }
    Ok(())
}

impl Lineage {
    pub(super) fn capture(sys: &File, card: &Path, panel: &Path) -> Result<Self, Error> {
        let gpu = card.parent().and_then(Path::parent).ok_or(CHANGED)?;
        let slot = gpu.file_name().and_then(|s| s.to_str()).ok_or(CHANGED)?;
        if Path::new("/sys/bus/pci/devices")
            .join(slot)
            .canonicalize()
            .map_err(|_| CHANGED)?
            != gpu
        {
            return Err(CHANGED);
        }
        let mut nodes = Vec::new();
        // An unsuccessful suspend can also interrupt display access.
        for counter in ["success", "fail"] {
            let node = Attribute::pin(sys, Path::new("/sys/power/suspend_stats").join(counter))?;
            let value = node.read()?;
            parse_native_value(&value)?;
            nodes.push((node, value));
        }
        let pci = Attribute::pin(sys, gpu.join("uevent"))?;
        let fields = pci.read_bounded(2048)?;
        let driver = Driver::capture(gpu, check_pci(slot, &fields)?)?;
        let state = Attribute::pin(sys, driver.module.join("initstate"))?;
        nodes.push((state, b"live\n".to_vec()));
        let note = Attribute::pin(sys, driver.module.join("notes/.note.gnu.build-id"))?;
        let identity = note.read_bounded(48)?;
        check_build_id(&identity)?;
        nodes.push((note, identity));
        nodes.push((pci, fields));
        let edid = Attribute::pin(sys, panel.join("edid"))?;
        let bytes = edid.read_bounded(512)?;
        check_edid(&bytes)?;
        nodes.push((edid, bytes));
        let result = Self { nodes, driver };
        result.verify(sys)?;
        Ok(result)
    }

    pub(super) fn verify(&self, sys: &File) -> Result<(), Error> {
        self.driver.verify()?;
        for (node, value) in self.nodes.iter().rev() {
            node.verify(sys, value)?;
        }
        self.driver.verify()
    }

    pub(super) fn values(&self) -> impl Iterator<Item = &[u8]> {
        std::iter::once(self.driver.module.as_os_str().as_encoded_bytes())
            .chain(self.nodes.iter().map(|(_, value)| value.as_slice()))
    }
}

fn check_edid(bytes: &[u8]) -> Result<(), Error> {
    if !(128..=512).contains(&bytes.len())
        || !bytes.starts_with(&[0, 255, 255, 255, 255, 255, 255, 0])
        || bytes[18] != 1
        || bytes.len() != (usize::from(bytes[126]) + 1) * 128
        || bytes.as_chunks::<128>().0.iter().any(|block| {
            block.iter().all(|&b| b == 0) || block.iter().copied().fold(0u8, u8::wrapping_add) != 0
        })
    {
        return Err(CHANGED);
    }
    let vendor = u16::from_be_bytes([bytes[8], bytes[9]]);
    if vendor & 0x8000 != 0
        || [0, 5, 10]
            .into_iter()
            .any(|shift| !(1..=26).contains(&((vendor >> shift) & 31)))
    {
        return Err(CHANGED);
    }
    Ok(())
}

fn check_pci<'a>(slot: &str, bytes: &'a [u8]) -> Result<&'a str, Error> {
    let rows = std::str::from_utf8(bytes)
        .map_err(|_| CHANGED)?
        .strip_suffix('\n')
        .ok_or(CHANGED)?;
    let mut fields = std::collections::BTreeMap::new();
    for row in rows.split('\n') {
        let (key, value) = row.split_once('=').ok_or(CHANGED)?;
        if key.is_empty()
            || value.is_empty()
            || !row.bytes().all(|b| b.is_ascii_graphic())
            || fields.insert(key, value).is_some()
        {
            return Err(CHANGED);
        }
    }
    let field = |key| fields.get(key).copied().ok_or(CHANGED);
    let class = field("PCI_CLASS")?;
    if field("PCI_SLOT_NAME")? != slot
        || !super::valid_device_name(field("DRIVER")?)
        || class.len() != 5
        || !class.starts_with('3')
        || !class.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(CHANGED);
    }
    for key in ["PCI_ID", "PCI_SUBSYS_ID"] {
        let (vendor, device) = field(key)?.split_once(':').ok_or(CHANGED)?;
        if ![vendor, device]
            .iter()
            .all(|part| part.len() == 4 && part.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err(CHANGED);
        }
    }
    field("DRIVER")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loaded_driver_identity_rejects_empty_truncated_extended_and_wrong_note_types() {
        for size in [16_u32, 20, 32] {
            let mut note = [
                4_u32.to_ne_bytes(),
                size.to_ne_bytes(),
                3_u32.to_ne_bytes(),
                *b"GNU\0",
            ]
            .concat();
            note.resize(size as usize + 16, 0);
            assert!(check_build_id(&note).is_err());
            note[16] = 1;
            assert_eq!(check_build_id(&note), Ok(()));
            for len in 0..note.len() {
                assert!(check_build_id(&note[..len]).is_err());
            }
            for index in 0..16 {
                note[index] ^= 1;
                assert!(check_build_id(&note).is_err());
                note[index] ^= 1;
            }
            note.extend_from_slice(&[0; 4]);
            assert!(check_build_id(&note).is_err());
        }
    }

    #[test]
    fn pci_evidence_requires_the_bound_display_device_and_single_driver() {
        let slot = "0000:00:02.0";
        let data = "DRIVER=i915\nPCI_CLASS=30000\nPCI_ID=8086:1234\nPCI_SUBSYS_ID=1234:5678\nPCI_SLOT_NAME=0000:00:02.0\n";
        assert_eq!(check_pci(slot, data.as_bytes()), Ok("i915"));
        for bad in [
            data.replace(slot, "0000:00:03.0"),
            data.replace("DRIVER=i915\n", ""),
            data.replace("30000", "60000"),
            data.replace("8086", "zzzz"),
            data.replace("i915", "i915/other"),
            format!("{data}DRIVER=xe\n"),
            format!("{data}PCI_SLOT_NAME={slot}\n"),
            data.trim_end().into(),
        ] {
            assert!(check_pci(slot, bad.as_bytes()).is_err());
        }
    }

    #[test]
    fn edid_requires_complete_bounded_blocks_and_independent_checksums() {
        let mut data = [0u8; 256];
        data[..10].copy_from_slice(&[0, 255, 255, 255, 255, 255, 255, 0, 4, 33]);
        data[18] = 1;
        data[126] = 1;
        data[128] = 2;
        for block in data.as_chunks_mut::<128>().0.iter_mut() {
            block[127] = block.iter().copied().fold(0u8, u8::wrapping_sub);
        }
        assert!(check_edid(&data).is_ok());
        for len in [0, 8, 127, 128, 255] {
            assert!(check_edid(&data[..len]).is_err());
        }
        for index in [0, 8, 18, 30, 126, 127, 128, 255] {
            let mut changed = data;
            changed[index] ^= 1;
            assert!(check_edid(&changed).is_err());
        }
        data[128..].fill(0);
        assert!(check_edid(&data).is_err());
    }
}
