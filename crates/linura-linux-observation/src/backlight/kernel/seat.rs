//! Corroborate the logind seat on all three devices in the direct eDP
//! profile. Only initialized systemd v1 database records with current tags
//! are supported. Missing records never imply the default seat.
use super::{
    File, KernelBacklightError as Error, MetadataExt, Mode, OFlags, fstatfs, open, panel::CHANGED,
};
use rustix::fs::{ResolveFlags, openat2};
use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::FileExt;

const LIMIT: usize = 8192;
const TMPFS_MAGIC: i64 = 0x0102_1994;

fn database() -> Result<File, Error> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW;
    let mut parent = File::from(open("/run", flags, Mode::empty()).map_err(|_| CHANGED)?);
    if fstatfs(&parent).map_err(|_| CHANGED)?.f_type != TMPFS_MAGIC {
        return Err(CHANGED);
    }
    for next in [Some("udev"), Some("data"), None] {
        let m = parent.metadata().map_err(|_| CHANGED)?;
        if m.uid() != 0 || m.mode() & 0o022 != 0 {
            return Err(CHANGED);
        }
        if let Some(name) = next {
            parent = open_child(&parent, name, flags)?;
        }
    }
    Ok(parent)
}

fn open_child(dir: &File, name: &str, flags: OFlags) -> Result<File, Error> {
    if name.contains('/') || matches!(name, "" | "." | "..") {
        return Err(CHANGED);
    }
    openat2(
        dir,
        name,
        flags,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_XDEV | ResolveFlags::NO_SYMLINKS,
    )
    .map(File::from)
    .map_err(|_| CHANGED)
}

struct Record {
    name: String,
    file: File,
    identity: [u8; 32],
    bytes: Vec<u8>,
}

fn identity(file: &File) -> Result<[u8; 32], Error> {
    let m = file.metadata().map_err(|_| CHANGED)?;
    if !m.is_file()
        || m.uid() != 0
        || m.mode() & 0o022 != 0
        || m.nlink() != 1
        || !(1..=LIMIT as u64).contains(&m.len())
    {
        return Err(CHANGED);
    }
    let mut bytes = [0; 32];
    bytes[..8].copy_from_slice(&m.dev().to_be_bytes());
    bytes[8..16].copy_from_slice(&m.ino().to_be_bytes());
    bytes[16..24].copy_from_slice(&m.ctime().to_be_bytes());
    bytes[24..].copy_from_slice(&m.ctime_nsec().to_be_bytes());
    Ok(bytes)
}

impl Record {
    fn open(db: &File, name: String) -> Result<Self, Error> {
        let file = open_child(
            db,
            &name,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOFOLLOW,
        )?;
        let before = identity(&file)?;
        let mut bytes = vec![0; LIMIT + 1];
        let count = file.read_at(&mut bytes, 0).map_err(|_| CHANGED)?;
        if count as u64 != file.metadata().map_err(|_| CHANGED)?.len() || identity(&file)? != before
        {
            return Err(CHANGED);
        }
        bytes.truncate(count);
        Ok(Self {
            name,
            file,
            identity: before,
            bytes,
        })
    }

    fn verify(&self, db: &File) -> Result<(), Error> {
        let current = Self::open(db, self.name.clone())?;
        if current.identity != self.identity
            || identity(&self.file)? != self.identity
            || current.bytes != self.bytes
        {
            return Err(CHANGED);
        }
        Ok(())
    }
}

fn check_record(bytes: &[u8], seat: &str, drm: bool) -> Result<(), Error> {
    if bytes.len() > LIMIT
        || !bytes.ends_with(b"V:1\n")
        || !bytes
            .iter()
            .all(|b| b.is_ascii_graphic() || matches!(*b, b' ' | b'\n'))
    {
        return Err(CHANGED);
    }
    let mut properties = BTreeMap::new();
    let mut tags = BTreeSet::new();
    let mut initialized = false;
    let mut version = false;
    for line in std::str::from_utf8(bytes).map_err(|_| CHANGED)?.lines() {
        let (key, value) = line
            .split_once(':')
            .filter(|(_, v)| !v.is_empty())
            .ok_or(CHANGED)?;
        match key {
            "I" if !initialized
                && !value.starts_with('0')
                && value.bytes().all(|b| b.is_ascii_digit())
                && value.parse::<u64>().is_ok() =>
            {
                initialized = true
            }
            "V" if !version && value == "1" => version = true,
            "E" => {
                let (name, data) = value.split_once('=').ok_or(CHANGED)?;
                if name.is_empty()
                    || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                    || properties.insert(name, data).is_some()
                {
                    return Err(CHANGED);
                }
            }
            "Q" | "G" if tags.insert((key, value)) => (),
            "S" | "L" => (),
            _ => return Err(CHANGED),
        }
    }
    // sd-login assigns seat0 when ID_SEAT is absent. Historical G tags
    // alone are insufficient, and explicit seats must match exactly.
    let tagged = |name| tags.contains(&("Q", name)) && tags.contains(&("G", name));
    if !initialized
        || !version
        || seat.len() <= 4
        || !seat.starts_with("seat")
        || tags.iter().any(|&(kind, tag)| {
            kind == "Q" && tag.starts_with("seat") && tag != "seat" && tag != seat
        })
        || !super::valid_device_name(seat)
        || properties.get("ID_SEAT").copied().unwrap_or("seat0") != seat
        || !tagged("seat")
        || (drm && !tagged("master-of-seat"))
        || (seat != "seat0" && !tagged(seat))
    {
        return Err(CHANGED);
    }
    Ok(())
}

pub(super) struct SeatWitness {
    seat: String,
    devices: [Record; 3],
}

impl SeatWitness {
    pub(super) fn capture(
        minor: u32,
        connector: &str,
        backlight: &str,
        seat: &str,
    ) -> Result<Self, Error> {
        let db = database()?;
        let devices = [
            Record::open(&db, format!("c226:{minor}"))?,
            Record::open(&db, format!("+drm:{connector}"))?,
            Record::open(&db, format!("+backlight:{backlight}"))?,
        ];
        for (index, record) in devices.iter().enumerate() {
            check_record(&record.bytes, seat, index < 2)?;
        }
        Ok(Self {
            seat: seat.to_owned(),
            devices,
        })
    }

    pub(super) fn verify(&self, seat: &str) -> Result<(), Error> {
        if self.seat != seat {
            return Err(CHANGED);
        }
        let db = database()?;
        for device in &self.devices {
            device.verify(&db)?;
        }
        Ok(())
    }

    pub(super) fn values(&self) -> impl Iterator<Item = &[u8]> {
        self.devices
            .iter()
            .flat_map(|d| [d.name.as_bytes(), d.identity.as_slice(), d.bytes.as_slice()])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const LIGHT: &str = "I:123\nG:seat\nQ:seat\nV:1\n";
    const DRM: &str = "S:dri/by-path/pci-0000:01:00.0-card\nI:124\nE:ID_PATH=pci-0000:01:00.0\nG:seat\nG:master-of-seat\nQ:seat\nQ:master-of-seat\nV:1\n";

    #[test]
    fn current_device_tags_corroborate_each_native_seat() {
        assert!(check_record(LIGHT.as_bytes(), "seat0", false).is_ok());
        assert!(check_record(LIGHT.as_bytes(), "seat0", true).is_err());
        assert!(check_record(DRM.as_bytes(), "seat0", true).is_ok());
        for (record, drm) in [(LIGHT, false), (DRM, true)] {
            let other = format!("E:ID_SEAT=seat-lab\nG:seat-lab\nQ:seat-lab\n{record}");
            assert!(check_record(other.as_bytes(), "seat-lab", drm).is_ok());
            assert!(check_record(other.as_bytes(), "seat0", drm).is_err());
            assert!(check_record(record.as_bytes(), "seat-lab", drm).is_err());
            assert!(
                check_record(
                    other.replace("Q:seat-lab\n", "").as_bytes(),
                    "seat-lab",
                    drm
                )
                .is_err()
            );
            for tag in ["G:seat\n", "Q:seat\n", "V:1\n"] {
                assert!(check_record(record.replace(tag, "").as_bytes(), "seat0", drm).is_err());
            }
        }
        for tag in ["G:master-of-seat\n", "Q:master-of-seat\n"] {
            assert!(check_record(DRM.replace(tag, "").as_bytes(), "seat0", true).is_err());
        }
    }

    #[test]
    fn malformed_or_ambiguous_records_never_imply_seat_zero() {
        for prefix in [
            "I:1\n",
            "G:seat-lab\nQ:seat-lab\n",
            "Q:seat\n",
            "E:ID_SEAT=\n",
            "E:ID_SEAT=seat0\nE:ID_SEAT=seat0\n",
            "E:ID_SEAT=seat0\nE:ID_SEAT=seat1\n",
            "E:ID_SEAT\n",
            "E: ID_SEAT=seat1\n",
            "E:ID_SEAT=seat0\0\n",
            "V:1\n",
            "X:seat\n",
        ] {
            assert!(check_record(format!("{prefix}{LIGHT}").as_bytes(), "seat0", false).is_err());
        }
        for time in ["0", "-1", "01", "+1", "", "18446744073709551616"] {
            assert!(check_record(LIGHT.replace("123", time).as_bytes(), "seat0", false).is_err());
        }
        for bytes in [
            vec![],
            vec![0; LIMIT + 1],
            LIGHT.trim_end().as_bytes().to_vec(),
            LIGHT.replace("V:1", "V:2").into_bytes(),
        ] {
            assert!(check_record(&bytes, "seat0", false).is_err());
        }
    }

    #[test]
    fn database_records_cannot_escape_or_substitute_their_open_parent() {
        let dir = File::open("/proc/self").unwrap_or_else(|e| unreachable!("{e}"));
        for name in ["..", ".", "", "fd/0", "/proc/self/status", "exe", "status"] {
            assert!(Record::open(&dir, name.to_owned()).is_err());
        }
    }
}
