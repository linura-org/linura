//! Eligibility guard for a separately built disposable-guest test authority.
//! This never supplies a principal, approval, permit or provider/executor handle.
//! Default product builds contain neither this module nor mutation overrides.
use std::fs::File;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{Duration, Instant};

use linura_core::BootId;
use rustix::fs::{Mode, OFlags, open};
use sha2::{Digest, Sha256};

const MARKER: &str = "/etc/linura-qualification/s21-display-qualification";
const MAX_MARKER: u64 = 512;
const MAX_IMAGE: u64 = 512 * 1024 * 1024;
const BUDGET: Duration = Duration::from_secs(2);
const UNAVAILABLE: &str =
    "S21 display qualification is unavailable outside its exact-source disposable guest";

fn refuse<T>() -> Result<T, String> {
    Err(UNAVAILABLE.into())
}
fn hexadecimal(text: &str, size: usize) -> bool {
    text.len() == size
        && text.bytes().any(|b| b != b'0')
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn marker(text: &str, source: &str, boot: &str, image: &str) -> Result<(), String> {
    if text.len() > MAX_MARKER as usize
        || !hexadecimal(source, 40)
        || !hexadecimal(image, 64)
        || BootId::new(boot).is_err()
        || text
            != format!("LNS21Q:1\nsource_sha={source}\nboot_id={boot}\nauthority_sha256={image}\n")
    {
        return refuse();
    }
    Ok(())
}
fn bounded(path: &str, limit: u64) -> Result<String, String> {
    let mut bytes = String::new();
    File::open(path)
        .and_then(|f| f.take(limit + 1).read_to_string(&mut bytes))
        .map_err(|_| UNAVAILABLE.to_string())?;
    if bytes.len() as u64 > limit {
        return refuse();
    }
    Ok(bytes)
}
fn immutable(metadata: &std::fs::Metadata) -> bool {
    metadata.is_file()
        && metadata.uid() == 0
        && metadata.nlink() == 1
        && metadata.mode() & 0o6022 == 0
}
fn unchanged(a: &std::fs::Metadata, b: &std::fs::Metadata) -> bool {
    a.dev() == b.dev()
        && a.ino() == b.ino()
        && a.uid() == b.uid()
        && a.gid() == b.gid()
        && a.mode() == b.mode()
        && a.nlink() == b.nlink()
        && a.len() == b.len()
        && a.mtime() == b.mtime()
        && a.mtime_nsec() == b.mtime_nsec()
        && a.ctime() == b.ctime()
        && a.ctime_nsec() == b.ctime_nsec()
}

struct GuestBinding {
    boot: String,
    text: String,
    file: File,
    identity: std::fs::Metadata,
}

fn guest_binding(source: &str) -> Result<GuestBinding, String> {
    if !hexadecimal(source, 40)
        || bounded("/proc/sys/kernel/hostname", 128)?.trim_end() != "linura-v010-shell"
        || !matches!(
            bounded("/sys/class/dmi/id/sys_vendor", 128)?.trim_end(),
            "QEMU" | "Bochs"
        )
        || !bounded("/etc/os-release", 4096)?
            .lines()
            .any(|line| line == "ID=arch")
    {
        return refuse();
    }
    let boot = bounded("/proc/sys/kernel/random/boot_id", 64)?;
    let boot = boot
        .strip_suffix('\n')
        .ok_or_else(|| UNAVAILABLE.to_string())?;
    BootId::new(boot).map_err(|_| UNAVAILABLE.to_string())?;
    // Fixed immutable parent chain, then no-follow/nonblocking descriptor read.
    // There is no caller-selected path and no manifest-carried authority.
    for parent in Path::new(MARKER).ancestors().skip(1) {
        let info = std::fs::symlink_metadata(parent).map_err(|_| UNAVAILABLE.to_string())?;
        if !info.is_dir() || info.uid() != 0 || info.mode() & 0o022 != 0 {
            return refuse();
        }
    }
    let descriptor = open(
        MARKER,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(|_| UNAVAILABLE.to_string())?;
    let mut file = File::from(descriptor);
    let before = file.metadata().map_err(|_| UNAVAILABLE.to_string())?;
    if !immutable(&before) || before.len() == 0 || before.len() > MAX_MARKER {
        return refuse();
    }
    let mut text = String::new();
    (&mut file)
        .take(MAX_MARKER + 1)
        .read_to_string(&mut text)
        .map_err(|_| UNAVAILABLE.to_string())?;
    if text.len() as u64 != before.len()
        || !unchanged(
            &before,
            &file.metadata().map_err(|_| UNAVAILABLE.to_string())?,
        )
    {
        return refuse();
    }
    Ok(GuestBinding {
        boot: boot.to_owned(),
        text,
        file,
        identity: before,
    })
}

fn check_marker_identity(path: &Path, original: &GuestBinding) -> Result<(), String> {
    let descriptor = original
        .file
        .metadata()
        .map_err(|_| UNAVAILABLE.to_string())?;
    let named = std::fs::symlink_metadata(path).map_err(|_| UNAVAILABLE.to_string())?;
    if !unchanged(&original.identity, &descriptor) || !unchanged(&original.identity, &named) {
        return refuse();
    }
    Ok(())
}

/// Check only test-environment eligibility before any observation/review/effect.
/// Every real call still traverses the authenticated Authority1 transport and
/// unchanged canonical managed lifecycle, protected PAM and native mechanisms.
pub(crate) fn require_guest() -> Result<(), String> {
    let started = Instant::now();
    let Some(source) = option_env!("LINURA_S21_QUALIFICATION_SOURCE_SHA") else {
        return refuse();
    };
    let binding = guest_binding(source)?;
    // Hash the executing image, never a pathname supplied by a manifest/client.
    let mut image = File::open("/proc/self/exe").map_err(|_| UNAVAILABLE.to_string())?;
    let before = image.metadata().map_err(|_| UNAVAILABLE.to_string())?;
    if !immutable(&before) || before.len() == 0 || before.len() > MAX_IMAGE {
        return refuse();
    }
    let mut hash = Sha256::new();
    let mut bytes = [0u8; 65536];
    let mut total = 0u64;
    loop {
        let count = image
            .read(&mut bytes)
            .map_err(|_| UNAVAILABLE.to_string())?;
        if started.elapsed() >= BUDGET {
            return refuse();
        }
        if count == 0 {
            break;
        }
        total = total
            .checked_add(count as u64)
            .ok_or_else(|| UNAVAILABLE.to_string())?;
        if total > before.len() {
            return refuse();
        }
        hash.update(&bytes[..count]);
    }
    if total != before.len()
        || !unchanged(
            &before,
            &image.metadata().map_err(|_| UNAVAILABLE.to_string())?,
        )
        || started.elapsed() >= BUDGET
        || bounded("/proc/sys/kernel/random/boot_id", 64)? != format!("{}\n", binding.boot)
    {
        return refuse();
    }
    let digest = hash
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    marker(&binding.text, source, &binding.boot, &digest)?;
    // Reopen the fixed guest configuration after the full image read. Even a
    // byte-identical marker replacement cannot inherit this call's eligibility.
    let after = guest_binding(source)?;
    if after.boot != binding.boot
        || after.text != binding.text
        || !unchanged(&binding.identity, &after.identity)
        || !unchanged(
            &before,
            &image.metadata().map_err(|_| UNAVAILABLE.to_string())?,
        )
    {
        return refuse();
    }
    check_marker_identity(Path::new(MARKER), &binding)?;
    if started.elapsed() >= BUDGET {
        return refuse();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn marker_is_closed_exact_source_boot_and_executing_image_comparison() {
        let source = "a".repeat(40);
        let image = "b".repeat(64);
        let boot = "11112222-1234-4567-89ab-0123456789ab";
        let text =
            format!("LNS21Q:1\nsource_sha={source}\nboot_id={boot}\nauthority_sha256={image}\n");
        assert!(marker(&text, &source, boot, &image).is_ok());
        for bad in [
            text.clone() + "extra=true\n",
            text.replace("LNS21Q:1", "LNS21Q:2"),
            text.replace(&source, &"c".repeat(40)),
            text.replace(boot, "22223333-1234-4567-89ab-0123456789ab"),
            text.replace(&image, &"d".repeat(64)),
            text.replace('\n', "\r\n"),
            "x".repeat(513),
        ] {
            assert!(marker(&bad, &source, boot, &image).is_err());
        }
        for bad in ["".into(), "0".repeat(40), "A".repeat(40), "a".repeat(39)] {
            assert!(marker(&text, &bad, boot, &image).is_err());
        }
        assert!(
            marker(
                &text,
                &source,
                "00000000-0000-0000-0000-000000000000",
                &image
            )
            .is_err()
        );
        assert!(marker(&text, &source, boot, &"0".repeat(64)).is_err());
    }
    #[test]
    fn marker_must_remain_the_same_named_file_across_image_verification() -> std::io::Result<()> {
        use std::{fs, time::SystemTime};

        let nonce = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_err(std::io::Error::other)?
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "linura-guest-marker-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir(&dir)?;
        let path = dir.join("marker");
        let replacement = dir.join("replacement");
        let capture = || -> std::io::Result<_> {
            let file = File::open(&path)?;
            Ok(GuestBinding {
                identity: file.metadata()?,
                file,
                boot: String::new(),
                text: String::new(),
            })
        };
        fs::write(&path, "same")?;
        let original = capture()?;
        assert!(check_marker_identity(&path, &original).is_ok());
        fs::write(&replacement, "same")?;
        assert!(check_marker_identity(&replacement, &original).is_err());
        fs::rename(&replacement, &path)?;
        assert!(check_marker_identity(&path, &original).is_err());
        let next = capture()?;
        fs::remove_file(&path)?;
        assert!(check_marker_identity(&path, &next).is_err());
        std::os::unix::fs::symlink("/dev/null", &path)?;
        assert!(check_marker_identity(&path, &next).is_err());
        fs::remove_file(&path)?;
        fs::remove_dir(dir)
    }

    #[test]
    fn ordinary_component_environment_has_no_qualification_eligibility() {
        assert!(require_guest().is_err());
    }
}
