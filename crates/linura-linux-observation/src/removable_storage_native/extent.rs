//! UDisks byte geometry and independent Linux block-sector corroboration.
use super::{Properties, ProviderError, ReadOnlyBlock, snapshot_property};

// Linux sysfs reports start and size in 512-byte sectors even on 4Kn media.
const SECTOR: u64 = 512;

// These types have direct kernel names and a single backing block.
// No inference from user-space helpers, aliases or multi-device filesystems.
#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
pub enum DirectFilesystem {
    Ext4,
    Vfat,
    Exfat,
}

impl DirectFilesystem {
    pub(crate) fn parse(value: &str) -> Option<Self> {
        match value {
            "ext4" => Some(Self::Ext4),
            "vfat" => Some(Self::Vfat),
            "exfat" => Some(Self::Exfat),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlockExtent {
    pub size: u64,
    pub offset: Option<u64>,
    pub read_only: bool,
}

impl BlockExtent {
    pub(super) fn decode(
        block: &Properties,
        part: Option<&Properties>,
    ) -> Result<Self, ProviderError> {
        Ok(Self {
            size: snapshot_property(block, "Size")?,
            offset: part.map(|p| snapshot_property(p, "Offset")).transpose()?,
            read_only: snapshot_property(block, "ReadOnly")?,
        })
    }

    pub(crate) fn agrees(self, sectors: u64, start: Option<u64>, ro: u64) -> bool {
        self.size > 0
            && sectors.checked_mul(SECTOR) == Some(self.size)
            && ro == u64::from(self.read_only)
            && match (start, self.offset) {
                (Some(first), Some(bytes)) => first > 0 && first.checked_mul(SECTOR) == Some(bytes),
                (None, None) => true,
                _ => false,
            }
    }
}

// Recognized ordinary data types only. Reject the boot flag, EFI, swap,
// metadata, extended containers, nested partitions and unknown GUIDs.
pub(super) fn plain_data_partition(
    kind: &str,
    flags: u64,
    container: bool,
    contained: bool,
) -> bool {
    flags == 0
        && !container
        && !contained
        && matches!(
            kind,
            "0x07"
                | "0x0b"
                | "0x0c"
                | "0x83"
                | "0fc63daf-8483-4772-8e79-3d69d8477de4"
                | "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7"
        )
}

pub(crate) fn non_overlapping(blocks: &[&ReadOnlyBlock]) -> bool {
    for block in blocks {
        if block.extent.size == 0 || !block.extent.size.is_multiple_of(SECTOR) {
            return false;
        }
        let (Some(parent), Some(part), Some(start)) = (
            block.partition_table.as_ref(),
            block.partition_number,
            block.extent.offset,
        ) else {
            if block.partition_table.is_some()
                || block.partition_number.is_some()
                || block.extent.offset.is_some()
            {
                return false;
            }
            continue;
        };
        let Some(disk) = blocks.iter().find(|b| &b.path == parent) else {
            return false;
        };
        let Some(end) = start.checked_add(block.extent.size) else {
            return false;
        };
        if part == 0
            || start == 0
            || !start.is_multiple_of(SECTOR)
            || end > disk.extent.size
            || disk.has_filesystem
            || disk.drive != block.drive
            || disk.extent.offset.is_some()
        {
            return false;
        }
        for other in blocks
            .iter()
            .filter(|b| b.partition_table.as_ref() == Some(parent) && b.path != block.path)
        {
            let Some(first) = other.extent.offset else {
                return false;
            };
            let Some(last) = first.checked_add(other.extent.size) else {
                return false;
            };
            if other.partition_number == Some(part) || (start < last && first < end) {
                return false;
            }
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn geometry_checks_both_units_write_protection_and_overflow() {
        let partition = BlockExtent {
            size: 4096,
            offset: Some(512),
            read_only: true,
        };
        assert!(partition.agrees(8, Some(1), 1));
        for (size, start, ro) in [
            (8, None, 1),
            (4096, Some(1), 1),
            (8, Some(512), 1),
            (8, Some(1), 2),
            (8, Some(1), 0),
            (u64::MAX, Some(1), 1),
            (8, Some(u64::MAX), 1),
        ] {
            assert!(!partition.agrees(size, start, ro));
        }
    }

    #[test]
    fn data_partition_review_excludes_protected_and_nested_types() {
        assert!(plain_data_partition("0x83", 0, false, false));
        for kind in [
            "0x82",
            "0xef",
            "0x05",
            "0xfd",
            "",
            "c12a7328-f81f-11d2-ba4b-00a0c93ec93b",
            "0657fd6d-a4ab-43c4-84e5-0933c84b4f4f",
        ] {
            assert!(!plain_data_partition(kind, 0, false, false));
        }
        assert!(!plain_data_partition("0x83", 0x80, false, false));
        assert!(!plain_data_partition("0x83", 0, true, false));
        assert!(!plain_data_partition("0x83", 0, false, true));
    }
}
