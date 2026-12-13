use forensic_rs::err::{ForensicError, ForensicResult};

use crate::common::{
    checked_range, u16_at_pos, u32_at_pos, u64_at_pos, utf16_at_offset, NtfsFile,
    PrefetchFileInformation, VolumeInformation,
};

/// Parses `info.volume_count` volume-information entries out of `file_buffer`, for a given
/// per-entry `stride` (40 bytes for v17, 104 for v23/v26, 96 for v30) and the version-specific
/// `extract_file_references` sub-parser (differs only in its NTFS file-reference header size).
fn parse_volume_entries(
    file_buffer: &[u8],
    info: &PrefetchFileInformation,
    stride: usize,
    extract_file_references: fn(&[u8]) -> ForensicResult<Vec<NtfsFile>>,
) -> ForensicResult<Vec<VolumeInformation>> {
    let volume_data = &file_buffer[checked_range(
        info.volume_information_offset,
        info.volume_information_size,
        file_buffer.len(),
        "volume information",
    )?];
    // The entries open the block: a count they can't fit in is damage, not a reason to read
    // (or reserve room for) four billion zeroed entries.
    let entries = checked_range(
        0,
        info.volume_count.saturating_mul(stride as u32),
        volume_data.len(),
        "volume information array",
    )?;
    let volume_count = entries.len() / stride;
    let mut volumes = Vec::with_capacity(volume_count);
    // Each volume owns its device path, file references and directory strings. Nothing in the
    // format stops two volumes naming the same ones, which would decode them once per volume
    // (V volumes over R references is V x R): together they can't take more than the block.
    let mut budget = VolumeBudget(volume_data.len().saturating_sub(entries.len()) as u64);
    for i in 0..volume_count {
        let pos = i * stride;
        let volume_device_path_offset = u32_at_pos(volume_data, pos);
        let volume_device_path_characters = u32_at_pos(volume_data, pos + 4);
        budget.charge(u64::from(volume_device_path_characters) * 2)?;
        let device_path = utf16_at_offset(
            volume_data,
            volume_device_path_offset as usize,
            // The path stores a count of UTF-16 characters; saturating keeps an absurd count out
            // of bounds.
            (volume_device_path_characters as usize).saturating_mul(2),
        )?;
        let creation_time = u64_at_pos(volume_data, pos + 8);
        let serial_number = u32_at_pos(volume_data, pos + 16);
        let file_references_offset = u32_at_pos(volume_data, pos + 20);
        let file_references_data_size = u32_at_pos(volume_data, pos + 24);
        budget.charge(u64::from(file_references_data_size))?;
        let file_data = &volume_data[checked_range(
            file_references_offset,
            file_references_data_size,
            volume_data.len(),
            "file references",
        )?];
        let file_references = extract_file_references(file_data)?;
        let directory_strings_offset = u32_at_pos(volume_data, pos + 28);
        let directory_strings_count = u32_at_pos(volume_data, pos + 32);
        if directory_strings_offset as usize > volume_data.len() {
            return Err(ForensicError::invalid_format(
                "prefetch",
                "The directory strings position is greater than the volume buffer",
            ));
        }
        let directory_data = &volume_data[directory_strings_offset as usize..];
        let (directory_strings, directory_bytes) =
            extract_directory_strings_23(directory_data, directory_strings_count as usize)?;
        budget.charge(directory_bytes as u64)?;
        volumes.push(VolumeInformation {
            device_path,
            directory_strings,
            file_references,
            creation_time,
            serial_number,
        });
    }
    Ok(volumes)
}

pub fn volume_info_26(
    file_buffer: &[u8],
    info: &PrefetchFileInformation,
) -> ForensicResult<Vec<VolumeInformation>> {
    volume_info_23(file_buffer, info)
}
pub fn volume_info_30(
    file_buffer: &[u8],
    info: &PrefetchFileInformation,
) -> ForensicResult<Vec<VolumeInformation>> {
    parse_volume_entries(file_buffer, info, 96, extract_file_references_23)
}

pub fn volume_info_17(
    file_buffer: &[u8],
    info: &PrefetchFileInformation,
) -> ForensicResult<Vec<VolumeInformation>> {
    parse_volume_entries(file_buffer, info, 40, extract_file_references_17)
}

pub fn volume_info_23(
    file_buffer: &[u8],
    info: &PrefetchFileInformation,
) -> ForensicResult<Vec<VolumeInformation>> {
    parse_volume_entries(file_buffer, info, 104, extract_file_references_23)
}

/// Decodes the NTFS `$MFT` file-reference array following a `header_len`-byte header
/// (8 bytes for v17, 16 bytes for v23/v26/v30): a `u64` count-in-header-plus-entries array,
/// each entry packing a 48-bit MFT entry number and a 16-bit sequence number.
fn parse_ntfs_entries(file_reference: &[u8], header_len: u32) -> ForensicResult<Vec<NtfsFile>> {
    if file_reference.len() < header_len as usize {
        return Err(ForensicError::other(
            "prefetch",
            "Invalid size for file references".to_string(),
        ));
    }
    let file_reference_count = u32_at_pos(file_reference, 4);
    let entries_range = checked_range(
        header_len,
        file_reference_count.saturating_mul(8),
        file_reference.len(),
        "file reference entries",
    )?;
    let file_reference = &file_reference[entries_range];
    let files = (0..(file_reference_count as usize * 8))
        .step_by(8)
        .filter_map(|pos| {
            let file = NtfsFile::from_reference(u64_at_pos(file_reference, pos));
            (file.mft_entry != 0).then_some(file)
        })
        .collect();
    Ok(files)
}

fn extract_file_references_17(file_reference: &[u8]) -> ForensicResult<Vec<NtfsFile>> {
    parse_ntfs_entries(file_reference, 8)
}

fn extract_file_references_23(file_reference: &[u8]) -> ForensicResult<Vec<NtfsFile>> {
    parse_ntfs_entries(file_reference, 16)
}

/// What the volumes of one block may still take, in bytes (see [`parse_volume_entries`]).
struct VolumeBudget(u64);

impl VolumeBudget {
    fn charge(&mut self, bytes: u64) -> ForensicResult<()> {
        self.0 = self.0.checked_sub(bytes).ok_or_else(|| {
            ForensicError::invalid_format(
                "prefetch",
                "The volumes take more bytes than the volume information block holds \
                 (shared ranges)",
            )
        })?;
        Ok(())
    }
}

/// The directory strings, and how many bytes of `directory_strings` they took.
fn extract_directory_strings_23(
    directory_strings: &[u8],
    count: usize,
) -> ForensicResult<(Vec<String>, usize)> {
    // Each string takes at least 4 bytes (its length and a NUL), so the buffer caps the count.
    let mut list = Vec::with_capacity(count.min(directory_strings.len() / 4));
    let mut pos = 0;
    for _ in 0..count {
        if pos + 2 > directory_strings.len() {
            return Err(ForensicError::invalid_format(
                "prefetch",
                "The Directory String size is greater than the buffer size",
            ));
        }
        let characters = u16_at_pos(directory_strings, pos) as usize;
        if pos + 4 + (characters * 2) > directory_strings.len() {
            return Err(ForensicError::invalid_format(
                "prefetch",
                "The Directory String size is greater than the buffer size",
            ));
        }
        let text = utf16_at_offset(directory_strings, pos + 2, characters * 2 + 2)?;
        pos += 4 + (characters * 2);
        list.push(text);
    }
    Ok((list, pos))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ntfs_entries_decodes_valid_reference() {
        // header (8 bytes): [0..4) unused, [4..8) count=1
        // entry (8 bytes): 48-bit mft entry number | 16-bit sequence number, little-endian
        let mut buffer = vec![0u8; 16];
        buffer[4..8].copy_from_slice(&1u32.to_le_bytes());
        let packed: u64 = 0x1234_5678_9ABC | (0x0001u64 << 48);
        buffer[8..16].copy_from_slice(&packed.to_le_bytes());
        let files = extract_file_references_17(&buffer).unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].mft_entry, 0x1234_5678_9ABC);
        assert_eq!(files[0].seq_number, 1);
    }

    #[test]
    fn parse_ntfs_entries_skips_zero_mft_entry() {
        let mut buffer = vec![0u8; 16];
        buffer[4..8].copy_from_slice(&1u32.to_le_bytes());
        let files = extract_file_references_17(&buffer).unwrap();
        assert!(files.is_empty());
    }

    #[test]
    fn parse_ntfs_entries_rejects_count_overflowing_the_buffer() {
        let mut buffer = vec![0u8; 16];
        buffer[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(extract_file_references_17(&buffer).is_err());
    }

    #[test]
    fn parse_ntfs_entries_rejects_buffer_shorter_than_header() {
        let buffer = vec![0u8; 4]; // shorter than the 8-byte v17 header
        assert!(extract_file_references_17(&buffer).is_err());
    }

    #[test]
    fn extract_file_references_23_decodes_valid_reference() {
        // 16-byte header: [4..8) count=1; entries start at byte 16 (vs. byte 8 for the
        // 8-byte v17 header) — same count-field position, different entry-array start.
        let mut buffer = vec![0u8; 24];
        buffer[4..8].copy_from_slice(&1u32.to_le_bytes());
        let packed: u64 = 0x1111_2222_3333 | (0x0007u64 << 48);
        buffer[16..24].copy_from_slice(&packed.to_le_bytes());
        let files = extract_file_references_23(&buffer).unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].mft_entry, 0x1111_2222_3333);
        assert_eq!(files[0].seq_number, 7);
    }

    #[test]
    fn extract_directory_strings_23_decodes_single_string() {
        // one entry: characters=2 (u16) + utf16 "AB" + NUL terminator (6 bytes) = 8 bytes,
        // plus 2 trailing padding bytes.
        let mut buffer = vec![0u8; 10];
        buffer[0..2].copy_from_slice(&2u16.to_le_bytes());
        buffer[2..4].copy_from_slice(&0x0041u16.to_le_bytes());
        buffer[4..6].copy_from_slice(&0x0042u16.to_le_bytes());
        let (strings, taken) = extract_directory_strings_23(&buffer, 1).unwrap();
        assert_eq!(strings, vec!["AB".to_string()]);
        assert_eq!(taken, 8);
    }

    /// Builds a single volume-information entry (given `stride`) with no NTFS file references
    /// and no directory strings, plus a trailing "C:" device-path string — shared by the
    /// `volume_info_23`/`_26`/`_30` happy-path tests below, which only differ in `stride`.
    fn single_entry_volume_buffer(stride: u32) -> (Vec<u8>, PrefetchFileInformation) {
        let file_refs_offset = stride;
        let device_path_offset = stride + 16;
        let mut buffer = vec![0u8; device_path_offset as usize + 6];
        buffer[0..4].copy_from_slice(&device_path_offset.to_le_bytes());
        buffer[4..8].copy_from_slice(&2u32.to_le_bytes()); // device path: 2 UTF-16 characters
        buffer[8..16].copy_from_slice(&0x1000u64.to_le_bytes()); // creation_time
        buffer[16..20].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes()); // serial_number
        buffer[20..24].copy_from_slice(&file_refs_offset.to_le_bytes());
        buffer[24..28].copy_from_slice(&16u32.to_le_bytes()); // file references: 16-byte header, count=0
        buffer[28..32].copy_from_slice(&0u32.to_le_bytes()); // directory_strings_offset = 0
        buffer[32..36].copy_from_slice(&0u32.to_le_bytes()); // directory_strings_count = 0
                                                             // file_refs region ([stride..stride+16)) stays all-zero: a valid 16-byte header with count=0
        let device_path_offset = device_path_offset as usize;
        buffer[device_path_offset..device_path_offset + 6].copy_from_slice(b"C\0:\0\0\0");
        let info = PrefetchFileInformation {
            volume_information_offset: 0,
            volume_information_size: u32::try_from(buffer.len()).unwrap(),
            volume_count: 1,
            ..Default::default()
        };
        (buffer, info)
    }

    #[test]
    fn volume_info_23_decodes_single_entry_with_no_files_or_directories() {
        let (buffer, info) = single_entry_volume_buffer(104);
        let volumes = volume_info_23(&buffer, &info).unwrap();
        assert_eq!(volumes.len(), 1);
        assert_eq!(volumes[0].device_path, "C:");
        assert_eq!(volumes[0].serial_number, 0xDEAD_BEEF);
        assert_eq!(volumes[0].creation_time, 0x1000);
        assert!(volumes[0].file_references.is_empty());
        assert!(volumes[0].directory_strings.is_empty());
    }

    #[test]
    fn volume_info_26_decodes_single_entry_with_no_files_or_directories() {
        // volume_info_26 delegates straight to volume_info_23, so it shares its 104-byte stride.
        let (buffer, info) = single_entry_volume_buffer(104);
        let volumes = volume_info_26(&buffer, &info).unwrap();
        assert_eq!(volumes.len(), 1);
        assert_eq!(volumes[0].device_path, "C:");
    }

    #[test]
    fn volume_info_30_decodes_single_entry_with_no_files_or_directories() {
        let (buffer, info) = single_entry_volume_buffer(96);
        let volumes = volume_info_30(&buffer, &info).unwrap();
        assert_eq!(volumes.len(), 1);
        assert_eq!(volumes[0].device_path, "C:");
        assert_eq!(volumes[0].serial_number, 0xDEAD_BEEF);
    }

    #[test]
    fn volume_info_17_rejects_truncated_volume_information() {
        let info = PrefetchFileInformation {
            volume_information_offset: 0,
            volume_count: 1,
            volume_information_size: 1000, // far larger than the buffer below
            ..Default::default()
        };
        let buffer = vec![0u8; 10];
        assert!(volume_info_17(&buffer, &info).is_err());
    }

    #[test]
    fn volume_info_17_rejects_device_path_overflowing_volume_buffer() {
        // volume_information_size covers exactly one 40-byte entry, but the entry's
        // device-path offset/length point past the end of that slice.
        let mut buffer = vec![0u8; 40];
        buffer[0..4].copy_from_slice(&0u32.to_le_bytes());
        buffer[4..8].copy_from_slice(&u32::MAX.to_le_bytes()); // characters, absurdly large
        let info = PrefetchFileInformation {
            volume_information_offset: 0,
            volume_count: 1,
            volume_information_size: 40,
            ..Default::default()
        };
        assert!(volume_info_17(&buffer, &info).is_err());
    }

    #[test]
    fn extract_directory_strings_23_accepts_a_string_ending_at_the_buffer_end() {
        let mut buffer = vec![0u8; 8];
        buffer[0..2].copy_from_slice(&2u16.to_le_bytes());
        buffer[2..4].copy_from_slice(&0x0041u16.to_le_bytes());
        buffer[4..6].copy_from_slice(&0x0042u16.to_le_bytes());
        let (strings, _) = extract_directory_strings_23(&buffer, 1).unwrap();
        assert_eq!(strings, vec!["AB".to_string()]);
    }

    #[test]
    fn extract_directory_strings_23_accepts_no_strings() {
        assert!(extract_directory_strings_23(&[], 0).unwrap().0.is_empty());
    }

    #[test]
    fn extract_directory_strings_23_rejects_a_count_the_buffer_cannot_hold() {
        let buffer = vec![0u8; 8];
        assert!(extract_directory_strings_23(&buffer, u32::MAX as usize).is_err());
    }

    /// R6 follow-up (found reading for amplification): volumes naming the same file
    /// references decoded them once each, so V volumes over R references built V x R.
    #[test]
    fn volumes_sharing_one_file_reference_array_are_refused() {
        let volumes = 2_000u32;
        let refs = 2_000u32;
        let stride = 96usize;
        let refs_offset = stride as u32 * volumes;
        let refs_size = 16 + 8 * refs;
        let mut buffer = vec![0u8; refs_offset as usize + refs_size as usize];
        for v in 0..volumes as usize {
            let e = &mut buffer[v * stride..(v + 1) * stride];
            e[20..24].copy_from_slice(&refs_offset.to_le_bytes());
            e[24..28].copy_from_slice(&refs_size.to_le_bytes());
            e[28..32].copy_from_slice(&refs_offset.to_le_bytes()); // no directory strings
        }
        let refs_at = refs_offset as usize;
        buffer[refs_at + 4..refs_at + 8].copy_from_slice(&refs.to_le_bytes());
        for r in 0..refs as usize {
            let at = refs_at + 16 + r * 8;
            buffer[at..at + 8].copy_from_slice(&(r as u64 + 1).to_le_bytes());
        }
        let info = PrefetchFileInformation {
            volume_information_offset: 0,
            volume_information_size: u32::try_from(buffer.len()).unwrap(),
            volume_count: volumes,
            ..Default::default()
        };
        let err = volume_info_30(&buffer, &info).unwrap_err();
        assert!(err.to_string().contains("volume information"), "{err}");
    }

    #[test]
    fn volume_info_rejects_a_count_that_does_not_fit_the_block() {
        // One real entry, but the header claims 0xFFFFFFFF of them: used to reserve room for
        // all of them and walk them as zeroed entries.
        let (buffer, mut info) = single_entry_volume_buffer(96);
        info.volume_count = u32::MAX;
        assert!(volume_info_30(&buffer, &info).is_err());
        info.volume_count = 2;
        assert!(volume_info_30(&buffer, &info).is_err());
    }
}
