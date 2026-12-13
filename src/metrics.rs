use forensic_rs::err::{ForensicError, ForensicResult};

use crate::{
    common::{
        checked_range, u32_at_pos, u64_at_pos, utf16_at_offset, Metric, NtfsFile,
        PrefetchFileInformation, Trace,
    },
    trace::{traces_for_dependency_v17, traces_for_dependency_v30},
};

type TracesForDependencyFn =
    fn(&[u8], &PrefetchFileInformation, usize, usize) -> ForensicResult<Vec<Trace>>;

/// Extracts `(trace_index, trace_size, blocks_to_prefetch, filename_offset, filename_length,
/// flags)` from one fixed-size metric entry. `trace_index`/`trace_size` come back pre-widened to
/// `usize` since that's what [`TracesForDependencyFn`] takes; `blocks_to_prefetch` stays `u32`
/// since it's stored as-is on [`Metric`].
type EntryFieldsFn = fn(&[u8]) -> (usize, usize, u32, u32, u32, u32);

/// v23/v26/v30 metric entry layout: 32-byte stride
/// (`trace_index`:u32, `trace_size`:u32, `blocks_to_prefetch`:u32, `filename_offset`:u32,
/// `filename_length`:u32, `flags`:u32, +8 reserved). See [`entry_fields_20_stride`] for the older
/// 20-byte-stride layout. See `AGENTS.md` for the overall per-version module convention.
fn entry_fields_32_stride(entry: &[u8]) -> (usize, usize, u32, u32, u32, u32) {
    let trace_index = u32_at_pos(entry, 0) as usize;
    let trace_size = u32_at_pos(entry, 4) as usize;
    let blocks_to_prefetch = u32_at_pos(entry, 8);
    let filename_offset = u32_at_pos(entry, 12);
    let filename_length = u32_at_pos(entry, 16);
    let flags = u32_at_pos(entry, 20);
    (
        trace_index,
        trace_size,
        blocks_to_prefetch,
        filename_offset,
        filename_length,
        flags,
    )
}

/// The NTFS file reference at offset 24 of a 32-byte (v23 and later) metric entry; a zero
/// reference is none.
fn file_reference_32_stride(entry: &[u8]) -> Option<NtfsFile> {
    let reference = u64_at_pos(entry, 24);
    (reference != 0).then(|| NtfsFile::from_reference(reference))
}

/// A v17 metric entry holds no file reference.
fn no_file_reference(_entry: &[u8]) -> Option<NtfsFile> {
    None
}

/// v17 metric entry layout: 20-byte stride (`trace_index`:u32, `trace_size`:u32,
/// `filename_offset`:u32, `filename_length`:u32, `flags`:u32). Unlike later versions there is no
/// separate `blocks_to_prefetch` field — `trace_size` doubles as it.
fn entry_fields_20_stride(entry: &[u8]) -> (usize, usize, u32, u32, u32, u32) {
    let trace_index = u32_at_pos(entry, 0) as usize;
    let trace_size = u32_at_pos(entry, 4);
    let filename_offset = u32_at_pos(entry, 8);
    let filename_length = u32_at_pos(entry, 12);
    let flags = u32_at_pos(entry, 16);
    (
        trace_index,
        trace_size as usize,
        trace_size,
        filename_offset,
        filename_length,
        flags,
    )
}

fn metrics_array_stride(
    file_buffer: &[u8],
    info: &PrefetchFileInformation,
    stride: u32,
    extract_fields: EntryFieldsFn,
    file_reference: fn(&[u8]) -> Option<NtfsFile>,
    traces_for_dependency: TracesForDependencyFn,
) -> ForensicResult<Vec<Metric>> {
    let strings_array = &file_buffer[checked_range(
        info.filename_string_offset,
        info.filename_string_size,
        file_buffer.len(),
        "filename strings array",
    )?];
    let metric_array = &file_buffer[checked_range(
        info.metrics_offsets,
        info.metrics_count.saturating_mul(stride),
        file_buffer.len(),
        "metrics array",
    )?];
    let mut metrics = Vec::with_capacity(info.metrics_count as usize);
    // Each metric owns its own trace range and file name. Nothing in the format stops two
    // metrics naming the same ones, which would decode them once per metric (M metrics over T
    // traces is M x T): what all metrics take together can't exceed the arrays they come from.
    let mut traces_left = u64::from(info.trace_chain_count);
    let mut name_bytes_left = strings_array.len() as u64;
    for entry in metric_array.chunks(stride as usize) {
        let (trace_index, trace_size, blocks_to_prefetch, filename_offset, filename_length, flags) =
            extract_fields(entry);
        traces_left = traces_left.checked_sub(trace_size as u64).ok_or_else(|| {
            ForensicError::invalid_format(
                "prefetch",
                "The metrics take more trace entries than the trace chain holds (shared ranges)",
            )
        })?;
        name_bytes_left = name_bytes_left
            .checked_sub(u64::from(filename_length) * 2)
            .ok_or_else(|| {
                ForensicError::invalid_format(
                    "prefetch",
                    "The metrics' file names take more bytes than the strings array holds \
                     (shared names)",
                )
            })?;
        let file = utf16_at_offset(
            strings_array,
            filename_offset as usize,
            // The length counts UTF-16 characters; saturating keeps an absurd count out of bounds.
            (filename_length as usize).saturating_mul(2),
        )?;
        let metric = Metric {
            file,
            flags: flags.into(),
            traces: traces_for_dependency(file_buffer, info, trace_index, trace_size)?,
            blocks_to_prefetch,
            file_reference: file_reference(entry),
        };
        metrics.push(metric);
    }
    Ok(metrics)
}

pub fn metrics_array_23(
    file_buffer: &[u8],
    info: &PrefetchFileInformation,
) -> ForensicResult<Vec<Metric>> {
    metrics_array_stride(
        file_buffer,
        info,
        32,
        entry_fields_32_stride,
        file_reference_32_stride,
        traces_for_dependency_v17,
    )
}

pub fn metrics_array_17(
    file_buffer: &[u8],
    info: &PrefetchFileInformation,
) -> ForensicResult<Vec<Metric>> {
    metrics_array_stride(
        file_buffer,
        info,
        20,
        entry_fields_20_stride,
        no_file_reference,
        traces_for_dependency_v17,
    )
}

pub fn metrics_array_26(
    buffer: &[u8],
    info: &PrefetchFileInformation,
) -> ForensicResult<Vec<Metric>> {
    metrics_array_23(buffer, info)
}

pub fn metrics_array_30(
    file_buffer: &[u8],
    info: &PrefetchFileInformation,
) -> ForensicResult<Vec<Metric>> {
    metrics_array_stride(
        file_buffer,
        info,
        32,
        entry_fields_32_stride,
        file_reference_32_stride,
        traces_for_dependency_v30,
    )
}

/// A data file (`.NLS`, `.RES`) loaded with executable blocks, which it should never have.
pub fn data_file_with_executable_blocks(metric: &Metric) -> bool {
    is_resource(&metric.file) && metric.has_executable_block()
}

fn is_resource(file: &str) -> bool {
    file.ends_with(".NLS") || file.ends_with(".RES")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info_with_strings(
        metrics_offsets: u32,
        metrics_count: u32,
        filename_string_offset: u32,
        filename_string_size: u32,
    ) -> PrefetchFileInformation {
        PrefetchFileInformation {
            metrics_offsets,
            metrics_count,
            filename_string_offset,
            filename_string_size,
            ..Default::default()
        }
    }

    #[test]
    fn metrics_array_17_decodes_single_entry() {
        // strings array: "ABC" + NUL (8 bytes)
        let strings = [0x41, 0x00, 0x42, 0x00, 0x43, 0x00, 0x00, 0x00];
        // entry (20 bytes): trace_index@0, trace_size@4, filename_offset@8=0,
        // filename_length@12=3 (characters, not bytes), flags@16
        let mut entry = [0u8; 20];
        entry[12..16].copy_from_slice(&3u32.to_le_bytes());
        let mut buffer = Vec::new();
        buffer.extend_from_slice(&strings); // filename_string_offset = 0, size = 8
        buffer.extend_from_slice(&entry); // metrics_offsets = 8
        let info = info_with_strings(8, 1, 0, 8);
        let metrics = metrics_array_17(&buffer, &info).unwrap();
        assert_eq!(metrics.len(), 1);
        assert_eq!(metrics[0].file, "ABC");
    }

    #[test]
    fn metrics_array_17_rejects_metrics_offsets_past_buffer() {
        let info = info_with_strings(1000, 1, 0, 0);
        let buffer = vec![0u8; 20];
        assert!(metrics_array_17(&buffer, &info).is_err());
    }

    #[test]
    fn metrics_array_23_rejects_metrics_count_overflowing_u32_instead_of_panicking() {
        // metrics_count * 32 would overflow u32 if computed naively
        let info = info_with_strings(0, u32::MAX, 0, 0);
        let buffer = vec![0u8; 32];
        assert!(metrics_array_23(&buffer, &info).is_err());
    }

    #[test]
    fn metrics_array_23_rejects_filename_length_past_strings_array() {
        let mut buffer = vec![0u8; 32]; // one 32-byte metric entry, empty strings array
        buffer[12..16].copy_from_slice(&0u32.to_le_bytes()); // filename_offset = 0
        buffer[16..20].copy_from_slice(&u32::MAX.to_le_bytes()); // filename_length, absurd
        let info = info_with_strings(0, 1, 0, 0);
        assert!(metrics_array_23(&buffer, &info).is_err());
    }

    #[test]
    fn metrics_array_26_decodes_single_entry() {
        // strings array: "ABC" + NUL (8 bytes)
        let strings = [0x41, 0x00, 0x42, 0x00, 0x43, 0x00, 0x00, 0x00];
        // entry (32 bytes): trace_index@0, trace_size@4, blocks_to_prefetch@8,
        // filename_offset@12=0, filename_length@16=3 (characters, not bytes), flags@20
        let mut entry = [0u8; 32];
        entry[8..12].copy_from_slice(&7u32.to_le_bytes());
        entry[16..20].copy_from_slice(&3u32.to_le_bytes());
        let mut buffer = Vec::new();
        buffer.extend_from_slice(&strings);
        buffer.extend_from_slice(&entry);
        let info = info_with_strings(8, 1, 0, 8);
        let metrics = metrics_array_26(&buffer, &info).unwrap();
        assert_eq!(metrics.len(), 1);
        assert_eq!(metrics[0].file, "ABC");
        assert_eq!(metrics[0].blocks_to_prefetch, 7);
        assert!(metrics[0].traces.is_empty());
    }

    #[test]
    fn metrics_array_26_rejects_metrics_count_overflowing_u32_instead_of_panicking() {
        let info = info_with_strings(0, u32::MAX, 0, 0);
        let buffer = vec![0u8; 32];
        assert!(metrics_array_26(&buffer, &info).is_err());
    }

    #[test]
    fn metrics_array_30_decodes_single_entry() {
        let strings = [0x41, 0x00, 0x42, 0x00, 0x43, 0x00, 0x00, 0x00];
        let mut entry = [0u8; 32];
        entry[8..12].copy_from_slice(&9u32.to_le_bytes());
        entry[16..20].copy_from_slice(&3u32.to_le_bytes());
        let mut buffer = Vec::new();
        buffer.extend_from_slice(&strings);
        buffer.extend_from_slice(&entry);
        let info = info_with_strings(8, 1, 0, 8);
        let metrics = metrics_array_30(&buffer, &info).unwrap();
        assert_eq!(metrics.len(), 1);
        assert_eq!(metrics[0].file, "ABC");
        assert_eq!(metrics[0].blocks_to_prefetch, 9);
        assert!(metrics[0].traces.is_empty());
        assert_eq!(metrics[0].file_reference, None);
    }

    #[test]
    fn metrics_array_30_reads_the_file_reference() {
        let strings = [0x41, 0x00, 0x00, 0x00];
        let mut entry = [0u8; 32];
        entry[16..20].copy_from_slice(&1u32.to_le_bytes());
        entry[24..32].copy_from_slice(&(0x1234_5678_9abcu64 | (7u64 << 48)).to_le_bytes());
        let mut buffer = Vec::new();
        buffer.extend_from_slice(&strings);
        buffer.extend_from_slice(&entry);
        let info = info_with_strings(4, 1, 0, 4);
        let metrics = metrics_array_30(&buffer, &info).unwrap();
        assert_eq!(
            metrics[0].file_reference,
            Some(NtfsFile {
                mft_entry: 0x1234_5678_9abc,
                seq_number: 7
            })
        );
    }

    /// A v17 file: a 4-byte strings array ("A"), `traces` trace entries, then `metrics`
    /// metric entries that all name trace range `0..trace_size` and string `0..name_chars`.
    fn shared_ranges_17(
        metrics: u32,
        traces: u32,
        trace_size: u32,
        strings: &[u8],
        name_chars: u32,
    ) -> (Vec<u8>, PrefetchFileInformation) {
        let mut buffer = strings.to_vec();
        let trace_chain_offset = buffer.len() as u32;
        buffer.resize(buffer.len() + 12 * traces as usize, 0);
        let metrics_offsets = buffer.len() as u32;
        for _ in 0..metrics {
            let mut entry = [0u8; 20];
            entry[4..8].copy_from_slice(&trace_size.to_le_bytes());
            entry[12..16].copy_from_slice(&name_chars.to_le_bytes());
            buffer.extend_from_slice(&entry);
        }
        let mut info = info_with_strings(metrics_offsets, metrics, 0, strings.len() as u32);
        info.trace_chain_offset = trace_chain_offset;
        info.trace_chain_count = traces;
        (buffer, info)
    }

    /// R6 follow-up (found reading for amplification): metrics naming the same trace range
    /// decoded it once each, so M metrics over T traces built M x T traces from M + T entries.
    #[test]
    fn metrics_sharing_one_trace_range_are_refused() {
        let (buffer, info) = shared_ranges_17(2_000, 2_000, 2_000, &[0x41, 0, 0, 0], 1);
        let err = metrics_array_17(&buffer, &info).unwrap_err();
        assert!(err.to_string().contains("trace"), "{err}");
    }

    /// The same for file names: M metrics naming one long string decoded M copies of it.
    #[test]
    fn metrics_sharing_one_file_name_are_refused() {
        let name: Vec<u8> = "A"
            .repeat(4_000)
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let (buffer, info) = shared_ranges_17(2_000, 0, 0, &name, 4_000);
        let err = metrics_array_17(&buffer, &info).unwrap_err();
        assert!(err.to_string().contains("file name"), "{err}");
    }

    #[test]
    fn metrics_with_their_own_ranges_still_decode() {
        // Two metrics, two traces: metric 0 owns trace 0, metric 1 owns trace 1, one name each.
        let strings = [0x41, 0, 0, 0, 0x42, 0, 0, 0];
        let (mut buffer, info) = shared_ranges_17(2, 2, 1, &strings, 1);
        let second = info.metrics_offsets as usize + 20;
        buffer[second..second + 4].copy_from_slice(&1u32.to_le_bytes()); // trace_index
        buffer[second + 8..second + 12].copy_from_slice(&4u32.to_le_bytes()); // filename_offset
        let metrics = metrics_array_17(&buffer, &info).unwrap();
        assert_eq!(metrics.len(), 2);
        assert_eq!(metrics[1].file, "B");
        assert_eq!(metrics[1].traces.len(), 1);
    }

    #[test]
    fn metrics_array_30_rejects_filename_length_past_strings_array() {
        let mut buffer = vec![0u8; 32]; // one 32-byte metric entry, empty strings array
        buffer[16..20].copy_from_slice(&u32::MAX.to_le_bytes()); // filename_length, absurd
        let info = info_with_strings(0, 1, 0, 0);
        assert!(metrics_array_30(&buffer, &info).is_err());
    }
}
