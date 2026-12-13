//! `cargo +nightly fuzz run decompress`: the MAM decompressor alone. Input: one byte choosing
//! the algorithm (low nibble, as in the MAM signature), a little-endian `u32` output limit (the
//! header's declared size, capped here at 16 MiB), then the compressed bytes. The output must
//! never exceed the limit, and no input may panic, hang or allocate without bound.
#![no_main]

use frnsc_prefetch::decompress::{decompress_bounded, CompressionAlgorithm};
use libfuzzer_sys::fuzz_target;

const MAX_OUT: usize = 16 << 20;

fuzz_target!(|data: &[u8]| {
    if data.len() < 5 {
        return;
    }
    let algorithm = CompressionAlgorithm::from(u32::from(data[0] & 0x0F));
    let max_out = (u32::from_le_bytes(data[1..5].try_into().unwrap()) as usize).min(MAX_OUT);
    let mut out = Vec::new();
    if decompress_bounded(&data[5..], &mut out, algorithm, max_out).is_ok() {
        assert!(
            out.len() <= max_out,
            "{} bytes out, limit {max_out}",
            out.len()
        );
    }
});
