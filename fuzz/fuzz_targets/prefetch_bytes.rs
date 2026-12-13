//! `cargo +nightly fuzz run prefetch_bytes`: a hostile `.pf` file, compressed (`MAM`) or not,
//! parsed to the end through `read_prefetch_bytes` (every version: 17, 23, 26, 30, 31), then
//! turned into its timeline and activity records. No input may panic, hang or allocate
//! without bound: a timeout or an out-of-memory report from libFuzzer is a finding, like a
//! crash.
//!
//! Seeds: the fixtures under `artifacts/` and the forensic-testenv prefetch samples, plus the
//! decompressed `SCCA` bodies of the compressed ones (see AGENTS.md "Fuzzing").
#![no_main]

use forensic_rs::traits::forensic::IntoActivity;
use frnsc_prefetch::prelude::*;
use libfuzzer_sys::fuzz_target;

/// More records than a fuzz-sized file can yield: an iterator still going past this never ends.
const MAX_CALLS: usize = 1_000_000;

fuzz_target!(|data: &[u8]| {
    let Ok(pf) = read_prefetch_bytes("FUZZ.EXE-00000000.pf", data) else {
        return;
    };
    let _ = pf.executable_path();
    let timeline = pf.timeline_for_host("host").take(MAX_CALLS + 1).count();
    assert!(timeline <= MAX_CALLS, "the timeline did not end");
    let activity = (&pf).activity().take(MAX_CALLS + 1).count();
    assert!(activity <= MAX_CALLS, "the activity did not end");
});
