#![no_main]

use cargo_cryptolint::fingerprint::{fingerprint, normalize_snippet};
use libfuzzer_sys::fuzz_target;
use std::path::Path;

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let normalized = normalize_snippet(&text);
    let _ = fingerprint(
        "fuzz/rule",
        "fuzz-package",
        Path::new("src/lib.rs"),
        "fuzz_item",
        &normalized,
        1,
    );
});
