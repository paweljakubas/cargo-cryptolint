use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result};

use crate::fuzz_harness;

pub fn generate(
    dir: &Path,
    manifest_path: Option<&Path>,
    include_tests: bool,
    excludes: &[String],
) -> Result<Vec<PathBuf>> {
    fs::create_dir_all(dir)
        .with_context(|| format!("cannot create harness directory {}", dir.display()))?;

    let targets = fuzz_harness::discover_targets(manifest_path, include_tests, excludes)?;
    if targets.is_empty() {
        return Ok(Vec::new());
    }

    let mut written = Vec::new();

    let fuzz_path = dir.join("fuzz_target.rs");
    fs::write(&fuzz_path, fuzz_stub(&targets))
        .with_context(|| format!("cannot write {}", fuzz_path.display()))?;
    written.push(fuzz_path);

    let proptest_path = dir.join("proptest.rs");
    fs::write(&proptest_path, proptest_stub(&targets))
        .with_context(|| format!("cannot write {}", proptest_path.display()))?;
    written.push(proptest_path);

    let randomness_path = dir.join("randomness_check.sh");
    fs::write(&randomness_path, randomness_script())
        .with_context(|| format!("cannot write {}", randomness_path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&randomness_path)?.permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&randomness_path, perms)?;
    }
    written.push(randomness_path);

    let fault_path = dir.join("fault_injection.rs");
    fs::write(&fault_path, fault_injection_stub(&targets))
        .with_context(|| format!("cannot write {}", fault_path.display()))?;
    written.push(fault_path);

    let timing_path = dir.join("constant_time.rs");
    fs::write(&timing_path, constant_time_stub(&targets))
        .with_context(|| format!("cannot write {}", timing_path.display()))?;
    written.push(timing_path);

    Ok(written)
}

pub fn run(dir: &Path, quiet: bool) -> Result<()> {
    if !quiet {
        println!("Adversarial harness execution summary:");
    }

    if command_exists("cargo") && cargo_subcommand_exists("fuzz") {
        let output = Command::new("cargo")
            .args(["fuzz", "--version"])
            .current_dir(dir)
            .output()
            .ok();
        if let Some(output) = output {
            if !quiet {
                println!(
                    "  cargo-fuzz: {}",
                    String::from_utf8_lossy(&output.stdout).trim()
                );
            }
        }
    } else if !quiet {
        println!("  cargo-fuzz: skipped (cargo-fuzz not found)");
    }

    if command_exists("cargo") {
        let output = Command::new("cargo")
            .args(["test", "--no-run"])
            .current_dir(dir)
            .output()
            .ok();
        if let Some(output) = output {
            if output.status.success() {
                if !quiet {
                    println!("  cargo test: compiled harness tests successfully");
                }
            } else if !quiet {
                println!(
                    "  cargo test: skipped (harnesses are stubs; link them to your crate before running tests)\n{}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
        }
    }

    if command_exists("ent") {
        let script = dir.join("randomness_check.sh");
        if script.is_file() {
            let output = Command::new("bash")
                .arg(&script)
                .current_dir(dir)
                .output()
                .ok();
            if let Some(output) = output {
                if !quiet {
                    println!(
                        "  ent randomness check:\n{}",
                        String::from_utf8_lossy(&output.stdout)
                    );
                }
            }
        }
    } else if !quiet {
        println!("  ent randomness check: skipped: ent not found");
    }

    Ok(())
}

fn command_exists(cmd: &str) -> bool {
    Command::new("which")
        .arg(cmd)
        .output()
        .map(|out| out.status.success())
        .unwrap_or(false)
}

fn cargo_subcommand_exists(sub: &str) -> bool {
    Command::new("cargo")
        .args([sub, "--version"])
        .output()
        .map(|out| out.status.success())
        .unwrap_or(false)
}

fn fuzz_stub(targets: &std::collections::BTreeSet<fuzz_harness::Target>) -> String {
    let mut output = String::new();
    output.push_str("// Auto-generated cargo-fuzz target stub.\n");
    output.push_str("// Review and adjust input types before running.\n\n");
    output.push_str("#![no_main]\n\n");
    output.push_str("use libfuzzer_sys::fuzz_target;\n\n");
    output.push_str("fuzz_target!(|data: &[u8]| {\n");
    for target in targets {
        output.push_str(&format!(
            "    // TODO: call {}::{}{}\n",
            target.package,
            target.item_path.join("::"),
            if target.item_path.is_empty() {
                target.name.clone()
            } else {
                format!("::{}", target.name)
            }
        ));
        output.push_str(&format!(
            "    // let _ = {}::{}(data);\n",
            target.package, target.name
        ));
    }
    output.push_str("});\n");
    output
}

fn proptest_stub(targets: &std::collections::BTreeSet<fuzz_harness::Target>) -> String {
    let mut output = String::new();
    output.push_str("// Auto-generated proptest round-trip stub.\n");
    output.push_str("// Review and adjust strategies before running.\n\n");
    output.push_str("use proptest::prelude::*;\n\n");

    for target in targets {
        let fn_name = &target.name;
        let full_path = format!(
            "{}::{}{}",
            target.package,
            target.item_path.join("::"),
            if target.item_path.is_empty() {
                target.name.clone()
            } else {
                format!("::{}", target.name)
            }
        );
        output.push_str(&format!(
            "proptest! {{\n    #[test]\n    fn {fn_name}_round_trip(input in any::<Vec<u8>>()) {{\n        // TODO: implement round-trip via {full_path}\n        let _ = input;\n    }}\n}}\n\n"
        ));
    }

    output
}

fn randomness_script() -> String {
    let mut output = String::new();
    output.push_str("#!/usr/bin/env bash\n");
    output.push_str("set -euo pipefail\n\n");
    output.push_str("if ! command -v ent >/dev/null 2>&1; then\n");
    output.push_str("    echo 'skipped: ent not found'\n");
    output.push_str("    exit 0\n");
    output.push_str("fi\n\n");
    output.push_str("# Replace the source below with output from the target under test.\n");
    output.push_str("# For example, pipe generated nonces, signatures, or ciphertext here.\n");
    output.push_str("ent -c <(openssl rand 10240)\n");
    output
}

fn fault_injection_stub(targets: &std::collections::BTreeSet<fuzz_harness::Target>) -> String {
    let mut output = String::new();
    output.push_str("// Auto-generated fault-injection stub.\n");
    output.push_str("// Wire each target function into the tests before running.\n\n");
    output.push_str("fn flip_bit(data: &mut [u8], bit: usize) {\n");
    output.push_str("    let byte = bit / 8;\n");
    output.push_str("    let bit_in_byte = bit % 8;\n");
    output.push_str("    if byte < data.len() {\n");
    output.push_str("        data[byte] ^= 1 << bit_in_byte;\n");
    output.push_str("    }\n");
    output.push_str("}\n\n");

    for target in targets {
        output.push_str(&format!(
            "#[test]\nfn {}_fault_injection() {{\n",
            target.name
        ));
        output.push_str("    let mut input = vec![0u8; 32];\n");
        output.push_str("    for bit in 0..input.len() * 8 {\n");
        output.push_str("        let mut corrupted = input.clone();\n");
        output.push_str("        flip_bit(&mut corrupted, bit);\n");
        output.push_str(&format!(
            "        // TODO: call {}::{}(&corrupted);\n",
            target.package, target.name
        ));
        output.push_str("        let _ = corrupted;\n");
        output.push_str("    }\n");
        output.push_str("}\n\n");
    }

    output
}

fn constant_time_stub(targets: &std::collections::BTreeSet<fuzz_harness::Target>) -> String {
    let mut output = String::new();
    output.push_str("// Auto-generated constant-time measurement stub (dudect-style).\n");
    output.push_str("// Wire each target function into the tests before running.\n\n");
    output.push_str("use std::time::Instant;\n\n");
    output.push_str("fn measure<F: Fn()>(f: F) -> std::time::Duration {\n");
    output.push_str("    let start = Instant::now();\n");
    output.push_str("    f();\n");
    output.push_str("    start.elapsed()\n");
    output.push_str("}\n\n");

    for target in targets {
        output.push_str(&format!(
            "#[test]\nfn {}_constant_time() {{\n",
            target.name
        ));
        output.push_str("    let iterations = 1000;\n");
        output.push_str("    let mut total = std::time::Duration::ZERO;\n");
        output.push_str("    for _ in 0..iterations {\n");
        output.push_str(&format!(
            "        // TODO: call {}::{} with fixed inputs\n",
            target.package, target.name
        ));
        output.push_str("        total += measure(|| {\n");
        output.push_str("            // target call placeholder\n");
        output.push_str("        });\n");
        output.push_str("    }\n");
        output.push_str("    let average = total / iterations;\n");
        output.push_str("    println!(\"average duration: {:?}\", average);\n");
        output.push_str("}\n\n");
    }

    output
}
