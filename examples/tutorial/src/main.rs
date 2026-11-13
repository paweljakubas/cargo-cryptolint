//! cargo-cryptolint tutorial crate.
//!
//! This crate is intentionally full of cryptographic mistakes. Do not use it in
//! production. Run cargo-cryptolint against it to see each rule fire.

pub mod ch04_first_fix;
pub mod ch10_taint_constant_time;
pub mod step01_weak_hash;
pub mod step02_secret_lifecycle;
pub mod step03_memory_hygiene;
pub mod step04_randomness;
pub mod step05_primitive_misuse;

fn main() {
    println!("Run: cargo-cryptolint --manifest-path examples/tutorial/Cargo.toml");
}
