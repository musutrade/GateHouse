#![forbid(unsafe_code)]
//! Pure-Rust, zero-dependency decision kernels for GateHouse.
//!
//! Every public function in [`comparison`], [`policy`], [`ratchet`], and
//! [`verdict`] is designed for direct extraction to Lean 4 via
//! `cargo-hax into lean` while compiling on 100% stable Rust with zero
//! external crates, zero I/O, and zero `unsafe`.

pub mod comparison;
pub mod policy;
pub mod ratchet;
pub mod verdict;
