#![allow(clippy::useless_conversion)]
//! Native Rust core for hash-forge, exposed to Python as `hash_forge._native`.
//!
//! Only audited crates are used for cryptography; no primitives are
//! implemented from scratch in this crate.

pub mod domain;
mod py;

use pyo3::prelude::*;

#[pymodule]
fn _native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    py::register_module(m)
}
