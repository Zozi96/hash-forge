//! PyO3 bindings for `ResourceLimiter`-bounded parallel `rayon` KDF batches.

use std::sync::{Arc, RwLock};
use std::time::Duration;

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::pybacked::PyBackedBytes;

use crate::domain::batch::{hash_many_kdf_impl, verify_many_kdf_impl, KdfHashSpec, KdfVerifySpec};
use crate::domain::limiter::{validate_timeout, ResourceLimiter};
use crate::domain::secrets::PepperRing;
use crate::py::limiter::NativeResourceLimiter;
use crate::py::secrets::NativePepperRing;

fn lock_err() -> PyErr {
    PyValueError::new_err("secret container lock poisoned")
}

fn run_hash_batch(
    py: Python<'_>,
    spec: KdfHashSpec,
    items: Vec<PyBackedBytes>,
    limiter: Option<ResourceLimiter>,
    timeout: Option<Duration>,
    pepper_arc: Option<Arc<RwLock<PepperRing>>>,
) -> PyResult<Vec<String>> {
    py.detach(move || match pepper_arc {
        Some(arc) => {
            let guard = arc.read().map_err(|_| lock_err())?;
            hash_many_kdf_impl(&spec, &items, limiter.as_ref(), timeout, Some(&*guard))
                .map_err(PyErr::from)
        }
        None => {
            hash_many_kdf_impl(&spec, &items, limiter.as_ref(), timeout, None).map_err(PyErr::from)
        }
    })
}

fn run_verify_batch(
    py: Python<'_>,
    spec: KdfVerifySpec,
    pairs: Vec<(PyBackedBytes, String)>,
    limiter: Option<ResourceLimiter>,
    timeout: Option<Duration>,
    pepper_arc: Option<Arc<RwLock<PepperRing>>>,
) -> PyResult<Vec<bool>> {
    py.detach(move || match pepper_arc {
        Some(arc) => {
            let guard = arc.read().map_err(|_| lock_err())?;
            verify_many_kdf_impl(&spec, &pairs, limiter.as_ref(), timeout, Some(&*guard))
                .map_err(PyErr::from)
        }
        None => verify_many_kdf_impl(&spec, &pairs, limiter.as_ref(), timeout, None)
            .map_err(PyErr::from),
    })
}

#[pyfunction]
#[allow(clippy::too_many_arguments)]
#[pyo3(signature = (items, time_cost, memory_cost, parallelism, hash_len, salt_len, limiter=None, timeout=None, pepper_ring=None))]
pub fn hash_many_argon2(
    py: Python<'_>,
    items: Vec<PyBackedBytes>,
    time_cost: u32,
    memory_cost: u32,
    parallelism: u32,
    hash_len: usize,
    salt_len: usize,
    limiter: Option<&NativeResourceLimiter>,
    timeout: Option<f64>,
    pepper_ring: Option<&NativePepperRing>,
) -> PyResult<Vec<String>> {
    let dur = validate_timeout(timeout)?;
    let lim = limiter.map(NativeResourceLimiter::clone_domain);
    let ring = pepper_ring.map(NativePepperRing::inner_arc);
    let spec = KdfHashSpec::Argon2 {
        time_cost,
        memory_cost,
        parallelism,
        hash_len,
        salt_len,
    };
    run_hash_batch(py, spec, items, lim, dur, ring)
}

#[pyfunction]
#[allow(clippy::too_many_arguments)]
#[pyo3(signature = (pairs, max_memory_cost=1048576, max_time_cost=64, max_parallelism=16, limiter=None, timeout=None, pepper_ring=None))]
pub fn verify_many_argon2(
    py: Python<'_>,
    pairs: Vec<(PyBackedBytes, String)>,
    max_memory_cost: u32,
    max_time_cost: u32,
    max_parallelism: u32,
    limiter: Option<&NativeResourceLimiter>,
    timeout: Option<f64>,
    pepper_ring: Option<&NativePepperRing>,
) -> PyResult<Vec<bool>> {
    let dur = validate_timeout(timeout)?;
    let lim = limiter.map(NativeResourceLimiter::clone_domain);
    let ring = pepper_ring.map(NativePepperRing::inner_arc);
    let spec = KdfVerifySpec::Argon2 {
        max_memory_cost,
        max_time_cost,
        max_parallelism,
    };
    run_verify_batch(py, spec, pairs, lim, dur, ring)
}

#[pyfunction]
#[allow(clippy::too_many_arguments)]
#[pyo3(signature = (items, cost, sha256_prehash=false, limiter=None, timeout=None, pepper_ring=None))]
pub fn hash_many_bcrypt(
    py: Python<'_>,
    items: Vec<PyBackedBytes>,
    cost: u32,
    sha256_prehash: bool,
    limiter: Option<&NativeResourceLimiter>,
    timeout: Option<f64>,
    pepper_ring: Option<&NativePepperRing>,
) -> PyResult<Vec<String>> {
    let dur = validate_timeout(timeout)?;
    let lim = limiter.map(NativeResourceLimiter::clone_domain);
    let ring = pepper_ring.map(NativePepperRing::inner_arc);
    let spec = KdfHashSpec::Bcrypt {
        cost,
        sha256_prehash,
    };
    run_hash_batch(py, spec, items, lim, dur, ring)
}

#[pyfunction]
#[pyo3(signature = (pairs, sha256_prehash=false, limiter=None, timeout=None, pepper_ring=None))]
pub fn verify_many_bcrypt(
    py: Python<'_>,
    pairs: Vec<(PyBackedBytes, String)>,
    sha256_prehash: bool,
    limiter: Option<&NativeResourceLimiter>,
    timeout: Option<f64>,
    pepper_ring: Option<&NativePepperRing>,
) -> PyResult<Vec<bool>> {
    let dur = validate_timeout(timeout)?;
    let lim = limiter.map(NativeResourceLimiter::clone_domain);
    let ring = pepper_ring.map(NativePepperRing::inner_arc);
    let spec = KdfVerifySpec::Bcrypt { sha256_prehash };
    run_verify_batch(py, spec, pairs, lim, dur, ring)
}

#[pyfunction]
#[allow(clippy::too_many_arguments)]
#[pyo3(signature = (items, work_factor, block_size, parallelism, dklen, salt_len, limiter=None, timeout=None, pepper_ring=None))]
pub fn hash_many_scrypt(
    py: Python<'_>,
    items: Vec<PyBackedBytes>,
    work_factor: u64,
    block_size: u32,
    parallelism: u32,
    dklen: usize,
    salt_len: usize,
    limiter: Option<&NativeResourceLimiter>,
    timeout: Option<f64>,
    pepper_ring: Option<&NativePepperRing>,
) -> PyResult<Vec<String>> {
    let dur = validate_timeout(timeout)?;
    let lim = limiter.map(NativeResourceLimiter::clone_domain);
    let ring = pepper_ring.map(NativePepperRing::inner_arc);
    let spec = KdfHashSpec::Scrypt {
        work_factor,
        block_size,
        parallelism,
        dklen,
        salt_len,
    };
    run_hash_batch(py, spec, items, lim, dur, ring)
}

#[pyfunction]
#[allow(clippy::too_many_arguments)]
#[pyo3(signature = (pairs, min_n, min_r, min_p, max_n, max_r, max_p, default_dklen, limiter=None, timeout=None, pepper_ring=None))]
pub fn verify_many_scrypt(
    py: Python<'_>,
    pairs: Vec<(PyBackedBytes, String)>,
    min_n: u64,
    min_r: u32,
    min_p: u32,
    max_n: u64,
    max_r: u32,
    max_p: u32,
    default_dklen: usize,
    limiter: Option<&NativeResourceLimiter>,
    timeout: Option<f64>,
    pepper_ring: Option<&NativePepperRing>,
) -> PyResult<Vec<bool>> {
    let dur = validate_timeout(timeout)?;
    let lim = limiter.map(NativeResourceLimiter::clone_domain);
    let ring = pepper_ring.map(NativePepperRing::inner_arc);
    let spec = KdfVerifySpec::Scrypt {
        min_n,
        min_r,
        min_p,
        max_n,
        max_r,
        max_p,
        default_dklen,
    };
    run_verify_batch(py, spec, pairs, lim, dur, ring)
}

#[pyfunction]
#[allow(clippy::too_many_arguments)]
#[pyo3(signature = (items, iterations, algorithm, dklen, salt_len, limiter=None, timeout=None, pepper_ring=None))]
pub fn hash_many_pbkdf2(
    py: Python<'_>,
    items: Vec<PyBackedBytes>,
    iterations: u32,
    algorithm: &str,
    dklen: usize,
    salt_len: usize,
    limiter: Option<&NativeResourceLimiter>,
    timeout: Option<f64>,
    pepper_ring: Option<&NativePepperRing>,
) -> PyResult<Vec<String>> {
    let dur = validate_timeout(timeout)?;
    let lim = limiter.map(NativeResourceLimiter::clone_domain);
    let ring = pepper_ring.map(NativePepperRing::inner_arc);
    let spec = KdfHashSpec::Pbkdf2 {
        iterations,
        algorithm: algorithm.to_string(),
        dklen,
        salt_len,
    };
    run_hash_batch(py, spec, items, lim, dur, ring)
}

#[pyfunction]
#[allow(clippy::too_many_arguments)]
#[pyo3(signature = (pairs, algorithm, dklen, limiter=None, timeout=None, pepper_ring=None))]
pub fn verify_many_pbkdf2(
    py: Python<'_>,
    pairs: Vec<(PyBackedBytes, String)>,
    algorithm: &str,
    dklen: usize,
    limiter: Option<&NativeResourceLimiter>,
    timeout: Option<f64>,
    pepper_ring: Option<&NativePepperRing>,
) -> PyResult<Vec<bool>> {
    let dur = validate_timeout(timeout)?;
    let lim = limiter.map(NativeResourceLimiter::clone_domain);
    let ring = pepper_ring.map(NativePepperRing::inner_arc);
    let spec = KdfVerifySpec::Pbkdf2 {
        algorithm: algorithm.to_string(),
        dklen,
    };
    run_verify_batch(py, spec, pairs, lim, dur, ring)
}
