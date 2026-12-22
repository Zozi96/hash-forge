//! PyO3 wrappers for `PepperRing` and `Blake2Key`.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::pybacked::PyBackedBytes;
use pyo3::types::{PyBytes, PyDict};
use zeroize::Zeroizing;

use crate::domain::secrets::{Blake2Key, PepperRing};

fn lock_err() -> PyErr {
    PyValueError::new_err("secret container lock poisoned")
}

/// Rust-owned rotating pepper store backed by `Zeroizing<Vec<u8>>`.
#[pyclass(name = "NativePepperRing")]
pub struct NativePepperRing {
    inner: Arc<RwLock<PepperRing>>,
}

impl NativePepperRing {
    pub(crate) fn inner_arc(&self) -> Arc<RwLock<PepperRing>> {
        Arc::clone(&self.inner)
    }
}

#[pymethods]
impl NativePepperRing {
    #[new]
    #[pyo3(signature = (pepper_id="1", pepper=None, previous_peppers=None))]
    fn new(
        pepper_id: &str,
        pepper: Option<&[u8]>,
        previous_peppers: Option<HashMap<String, Vec<u8>>>,
    ) -> PyResult<Self> {
        let ring = PepperRing::new(
            pepper_id.to_string(),
            pepper.map(|b| b.to_vec()),
            previous_peppers.unwrap_or_default(),
        )?;
        Ok(Self {
            inner: Arc::new(RwLock::new(ring)),
        })
    }

    #[getter]
    fn has_pepper(&self) -> PyResult<bool> {
        Ok(self.inner.read().map_err(|_| lock_err())?.has_current())
    }

    #[getter]
    fn pepper_id(&self) -> PyResult<String> {
        Ok(self
            .inner
            .read()
            .map_err(|_| lock_err())?
            .current_id()
            .to_string())
    }

    #[getter]
    fn previous_pepper_ids(&self) -> PyResult<Vec<String>> {
        Ok(self.inner.read().map_err(|_| lock_err())?.previous_ids())
    }

    #[getter]
    fn is_closed(&self) -> PyResult<bool> {
        Ok(self.inner.read().map_err(|_| lock_err())?.is_closed())
    }

    fn apply_current(&self, py: Python<'_>, data: PyBackedBytes) -> PyResult<String> {
        let arc = Arc::clone(&self.inner);
        let out = if data.len() >= 16 * 1024 {
            py.detach(move || {
                let guard = arc.read().map_err(|_| lock_err())?;
                guard.apply_current(&data).map_err(PyErr::from)
            })?
        } else {
            let guard = arc.read().map_err(|_| lock_err())?;
            guard.apply_current(&data)?
        };
        Ok(out.as_str().to_string())
    }

    fn apply_for(
        &self,
        py: Python<'_>,
        pepper_id: &str,
        data: PyBackedBytes,
    ) -> PyResult<Option<String>> {
        let arc = Arc::clone(&self.inner);
        let pid = pepper_id.to_string();
        let out = if data.len() >= 16 * 1024 {
            py.detach(move || {
                let guard = arc.read().map_err(|_| lock_err())?;
                guard.apply_for(&pid, &data).map_err(PyErr::from)
            })?
        } else {
            let guard = arc.read().map_err(|_| lock_err())?;
            guard.apply_for(&pid, &data)?
        };
        Ok(out.map(|z| z.as_str().to_string()))
    }

    fn apply_many_current(
        &self,
        py: Python<'_>,
        items: Vec<PyBackedBytes>,
    ) -> PyResult<Vec<String>> {
        let arc = Arc::clone(&self.inner);
        py.detach(move || {
            let guard = arc.read().map_err(|_| lock_err())?;
            guard.apply_many_current(&items).map_err(PyErr::from)
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn pepper_and_argon2_hash(
        &self,
        py: Python<'_>,
        password: &[u8],
        time_cost: u32,
        memory_cost: u32,
        parallelism: u32,
        hash_len: usize,
        salt_len: usize,
    ) -> PyResult<String> {
        let arc = Arc::clone(&self.inner);
        let password = Zeroizing::new(password.to_vec());
        py.detach(move || {
            let guard = arc.read().map_err(|_| lock_err())?;
            guard
                .pepper_and_argon2_hash(
                    &password,
                    time_cost,
                    memory_cost,
                    parallelism,
                    hash_len,
                    salt_len,
                )
                .map_err(PyErr::from)
        })
    }

    fn pepper_and_bcrypt_hash(
        &self,
        py: Python<'_>,
        password: &[u8],
        cost: u32,
        sha256_prehash: bool,
    ) -> PyResult<String> {
        let arc = Arc::clone(&self.inner);
        let password = Zeroizing::new(password.to_vec());
        py.detach(move || {
            let guard = arc.read().map_err(|_| lock_err())?;
            guard
                .pepper_and_bcrypt_hash(&password, cost, sha256_prehash)
                .map_err(PyErr::from)
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn pepper_and_scrypt_hash(
        &self,
        py: Python<'_>,
        password: &[u8],
        work_factor: u64,
        block_size: u32,
        parallelism: u32,
        dklen: usize,
        salt_len: usize,
    ) -> PyResult<String> {
        let arc = Arc::clone(&self.inner);
        let password = Zeroizing::new(password.to_vec());
        py.detach(move || {
            let guard = arc.read().map_err(|_| lock_err())?;
            guard
                .pepper_and_scrypt_hash(
                    &password,
                    work_factor,
                    block_size,
                    parallelism,
                    dklen,
                    salt_len,
                )
                .map_err(PyErr::from)
        })
    }

    fn pepper_and_pbkdf2_hash(
        &self,
        py: Python<'_>,
        password: &[u8],
        iterations: u32,
        algorithm: &str,
        dklen: usize,
        salt_len: usize,
    ) -> PyResult<String> {
        let arc = Arc::clone(&self.inner);
        let password = Zeroizing::new(password.to_vec());
        let algorithm = algorithm.to_string();
        py.detach(move || {
            let guard = arc.read().map_err(|_| lock_err())?;
            guard
                .pepper_and_pbkdf2_hash(&password, iterations, &algorithm, dklen, salt_len)
                .map_err(PyErr::from)
        })
    }

    fn close(&self) -> PyResult<()> {
        self.inner.write().map_err(|_| lock_err())?.clear();
        Ok(())
    }

    fn pepper_bytes<'py>(&self, py: Python<'py>) -> PyResult<Option<Bound<'py, PyBytes>>> {
        let guard = self.inner.read().map_err(|_| lock_err())?;
        Ok(guard.current_bytes_copy().map(|b| PyBytes::new(py, &b)))
    }

    fn previous_peppers_bytes<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let guard = self.inner.read().map_err(|_| lock_err())?;
        let dict = PyDict::new(py);
        for (k, v) in guard.previous_bytes_copy() {
            dict.set_item(k, PyBytes::new(py, &v))?;
        }
        Ok(dict)
    }
}

/// Rust-owned BLAKE2b key backed by `Zeroizing<Vec<u8>>`.
#[pyclass(name = "NativeBlake2Key")]
pub struct NativeBlake2Key {
    inner: Arc<RwLock<Blake2Key>>,
}

#[pymethods]
impl NativeBlake2Key {
    #[new]
    fn new(key: &[u8]) -> PyResult<Self> {
        let inner = Blake2Key::new(key.to_vec())?;
        Ok(Self {
            inner: Arc::new(RwLock::new(inner)),
        })
    }

    #[getter]
    fn is_closed(&self) -> PyResult<bool> {
        Ok(self.inner.read().map_err(|_| lock_err())?.is_closed())
    }

    fn digest<'py>(
        &self,
        py: Python<'py>,
        data: PyBackedBytes,
        digest_size: usize,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let arc = Arc::clone(&self.inner);
        let out = if data.len() >= 16 * 1024 {
            py.detach(move || {
                let guard = arc.read().map_err(|_| lock_err())?;
                guard.digest(&data, digest_size).map_err(PyErr::from)
            })?
        } else {
            let guard = arc.read().map_err(|_| lock_err())?;
            guard.digest(&data, digest_size)?
        };
        Ok(PyBytes::new(py, &out))
    }

    fn hash_file<'py>(
        &self,
        py: Python<'py>,
        path: &str,
        digest_size: usize,
    ) -> PyResult<Bound<'py, PyBytes>> {
        let arc = Arc::clone(&self.inner);
        let path = path.to_string();
        let out = py.detach(move || {
            let guard = arc.read().map_err(|_| lock_err())?;
            guard.hash_file(&path, digest_size).map_err(PyErr::from)
        })?;
        Ok(PyBytes::new(py, &out))
    }

    fn hash_many<'py>(
        &self,
        py: Python<'py>,
        items: Vec<PyBackedBytes>,
        digest_size: usize,
    ) -> PyResult<Vec<Bound<'py, PyBytes>>> {
        let arc = Arc::clone(&self.inner);
        let raw = py.detach(move || {
            let guard = arc.read().map_err(|_| lock_err())?;
            guard.hash_many(&items, digest_size).map_err(PyErr::from)
        })?;
        Ok(raw.into_iter().map(|b| PyBytes::new(py, &b)).collect())
    }

    fn verify_many(
        &self,
        py: Python<'_>,
        pairs: Vec<(PyBackedBytes, PyBackedBytes)>,
        digest_size: usize,
    ) -> PyResult<Vec<bool>> {
        let arc = Arc::clone(&self.inner);
        py.detach(move || {
            let guard = arc.read().map_err(|_| lock_err())?;
            guard.verify_many(&pairs, digest_size).map_err(PyErr::from)
        })
    }

    fn close(&self) -> PyResult<()> {
        self.inner.write().map_err(|_| lock_err())?.clear();
        Ok(())
    }

    fn key_bytes<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        let guard = self.inner.read().map_err(|_| lock_err())?;
        Ok(PyBytes::new(py, &guard.key_bytes_copy()))
    }
}
