//! PyO3 wrappers for `ResourceLimiter` and `BudgetPermit`.

use std::sync::Arc;

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;

use crate::domain::limiter::{validate_timeout, BudgetPermit, ResourceLimiter};

/// RAII handle representing one acquired concurrency slot and MiB reservation.
#[pyclass(name = "NativeBudgetPermit")]
pub struct NativeBudgetPermit {
    permit: BudgetPermit,
}

#[pymethods]
impl NativeBudgetPermit {
    #[getter]
    fn estimated_mb(&self) -> f64 {
        self.permit.estimated_mb()
    }

    #[getter]
    fn is_released(&self) -> bool {
        self.permit.is_released()
    }

    fn release(&self) {
        self.permit.release();
    }

    fn __enter__(slf: Py<Self>) -> Py<Self> {
        slf
    }

    fn __exit__(
        &self,
        _exc_type: Option<Bound<'_, PyAny>>,
        _exc_val: Option<Bound<'_, PyAny>>,
        _exc_tb: Option<Bound<'_, PyAny>>,
    ) -> bool {
        self.permit.release();
        false
    }
}

/// Shared concurrency and estimated-MiB limiter enforced in Rust.
#[pyclass(name = "NativeResourceLimiter")]
pub struct NativeResourceLimiter {
    inner: ResourceLimiter,
}

impl NativeResourceLimiter {
    #[allow(dead_code)]
    pub(crate) fn clone_domain(&self) -> ResourceLimiter {
        self.inner.clone()
    }
}

#[pymethods]
impl NativeResourceLimiter {
    #[new]
    #[pyo3(signature = (max_concurrency=None, max_memory_mb=None))]
    fn new(max_concurrency: Option<usize>, max_memory_mb: Option<f64>) -> PyResult<Self> {
        let inner = ResourceLimiter::new(max_concurrency, max_memory_mb)?;
        Ok(Self { inner })
    }

    #[getter]
    fn max_concurrency(&self) -> Option<usize> {
        self.inner.max_concurrency()
    }

    #[getter]
    fn max_memory_mb(&self) -> Option<f64> {
        self.inner.max_memory_mb()
    }

    #[getter]
    fn memory_used_mb(&self) -> f64 {
        self.inner.memory_used_mb()
    }

    #[getter]
    fn active_count(&self) -> usize {
        self.inner.active_count()
    }

    fn try_acquire(&self, est_mb: f64) -> PyResult<Option<NativeBudgetPermit>> {
        Ok(self
            .inner
            .try_acquire(est_mb)?
            .map(|permit| NativeBudgetPermit { permit }))
    }

    #[pyo3(signature = (est_mb, timeout=None))]
    fn acquire_blocking(
        &self,
        py: Python<'_>,
        est_mb: f64,
        timeout: Option<f64>,
    ) -> PyResult<NativeBudgetPermit> {
        let dur = validate_timeout(timeout)?;
        let limiter = self.inner.clone();
        let permit = py.detach(move || limiter.acquire_blocking(est_mb, dur))?;
        Ok(NativeBudgetPermit { permit })
    }

    fn register_listener(&self, callback: Bound<'_, PyAny>) -> PyResult<u64> {
        if !callback.is_callable() {
            return Err(PyValueError::new_err("listener callback must be callable"));
        }
        let cb: Py<PyAny> = callback.unbind();
        Ok(self.inner.register_listener(Arc::new(move || {
            Python::attach(|py| {
                let _ = cb.call0(py);
            });
        })))
    }

    fn unregister_listener(&self, listener_id: u64) {
        self.inner.unregister_listener(listener_id);
    }

    fn clear_listeners(&self) {
        self.inner.clear_listeners();
    }
}
