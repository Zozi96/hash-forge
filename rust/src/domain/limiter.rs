//! Unified concurrency and memory-budget limiter shared across sync threads,
//! async event loops, and parallel `rayon` batches (zero `pyo3` dependencies).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use crate::domain::error::{CoreError, CoreResult};

/// Callback invoked **after** the limiter mutex has been released.
pub type WakeCallback = Arc<dyn Fn() + Send + Sync>;

struct BudgetState {
    active: usize,
    memory_used_mb: f64,
    listeners: Vec<(u64, WakeCallback)>,
    next_listener_id: u64,
}

struct LimiterInner {
    max_concurrency: Option<usize>,
    max_memory_mb: Option<f64>,
    state: Mutex<BudgetState>,
    condvar: Condvar,
}

impl LimiterInner {
    fn lock(&self) -> MutexGuard<'_, BudgetState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn can_admit(&self, state: &BudgetState, est_mb: f64) -> bool {
        if let Some(max_c) = self.max_concurrency {
            if state.active >= max_c {
                return false;
            }
        }
        if let Some(max_m) = self.max_memory_mb {
            // When the pool is empty, admit a single oversized op rather than deadlocking.
            if state.memory_used_mb > 0.0 && state.memory_used_mb + est_mb > max_m {
                return false;
            }
        }
        true
    }
}

/// Validate a non-negative finite memory estimate in MiB.
pub fn validate_est_mb(est_mb: f64) -> CoreResult<()> {
    if !est_mb.is_finite() || est_mb < 0.0 {
        return Err(CoreError::InvalidParameter(
            "estimated memory must be finite and non-negative".into(),
        ));
    }
    Ok(())
}

/// Validate an optional timeout in seconds and convert it to a `Duration`.
pub fn validate_timeout(timeout_secs: Option<f64>) -> CoreResult<Option<Duration>> {
    match timeout_secs {
        None => Ok(None),
        Some(secs) if !secs.is_finite() || secs <= 0.0 => Err(CoreError::InvalidParameter(
            "acquire_timeout must be positive".into(),
        )),
        Some(secs) => Ok(Some(Duration::from_secs_f64(secs))),
    }
}

fn invoke_listeners(callbacks: Vec<WakeCallback>) {
    for cb in callbacks {
        cb();
    }
}

/// Shared concurrency and estimated-MiB budget enforced in Rust.
#[derive(Clone)]
pub struct ResourceLimiter {
    inner: Arc<LimiterInner>,
}

impl ResourceLimiter {
    pub fn new(max_concurrency: Option<usize>, max_memory_mb: Option<f64>) -> CoreResult<Self> {
        if max_concurrency == Some(0) {
            return Err(CoreError::InvalidParameter(
                "max_concurrency must be positive".into(),
            ));
        }
        if let Some(m) = max_memory_mb {
            if !m.is_finite() || m <= 0.0 {
                return Err(CoreError::InvalidParameter(
                    "max_memory_mb must be positive".into(),
                ));
            }
        }
        Ok(Self {
            inner: Arc::new(LimiterInner {
                max_concurrency,
                max_memory_mb,
                state: Mutex::new(BudgetState {
                    active: 0,
                    memory_used_mb: 0.0,
                    listeners: Vec::new(),
                    next_listener_id: 1,
                }),
                condvar: Condvar::new(),
            }),
        })
    }

    pub fn max_concurrency(&self) -> Option<usize> {
        self.inner.max_concurrency
    }

    pub fn max_memory_mb(&self) -> Option<f64> {
        self.inner.max_memory_mb
    }

    pub fn memory_used_mb(&self) -> f64 {
        self.inner.lock().memory_used_mb
    }

    pub fn active_count(&self) -> usize {
        self.inner.lock().active
    }

    /// Maximum simultaneous operations of cost `est_mb` allowed by this limiter.
    pub fn max_parallelism_for(&self, est_mb: f64) -> usize {
        let by_conc = self.inner.max_concurrency.unwrap_or(usize::MAX);
        let by_mem = match self.inner.max_memory_mb {
            Some(max_m) if est_mb > 0.0 => ((max_m / est_mb).floor() as usize).max(1),
            _ => usize::MAX,
        };
        by_conc.min(by_mem)
    }

    /// Attempt to acquire a permit without blocking.
    pub fn try_acquire(&self, est_mb: f64) -> CoreResult<Option<BudgetPermit>> {
        validate_est_mb(est_mb)?;
        let mut guard = self.inner.lock();
        if !self.inner.can_admit(&guard, est_mb) {
            return Ok(None);
        }
        guard.active += 1;
        guard.memory_used_mb += est_mb;
        Ok(Some(BudgetPermit::new(Arc::clone(&self.inner), est_mb)))
    }

    /// Acquire a permit, blocking until admitted, timed out, or cancelled.
    /// Returns `Ok(None)` only when `cancel` is observed as `true`.
    pub fn acquire_blocking_cancellable(
        &self,
        est_mb: f64,
        timeout: Option<Duration>,
        cancel: Option<&AtomicBool>,
    ) -> CoreResult<Option<BudgetPermit>> {
        validate_est_mb(est_mb)?;
        let deadline = timeout.map(|d| Instant::now() + d);
        let timeout_secs = timeout.map(|d| d.as_secs_f64()).unwrap_or(0.0);
        let mut guard = self.inner.lock();
        loop {
            if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
                return Ok(None);
            }
            if self.inner.can_admit(&guard, est_mb) {
                guard.active += 1;
                guard.memory_used_mb += est_mb;
                return Ok(Some(BudgetPermit::new(Arc::clone(&self.inner), est_mb)));
            }
            if let Some(dl) = deadline {
                let now = Instant::now();
                if now >= dl {
                    return Err(CoreError::PoolTimeout(timeout_secs));
                }
                let (next_guard, _) = self
                    .inner
                    .condvar
                    .wait_timeout(guard, dl - now)
                    .unwrap_or_else(|e| e.into_inner());
                guard = next_guard;
            } else {
                guard = self
                    .inner
                    .condvar
                    .wait(guard)
                    .unwrap_or_else(|e| e.into_inner());
            }
        }
    }

    /// Acquire a permit, blocking until admitted or timed out.
    pub fn acquire_blocking(
        &self,
        est_mb: f64,
        timeout: Option<Duration>,
    ) -> CoreResult<BudgetPermit> {
        self.acquire_blocking_cancellable(est_mb, timeout, None)?
            .ok_or_else(|| CoreError::Crypto("unexpected cancellation without cancel token".into()))
    }

    /// Wake all blocked waiters and registered listeners outside the mutex.
    pub fn notify_all(&self) {
        let callbacks = {
            let guard = self.inner.lock();
            self.inner.condvar.notify_all();
            guard
                .listeners
                .iter()
                .map(|(_, cb)| Arc::clone(cb))
                .collect::<Vec<_>>()
        };
        invoke_listeners(callbacks);
    }

    /// Register a wake listener invoked after permit release or `notify_all()`.
    pub fn register_listener(&self, cb: WakeCallback) -> u64 {
        let mut guard = self.inner.lock();
        let id = guard.next_listener_id;
        guard.next_listener_id = guard.next_listener_id.wrapping_add(1).max(1);
        guard.listeners.push((id, cb));
        id
    }

    /// Remove a wake listener, dropping the callback strictly outside the mutex.
    pub fn unregister_listener(&self, id: u64) {
        let mut removed = Vec::new();
        {
            let mut guard = self.inner.lock();
            let mut idx = 0;
            while idx < guard.listeners.len() {
                if guard.listeners[idx].0 == id {
                    removed.push(guard.listeners.swap_remove(idx));
                } else {
                    idx += 1;
                }
            }
        }
        drop(removed);
    }

    /// Remove all wake listeners, dropping callbacks strictly outside the mutex.
    pub fn clear_listeners(&self) {
        let removed = {
            let mut guard = self.inner.lock();
            std::mem::take(&mut guard.listeners)
        };
        drop(removed);
    }
}

/// RAII permit guaranteeing slot and MiB release on `release()` or `Drop`.
pub struct BudgetPermit {
    inner: Arc<LimiterInner>,
    est_mb: f64,
    released: AtomicBool,
}

impl BudgetPermit {
    fn new(inner: Arc<LimiterInner>, est_mb: f64) -> Self {
        Self {
            inner,
            est_mb,
            released: AtomicBool::new(false),
        }
    }

    pub fn estimated_mb(&self) -> f64 {
        self.est_mb
    }

    pub fn is_released(&self) -> bool {
        self.released.load(Ordering::Acquire)
    }

    /// Idempotently release the permit and notify waiters outside the mutex.
    pub fn release(&self) {
        if self.released.swap(true, Ordering::AcqRel) {
            return;
        }
        let callbacks = {
            let mut guard = self.inner.lock();
            guard.active = guard.active.saturating_sub(1);
            if guard.active == 0 {
                guard.memory_used_mb = 0.0;
            } else {
                guard.memory_used_mb = (guard.memory_used_mb - self.est_mb).max(0.0);
            }
            self.inner.condvar.notify_all();
            guard
                .listeners
                .iter()
                .map(|(_, cb)| Arc::clone(cb))
                .collect::<Vec<_>>()
        };
        invoke_listeners(callbacks);
    }
}

impl Drop for BudgetPermit {
    fn drop(&mut self) {
        self.release();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::thread;

    #[test]
    fn validation_rejects_invalid_limits_and_inputs() {
        assert!(ResourceLimiter::new(Some(0), None).is_err());
        assert!(ResourceLimiter::new(None, Some(0.0)).is_err());
        assert!(ResourceLimiter::new(None, Some(-10.0)).is_err());
        assert!(ResourceLimiter::new(None, Some(f64::NAN)).is_err());
        assert!(ResourceLimiter::new(None, Some(f64::INFINITY)).is_err());
        assert!(validate_est_mb(-1.0).is_err());
        assert!(validate_est_mb(f64::NAN).is_err());
        assert!(validate_timeout(Some(0.0)).is_err());
        assert!(validate_timeout(Some(-0.5)).is_err());
        assert!(validate_timeout(Some(f64::INFINITY)).is_err());
        assert_eq!(validate_timeout(None).unwrap(), None);
        assert_eq!(
            validate_timeout(Some(0.25)).unwrap(),
            Some(Duration::from_millis(250))
        );
    }

    #[test]
    fn try_acquire_caps_concurrency_and_memory_with_empty_pool_admission() {
        let limiter = ResourceLimiter::new(Some(2), Some(100.0)).unwrap();
        let p1 = limiter.try_acquire(64.0).unwrap().unwrap();
        assert_eq!(limiter.active_count(), 1);
        assert!((limiter.memory_used_mb() - 64.0).abs() < f64::EPSILON);

        // Second 64 MiB op would reach 128 MiB > 100 MiB.
        assert!(limiter.try_acquire(64.0).unwrap().is_none());
        // A 32 MiB op fits (96 <= 100) and uses the 2nd concurrency slot.
        let p2 = limiter.try_acquire(32.0).unwrap().unwrap();
        assert_eq!(limiter.active_count(), 2);
        // Third op rejected by concurrency cap even with 0 MiB cost.
        assert!(limiter.try_acquire(0.0).unwrap().is_none());

        drop(p1);
        drop(p2);
        assert_eq!(limiter.active_count(), 0);
        assert_eq!(limiter.memory_used_mb(), 0.0);

        // Empty pool admits a single oversized operation instead of deadlocking.
        let big = limiter.try_acquire(256.0).unwrap().unwrap();
        assert_eq!(limiter.active_count(), 1);
        assert!((limiter.memory_used_mb() - 256.0).abs() < f64::EPSILON);
        assert!(limiter.try_acquire(1.0).unwrap().is_none());
        big.release();
        big.release(); // idempotent
        assert_eq!(limiter.active_count(), 0);
        assert_eq!(limiter.memory_used_mb(), 0.0);
    }

    #[test]
    fn blocking_timeout_cancel_and_post_unlock_listener() {
        let limiter = ResourceLimiter::new(Some(1), Some(64.0)).unwrap();
        let observed_active = Arc::new(AtomicUsize::new(99));
        let observed_clone = Arc::clone(&observed_active);
        let lim_clone = limiter.clone();
        let listener_id = limiter.register_listener(Arc::new(move || {
            // Must NOT deadlock: mutex is already dropped when listener executes.
            observed_clone.store(lim_clone.active_count(), Ordering::SeqCst);
        }));

        let permit = limiter.acquire_blocking(64.0, None).unwrap();
        let err = limiter
            .acquire_blocking(1.0, Some(Duration::from_millis(30)))
            .err()
            .expect("expected timeout");
        assert!(matches!(err, CoreError::PoolTimeout(_)));

        let cancel = AtomicBool::new(false);
        let lim_wait = limiter.clone();
        let cancel_flag = Arc::new(cancel);
        let cancel_wait = Arc::clone(&cancel_flag);
        let waiter = thread::spawn(move || {
            lim_wait.acquire_blocking_cancellable(
                1.0,
                Some(Duration::from_secs(5)),
                Some(&cancel_wait),
            )
        });
        thread::sleep(Duration::from_millis(20));
        cancel_flag.store(true, Ordering::Release);
        limiter.notify_all();
        assert!(waiter.join().unwrap().unwrap().is_none());

        drop(permit);
        assert_eq!(observed_active.load(Ordering::SeqCst), 0);

        limiter.unregister_listener(listener_id);
        limiter.clear_listeners();
    }

    #[test]
    fn max_parallelism_for_respects_memory_and_concurrency() {
        let lim = ResourceLimiter::new(Some(8), Some(100.0)).unwrap();
        assert_eq!(lim.max_parallelism_for(64.0), 1);
        assert_eq!(lim.max_parallelism_for(32.0), 3);
        assert_eq!(lim.max_parallelism_for(1.0), 8);
        assert_eq!(lim.max_parallelism_for(256.0), 1);
    }
}
