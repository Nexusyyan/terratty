use std::future::Future;
use std::sync::OnceLock;

use tokio::runtime::{Builder, Handle, Runtime};
use tokio::task::JoinHandle;

use crate::error::{CoreError, CoreResult};

/// Compute the bounded Tokio worker thread count: `min(available_parallelism, 4)`, at least 2.
pub fn bounded_worker_threads() -> usize {
    let available = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(2);
    available.clamp(2, 4)
}

/// Shared bounded multi-thread Tokio runtime for SSH, SFTP, port forwarding, and monitoring.
///
/// Caps worker threads to `2..=4` so idle stack allocations stay minimal.
pub struct SharedRuntime {
    runtime: Runtime,
    worker_threads: usize,
}

static GLOBAL_RUNTIME: OnceLock<SharedRuntime> = OnceLock::new();

impl SharedRuntime {
    /// Build a new bounded Tokio runtime.
    pub fn new() -> CoreResult<Self> {
        let worker_threads = bounded_worker_threads();
        let runtime = Builder::new_multi_thread()
            .worker_threads(worker_threads)
            .thread_name("tt-io")
            .enable_all()
            .build()
            .map_err(|err| CoreError::Runtime(err.to_string()))?;
        Ok(Self {
            runtime,
            worker_threads,
        })
    }

    /// Access the process-wide shared bounded Tokio runtime.
    pub fn global() -> &'static Self {
        GLOBAL_RUNTIME
            .get_or_init(|| Self::new().expect("failed to initialize bounded global Tokio runtime"))
    }

    pub fn handle(&self) -> &Handle {
        self.runtime.handle()
    }

    pub fn worker_threads(&self) -> usize {
        self.worker_threads
    }

    pub fn spawn<F>(&self, future: F) -> JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        self.runtime.spawn(future)
    }

    pub fn block_on<F: Future>(&self, future: F) -> F::Output {
        self.runtime.block_on(future)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_worker_count_within_guardrails() {
        let workers = bounded_worker_threads();
        assert!((2..=4).contains(&workers));

        let rt = SharedRuntime::new().unwrap();
        assert_eq!(rt.worker_threads(), workers);
        let value = rt.block_on(async { 42usize });
        assert_eq!(value, 42);
    }
}
