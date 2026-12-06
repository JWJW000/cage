use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

struct CachedEntry<T> {
    load_started_at: Instant,
    load_completed_at: Instant,
    value: Arc<T>,
}

struct CacheState<T> {
    entry: Option<CachedEntry<T>>,
    in_flight: bool,
    generation: u64,
}

/// Thread-safe TTL cache with single-flight request coalescing.
///
/// When multiple threads hit a cold or expired cache concurrently, only ONE thread executes
/// the loader while concurrent followers block on a Condvar and receive a cheap `Arc<T>` clone.
/// Uses a monotonic generation counter + pre-load timestamp so concurrent `invalidate()` never
/// suffers stale writeback and mid-flight `force` callers always trigger a fresh load.
/// Panic-safe: a Drop guard guarantees `in_flight` is reset and waiting threads are woken even
/// if the loader panics.
pub struct SingleFlightTtlCache<T> {
    inner: Mutex<CacheState<T>>,
    cv: Condvar,
}

struct InFlightGuard<'a, T> {
    cache: &'a SingleFlightTtlCache<T>,
    armed: bool,
}

impl<T> Drop for InFlightGuard<'_, T> {
    fn drop(&mut self) {
        if self.armed {
            let mut state = self
                .cache
                .inner
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            state.in_flight = false;
            self.cache.cv.notify_all();
        }
    }
}

impl<T> Default for SingleFlightTtlCache<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> SingleFlightTtlCache<T> {
    pub const fn new() -> Self {
        Self {
            inner: Mutex::new(CacheState {
                entry: None,
                in_flight: false,
                generation: 0,
            }),
            cv: Condvar::new(),
        }
    }

    pub fn get_or_load<F>(&self, ttl: Duration, force: bool, loader: F) -> Arc<T>
    where
        F: FnOnce() -> T,
    {
        let entered_at = Instant::now();
        let mut state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let start_gen;
        let started_at;
        loop {
            if let Some(ref entry) = state.entry {
                let fresh = if force || ttl.is_zero() {
                    entry.load_started_at >= entered_at
                } else {
                    entry.load_completed_at.elapsed() < ttl
                };
                if fresh {
                    return Arc::clone(&entry.value);
                }
            }
            if state.in_flight {
                state = self.cv.wait(state).unwrap_or_else(|e| e.into_inner());
                continue;
            }
            state.in_flight = true;
            start_gen = state.generation;
            started_at = Instant::now();
            break;
        }
        drop(state);

        let mut guard = InFlightGuard {
            cache: self,
            armed: true,
        };
        let loaded = Arc::new(loader());
        let completed_at = Instant::now();

        let mut state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if state.generation == start_gen {
            state.entry = Some(CachedEntry {
                load_started_at: started_at,
                load_completed_at: completed_at,
                value: Arc::clone(&loaded),
            });
        }
        state.in_flight = false;
        guard.armed = false;
        self.cv.notify_all();
        loaded
    }

    pub fn get_or_try_load<E, F>(&self, ttl: Duration, force: bool, loader: F) -> Result<Arc<T>, E>
    where
        F: FnOnce() -> Result<T, E>,
    {
        let entered_at = Instant::now();
        let mut state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let start_gen;
        let started_at;
        loop {
            if let Some(ref entry) = state.entry {
                let fresh = if force || ttl.is_zero() {
                    entry.load_started_at >= entered_at
                } else {
                    entry.load_completed_at.elapsed() < ttl
                };
                if fresh {
                    return Ok(Arc::clone(&entry.value));
                }
            }
            if state.in_flight {
                state = self.cv.wait(state).unwrap_or_else(|e| e.into_inner());
                continue;
            }
            state.in_flight = true;
            start_gen = state.generation;
            started_at = Instant::now();
            break;
        }
        drop(state);

        let mut guard = InFlightGuard {
            cache: self,
            armed: true,
        };
        let res = loader();
        let completed_at = Instant::now();

        let mut state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        state.in_flight = false;
        guard.armed = false;
        let out = match res {
            Ok(v) => {
                let arc = Arc::new(v);
                if state.generation == start_gen {
                    state.entry = Some(CachedEntry {
                        load_started_at: started_at,
                        load_completed_at: completed_at,
                        value: Arc::clone(&arc),
                    });
                }
                Ok(arc)
            }
            Err(e) => Err(e),
        };
        self.cv.notify_all();
        out
    }

    pub fn store(&self, val: T) {
        let now = Instant::now();
        let mut state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        state.generation = state.generation.wrapping_add(1);
        state.entry = Some(CachedEntry {
            load_started_at: now,
            load_completed_at: now,
            value: Arc::new(val),
        });
    }

    pub fn invalidate(&self) {
        let mut state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        state.generation = state.generation.wrapping_add(1);
        state.entry = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Barrier;

    #[test]
    fn coalesces_concurrent_misses_into_single_loader_invocation() {
        let cache = Arc::new(SingleFlightTtlCache::<usize>::new());
        let calls = Arc::new(AtomicUsize::new(0));
        let barrier = Arc::new(Barrier::new(8));

        let mut handles = Vec::new();
        for _ in 0..8 {
            let c = Arc::clone(&cache);
            let cnt = Arc::clone(&calls);
            let b = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                b.wait();
                *c.get_or_load(Duration::from_secs(10), false, || {
                    std::thread::sleep(Duration::from_millis(30));
                    cnt.fetch_add(1, Ordering::SeqCst) + 1
                })
            }));
        }

        let results: Vec<usize> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert_eq!(calls.load(Ordering::SeqCst), 1, "expected exactly 1 loader execution");
        assert!(results.iter().all(|&r| r == 1));

        // Invalidate forces a reload
        cache.invalidate();
        let next = *cache.get_or_load(Duration::from_secs(10), false, || {
            calls.fetch_add(1, Ordering::SeqCst) + 1
        });
        assert_eq!(next, 2);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn panic_in_loader_releases_waiters_without_deadlock() {
        let cache = Arc::new(SingleFlightTtlCache::<u32>::new());
        let c1 = Arc::clone(&cache);
        let h1 = std::thread::spawn(move || {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _ = c1.get_or_load(Duration::from_secs(10), false, || -> u32 {
                    std::thread::sleep(Duration::from_millis(20));
                    panic!("simulated loader panic");
                });
            }));
        });
        std::thread::sleep(Duration::from_millis(5));
        let val = *cache.get_or_load(Duration::from_secs(10), false, || 42u32);
        h1.join().unwrap();
        assert_eq!(val, 42);
    }

    #[test]
    fn concurrent_invalidate_during_inflight_load_prevents_stale_writeback() {
        let cache = Arc::new(SingleFlightTtlCache::<usize>::new());
        let entered = Arc::new(Barrier::new(2));
        let proceed = Arc::new(Barrier::new(2));

        let c1 = Arc::clone(&cache);
        let e1 = Arc::clone(&entered);
        let p1 = Arc::clone(&proceed);
        let h1 = std::thread::spawn(move || {
            *c1.get_or_load(Duration::from_secs(60), false, || {
                e1.wait();
                p1.wait();
                100usize // stale value computed before invalidate()
            })
        });

        // Wait until h1 is inside loader, then invalidate BEFORE h1 finishes
        entered.wait();
        cache.invalidate();
        proceed.wait();
        assert_eq!(h1.join().unwrap(), 100);

        // Next lookup MUST NOT see the stale value 100 — must invoke loader for fresh 200!
        let fresh = *cache.get_or_load(Duration::from_secs(60), false, || 200usize);
        assert_eq!(fresh, 200);
    }

    #[test]
    fn phase13_ttl_measured_from_completion_not_load_start() {
        let cache = SingleFlightTtlCache::<usize>::new();
        let calls = AtomicUsize::new(0);
        let ttl = Duration::from_millis(40);
        let v1 = *cache.get_or_load(ttl, false, || {
            std::thread::sleep(Duration::from_millis(60));
            calls.fetch_add(1, Ordering::SeqCst) + 1
        });
        assert_eq!(v1, 1);
        let v2 = *cache.get_or_load(ttl, false, || calls.fetch_add(1, Ordering::SeqCst) + 1);
        assert_eq!(v2, 1, "completed value should not be immediately expired");
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        let v3 = *cache.get_or_load(Duration::ZERO, false, || {
            calls.fetch_add(1, Ordering::SeqCst) + 1
        });
        assert_eq!(v3, 2);
    }
}
