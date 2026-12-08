//! Lightweight sliding-window rate limiter protecting Auth and Admin API endpoints
//! against brute-force and burst DoS attacks.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub struct RateLimiter {
    max_requests: usize,
    window: Duration,
    buckets: Mutex<HashMap<String, VecDeque<Instant>>>,
}

impl RateLimiter {
    pub fn new(max_requests: usize, window_secs: u64) -> Self {
        Self {
            max_requests: max_requests.max(1),
            window: Duration::from_secs(window_secs.max(1)),
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Returns `true` if the request is within budget, `false` if rate-limited (`429`).
    pub fn allow(&self, key: &str) -> bool {
        let now = Instant::now();
        let mut map = self.buckets.lock().expect("rate limiter lock poisoned");
        let queue = map.entry(key.to_string()).or_default();

        while let Some(&ts) = queue.front() {
            if now.duration_since(ts) >= self.window {
                queue.pop_front();
            } else {
                break;
            }
        }

        if queue.len() >= self.max_requests {
            false
        } else {
            queue.push_back(now);
            true
        }
    }
}
