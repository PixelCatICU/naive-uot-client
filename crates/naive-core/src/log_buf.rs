use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogCategory {
    Router,
    Naive,
    Updater,
}

#[derive(Default)]
struct LogInner {
    router: VecDeque<String>,
    naive: VecDeque<String>,
    updater: VecDeque<String>,
}

/// Memory-bounded rolling ring buffer for live UI log viewing across all 4 platforms.
#[derive(Clone)]
pub struct LogStore {
    max_lines: usize,
    inner: Arc<RwLock<LogInner>>,
    version: Arc<AtomicU64>,
}

impl LogStore {
    pub fn new(max_lines: usize) -> Self {
        Self {
            max_lines: max_lines.max(64),
            inner: Arc::new(RwLock::new(LogInner::default())),
            version: Arc::new(AtomicU64::new(1)),
        }
    }

    /// Monotonic counter incremented on every `push` or `clear`, allowing UI timers
    /// to skip log formatting and redraws when no new log entries arrived.
    pub fn version(&self) -> u64 {
        self.version.load(Ordering::Acquire)
    }

    pub fn push(&self, cat: LogCategory, msg: impl AsRef<str>) {
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let h = (secs / 3600) % 24;
        let m = (secs / 60) % 60;
        let s = secs % 60;
        let line = format!("[{h:02}:{m:02}:{s:02}] {}", msg.as_ref().trim_end());

        let mut g = self.inner.write().unwrap();
        let q = match cat {
            LogCategory::Router => &mut g.router,
            LogCategory::Naive => &mut g.naive,
            LogCategory::Updater => &mut g.updater,
        };
        if q.len() >= self.max_lines {
            q.pop_front();
        }
        q.push_back(line);
        self.version.fetch_add(1, Ordering::Release);
    }

    pub fn get_text(&self, cat: LogCategory) -> String {
        let g = self.inner.read().unwrap();
        let q = match cat {
            LogCategory::Router => &g.router,
            LogCategory::Naive => &g.naive,
            LogCategory::Updater => &g.updater,
        };
        if q.is_empty() {
            return String::new();
        }
        let mut out = String::with_capacity(q.len() * 64);
        for (i, line) in q.iter().enumerate() {
            if i > 0 {
                out.push('\n');
            }
            out.push_str(line);
        }
        out
    }

    pub fn clear(&self, cat: Option<LogCategory>) {
        let mut g = self.inner.write().unwrap();
        match cat {
            Some(LogCategory::Router) => g.router.clear(),
            Some(LogCategory::Naive) => g.naive.clear(),
            Some(LogCategory::Updater) => g.updater.clear(),
            None => {
                g.router.clear();
                g.naive.clear();
                g.updater.clear();
            }
        }
        self.version.fetch_add(1, Ordering::Release);
    }
}
