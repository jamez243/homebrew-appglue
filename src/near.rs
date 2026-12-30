//! Runs the helper inside the site, for apps on this same computer.
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use serde_json::{Map, Value, json};

use crate::alerts::Checker;
use crate::clean;
use crate::config::Config;
use crate::doc::Doc;
use crate::helper::{self, Helper, Site};
use crate::store::{LOCAL, Store};
use crate::types::{Brief, Copied, Inventory};
use crate::util::{self, Res, cut, now};

/// Seconds between looks; a press on the site wakes it at once.
const EVERY: Duration = Duration::from_secs(300);

/// Lets one thread wake another.
#[derive(Default)]
pub struct Wake {
    on: Mutex<bool>,
    bell: Condvar,
}

impl Wake {
    pub fn set(&self) {
        *self.on.lock().unwrap() = true;
        self.bell.notify_all();
    }

    fn wait(&self, most: Duration) {
        let on = self.on.lock().unwrap();
        *self.bell.wait_timeout_while(on, most, |on| !*on).unwrap().0 = false;
    }
}

pub struct Near {
    pub store: Arc<Store>,
    pub checker: Arc<Checker>,
}

impl Site for Near {
    fn local(&self) -> bool {
        true
    }

    fn fetch(&self) -> Res<Brief> {
        self.store.for_helper(LOCAL)
    }

    fn adopt(&self, doc: &Doc) -> Res<()> {
        self.store.change(LOCAL, true, |_| Ok(doc.clone())).map(drop)
    }

    fn state(&self, what: Value) -> Res<()> {
        let (state, done) = clean::state(&what)?;
        self.store.add_state(LOCAL, state, &done)
    }

    fn scan(&self, inv: &Inventory) -> Res<()> {
        self.store.add_scan(&clean::inventory(&serde_json::to_value(inv)?)?, LOCAL)?;
        self.checker.start();
        Ok(())
    }

    fn synced(&self, results: &[Copied]) -> Res<()> {
        self.store.add_sync_results(LOCAL, &clean::results(&json!({"results": results}))?)
    }

    fn last_scan(&self) -> Res<Option<Inventory>> {
        Ok(self.store.scan_of(LOCAL)?.map(|s| (*s).clone()))
    }
}

pub struct Runner {
    pub cfg: Config,
    pub near: Near,
    pub wake: Arc<Wake>,
}

impl Runner {
    pub fn once(&self) {
        let work = || -> Res<()> {
            // If another helper is at work, there is nothing to do.
            if let Some(_lock) = helper::alone(&self.cfg.data_dir, 0)? {
                Helper { cfg: &self.cfg, site: &self.near, say: &|_| {}, every: None }.visit(false, true)?;
            }
            Ok(())
        };
        let got = std::panic::catch_unwind(std::panic::AssertUnwindSafe(work)).unwrap_or_else(|_| util::fail("The helper stopped by itself."));
        if let Err(e) = got {
            // Shown on the site; the loop must outlive any one failure.
            let state = json!({"busy": "", "error": cut(&e.0, 500), "failed": now()});
            let _ = self.near.store.add_state(LOCAL, state.as_object().cloned().unwrap_or_default(), &Map::new());
        }
    }

    pub fn start(self: Arc<Self>) {
        let work = move || loop {
            self.once();
            self.wake.wait(EVERY);
        };
        // Deeply nested code needs room to be read.
        std::thread::Builder::new().name("helper".into()).stack_size(64 << 20).spawn(work).expect("a thread can start");
    }
}
