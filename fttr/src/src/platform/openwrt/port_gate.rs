//! Shared per-ONU VPORT liveness watchdog (`PortGate`).
//!
//! Independently expires VPORT carrier liveness while the owning OMCI worker thread
//! is blocked in a long transaction (such as MIB upload or diagnostic probe).
//!
//! Design invariants:
//! - Fails closed (`switch(false)`) before starting the watchdog thread.
//! - Serializes `switch(bool)` calls via a dedicated `switch_lock` WITHOUT holding the
//!   state mutex across kernel/subprocess `ip link` calls, preventing lock contention
//!   or deadlock between liveness updates and expiry closes.
//! - Treats a failed `switch(true)` as indeterminate/open with an immediate expiry
//!   deadline so the watchdog closes any partially applied kernel transition.
//! - Retries transient `switch(false)` failures (including during `Drop`) until the
//!   kernel close succeeds, so a replacement worker never races an open VPORT.

use std::{
    io,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Condvar, Mutex,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

type Switch = dyn Fn(bool) -> io::Result<()> + Send + Sync;

struct State {
    open: bool,
    closing: bool,
    deadline: Option<Instant>,
    stop: bool,
}

struct Shared {
    state: Mutex<State>,
    switch_lock: Mutex<()>,
    wake: Condvar,
    switch: Box<Switch>,
    cancellation: Arc<AtomicBool>,
    label: &'static str,
}

pub(crate) struct PortGate {
    shared: Arc<Shared>,
    worker: Option<JoinHandle<()>>,
    timeout: Duration,
}

impl PortGate {
    pub fn new(
        thread_name: &'static str,
        label: &'static str,
        timeout: Duration,
        cancellation: Arc<AtomicBool>,
        switch: impl Fn(bool) -> io::Result<()> + Send + Sync + 'static,
    ) -> io::Result<Self> {
        // Fail closed before publishing the gate or starting its worker.
        switch(false)?;
        let shared = Arc::new(Shared {
            state: Mutex::new(State {
                open: false,
                closing: false,
                deadline: None,
                stop: false,
            }),
            switch_lock: Mutex::new(()),
            wake: Condvar::new(),
            switch: Box::new(switch),
            cancellation,
            label,
        });
        let monitor = shared.clone();
        let worker = thread::Builder::new()
            .name(thread_name.into())
            .spawn(move || {
                let mut state = monitor.state.lock().unwrap_or_else(|e| e.into_inner());
                loop {
                    let expired = state.deadline.is_some_and(|d| Instant::now() >= d);
                    if state.open
                        && (state.stop || expired || monitor.cancellation.load(Ordering::Acquire))
                    {
                        // Release state lock before acquiring switch_lock and invoking switch(false).
                        drop(state);
                        let _switch_guard = monitor
                            .switch_lock
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        state = monitor.state.lock().unwrap_or_else(|e| e.into_inner());
                        let still_due = state.open
                            && (state.stop
                                || state.deadline.is_some_and(|d| Instant::now() >= d)
                                || monitor.cancellation.load(Ordering::Acquire));
                        if still_due {
                            state.closing = true;
                            drop(state);
                            let result = (monitor.switch)(false);
                            state = monitor.state.lock().unwrap_or_else(|e| e.into_inner());
                            state.closing = false;
                            match result {
                                Ok(()) => {
                                    state.open = false;
                                    state.deadline = None;
                                }
                                Err(error) => {
                                    eprintln!(
                                        "{} VPORT watchdog close failed: {error}",
                                        monitor.label
                                    );
                                }
                            }
                        }
                    }
                    // Retain ownership until the kernel transition is confirmed closed.
                    // Otherwise a transient final close failure leaves a live port behind
                    // and lets a replacement worker race its cleanup.
                    if state.stop && !state.open {
                        break;
                    }
                    let wait = state
                        .deadline
                        .map(|d| d.saturating_duration_since(Instant::now()))
                        .unwrap_or(Duration::from_secs(1))
                        .min(Duration::from_secs(1));
                    // On close failure retry at a bounded rate instead of spinning.
                    let wait = if wait.is_zero() {
                        Duration::from_secs(1)
                    } else {
                        wait
                    };
                    state = monitor
                        .wake
                        .wait_timeout(state, wait)
                        .unwrap_or_else(|e| e.into_inner())
                        .0;
                }
            })?;
        Ok(Self {
            shared,
            worker: Some(worker),
            timeout,
        })
    }

    /// Records fresh OMCI liveness captured at `at`, opening the VPORT if closed.
    /// Returns `Ok(true)` when this call transitioned the gate from closed to open.
    pub fn responsive(&self, at: Instant) -> io::Result<bool> {
        let deadline = at + self.timeout;
        {
            let mut state = self
                .shared
                .state
                .lock()
                .map_err(|_| io::Error::other("VPORT gate lock poisoned"))?;
            if state.stop
                || self.shared.cancellation.load(Ordering::Acquire)
                || Instant::now() >= deadline
            {
                self.shared.wake.notify_one();
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "VPORT liveness response expired",
                ));
            }
            if state.open && !state.closing {
                state.deadline = Some(deadline);
                self.shared.wake.notify_one();
                return Ok(false);
            }
        }

        let _switch_guard = self
            .shared
            .switch_lock
            .lock()
            .map_err(|_| io::Error::other("VPORT switch lock poisoned"))?;
        {
            let mut state = self
                .shared
                .state
                .lock()
                .map_err(|_| io::Error::other("VPORT gate lock poisoned"))?;
            if state.stop
                || self.shared.cancellation.load(Ordering::Acquire)
                || Instant::now() >= deadline
            {
                self.shared.wake.notify_one();
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "VPORT liveness response expired",
                ));
            }
            if state.open && !state.closing {
                state.deadline = Some(deadline);
                self.shared.wake.notify_one();
                return Ok(false);
            }
            // An error from `switch(true)` may follow a successful kernel transition.
            // Mark open with an immediate deadline so the watchdog guarantees closure
            // if the transition fails.
            state.open = true;
            state.deadline = Some(Instant::now());
        }

        if let Err(error) = (self.shared.switch)(true) {
            self.shared.wake.notify_one();
            return Err(error);
        }

        let mut state = self
            .shared
            .state
            .lock()
            .map_err(|_| io::Error::other("VPORT gate lock poisoned"))?;
        state.deadline = Some(deadline);
        self.shared.wake.notify_one();
        Ok(true)
    }

    pub fn close(&self) -> io::Result<()> {
        let _switch_guard = self
            .shared
            .switch_lock
            .lock()
            .map_err(|_| io::Error::other("VPORT switch lock poisoned"))?;
        {
            let mut state = self
                .shared
                .state
                .lock()
                .map_err(|_| io::Error::other("VPORT gate lock poisoned"))?;
            if !state.open {
                return Ok(());
            }
            // Mark closing and expired first so concurrent `responsive()` waits for
            // `switch_lock` and the watchdog retries if this close fails.
            state.closing = true;
            state.deadline = Some(Instant::now());
            self.shared.wake.notify_one();
        }
        let result = (self.shared.switch)(false);
        let mut state = self
            .shared
            .state
            .lock()
            .map_err(|_| io::Error::other("VPORT gate lock poisoned"))?;
        state.closing = false;
        if result.is_ok() {
            state.open = false;
            state.deadline = None;
        }
        self.shared.wake.notify_one();
        result
    }

    pub fn is_open(&self) -> bool {
        self.shared
            .state
            .lock()
            .is_ok_and(|state| state.open && !state.closing)
    }
}

impl Drop for PortGate {
    fn drop(&mut self) {
        let mut state = self.shared.state.lock().unwrap_or_else(|e| e.into_inner());
        state.stop = true;
        self.shared.wake.notify_one();
        drop(state);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{atomic::AtomicUsize, mpsc};

    #[test]
    fn monitor_closes_while_owner_is_blocked_and_reopens_only_on_response() {
        let (tx, rx) = mpsc::channel();
        let gate = PortGate::new(
            "test-port-watch",
            "TEST",
            Duration::from_millis(60),
            Arc::new(AtomicBool::new(false)),
            move |up| {
                tx.send(up).unwrap();
                Ok(())
            },
        )
        .unwrap();
        assert!(!rx.recv().unwrap());
        assert!(gate.responsive(Instant::now()).unwrap());
        assert!(rx.recv().unwrap());
        assert!(!rx.recv_timeout(Duration::from_secs(2)).unwrap());
        assert!(!gate.is_open());
        assert!(gate.responsive(Instant::now()).unwrap());
        assert!(rx.recv().unwrap());
        drop(gate);
        assert!(!rx.recv().unwrap());
    }

    #[test]
    fn expired_response_does_not_open() {
        let gate = PortGate::new(
            "test-port-watch",
            "TEST",
            Duration::from_millis(50),
            Arc::new(AtomicBool::new(false)),
            |_| Ok(()),
        )
        .unwrap();
        assert!(gate
            .responsive(Instant::now() - Duration::from_secs(1))
            .is_err());
        assert!(!gate.is_open());
    }

    #[test]
    fn failed_open_is_treated_as_indeterminate_and_closed() {
        let (tx, rx) = mpsc::channel();
        let gate = PortGate::new(
            "test-port-watch",
            "TEST",
            Duration::from_secs(1),
            Arc::new(AtomicBool::new(false)),
            move |up| {
                tx.send(up).unwrap();
                if up {
                    Err(io::Error::other("unknown outcome"))
                } else {
                    Ok(())
                }
            },
        )
        .unwrap();
        assert!(!rx.recv().unwrap());
        assert!(gate.responsive(Instant::now()).is_err());
        assert!(rx.recv().unwrap());
        assert!(!rx.recv_timeout(Duration::from_secs(2)).unwrap());
        assert!(!gate.is_open());
    }

    #[test]
    fn failed_expiry_close_is_retried() {
        let (tx, rx) = mpsc::channel();
        let closes = Arc::new(AtomicUsize::new(0));
        let calls = closes.clone();
        let gate = PortGate::new(
            "test-port-watch",
            "TEST",
            Duration::from_millis(30),
            Arc::new(AtomicBool::new(false)),
            move |up| {
                tx.send(up).unwrap();
                if !up && calls.fetch_add(1, Ordering::SeqCst) == 1 {
                    Err(io::Error::other("transient close failure"))
                } else {
                    Ok(())
                }
            },
        )
        .unwrap();
        assert!(!rx.recv().unwrap());
        gate.responsive(Instant::now()).unwrap();
        assert!(rx.recv().unwrap());
        assert!(!rx.recv_timeout(Duration::from_secs(2)).unwrap());
        assert!(!rx.recv_timeout(Duration::from_secs(3)).unwrap());
        assert!(!gate.is_open());
    }

    #[test]
    fn failed_final_close_is_retried_before_drop_returns() {
        let closes = Arc::new(AtomicUsize::new(0));
        let calls = closes.clone();
        let gate = PortGate::new(
            "test-port-watch",
            "TEST",
            Duration::from_secs(10),
            Arc::new(AtomicBool::new(false)),
            move |up| {
                if !up && calls.fetch_add(1, Ordering::SeqCst) == 1 {
                    Err(io::Error::other("transient final close failure"))
                } else {
                    Ok(())
                }
            },
        )
        .unwrap();
        gate.responsive(Instant::now()).unwrap();
        drop(gate);
        assert_eq!(closes.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn cancellation_closes_gate_and_rejects_new_responses() {
        let (tx, rx) = mpsc::channel();
        let cancellation = Arc::new(AtomicBool::new(false));
        let gate = PortGate::new(
            "test-port-watch",
            "TEST",
            Duration::from_secs(10),
            cancellation.clone(),
            move |up| {
                tx.send(up).unwrap();
                Ok(())
            },
        )
        .unwrap();
        assert!(!rx.recv().unwrap());
        gate.responsive(Instant::now()).unwrap();
        assert!(rx.recv().unwrap());
        cancellation.store(true, Ordering::Release);
        assert!(gate.responsive(Instant::now()).is_err());
        assert!(!rx.recv_timeout(Duration::from_secs(2)).unwrap());
        assert!(!gate.is_open());
    }

    #[test]
    fn responsive_during_in_flight_close_waits_and_reopens() {
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let (events_tx, events_rx) = mpsc::channel();
        let release_rx = Arc::new(Mutex::new(release_rx));
        let close_count = Arc::new(AtomicUsize::new(0));
        let gate = Arc::new(
            PortGate::new(
                "test-port-watch",
                "TEST",
                Duration::from_millis(40),
                Arc::new(AtomicBool::new(false)),
                move |up| {
                    events_tx.send(up).unwrap();
                    if !up && close_count.fetch_add(1, Ordering::SeqCst) == 1 {
                        // Block the first expiry close while `responsive()` races in.
                        started_tx.send(()).unwrap();
                        release_rx.lock().unwrap().recv().unwrap();
                    }
                    Ok(())
                },
            )
            .unwrap(),
        );
        assert!(!events_rx.recv().unwrap());
        assert!(gate.responsive(Instant::now()).unwrap());
        assert!(events_rx.recv().unwrap());

        // Wait until the watchdog enters `switch(false)`.
        started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(!events_rx.recv_timeout(Duration::from_secs(2)).unwrap());
        assert!(!gate.is_open());

        // Start `responsive()` while `switch(false)` is still in flight.
        let gate_for_thread = gate.clone();
        let handle = thread::spawn(move || gate_for_thread.responsive(Instant::now()));
        thread::sleep(Duration::from_millis(20));
        // Release the blocked close; `responsive()` must wait and then reopen via `switch(true)`.
        release_tx.send(()).unwrap();
        assert!(handle.join().unwrap().unwrap());
        assert!(events_rx.recv_timeout(Duration::from_secs(2)).unwrap());
        assert!(gate.is_open());
    }
}
