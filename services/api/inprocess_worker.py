"""Event-driven single-process background worker for `PROCESS_ROLE=all` (Step 9).

Design goals (Render free 512 MB + Neon free 5-min scale-to-zero):
- NO tight polling loop. Between events and periodic sweeps, the thread sleeps on a
  `threading.Event` and issues ZERO database queries so Neon can auto-suspend.
- Event-driven draining: `/v1/events/forge` and `/v1/lifecycle/pre-uninstall` call
  `notify_event()` after committing and returning 2xx, waking the worker immediately to
  drain all due jobs.
- Periodic sweep every `SWEEP_INTERVAL_SECONDS` (default 900s; 10s for demos): runs
  freshness reconcile, heartbeat-timeout sweep, grace-period purges, and updates
  `worker_heartbeat`.
"""

import logging
import os
import socket
import threading
import time
from typing import Any

from sqlalchemy import Engine

log = logging.getLogger("odin.inprocess_worker")


class InProcessWorker:
    """Thread-based event-driven worker with zero idle DB queries."""

    def __init__(
        self,
        engine: Engine,
        *,
        sweep_interval_seconds: float = 900.0,
        freshness_stale_after_seconds: int = 3600,
        execution_heartbeat_timeout_seconds: int = 300,
        run_initial_sweep: bool = True,
    ) -> None:
        self._engine = engine
        self._sweep_interval = max(1.0, float(sweep_interval_seconds))
        self._freshness_stale_after = freshness_stale_after_seconds
        self._exec_hb_timeout = execution_heartbeat_timeout_seconds
        self._run_initial_sweep = run_initial_sweep
        self._worker_id = f"inproc-{socket.gethostname()}-{os.getpid()}"
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._drain_requested = threading.Event()
        self._sweep_done = threading.Event()

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop.clear()
        self._wake.clear()
        self._sweep_done.clear()
        self._thread = threading.Thread(
            target=self._run_loop,
            name="odin-inprocess-worker",
            daemon=True,
        )
        self._thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        self._stop.set()
        self._wake.set()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=timeout)
        self._thread = None

    def notify_event(self) -> None:
        """Wake the worker immediately to drain newly enqueued jobs."""
        self._drain_requested.set()
        self._wake.set()

    def wait_initial_sweep(self, timeout: float = 5.0) -> bool:
        return self._sweep_done.wait(timeout=timeout)

    def drain_now(self) -> int:
        """Drain all currently due jobs synchronously; returns number processed."""
        from services.api.worker import process_one_job

        processed = 0
        while not self._stop.is_set():
            try:
                did_work = process_one_job(self._engine, self._worker_id)
            except Exception:
                log.exception("in-process worker failed while draining job")
                break
            if not did_work:
                break
            processed += 1
        return processed

    def run_sweep(self) -> dict[str, Any]:
        """Run one periodic sweep (drain due jobs + reconcile + governance timeouts + heartbeat)."""
        from services.api.worker import (
            reconcile_freshness_once,
            record_worker_heartbeat,
            sweep_governance_once,
        )

        result: dict[str, Any] = {}
        try:
            result["drained"] = self.drain_now()
            result["reconciled"] = reconcile_freshness_once(
                self._engine, stale_after_seconds=self._freshness_stale_after
            )
            expired_leases, timed_out_execs = sweep_governance_once(
                self._engine, heartbeat_timeout_seconds=self._exec_hb_timeout
            )
            result["expired_leases"] = expired_leases
            result["timed_out_executions"] = timed_out_execs
            record_worker_heartbeat(self._engine, self._worker_id)
        except Exception:
            log.exception("in-process worker sweep failed")
        return result

    def _run_loop(self) -> None:
        next_sweep = time.monotonic() + self._sweep_interval
        if self._run_initial_sweep:
            self.run_sweep()
            next_sweep = time.monotonic() + self._sweep_interval
        self._sweep_done.set()

        while not self._stop.is_set():
            now = time.monotonic()
            wait_secs = max(0.0, next_sweep - now)
            # Sleeps completely idle — ZERO DB queries until notify_event() or sweep due!
            self._wake.wait(timeout=wait_secs)
            self._wake.clear()
            if self._stop.is_set():
                break

            if self._drain_requested.is_set():
                self._drain_requested.clear()
                self.drain_now()

            if time.monotonic() >= next_sweep and not self._stop.is_set():
                self.run_sweep()
                next_sweep = time.monotonic() + self._sweep_interval


_active_worker: InProcessWorker | None = None


def set_active_worker(worker: InProcessWorker | None) -> None:
    global _active_worker
    _active_worker = worker


def notify_inprocess_worker() -> None:
    if _active_worker is not None:
        _active_worker.notify_event()
