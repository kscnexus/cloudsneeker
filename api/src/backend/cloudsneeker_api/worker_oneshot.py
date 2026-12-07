"""One-shot Celery worker for scan jobs that scale to zero.

A scan job (Azure Container Apps Job, Kubernetes Job) is started for each
queued scan message and must exit when its work is done, or it runs and bills
forever. With ``CLOUDSNEEKER_WORKER_ONE_SHOT=1`` the worker stops after its
first task, or after ``CLOUDSNEEKER_WORKER_IDLE_SECONDS`` when another job
took the message first.

Run it with ``--pool solo --concurrency 1 --prefetch-multiplier 1`` so the
task runs in the main process and the worker holds a single message. The stop
is a SIGTERM, Celery's warm shutdown: the running task finishes and is
acknowledged before the process exits.
"""

from __future__ import annotations

import logging
import os
import signal as os_signal
import threading
from collections.abc import Callable

from celery.signals import task_postrun, task_prerun, worker_ready

logger = logging.getLogger(__name__)

ENABLED_ENV = "CLOUDSNEEKER_WORKER_ONE_SHOT"
IDLE_ENV = "CLOUDSNEEKER_WORKER_IDLE_SECONDS"
DEFAULT_IDLE_SECONDS = 120


def _warm_shutdown() -> None:
    os.kill(os.getpid(), os_signal.SIGTERM)


class OneShot:
    """Stops the worker after one task, or when none arrives in time."""

    def __init__(
        self,
        idle_seconds: int,
        stop: Callable[[], None] = _warm_shutdown,
        timer_factory: Callable = threading.Timer,
    ):
        self.idle_seconds = idle_seconds
        self._stop = stop
        self._timer_factory = timer_factory
        self._timer = None
        self._consumer = None
        self._busy = False
        self._stopped = False
        self._lock = threading.Lock()

    def on_ready(self, sender=None, **_kwargs) -> None:
        self._consumer = sender
        self._timer = self._timer_factory(self.idle_seconds, self._on_idle)
        self._timer.daemon = True
        self._timer.start()

    def on_task_started(self, **_kwargs) -> None:
        with self._lock:
            self._busy = True
        if self._timer is not None:
            self._timer.cancel()
        self._stop_consuming()

    def _stop_consuming(self) -> None:
        # A warm shutdown still runs every message the worker already took, and
        # the next one arrives as soon as this task is acknowledged.
        if self._consumer is None:
            return
        for queue in list(self._consumer.task_consumer.queues):
            try:
                self._consumer.cancel_task_queue(queue.name)
            except Exception:  # noqa: BLE001 - the task must run regardless
                logger.exception("One-shot worker could not cancel %s", queue.name)

    def on_task_finished(self, **_kwargs) -> None:
        self._stop_once()

    def _on_idle(self) -> None:
        with self._lock:
            if self._busy:
                return
        self._stop_once()

    def _stop_once(self) -> None:
        with self._lock:
            if self._stopped:
                return
            self._stopped = True
        self._stop()


def _enabled() -> bool:
    return os.environ.get(ENABLED_ENV, "").strip().lower() in ("1", "true", "yes")


def install() -> OneShot | None:
    """Connect the one-shot handlers when the environment asks for them."""
    if not _enabled():
        return None
    try:
        idle_seconds = int(os.environ.get(IDLE_ENV, DEFAULT_IDLE_SECONDS))
    except ValueError:
        idle_seconds = DEFAULT_IDLE_SECONDS
    one_shot = OneShot(max(idle_seconds, 10))
    worker_ready.connect(one_shot.on_ready, weak=False)
    task_prerun.connect(one_shot.on_task_started, weak=False)
    task_postrun.connect(one_shot.on_task_finished, weak=False)
    return one_shot
