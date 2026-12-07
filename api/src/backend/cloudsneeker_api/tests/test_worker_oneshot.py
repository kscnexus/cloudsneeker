"""One-shot worker: a scan job runs one task, or none, and then exits."""

from unittest.mock import MagicMock

import pytest
from cloudsneeker_api import worker_oneshot
from cloudsneeker_api.worker_oneshot import OneShot


class FakeTimer:
    def __init__(self, seconds, callback):
        self.seconds = seconds
        self.callback = callback
        self.started = False
        self.cancelled = False
        self.daemon = False

    def start(self):
        self.started = True

    def cancel(self):
        self.cancelled = True


def _one_shot(idle_seconds=120):
    stop = MagicMock()
    timers: list[FakeTimer] = []

    def timer_factory(seconds, callback):
        timers.append(FakeTimer(seconds, callback))
        return timers[-1]

    return OneShot(idle_seconds, stop=stop, timer_factory=timer_factory), stop, timers


class TestOneShot:
    def test_stops_after_the_first_task(self):
        one_shot, stop, _ = _one_shot()
        one_shot.on_ready()
        one_shot.on_task_started()

        stop.assert_not_called()
        one_shot.on_task_finished()

        stop.assert_called_once()

    def test_stops_when_no_task_arrives(self):
        one_shot, stop, timers = _one_shot(idle_seconds=90)
        one_shot.on_ready()

        assert timers[0].seconds == 90
        assert timers[0].started and timers[0].daemon
        timers[0].callback()

        stop.assert_called_once()

    def test_a_started_task_cancels_the_idle_stop(self):
        one_shot, stop, timers = _one_shot()
        one_shot.on_ready()
        one_shot.on_task_started()

        assert timers[0].cancelled
        timers[0].callback()  # A timer that already fired must not stop the task.
        stop.assert_not_called()

    def test_first_task_stops_the_worker_taking_more_messages(self):
        """Without this the warm shutdown still runs the next queued task."""
        one_shot, _, _ = _one_shot()
        consumer = MagicMock()
        scans, reports = MagicMock(), MagicMock()
        scans.name, reports.name = "scans", "scan-reports"
        consumer.task_consumer.queues = [scans, reports]
        one_shot.on_ready(sender=consumer)

        one_shot.on_task_started()

        cancelled = [call.args[0] for call in consumer.cancel_task_queue.call_args_list]
        assert cancelled == ["scans", "scan-reports"]

    def test_a_failed_cancel_does_not_break_the_task(self):
        one_shot, stop, _ = _one_shot()
        consumer = MagicMock()
        consumer.task_consumer.queues = [MagicMock()]
        consumer.cancel_task_queue.side_effect = RuntimeError("broker gone")
        one_shot.on_ready(sender=consumer)

        one_shot.on_task_started()
        one_shot.on_task_finished()

        stop.assert_called_once()

    def test_stops_only_once(self):
        one_shot, stop, _ = _one_shot()
        one_shot.on_task_finished()
        one_shot.on_task_finished()

        stop.assert_called_once()


class TestInstall:
    @pytest.mark.parametrize("value", ["", "0", "false"])
    def test_off_unless_enabled(self, monkeypatch, value):
        monkeypatch.setenv(worker_oneshot.ENABLED_ENV, value)

        assert worker_oneshot.install() is None

    def test_connects_the_worker_signals(self, monkeypatch):
        monkeypatch.setenv(worker_oneshot.ENABLED_ENV, "1")
        monkeypatch.setenv(worker_oneshot.IDLE_ENV, "45")
        signals = {
            name: MagicMock()
            for name in ("worker_ready", "task_prerun", "task_postrun")
        }
        for name, signal in signals.items():
            monkeypatch.setattr(worker_oneshot, name, signal)

        one_shot = worker_oneshot.install()

        assert one_shot.idle_seconds == 45
        for signal in signals.values():
            signal.connect.assert_called_once()
            assert signal.connect.call_args.kwargs == {"weak": False}


APP_MODULE = """
import os
from pathlib import Path

from celery import Celery
from cloudsneeker_api.worker_oneshot import install

ROOT = Path(os.environ["ONESHOT_TEST_ROOT"])
app = Celery("oneshot_test", broker="filesystem://")
app.conf.broker_transport_options = {
    "data_folder_in": str(ROOT / "queue"),
    "data_folder_out": str(ROOT / "queue"),
    "processed_folder": str(ROOT / "processed"),
    "store_processed": True,
}
app.conf.task_acks_late = True
app.conf.worker_prefetch_multiplier = 1


@app.task(name="oneshot_test.mark")
def mark(label):
    with open(ROOT / "ran.txt", "a", encoding="utf-8") as handle:
        print(label, file=handle)


install()
"""


@pytest.mark.skipif(
    not hasattr(__import__("os"), "fork"),
    reason="needs POSIX signals for warm shutdown",
)
class TestOneShotWithARealWorker:
    """Runs a real Celery worker on a file-system broker (no Redis needed)."""

    def _setup(self, tmp_path):
        for folder in ("queue", "processed"):
            (tmp_path / folder).mkdir()
        (tmp_path / "oneshot_app.py").write_text(APP_MODULE, encoding="utf-8")
        import os
        import sys

        env = {
            **os.environ,
            "ONESHOT_TEST_ROOT": str(tmp_path),
            "PYTHONPATH": os.pathsep.join([str(tmp_path), *sys.path]),
            worker_oneshot.ENABLED_ENV: "1",
            worker_oneshot.IDLE_ENV: "10",
        }
        env.pop("DJANGO_SETTINGS_MODULE", None)
        return env

    def _send(self, tmp_path, env, count):
        import subprocess
        import sys

        script = (
            "from oneshot_app import mark\n"
            f"for i in range({count}): mark.delay(f'task-{{i}}')\n"
        )
        subprocess.run(
            [sys.executable, "-c", script], env=env, cwd=tmp_path, check=True
        )

    def _work(self, tmp_path, env):
        import subprocess
        import sys

        return subprocess.run(
            [
                sys.executable,
                "-m",
                "celery",
                "-A",
                "oneshot_app",
                "worker",
                "--pool",
                "solo",
                "--concurrency",
                "1",
                "--prefetch-multiplier",
                "1",
                "--without-gossip",
                "--without-mingle",
                "--without-heartbeat",
                "-l",
                "info",
            ],
            env=env,
            cwd=tmp_path,
            timeout=90,
            capture_output=True,
            text=True,
        )

    def test_runs_one_task_acks_it_and_exits(self, tmp_path):
        env = self._setup(tmp_path)
        self._send(tmp_path, env, count=2)

        result = self._work(tmp_path, env)

        assert result.returncode == 0, result.stderr[-2000:]
        ran = (tmp_path / "ran.txt").read_text(encoding="utf-8").split()
        assert len(ran) == 1
        assert len(list((tmp_path / "processed").iterdir())) == 1
        assert len(list((tmp_path / "queue").iterdir())) == 1

    def test_exits_when_the_queue_is_empty(self, tmp_path):
        env = self._setup(tmp_path)

        result = self._work(tmp_path, env)

        assert result.returncode == 0, result.stderr[-2000:]
        assert not (tmp_path / "ran.txt").exists()
