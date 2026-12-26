"""Exercise process-wide signal state in fresh interpreters."""
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import textwrap

import pytest

from agentbox.signer import verify_log


PRELUDE = """
import gc
import signal
import weakref
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

from agentbox import Recorder
from agentbox.signer import ChainWriter, manifest_path

signals = (signal.SIGINT, signal.SIGTERM)

def handlers():
    return tuple(signal.getsignal(sig) for sig in signals)

def session(name):
    return Recorder(name, workspace="ws", log_dir=".", key_path=Path("key"))

original = handlers()
"""


def child(tmp_path, code, expected=0):
    env = os.environ.copy()
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
    env.pop("AGENTBOX_ED25519_KEY", None)
    result = subprocess.run(
        [sys.executable, "-c", PRELUDE + textwrap.dedent(code)],
        cwd=tmp_path, env=env, capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == expected, result.stderr


def assert_sealed(tmp_path, name, reason):
    path = tmp_path / f"{name}.ndjson"
    key = bytes.fromhex((tmp_path / "key").read_text())
    assert verify_log(path, key) == ([], [])
    events = [json.loads(line)["event"] for line in path.read_bytes().splitlines()]
    assert [e["data"]["reason"] for e in events if e["event_type"] == "session.end"] == [reason]


def test_completed_sessions_are_collectible(tmp_path):
    child(tmp_path, """
        refs = []
        for index in range(100):
            with session(str(index)) as rec:
                refs.append(weakref.ref(rec))
        del rec
        gc.collect()
        assert not any(ref() is not None for ref in refs)
        assert handlers() == original
    """)


@pytest.mark.parametrize("first", [0, 1])
def test_overlapping_sessions_share_handlers_in_either_close_order(tmp_path, first):
    child(tmp_path, f"""
        a = session("a")
        installed = handlers()
        b = session("b")
        assert handlers() == installed
        (a, b)[{first}].close()
        assert handlers() == installed
        (a, b)[{1 - first}].close()
        assert handlers() == original
    """)
    for name in ("a", "b"):
        assert_sealed(tmp_path, name, "done")


def test_application_replacement_survives_cleanup(tmp_path):
    child(tmp_path, """
        rec = session("first")
        replacement = lambda sig, frame: None
        signal.signal(signal.SIGTERM, replacement)
        rec.close()
        assert handlers() == (original[0], replacement)
    """)


def test_worker_close_releases_session_before_main_thread_restoration(tmp_path):
    child(tmp_path, """
        rec = session("worker")
        ref = weakref.ref(rec)
        with ThreadPoolExecutor(1) as pool:
            with patch.object(signal, "signal", side_effect=AssertionError("worker signal API")):
                pool.submit(rec.close).result(timeout=5)
                pool.submit(lambda: session("thread").close()).result(timeout=5)
        del rec
        gc.collect()
        assert ref() is None
        session("main").close()
        assert handlers() == original
    """)
    assert_sealed(tmp_path, "worker", "done")


def test_failed_initialization_and_failed_sealing_leave_no_handlers(tmp_path):
    child(tmp_path, """
        with patch.object(ChainWriter, "append", side_effect=OSError):
            try:
                session("broken")
            except OSError:
                pass
        assert handlers() == original
        rec = session("failure")
        ref = weakref.ref(rec)
        manifest_path(rec.log_path).mkdir()
        try:
            rec.close()
        except OSError:
            pass
        else:
            raise AssertionError("expected manifest failure")
        del rec
        gc.collect()
        assert ref() is None
        assert handlers() == original
    """)


def test_exit_keeps_unreferenced_open_session_alive(tmp_path):
    child(tmp_path, """
        session("exit")
        gc.collect()
    """)
    assert_sealed(tmp_path, "exit", "process_exit")


def test_signal_forwards_once_after_both_sessions_seal(tmp_path):
    child(tmp_path, """
        calls = []
        def previous(sig, frame):
            assert all(manifest_path(r.log_path).exists() for r in (a, b))
            calls.append((sig, frame))

        signal.signal(signal.SIGTERM, previous)
        a, b = session("a"), session("b")
        append = a.writer.append
        marker = object()
        def interrupt(kind, data):
            if kind == "step":
                signal.getsignal(signal.SIGTERM)(signal.SIGTERM, marker)
                assert calls == []
            return append(kind, data)
        a.writer.append = interrupt
        a.record_step(command="example")
        assert calls == [(signal.SIGTERM, marker)]
        assert handlers() == (original[0], previous)
    """)
    for name in ("a", "b"):
        assert_sealed(tmp_path, name, "signal_sigterm")


def test_application_handler_can_unblock_busy_worker(tmp_path):
    child(tmp_path, """
        from threading import Event, current_thread, main_thread
        entered, release = Event(), Event()
        def previous(sig, frame):
            assert current_thread() is main_thread()
            assert rec.closed
            release.set()

        signal.signal(signal.SIGTERM, previous)
        rec = session("busy")
        append = rec.writer.append
        def slow(kind, data):
            if kind == "step":
                entered.set()
                assert release.wait(5)
            return append(kind, data)
        rec.writer.append = slow
        with ThreadPoolExecutor(1) as pool:
            work = pool.submit(rec.record_step, command="example")
            assert entered.wait(5)
            signal.getsignal(signal.SIGTERM)(signal.SIGTERM, None)
            work.result(timeout=5)
        rec.close()
        assert handlers() == (original[0], previous)
    """)
    assert_sealed(tmp_path, "busy", "signal_sigterm")


def test_ignored_and_unavailable_signals_are_left_alone(tmp_path):
    child(tmp_path, """
        signal.signal(signal.SIGINT, signal.default_int_handler)
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        before = handlers()
        with patch.object(signal, "signal", side_effect=ValueError) as install:
            with session("unsupported"):
                assert handlers() == before
            assert install.call_count == 1
        with session("ignored"):
            assert signal.getsignal(signal.SIGTERM) == signal.SIG_IGN
        assert handlers() == before
    """)
    assert_sealed(tmp_path, "unsupported", "done")
    assert_sealed(tmp_path, "ignored", "done")


def test_interrupt_preserves_keyboard_interrupt(tmp_path):
    child(tmp_path, """
        signal.signal(signal.SIGINT, signal.default_int_handler)
        rec = session("interrupt")
        try:
            signal.getsignal(signal.SIGINT)(signal.SIGINT, None)
        except KeyboardInterrupt:
            pass
        else:
            raise AssertionError("interrupt was swallowed")
        assert signal.getsignal(signal.SIGINT) is signal.default_int_handler
    """)
    assert_sealed(tmp_path, "interrupt", "signal_sigint")


@pytest.mark.skipif(os.name != "posix", reason="POSIX signal exit status")
def test_default_sigterm_terminates_only_after_sealing(tmp_path):
    child(tmp_path, """
        signal.signal(signal.SIGTERM, signal.SIG_DFL)
        rec = session("term")
        signal.raise_signal(signal.SIGTERM)
        raise AssertionError("default termination was swallowed")
    """, expected=-signal.SIGTERM)
    assert_sealed(tmp_path, "term", "signal_sigterm")


def test_failed_exit_deregistration_releases_closed_recorder(tmp_path):
    child(tmp_path, """
        rec = session("unregister")
        ref = weakref.ref(rec)
        with patch("atexit.unregister", side_effect=RuntimeError("unavailable")):
            try:
                rec.close()
            except RuntimeError as error:
                assert str(error) == "unavailable"
            else:
                raise AssertionError("cleanup failure was swallowed")
        del rec
        gc.collect()
        assert ref() is None
        assert handlers() == original
    """)
    assert_sealed(tmp_path, "unregister", "done")


def test_failed_seal_still_forwards_and_closes_other_sessions(tmp_path):
    child(tmp_path, """
        calls = []
        def previous(sig, frame):
            calls.append(sig)
        signal.signal(signal.SIGTERM, previous)
        healthy, broken = session("healthy"), session("broken")
        manifest_path(broken.log_path).mkdir()
        signal.getsignal(signal.SIGTERM)(signal.SIGTERM, None)
        assert calls == [signal.SIGTERM]
        assert broken.closed and healthy.closed
        assert handlers() == (original[0], previous)
    """)
    assert_sealed(tmp_path, "healthy", "signal_sigterm")
