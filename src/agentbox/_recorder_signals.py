"""Main-thread signal ownership for open recorders."""
import os
import signal
from threading import Lock, current_thread, main_thread
from weakref import ref


_UNAVAILABLE = (AttributeError, OSError, RuntimeError, ValueError)


class _Dispatcher:
    """The installed handler is the registry. Never chain one handler per session."""

    def __init__(self, signum, previous):
        self.signum = signum
        self.previous = previous
        self.sessions = {}

    def restore_if_idle(self):
        if self.sessions or current_thread() is not main_thread():
            return
        try:
            if signal.getsignal(self.signum) is self:
                signal.signal(self.signum, self.previous)
        except _UNAVAILABLE:
            # Some embedded runtimes restrict access even on the main thread.
            pass

    def __call__(self, signum, frame):
        reason = f"signal_{signal.Signals(signum).name.lower()}"
        # Snapshot before close removes entries. Each callback is local to this
        # delivery, even when a write is already in progress.
        sessions = self.sessions.copy()
        pending = len(sessions) + 1
        lock = Lock()
        terminating = self.previous == signal.SIG_DFL

        def finished():
            nonlocal pending
            with lock:
                pending -= 1
                if pending:
                    return
            restore_idle()
            if callable(self.previous):
                self.previous(signum, frame)
            elif terminating:
                # The last owner may be a worker. Redelivery lets the main
                # thread restore the default without changing a replacement.
                current = signal.getsignal(signum)
                if current == signal.SIG_DFL or (current is self and current_thread() is not main_thread()):
                    os.kill(os.getpid(), signum)

        for reference in reversed(sessions.values()):
            recorder = reference()
            try:
                if recorder is not None and recorder._close_on_signal(reason, finished, terminating):
                    continue
            except Exception:
                # A failed seal must not prevent the other sessions closing.
                pass
            finished()
        finished()


def register(recorder):
    if current_thread() is not main_thread():
        return
    for name in ("SIGINT", "SIGTERM"):
        try:
            signum = getattr(signal, name)
            handler = signal.getsignal(signum)
            if handler is None or handler == signal.SIG_IGN:
                continue
            if not isinstance(handler, _Dispatcher):
                handler = _Dispatcher(signum, handler)
                signal.signal(signum, handler)
            recorder._signal_handlers.append(handler)
            handler.sessions[id(recorder)] = ref(recorder)
        except _UNAVAILABLE:
            continue


def unregister(recorder):
    handlers, recorder._signal_handlers = recorder._signal_handlers, []
    for handler in handlers:
        handler.sessions.pop(id(recorder), None)
        handler.restore_if_idle()


def restore_idle():
    """Pick up any last release performed by a worker thread."""
    if current_thread() is not main_thread():
        return
    for name in ("SIGINT", "SIGTERM"):
        try:
            handler = signal.getsignal(getattr(signal, name))
            if isinstance(handler, _Dispatcher):
                handler.restore_if_idle()
        except _UNAVAILABLE:
            continue
