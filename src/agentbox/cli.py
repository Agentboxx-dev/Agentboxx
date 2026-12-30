"""Command-line interface: verify, report, replay, list, demo, keygen, export, and compress."""
import argparse
import csv
import gzip
import json
import os
import shutil
import sys
import tempfile
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path

from . import __version__
from .privacy import minimal_view
from .signer import (
    DEFAULT_ED25519_PUB_PATH,
    generate_ed25519_keypair,
    load_ed25519_private_key,
    manifest_path,
    receipt_path,
    recover_log,
    verify_log,
    verify_receipt,
)
from .report import build_report_data, render_text, render_json, render_html

EXIT_OK = 0
EXIT_TAMPERED = 1
EXIT_INCOMPLETE = 2
EXIT_ERROR = 3          # missing, empty or unreadable input (not a verdict on the log)

_RED, _YELLOW, _RESET = "\033[31m", "\033[33m", "\033[0m"


class CliError(Exception):
    """A problem with the input that should be shown as a message, not a traceback."""


def _use_color(stream=None) -> bool:
    """Color only on a terminal, and never when NO_COLOR is set (https://no-color.org)."""
    stream = stream if stream is not None else sys.stdout
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("TERM") == "dumb":
        return False
    isatty = getattr(stream, "isatty", None)
    return bool(isatty and isatty())


def _paint(text: str, color: str, enabled: bool) -> str:
    return f"{color}{text}{_RESET}" if enabled else text


def _check_readable(path) -> None:
    p = Path(path)
    if not p.exists():
        raise CliError(f"file not found: {path}")
    if p.is_dir():
        raise CliError(f"{path} is a directory, not a log file")
    try:
        size = p.stat().st_size
    except OSError as e:
        raise CliError(f"cannot read {path}: {e.strerror or e}")
    if size == 0:
        raise CliError(f"log file is empty: {path}")


def _open_log(path):
    p = Path(path)
    if str(p).endswith(".gz"):
        return gzip.open(p, "rt", encoding="utf-8")
    return open(p, "r", encoding="utf-8")


@contextmanager
def _resolve_log_for_verification(path):
    p = Path(path)
    if not str(p).endswith(".gz"):
        yield p, None
        return

    with tempfile.TemporaryDirectory(prefix="agentbox-verify-gz-") as tmpdir:
        tmp = Path(tmpdir)
        decompressed_name = p.name[:-3]
        dest = tmp / decompressed_name
        with gzip.open(p, "rb") as f_in, open(dest, "wb") as f_out:
            shutil.copyfileobj(f_in, f_out)

        base_stem = decompressed_name
        if base_stem.endswith(".ndjson"):
            base_stem = base_stem[:-7]
        manifest_orig = p.parent / f"{base_stem}.manifest.json"
        if manifest_orig.exists():
            shutil.copy2(manifest_orig, tmp / f"{base_stem}.manifest.json")

        receipt_orig = p.parent / f"{base_stem}.receipt.json"
        if receipt_orig.exists():
            shutil.copy2(receipt_orig, tmp / f"{base_stem}.receipt.json")

        yield dest, tmp


def _read_hmac_key(path=None) -> bytes:
    """Read an existing key without provisioning one or exposing its contents."""
    try:
        source = Path(path) if path is not None else Path.home() / ".agentbox" / "key"
        if not source.is_file():
            raise CliError("HMAC key file missing or not a regular file. Supply the original key with --key.")
        text = source.read_text(encoding="utf-8")
    except (OSError, RuntimeError, ValueError):
        raise CliError("Cannot read HMAC key file. Supply the original key with --key.") from None
    try:
        key = bytes.fromhex(text.strip())
    except ValueError:
        raise CliError("Invalid HMAC key file. Expected hexadecimal text.") from None
    if not key:
        raise CliError("Empty HMAC key file. Supply the original key with --key.")
    return key


def _run_verify(path, key: bytes):
    """Return (problems, incomplete). Raises CliError for missing, empty or unreadable files."""
    _check_readable(path)
    try:
        with _resolve_log_for_verification(path) as (target_path, _):
            return verify_log(target_path, key)
    except (OSError, UnicodeDecodeError) as e:
        raise CliError(f"cannot read {path}: {getattr(e, 'strerror', None) or e}")
    except (KeyError, TypeError, AttributeError):
        return ["a record is malformed (not a valid agentbox record)"], []

def _print_tool_call_summary(path) -> None:
    """After a log verified, say how many tool calls it holds (nothing if there are none)."""
    total = failed = 0
    try:
        with _open_log(path) as f:
            for line in f:
                try:
                    ev = json.loads(line)["event"]
                    if ev["event_type"] == "tool.call":
                        total += 1
                        failed += bool((ev.get("data") or {}).get("is_error"))
                except (ValueError, KeyError, TypeError):
                    continue
    except OSError:
        return
    if total:
        print(f"  {total} tool call{'s' if total != 1 else ''} recorded and verified"
              + (f" ({failed} failed)" if failed else "") + ".")
        
def _verify_and_print(path, key: bytes) -> int:
    problems, incomplete = _run_verify(path, key)
    if problems:
        print("LOG HAS BEEN TAMPERED WITH OR IS CORRUPT:")
        for p in problems:
            print("  -", p)
        return EXIT_TAMPERED
    if incomplete:
        print("INCOMPLETE LOG (chain and signatures are valid so far):")
        for p in incomplete:
            print("  -", p)
        return EXIT_INCOMPLETE
    is_recovered = False
    try:
        mp = manifest_path(path)
        if mp.exists():
            m = json.loads(mp.read_text(encoding="utf-8"))
            if m.get("payload", {}).get("status") == "interrupted":
                is_recovered = True
        if not is_recovered:
            with _open_log(path) as f:
                for line in f:
                    try:
                        ev = json.loads(line).get("event", {})
                        if ev.get("event_type") == "session.recovered":
                            is_recovered = True
                            break
                    except (ValueError, KeyError):
                        continue
    except Exception:
        pass

    if is_recovered:
        print("OK: Session recovered (interrupted execution).")
    else:
        print("OK: log is intact (chain and signatures valid).")
    _print_tool_call_summary(path)
    return EXIT_OK



def _verify_bundle(args) -> int:
    """Verify a log packed inside an evidence bundle (.zip / .tar.gz)."""
    from .bundle import extract_bundle

    try:
        dest = extract_bundle(args.logfile)
    except (ValueError, OSError) as e:
        raise CliError(f"cannot extract bundle: {e}")

    try:
        log = Path(dest) / "audit.ndjson"
        if not log.exists():
            raise CliError("bundle does not contain audit.ndjson")

        # Rename manifest so verify_log can find it by convention
        bundled_manifest = Path(dest) / "manifest.json"
        if bundled_manifest.exists():
            bundled_manifest.rename(Path(dest) / "audit.manifest.json")

        receipt = getattr(args, "receipt", None)
        pubkey = getattr(args, "pubkey", None)
        key_arg = getattr(args, "key", None)

        if receipt is None:
            r = Path(dest) / "receipt.json"
            if r.exists():
                receipt = str(r)
        if pubkey is None:
            p = Path(dest) / "public.key"
            if p.exists():
                pubkey = str(p)

        inner = argparse.Namespace(
            logfile=str(log), receipt=receipt, pubkey=pubkey, key=key_arg,
        )
        print(f"Verifying bundle: {Path(args.logfile).name}")
        return cmd_verify(inner)
    finally:
        shutil.rmtree(dest, ignore_errors=True)


def cmd_verify(args) -> int:
    from .bundle import is_bundle
    if is_bundle(args.logfile) and Path(args.logfile).is_file():
        return _verify_bundle(args)

    _check_readable(args.logfile)

    receipt_file = getattr(args, "receipt", None)
    pubkey = getattr(args, "pubkey", None)

    # If --pubkey or --receipt is explicitly provided, verify using Ed25519 receipt
    if receipt_file or pubkey:
        with _resolve_log_for_verification(args.logfile) as (target_path, _):
            rf = receipt_file
            if not rf:
                rf = receipt_path(target_path)
            pk = pubkey
            if not pk:
                if DEFAULT_ED25519_PUB_PATH.exists():
                    pk = DEFAULT_ED25519_PUB_PATH
                else:
                    raise CliError("receipt verification requires --pubkey <path_or_hex>")

            if not Path(rf).exists():
                rf_display = receipt_file or receipt_path(args.logfile)
                print(f"NO RECEIPT FOUND: {rf_display}")
                print(
                    "This session may have been closed before a keypair existed. "
                    "Run agentbox keygen before starting a session."
                )
                return EXIT_INCOMPLETE

            problems, payload = verify_receipt(target_path, rf, pk)
            if problems:
                print("RECEIPT VERIFICATION FAILED (tampered or corrupt):")
                for p in problems:
                    print("  -", p)
                return EXIT_TAMPERED
            key_id = payload.get("key_id", "unknown") if payload else "unknown"
            records = payload.get("record_count", 0) if payload else 0
            if payload and payload.get("status") == "interrupted":
                print(f"OK: Session recovered (interrupted execution). Ed25519 receipt verified ({records} records, key ID {key_id}).")
            else:
                print(f"OK: Ed25519 receipt verified ({records} records, key ID {key_id}). Log is intact.")
            _print_tool_call_summary(args.logfile)
            return EXIT_OK

    return _verify_and_print(args.logfile, _read_hmac_key(getattr(args, "key", None)))


def cmd_keygen(args) -> int:
    key_dir = Path(args.dir) if args.dir else Path.home() / ".agentbox"
    key_path = key_dir / "ed25519.key"
    pub_path = key_dir / "ed25519.pub"
    if key_path.exists() and not getattr(args, "force", False):
        raise CliError(f"key already exists at {key_path}. Use --force to overwrite.")
    kp, pp = generate_ed25519_keypair(key_path=key_path, pub_path=pub_path)
    pub_hex = pp.read_text(encoding="utf-8").strip()
    print("Generated Ed25519 keypair:")
    print(f"  Private key: {kp}")
    print(f"  Public key:  {pp}")
    print(f"  Public key (hex): {pub_hex}")
    return EXIT_OK


def _read_events(path) -> list:
    _check_readable(path)
    events = []
    try:
        with _open_log(path) as f:
            for n, line in enumerate(f, 1):
                if not line.strip():
                    continue
                try:
                    ev = json.loads(line)["event"]
                    ev["event_type"]
                except (ValueError, KeyError, TypeError):
                    raise CliError(f"{path}: line {n} is not a valid agentbox record")
                events.append(ev)
    except (OSError, UnicodeDecodeError) as e:
        raise CliError(f"cannot read {path}: {getattr(e, 'strerror', None) or e}")
    return events


def cmd_report(args) -> int:
    events = _read_events(args.logfile)
    fmt = getattr(args, "format", "text") or "text"
    out_path = getattr(args, "output", None)
    try:
        data = build_report_data(events, minimal=getattr(args, "minimal", False))
        if fmt == "json":
            rendered = render_json(data)
        elif fmt == "html":
            rendered = render_html(data)
        else:
            color = _use_color(stream=sys.stdout if not out_path else None)
            rendered = render_text(data, color=color)
    except (KeyError, TypeError) as e:
        raise CliError(f"{args.logfile}: a record is missing the field {e}")

    if out_path and out_path != "-":
        try:
            mode = "x" if getattr(args, "minimal", False) else "w"
            with Path(out_path).open(mode, encoding="utf-8") as stream:
                stream.write(rendered)
        except OSError as e:
            raise CliError(f"cannot write to {out_path}: {getattr(e, 'strerror', None) or e}")
    else:
        print(rendered, end="")
    return EXIT_OK

def _replay_verdict(args):
    """Build a callable that verifies the log the same way `agentbox verify` would."""
    from .replay import INCOMPLETE, TAMPERED, VERIFIED, Verdict

    receipt_file = getattr(args, "receipt", None)
    pubkey = getattr(args, "pubkey", None)

    def check() -> "Verdict":
        if receipt_file or pubkey:
            rf = receipt_file or receipt_path(args.logfile)
            pk = pubkey or (DEFAULT_ED25519_PUB_PATH if DEFAULT_ED25519_PUB_PATH.exists() else None)
            if pk is None:
                raise CliError("receipt verification requires --pubkey <path_or_hex>")
            if not Path(rf).exists():
                return Verdict(INCOMPLETE, [f"receipt file not found: {rf}"])
            problems, _ = verify_receipt(args.logfile, rf, pk)
            return Verdict(TAMPERED if problems else VERIFIED, list(problems))
        key = _read_hmac_key(getattr(args, "key", None))
        problems, incomplete = _run_verify(args.logfile, key)
        if problems:
            return Verdict(TAMPERED, list(problems))
        if incomplete:
            return Verdict(INCOMPLETE, list(incomplete))
        return Verdict(VERIFIED)

    return check


def cmd_replay(args) -> int:
    """Step through a session. Exit code mirrors `verify`: 0 intact, 1 tampered, 2 incomplete."""
    from . import replay as rp

    _check_readable(args.logfile)
    if args.delay <= 0:
        raise CliError("--delay must be greater than 0")
    check = _replay_verdict(args)
    verdict = check()
    try:
        events, parse_errors = rp.load_events_tolerant(args.logfile)
    except OSError as e:
        raise CliError(f"cannot read {args.logfile}: {e.strerror or e}")
    session = rp.build_session(events, parse_errors)
    state = rp.ReplayState(len(session.frames), loop=args.loop)

    if args.frame is not None:
        if not 1 <= args.frame <= max(len(session.frames), 1):
            raise CliError(f"--frame must be between 1 and {max(len(session.frames), 1)}")
        state.index = args.frame - 1

    interactive = (not args.plain and sys.stdin.isatty() and sys.stdout.isatty()
                   and os.environ.get("TERM") != "dumb")
    if not interactive:
        print(rp.render_plain(session, state.index, verdict, width=shutil.get_terminal_size((80, 24)).columns))
        return verdict.exit_code

    try:
        from . import replay_ui
    except ImportError:
        raise CliError("the interactive replay needs the optional 'rich' package: "
                       "pip install 'agentboxx[ui]'  (or use --plain)")
    with rp.KeyReader() as keys:                 # restores the terminal even if the loop raises
        verdict = replay_ui.run_tui(session, state, verdict, keys, check,
                                    autoplay=args.autoplay, delay=args.delay)
    return verdict.exit_code


class _ObservedSteps:
    """Count distinct action indices without retaining a set for an ordered log."""

    # Bound the extra memory needed for gaps or out-of-order records.
    MAX_PENDING = 4096

    def __init__(self):
        self.prefix = 0
        self.pending: set[int] = set()
        self.legacy = 0
        self.unknown = False

    def observe(self, kind, data):
        if self.unknown or kind not in ("step", "tool.call", "policy.blocked"):
            return
        if not isinstance(data, dict):
            self.unknown = True
            return
        if kind == "step" and "step_index" not in data:
            self.legacy += 1
            return
        index = data.get("step_index")
        if type(index) is not int or index < 1:
            self.unknown = True
        elif index == self.prefix + 1:
            self.prefix = index
            while self.prefix + 1 in self.pending:
                self.prefix += 1
                self.pending.remove(self.prefix)
        elif index > self.prefix:
            self.pending.add(index)
            if len(self.pending) > self.MAX_PENDING:
                self.unknown = True

    def count(self):
        return "?" if self.unknown else self.legacy + self.prefix + len(self.pending)


def _peek(path):
    """Read display metadata, observable actions and a candidate closing total."""
    session, started = Path(path).stem, None
    observed = _ObservedSteps()
    total = None
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            # Only the final record can supply a closing total.
            total = None
            try:
                ev = json.loads(line)["event"]
                etype = ev["event_type"]
            except (ValueError, KeyError, TypeError):
                observed.unknown = True
                continue
            if started is None and isinstance(ev.get("ts"), (int, float)):
                started = ev["ts"]
            data = ev.get("data")
            if etype == "session.start" and isinstance(data, dict):
                session = str(data.get("session_id", session))
            elif etype == "session.end" and isinstance(data, dict):
                total = data.get("steps")
            else:
                observed.observe(etype, data)
    return session, started, observed.count(), total


def cmd_list(args) -> int:
    root = Path(args.directory)
    if not root.is_dir():
        raise CliError(f"directory not found: {args.directory}")
    logs = sorted(root.glob("*.ndjson"))
    if not logs:
        print(f"No logs found in {args.directory}")
        return EXIT_OK
    try:
        key = _read_hmac_key()
    except CliError:
        key = None
    rows = []
    for path in logs:
        try:
            session, started, steps, total = _peek(path)
            if key is None:
                _check_readable(path)
                status = "UNAVAILABLE"
            else:
                problems, incomplete = _run_verify(path, key)
                status = "TAMPERED" if problems else "INCOMPLETE" if incomplete else "OK"
                if status == "OK" and type(total) is int and total >= 0:
                    steps = total
        except CliError:
            status = "EMPTY" if path.stat().st_size == 0 else "UNREADABLE"
            session, started, steps = path.stem, None, 0 if status == "EMPTY" else "?"
        except OSError:
            session, started, steps, status = path.stem, None, "?", "UNREADABLE"
        when = (datetime.fromtimestamp(started).strftime("%Y-%m-%d %H:%M:%S")
                if started is not None else "-")
        rows.append((started if started is not None else float("inf"), session, when, str(steps), status))
    rows.sort(key=lambda r: (r[0], r[1]))
    table = [("SESSION", "STARTED", "STEPS", "VERIFIES")] + [r[1:] for r in rows]
    widths = [max(len(r[i]) for r in table) for i in range(4)]
    for r in table:
        print("  ".join(c.ljust(widths[i]) for i, c in enumerate(r)).rstrip())
    return EXIT_OK


def cmd_demo(args) -> int:
    """Run the scripted stuck-agent scenario in a temp directory (local backend, no Docker)."""
    from .agent import ScriptedModel, run_agent
    from .executor import _find_bash
    from .recorder import Recorder

    bash = _find_bash()
    bash_ok = bool(bash and (os.path.exists(bash) or (shutil.which(bash) and not any(s in (shutil.which(bash) or "").lower() for s in ("system32", "windowsapps")))))
    if not bash_ok:
        raise CliError("the demo needs bash on your PATH (install Git for Windows)")

    py_target = "python" if sys.platform == "win32" else "python3"
    if shutil.which(py_target) is None and shutil.which("python") is None and shutil.which("python3") is None:
        raise CliError(f"the demo needs {py_target} on your PATH")
    with tempfile.TemporaryDirectory(prefix="agentbox-demo-") as tmp:
        tmp = Path(tmp)
        key_path = tmp / "key"              # throwaway key: the demo never touches ~/.agentbox
        rec = Recorder("demo", workspace=str(tmp / "workspace"), log_dir=str(tmp / "runs"),
                       key_path=key_path)
        print("agentbox demo: a scripted agent repeats a failing command, gets a hint, recovers.\n")
        try:
            out = run_agent("Make main.py run without errors.", ScriptedModel(), rec)
        finally:
            rec.close("demo finished")      # every way a run stops is written to the log
        print(f"\nResult: {out}\n")
        print("--- agentbox report ---")
        cmd_report(argparse.Namespace(logfile=rec.log_path))
        print("\n--- agentbox verify ---")
        code = _verify_and_print(rec.log_path, _read_hmac_key(key_path))
        print("\n(This ran in a temporary directory that is deleted when the command exits.)")
    return code if code != EXIT_OK else (EXIT_OK if out["reason"] == "final_answer" else 1)



def cmd_bundle(args) -> int:
    """Package a log into a self-contained evidence archive."""
    from .bundle import create_bundle

    _check_readable(args.logfile)
    fmt = getattr(args, "format", "zip") or "zip"
    output = getattr(args, "output", None)
    pubkey = getattr(args, "pubkey", None)

    if pubkey is None and DEFAULT_ED25519_PUB_PATH.exists():
        pubkey = str(DEFAULT_ED25519_PUB_PATH)

    try:
        path = create_bundle(args.logfile, output=output, pubkey_path=pubkey, fmt=fmt)
    except (ValueError, OSError) as e:
        raise CliError(str(e))

    import zipfile as _zf
    import tarfile as _tf
    if fmt == "zip":
        with _zf.ZipFile(path) as zf:
            names = sorted(zf.namelist())
    else:
        with _tf.open(path) as tf:
            names = sorted(tf.getnames())

    print(f"Evidence bundle created: {path}")
    print(f"  Format: {fmt}")
    for n in names:
        print(f"  - {n}")
    return EXIT_OK


def cmd_export(args) -> int:
    """Export step records to CSV."""
    _check_readable(args.logfile)
    fmt = getattr(args, "format", "csv") or "csv"
    if fmt != "csv":
        raise CliError(f"unsupported export format: {fmt}")

    steps = []
    minimal = getattr(args, "minimal", False)
    signals_by_step: dict[int, list[str]] = {}

    with _open_log(args.logfile) as f:
        for line in f:
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
                ev = rec.get("event", {})
                if minimal:
                    ev = minimal_view(ev)
                etype = ev.get("event_type")
                data = ev.get("data", {})
                if etype == "step":
                    steps.append(data)
                elif etype == "analysis.signal":
                    s_idx = data.get("step_index")
                    kind = data.get("kind", "")
                    severity = data.get("severity", "")
                    if s_idx is not None and kind:
                        signals_by_step.setdefault(s_idx, []).append(f"{kind}:{severity}")
            except (ValueError, KeyError, TypeError):
                continue

    out_path = getattr(args, "output", None)
    out_f = sys.stdout
    try:
        if out_path and out_path != "-":
            out_f = open(out_path, "x" if minimal else "w", newline="", encoding="utf-8")
        writer = csv.writer(out_f)
        writer.writerow(["step_index", "command", "exit_code", "duration_ms", "signals"])
        for s in steps:
            s_idx = s.get("step_index", 0)
            cmd = s.get("command", "")
            code = s.get("exit_code", 0)
            dur = s.get("duration_ms", 0)
            sigs = ";".join(signals_by_step.get(s_idx, []))
            writer.writerow([s_idx, cmd, code, dur, sigs])
    except OSError as e:
        raise CliError(f"cannot write to {out_path}: {getattr(e, 'strerror', None) or e}") from None
    finally:
        if out_f is not sys.stdout:
            out_f.close()

    return EXIT_OK


def cmd_compress(args) -> int:
    """Compress a completed log using gzip."""
    path = Path(args.logfile)
    _check_readable(path)
    if str(path).endswith(".gz"):
        raise CliError(f"{path} is already compressed")

    from .signer import manifest_path
    mp = manifest_path(path)
    is_closed = False
    if mp.exists():
        is_closed = True
    else:
        try:
            with open(path, "r", encoding="utf-8") as f:
                for line in f:
                    try:
                        rec = json.loads(line)
                        if rec.get("event", {}).get("event_type") == "session.end":
                            is_closed = True
                    except Exception:
                        continue
        except OSError:
            pass

    if not is_closed:
        raise CliError("log session is not closed; cannot compress an incomplete log")

    out_path = Path(str(path) + ".gz")
    try:
        with open(path, "rb") as f_in, gzip.open(out_path, "wb") as f_out:
            shutil.copyfileobj(f_in, f_out)
    except OSError as e:
        raise CliError(f"failed to compress {path}: {getattr(e, 'strerror', None) or e}")

    print(f"Compressed {path} -> {out_path}")
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="agentbox")
    p.add_argument("--version", action="version", version=f"agentbox {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)
    key_help = "existing hex HMAC key file (default: ~/.agentbox/key)"

    v = sub.add_parser("verify", help="check a log for tampering")
    v.add_argument("logfile")
    v.add_argument("--receipt", "-r", default=None, help="path to .receipt.json")
    v.add_argument("--pubkey", "-p", default=None, help="Ed25519 public key file or hex string")
    v.add_argument("--key", "-k", default=None, help=key_help)
    v.set_defaults(fn=cmd_verify)

    k = sub.add_parser("keygen", help="generate an Ed25519 keypair for run receipts")
    k.add_argument("--dir", default=None, help="directory to store keys (default: ~/.agentbox)")
    k.add_argument("--force", "-f", action="store_true", help="overwrite existing keys")
    k.set_defaults(fn=cmd_keygen)

    r = sub.add_parser("report", help="print a readable summary")
    r.add_argument("logfile")
    r.add_argument("--minimal", action="store_true",
                   help="omit identifiers and free text in this report (requires a new output file or stdout)")
    r.add_argument(
        "--format", "-f",
        choices=["text", "json", "html"],
        default="text",
        help="output format (text, json, html; default: text)",
    )
    r.add_argument(
        "--output", "-o",
        default=None,
        help="write report to a file instead of stdout",
    )
    r.set_defaults(fn=cmd_report)

    rp_ = sub.add_parser("replay", help="step through a session in an interactive terminal player")
    rp_.add_argument("logfile")
    rp_.add_argument("--plain", action="store_true",
                     help="print one frame as plain text and exit (no rich needed; also used when not a terminal)")
    rp_.add_argument("--frame", type=int, default=None, metavar="N",
                     help="start at (or, with --plain, print) step N, counting from 1")
    rp_.add_argument("--loop", action="store_true", help="wrap around instead of stopping at the last step")
    rp_.add_argument("--autoplay", action="store_true", help="start with autoplay on (press a to toggle)")
    rp_.add_argument("--delay", type=float, default=1.0, metavar="SECONDS",
                     help="autoplay delay between steps (default: 1.0)")
    rp_.add_argument("--receipt", "-r", default=None, help="path to .receipt.json")
    rp_.add_argument("--pubkey", "-p", default=None, help="Ed25519 public key file or hex string")
    rp_.add_argument("--key", "-k", default=None, help=key_help)
    rp_.set_defaults(fn=cmd_replay)
    

    b = sub.add_parser("bundle", help="package a log into a self-contained evidence archive")
    b.add_argument("logfile")
    b.add_argument("--output", "-o", default=None,
                   help="output path (default: evidence-<session>.zip)")
    b.add_argument("--format", "-f", choices=["zip", "tar.gz"], default="zip",
                   help="archive format (default: zip)")
    b.add_argument("--pubkey", "-p", default=None,
                   help="Ed25519 public key to include (default: ~/.agentbox/ed25519.pub)")
    b.set_defaults(fn=cmd_bundle)

    ls = sub.add_parser("list", help="list the logs in a directory (default: ./runs)",
                        description="Verification shows UNAVAILABLE without a usable ~/.agentbox/key.")
    ls.add_argument("directory", nargs="?", default="runs")
    ls.set_defaults(fn=cmd_list)

    d = sub.add_parser("demo", help="run a self-contained demo (no Docker, no API key)")
    d.set_defaults(fn=cmd_demo)

    ex = sub.add_parser("export", help="export steps to CSV")
    ex.add_argument("logfile")
    ex.add_argument("--minimal", action="store_true",
                    help="omit commands and custom labels (requires a new output file or stdout)")
    ex.add_argument(
        "--format", "-f",
        choices=["csv"],
        default="csv",
        help="output format (default: csv)",
    )
    ex.add_argument(
        "--output", "-o",
        default=None,
        help="write exported data to a file instead of stdout",
    )
    ex.set_defaults(fn=cmd_export)

    cp = sub.add_parser("compress", help="gzip-compress a completed log")
    cp.add_argument("logfile")
    cp.set_defaults(fn=cmd_compress)


    p_recover = sub.add_parser("recover", help="seal a crashed or interrupted session log")
    p_recover.add_argument("logfile", help="path to the crashed .ndjson log")
    p_recover.add_argument("--key", "-k", default=None, help=key_help)
    p_recover.add_argument("--ed25519-key", default=None, help="path to Ed25519 private key for signing receipt")
    p_recover.add_argument("--reason", default="interrupted", help="reason for recovery (default: interrupted)")
    p_recover.set_defaults(fn=cmd_recover)

    p_redact = sub.add_parser("redact-test", help="Test redaction patterns against sample strings")
    p_redact.add_argument("--pattern", metavar="name:regex", action="append",
                          help="Custom pattern as name:regex (repeatable)")
    p_redact.add_argument("--sample", metavar="TEXT", action="append",
                          help="Sample string to test redaction against (repeatable)")
    p_redact.add_argument("--patterns-file", metavar="FILE",
                          help="JSON file with [[name, regex], ...] pattern list")
    p_redact.set_defaults(fn=cmd_redact_test)

    return p




def cmd_recover(args) -> int:
    """Seal an interrupted log or finish sidecars for an existing terminal event."""
    _check_readable(args.logfile)
    log_path = Path(args.logfile)

    key = _read_hmac_key(getattr(args, "key", None))

    ed25519_key_path = getattr(args, "ed25519_key", None)
    try:
        ed_key = load_ed25519_private_key(ed25519_key_path)
    except Exception as error:
        raise CliError("failed to load Ed25519 private key") from error

    reason = getattr(args, "reason", None) or "interrupted"
    try:
        terminal, manifest, receipt = recover_log(
            log_path,
            key=key,
            ed25519_key=ed_key,
            reason=reason,
        )
    except ValueError:
        print("CANNOT RECOVER: invalid chain, key, terminal records or sidecars. Preserve all evidence.")
        return EXIT_TAMPERED
    except (OSError, RuntimeError) as error:
        raise CliError(f"recovery failed: {error}. Preserve the files and verify before retrying.") from error

    records = manifest["payload"]["records"]
    if terminal["event"]["event_type"] == "session.recovered":
        print(f"OK: Session recovered ({records} records sealed with status 'interrupted').")
    else:
        print(f"OK: Existing session.end preserved ({records} records, HMAC manifest present).")
    if receipt is None:
        print("No Ed25519 receipt. Check any receipt requirement separately.")
    return EXIT_OK


def cmd_redact_test(args) -> int:
    """Validate custom and built-in redaction patterns against sample strings."""
    from .redact import Redactor

    extra = []
    if args.pattern:
        for pat in args.pattern:
            parts = pat.split(":", 1)
            if len(parts) != 2:
                print(f"[!] Invalid --pattern format (expected name:regex): {pat}")
                return 1
            extra.append((parts[0], parts[1]))

    if args.patterns_file:
        import json
        pf = Path(args.patterns_file)
        if not pf.exists():
            print(f"[!] Patterns file not found: {args.patterns_file}")
            return 1
        data = json.loads(pf.read_text(encoding="utf-8"))
        for entry in data:
            extra.append(tuple(entry))

    redactor = Redactor(extra_patterns=extra if extra else None)

    samples = list(args.sample) if args.sample else []
    if not samples:
        print("[!] No --sample strings provided. Nothing to test.")
        return 1

    all_passed = True
    for sample in samples:
        result, counts = redactor.redact(sample)
        redacted = result != sample
        status = "[REDACTED]" if redacted else "[NOT REDACTED]"
        print(f"{status}  {result}")
        if counts:
            for name, n in counts.items():
                print(f"         pattern={name!r}  hits={n}")
        if not redacted:
            all_passed = False

    return 0 if all_passed else 2

def main(argv=None) -> int:
    if argv is not None:
        argv = [str(a) for a in argv]
    args = build_parser().parse_args(argv)
    try:
        return args.fn(args)
    except CliError as e:
        print(f"agentbox: error: {e}", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
