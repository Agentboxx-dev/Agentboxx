"""Offline operator rehearsal. Synthetic data only, in a new temporary directory."""

from contextlib import redirect_stdout
from io import StringIO
import json
import multiprocessing
import os
from pathlib import Path
import shutil
import tempfile
from uuid import uuid4

from agentbox import Recorder, load_or_create_key
from agentbox.archive import ArchiveError, ArchiveRef, DirectoryStore, EvidenceTrust
from agentbox.archive import archive_session, restore_session
from agentbox.cli import main as cli
from agentbox.keys import KeyRef, KeyUnavailable, LocalSigningProvider
from agentbox.keys import LocalVerificationProvider, SigningFiles
from agentbox.signer import manifest_path, receipt_path


IDENTITY = KeyRef("drill", "v1")


def command(*args, expected=0):
    # Keep CLI output (including key paths) out of the operator summary.
    with redirect_stdout(StringIO()) as output:
        code = cli(args)
    if code != expected:
        raise RuntimeError(f"{args[0]} returned {code}, expected {expected}")
    return output.getvalue()


def recorder(root, session):
    keys = root / "private"
    files = SigningFiles(keys / "key", keys / "ed25519.key")
    workspace = root / "work" / session
    workspace.mkdir(parents=True)
    return Recorder(session, workspace=str(workspace), log_dir=str(root / "logs"),
                    key_provider=LocalSigningProvider({IDENTITY: files}),
                    key_ref=IDENTITY, privacy="minimal")


def interrupt_writer(root):
    # Child process only. Simulate a lost writer after the last durable append,
    # before context-manager or atexit cleanup. Never signal an existing process.
    writer = recorder(root, "partial")
    writer.record_tool_call(tool_name="sample", tool_source="drill", result={"ok": True})
    os._exit(17)


def recover_copy(root):
    child = multiprocessing.get_context("spawn").Process(target=interrupt_writer, args=(root,))
    child.start()
    child.join(timeout=60)
    if child.is_alive():
        child.terminate()
        child.join()
        raise RuntimeError("Synthetic writer timed out")
    if child.exitcode != 17:
        raise RuntimeError("The synthetic writer did not reach its interruption point")

    source = root / "logs" / "partial.ndjson"
    original = source.read_bytes()
    if len(original.splitlines()) != 2 or manifest_path(source).exists() or receipt_path(source).exists():
        raise RuntimeError("Expected an unsealed two-record prefix")
    keys = root / "private"
    command("verify", source, "--key", keys / "key", expected=2)
    command("verify", source, "--pubkey", root / "trusted.pub", expected=2)
    check_status(source, "open")
    # This known synthetic interruption is authorized for recovery. Never
    # automatically recover production evidence based on exit code 2 alone.
    review = root / "review"
    review.mkdir()
    log = review / source.name
    shutil.copyfile(source, log)
    command("recover", log, "--key", keys / "key", "--ed25519-key", keys / "ed25519.key",
            "--reason", "drill-interruption")
    if source.read_bytes() != original or not log.read_bytes().startswith(original):
        raise RuntimeError("Recovery changed the original records")
    return log


def check_status(log, status):
    session = json.loads(command("report", log, "--minimal", "--format", "json"))["session"]
    if session["status"] != status:
        raise RuntimeError("Unexpected session status")
    if status == "interrupted" and (session["ended_at"] is not None or session["duration_s"] is not None):
        raise RuntimeError("Recovery reported an execution end time or duration")


def check_session(root, log, status):
    command("verify", log, "--key", root / "private/key")
    command("verify", log, "--pubkey", root / "trusted.pub")
    check_status(log, status)


def triplet(log):
    return tuple(path.read_bytes() for path in (log, manifest_path(log), receipt_path(log)))


def round_trip(root, log, status):
    check_session(root, log, status)
    before = triplet(log)
    trust = EvidenceTrust(
        session_id=log.stem,
        hmac_key=bytes.fromhex((root / "private/key").read_text(encoding="ascii").strip()),
        provider=LocalVerificationProvider({IDENTITY: root / "trusted.pub"}),
        key_ref=IDENTITY,
    )
    store = DirectoryStore(root / "backup")
    reservation = uuid4()
    ref = archive_session(log, store=store, object_id=reservation, trust=trust)
    destination = root / "restore" / log.stem
    destination.mkdir(parents=True)
    # A different catalog digest must never yield a usable restore.
    wrong = ArchiveRef(reservation, "0" * 64)
    try:
        restore_session(wrong, store=store, directory=destination, trust=trust)
    except ArchiveError:
        if any(destination.iterdir()):
            raise RuntimeError("Rejected restore left unexpected files")
    else:
        raise RuntimeError("Restore accepted an invalid catalog digest")
    restored = restore_session(ref, store=store, directory=destination, trust=trust)
    check_session(root, restored, status)
    if triplet(restored) != before or triplet(log) != before:
        raise RuntimeError("Evidence changed during backup or restore")
    print(f"PASS {status} verified and restored byte for byte")


def main():
    with tempfile.TemporaryDirectory(prefix="agentbox-drill-") as tmp:
        root = Path(tmp).resolve()
        for name in ("private", "logs", "backup"):
            (root / name).mkdir(mode=0o700)
        try:
            with recorder(root, "missing"):
                raise RuntimeError("Startup accepted missing signing files")
        except KeyUnavailable:
            if any((root / "private").iterdir()) or any((root / "logs").iterdir()):
                raise RuntimeError("Missing-key startup created keys or evidence")
        print("PASS missing signing files refused before recording")

        # Only the rehearsal co-locates provisioning and verification.
        keys = root / "private"
        command("keygen", "--dir", keys)
        load_or_create_key(keys / "key")
        shutil.copyfile(keys / "ed25519.pub", root / "trusted.pub")
        with recorder(root, "complete") as writer:
            writer.record_tool_call(tool_name="sample", tool_source="drill", result={"ok": True})
        round_trip(root, writer.log_path, "ended")
        round_trip(root, recover_copy(root), "interrupted")
    print("PASS operational drill")


if __name__ == "__main__":
    main()
