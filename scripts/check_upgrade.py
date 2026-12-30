"""Exercise a built wheel outside the checkout in fresh Linux or Windows venvs."""

import argparse
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import zipfile


# Reviewed PyPI wheel digests, independent of the candidate's version number.
BASELINES = {
    "0.5.0": "e5bf9c465084b7c5ab6dc4993c1956a1033033ce199323db0146c947d3196511",
    "0.5.1": "074752c5a3080fc1f23e7dacfcc2790afff372647a3bd7f76b41b3e1819fc0aa",
}


def probe(wheel, session):
    """Run only inside the target venv. A same-version no-op must fail."""
    import importlib.metadata
    import agentbox

    version = wheel.name.split("-")[1]
    if agentbox.__version__ != version or importlib.metadata.version("agentboxx") != version:
        raise RuntimeError("Unexpected installed version")
    package = Path(agentbox.__file__).resolve().parent
    if not package.is_relative_to(Path(sys.prefix).resolve()):
        raise RuntimeError("Imported agentbox outside the test venv")
    with zipfile.ZipFile(wheel) as archive:
        for name in archive.namelist():
            if name.startswith("agentbox/") and name.endswith(".py"):
                if (package.parent / name).read_bytes() != archive.read(name):
                    raise RuntimeError(f"Installed source differs from {wheel.name}: {name}")

    with agentbox.Recorder(session, workspace="ws", log_dir="runs", key_path="keys/key",
                           ed25519_key_path="keys/ed25519.key", require_receipt=True) as recorder:
        recorder.record_tool_call(tool_source="builtin", tool_name="example", result={"ok": True})


def snapshot(directory):
    return {p.name: p.read_bytes() for p in directory.iterdir() if p.is_file()}


def exercise(candidate, baseline, work):
    env = os.environ.copy()
    for key in ("PYTHONPATH", "PYTHONHOME", "AGENTBOX_ED25519_KEY", "VIRTUAL_ENV"):
        env.pop(key, None)
    env.update(HOME=str(work), USERPROFILE=str(work), PYTHONUTF8="1")
    scripts = work / "venv" / ("Scripts" if os.name == "nt" else "bin")
    python = scripts / ("python.exe" if os.name == "nt" else "python")
    cli = scripts / ("agentbox.exe" if os.name == "nt" else "agentbox")
    pip = [python, "-I", "-m", "pip", "--disable-pip-version-check"]

    def run(*args, capture=False):
        return subprocess.run(args, cwd=work, env=env, check=True, text=True,
                              stdout=subprocess.PIPE if capture else None).stdout

    def verify(session):
        log = f"runs/{session}.ndjson"
        run(cli, "verify", log, "--key", "keys/key")
        run(cli, "verify", log, "--pubkey", "keys/ed25519.pub",
            "--receipt", f"runs/{session}.receipt.json")

    def record(wheel, session):
        run(*pip, "check")
        if run(cli, "--version", capture=True).strip() != f"agentbox {wheel.name.split('-')[1]}":
            raise RuntimeError("Wrong CLI version")
        run(python, "-I", Path(__file__).resolve(), wheel, "--probe", session)
        verify(session)

    run(sys.executable, "-I", "-m", "venv", "venv")
    if baseline:
        run(*pip, "download", "--no-deps", "--only-binary=:all:", f"agentboxx=={baseline}")
        prior = work / f"agentboxx-{baseline}-py3-none-any.whl"
        if hashlib.sha256(prior.read_bytes()).hexdigest() != BASELINES[baseline]:
            raise RuntimeError("Unexpected baseline wheel digest")
        run(*pip, "install", prior)
        run(cli, "keygen", "--dir", "keys")
        record(prior, "before")
        keys, evidence = snapshot(work / "keys"), snapshot(work / "runs")
        options = ["--upgrade"]
        if prior.name == candidate.name:
            # main can contain unreleased changes under the latest published version.
            options.extend(["--force-reinstall", "--no-deps"])
        run(*pip, "install", *options, candidate)
        verify("before")
        if evidence != snapshot(work / "runs") or keys != snapshot(work / "keys"):
            raise RuntimeError("Upgrade or verification changed historical evidence or keys")
    else:
        run(*pip, "install", candidate)
        run(cli, "keygen", "--dir", "keys")
    record(candidate, "after")
    if not baseline:
        # Run the operator guide against the clean wheel without checkout imports.
        run(python, "-I", Path(__file__).resolve().parents[1] / "examples/operations_drill.py")
    if baseline:
        verify("before")
        if keys != snapshot(work / "keys") or any(
            (work / "runs" / name).read_bytes() != data for name, data in evidence.items()
        ):
            raise RuntimeError("New recording changed historical evidence or keys")
    print(f"PASS {baseline or 'clean install'} -> {candidate.name}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("wheel", type=Path)
    parser.add_argument("--probe", choices=("before", "after"), help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.probe:
        probe(args.wheel, args.probe)
    else:
        for version in (None, *BASELINES):
            with tempfile.TemporaryDirectory() as tmp:
                exercise(args.wheel.resolve(strict=True), version, Path(tmp).resolve())
