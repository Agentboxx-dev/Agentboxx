"""Check a native wheel through the published extra in a disposable environment."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile
import time
from urllib.parse import unquote, urlsplit
import venv


ROOT = Path(__file__).resolve().parents[2]
TARGETS = {
    "linux": ("linux", "x86_64", "manylinux_2_28_x86_64"),
    "alpine": ("linux", "x86_64", "musllinux_1_2_x86_64"),
    "windows": ("win32", "amd64", "win_amd64"),
    "linux-arm64": ("linux", "aarch64", "manylinux_2_28_aarch64"),
    "macos-arm64": ("darwin", "arm64", "macosx_11_0_arm64"),
}


def check_target(name, target, system, machine):
    expected_os, arch, tag = TARGETS[target]
    if (system, machine.lower()) != (expected_os, arch):
        raise ValueError(f"Expected {target}, got {system} {machine}")
    match = re.fullmatch(r"agentboxx_fast-(\d+\.\d+\.\d+)-cp310-abi3-" + tag + r"\.whl", name)
    if not match:
        raise ValueError(f"Unexpected wheel for {target}: {name}")
    return match[1]


def check_report(packages, name, digest, staged):
    fast, = [p for p in packages if p["metadata"]["name"] == "agentboxx-fast"]
    info = fast["download_info"]
    url = urlsplit(info["url"])
    origin = ("file", "") if staged else ("https", "files.pythonhosted.org")
    if (url.scheme, url.netloc) != origin:
        raise ValueError("Unexpected accelerator source")
    if (unquote(url.path).rsplit("/", 1)[-1] != name
            or info["archive_info"]["hashes"]["sha256"] != digest):
        raise ValueError("pip did not install the expected accelerator wheel")


def exercise(name, digest, version, source, wheel=None):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        venv.EnvBuilder(with_pip=True).create(root)
        python = str(root / ("Scripts/python.exe" if os.name == "nt" else "bin/python"))
        pip = [python, "-I", "-m", "pip", "--isolated"]
        install = pip + ["install", "--no-cache-dir", "--index-url", "https://pypi.org/simple",
                         "--only-binary=:all:"]
        # Older bundled pip versions lack SHA-256 maps in install reports.
        subprocess.run(install + ["pip>=24"], check=True)
        report = root / "install.json"
        constraint = root / "constraints.txt"
        # A constraint alone cannot request the accelerator. The extra must pull it in.
        spec = f" @ {wheel.resolve().as_uri()}" if wheel else f"=={version}"
        constraint.write_text(f"agentboxx-fast{spec}\n", encoding="utf-8")
        install += ["--report", str(report), "-c", str(constraint), "agentboxx[fast]==0.5.1", "pytest"]
        attempts = 5 if source == "public" else 1
        for attempt in range(attempts):
            try:
                subprocess.run(install, check=True)
                break
            except subprocess.CalledProcessError:
                if attempt + 1 == attempts:
                    raise
                time.sleep(15)

        packages = json.loads(report.read_text(encoding="utf-8"))["install"]
        check_report(packages, name, digest, wheel is not None)
        print(f"Verified {source} {name} SHA256 {digest}", flush=True)
        subprocess.run(pip + ["check"], check=True)
        subprocess.run(
            [python, "-I", "-m", "pytest", "-q", "-p", "no:cacheprovider",
             "tests/test_fast_parity.py", "tests/test_workspace.py", "tests/test_redact.py"],
            cwd=ROOT, env={**os.environ, "AGENTBOXX_REQUIRE_FAST": "1"}, check=True,
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", choices=("staged", "public"))
    parser.add_argument("target", choices=TARGETS)
    args = parser.parse_args()
    wheel, = Path("dist").glob("*.whl")
    version = check_target(wheel.name, args.target, sys.platform, platform.machine())
    digest = wheel.with_suffix(".whl.sha256").read_text(encoding="ascii").strip()
    if hashlib.sha256(wheel.read_bytes()).hexdigest() != digest:
        raise ValueError("Wheel differs from build checksum")
    exercise(wheel.name, digest, version, args.source, wheel if args.source == "staged" else None)

    if args.source == "staged" and args.target in ("linux", "alpine", "windows"):
        # Only these platforms are advertised by the approved 0.1.1 release.
        approved = (ROOT / "docs/releases/prod-002.sha256").read_text(encoding="ascii")
        name = wheel.name.replace(f"-{version}-", "-0.1.1-")
        expected, = [line.split()[0] for line in approved.splitlines() if line.split()[1] == name]
        exercise(name, expected, "0.1.1", "approved")


if __name__ == "__main__":
    main()
