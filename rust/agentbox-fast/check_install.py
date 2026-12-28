"""Exercise the published extra against one candidate wheel or PyPI in a fresh CI job."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", choices=("staged", "public"))
    args = parser.parse_args()
    wheel, = Path("dist").glob("*.whl")
    digest = hashlib.sha256(wheel.read_bytes()).hexdigest()

    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / "install.json"
        install = [
            sys.executable, "-m", "pip", "--isolated", "install", "--no-cache-dir",
            "--index-url", "https://pypi.org/simple", "--only-binary=:all:",
            "--report", str(report), "agentboxx[fast]==0.5.1", "pytest",
        ]
        if args.source == "staged":
            install.append(str(wheel))

        # Allow the newly uploaded files to reach the public index.
        attempts = 5 if args.source == "public" else 1
        for attempt in range(attempts):
            try:
                subprocess.run(install, check=True)
                break
            except subprocess.CalledProcessError:
                if attempt + 1 == attempts:
                    raise
                time.sleep(15)

        packages = json.loads(report.read_text(encoding="utf-8"))["install"]
        fast, = [p for p in packages if p["metadata"]["name"] == "agentboxx-fast"]
        if fast["download_info"]["archive_info"]["hashes"]["sha256"] != digest:
            raise SystemExit("pip did not install the tested accelerator wheel")
        print(f"Verified {wheel.name} SHA256 {digest}", flush=True)

    subprocess.run([sys.executable, "-m", "pip", "check"], check=True)
    subprocess.run(
        [sys.executable, "-I", "-m", "pytest", "-q", "-p", "no:cacheprovider",
         "tests/test_fast_parity.py", "tests/test_workspace.py", "tests/test_redact.py"],
        env={**os.environ, "AGENTBOXX_REQUIRE_FAST": "1"},
        check=True,
    )


if __name__ == "__main__":
    main()
