"""Compare release CycloneDX reports with the actual Python or Cargo resolution."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tomllib
import zipfile

from dependencies import ROOT, normalize


FAST = ROOT / "rust/agentbox-fast"


def components(report, *, native=False):
    if report["bomFormat"] != "CycloneDX" or not report["components"]:
        raise ValueError("Missing CycloneDX component inventory")
    result = set()
    for item in report["components"]:
        name, version = item["name"], item["version"]
        if not name or not version or item.get("components"):
            raise ValueError("Expected a flat inventory with named, versioned components")
        pair = (name if native else normalize(name), version)
        if pair in result:
            raise ValueError("Duplicate component")
        result.add(pair)
    return result


def check_runtime(report, installed):
    expected = {(normalize(p["name"]), p["version"]) for p in installed}
    if len(expected) != len(installed) or components(report) != expected:
        raise ValueError("Runtime inventory differs from installed packages")


def check_native(report, root, expected):
    app = report["metadata"]["component"]
    actual = components(report, native=True)
    if (app["name"], app["version"]) != root or root in actual or actual | {root} != expected:
        raise ValueError("Native inventory differs from the locked target graph")


def wheel_inventory(wheel):
    with zipfile.ZipFile(wheel) as archive:
        path, = [n for n in archive.namelist() if n.endswith(".cyclonedx.json")]
        return json.loads(archive.read(path))


def cargo_packages(target):
    output = subprocess.check_output([
        "cargo", "tree", "--locked", "--manifest-path", str(FAST / "Cargo.toml"),
        "--features", "extension-module", "--target", target, "--prefix", "none",
        "--edges", "normal,build", "--format", "{p}",
    ], text=True)
    packages = set()
    for line in output.splitlines():
        name, version, *_ = line.split()
        packages.add((name, version.removeprefix("v")))
    return packages


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    options = parser.add_mutually_exclusive_group(required=True)
    options.add_argument("--runtime", type=Path)
    options.add_argument("--target")
    args = parser.parse_args()
    if args.runtime:
        installed = json.loads(subprocess.check_output([
            str(args.runtime), "-I", "-m", "pip", "list", "--disable-pip-version-check", "--format=json"
        ]))
        check_runtime(json.loads(Path("runtime.cdx.json").read_bytes()), installed)
        Path("installed.json").write_text(json.dumps(installed, indent=2) + "\n", encoding="utf-8")
    else:
        version = tomllib.loads((FAST / "pyproject.toml").read_text())["project"]["version"]
        wheel, = Path("dist").iterdir()
        if not wheel.match(f"agentboxx_fast-{version}-cp310-abi3-*.whl"):
            raise ValueError("Unexpected accelerator wheel")
        check_native(wheel_inventory(wheel), ("agentboxx-fast", version), cargo_packages(args.target))
        digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
        wheel.with_suffix(".whl.sha256").write_text(digest + "\n", encoding="ascii")
        print(f"Built {wheel.name} SHA256 {digest}")
