"""Check exact public package versions against OSV. No build or package imports."""

import argparse
from datetime import date, datetime, timezone
import json
from pathlib import Path
import re
import time
import tomllib
import urllib.error
import urllib.request


ROOT = Path(__file__).resolve().parents[2]
POLICY = ROOT / ".github/dependency-exceptions.json"
CRATES = "registry+https://github.com/rust-lang/crates.io-index"


def normalize(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def locked(root):
    packages = set()
    required = set()
    python = tomllib.loads((root / "poetry.lock").read_text(encoding="utf-8"))
    for item in python["package"]:
        if "source" in item:
            raise ValueError("Review non-PyPI sources before scanning")
        package = ("PyPI", normalize(item["name"]), item["version"])
        packages.add(package)
        if item["optional"] is not True:
            required.add(package)
    project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    direct = [*project["dependencies"]]
    for extra in project["optional-dependencies"].values():
        direct.extend(extra)

    def names(deps):
        return {normalize(re.match(r"[\w.-]+", dep).group()) for dep in deps}

    if (names(direct) - {name for _, name, _ in packages}
            or names(project["dependencies"]) - {name for _, name, _ in required}):
        raise ValueError("Python lock is missing a direct dependency")
    optional = packages - required

    for manifest in sorted([*root.glob("rust/*/Cargo.toml"), *root.glob("verifiers/*/Cargo.toml")]):
        lock = manifest.with_name("Cargo.lock")
        crates = tomllib.loads(lock.read_text(encoding="utf-8"))["package"]
        if not any("source" in c for c in crates):
            raise ValueError(f"No registry dependencies in {lock.name}")
        for crate in crates:
            if "source" not in crate:  # local workspace members
                continue
            if crate["source"] != CRATES:
                raise ValueError("Review non-crates.io sources before scanning")
            packages.add(("crates.io", crate["name"], crate["version"]))
    if not any(p[0] == "crates.io" for p in packages):
        raise ValueError("Missing Rust lockfiles")
    return sorted(packages), optional


def exceptions(entries, today):
    allowed = set()
    if not isinstance(entries, list):
        raise ValueError("Expected an exception list")
    for item in entries:
        fields = {"ecosystem", "package", "version", "advisory", "owner", "reason", "issued", "expires"}
        if set(item) != fields or any(not isinstance(v, str) or not v.strip() for v in item.values()):
            raise ValueError("Incomplete exception")
        start, end = date.fromisoformat(item["issued"]), date.fromisoformat(item["expires"])
        if not start <= today < end or (end - start).days > 30:
            raise ValueError("Exception outside its approved UTC window (maximum 30 days)")
        key = tuple(item[k] for k in ("ecosystem", "package", "version", "advisory"))
        if key in allowed or any("*" in v for v in key) or key[0] not in ("PyPI", "crates.io"):
            raise ValueError("Expected a unique exact package, version and advisory")
        allowed.add(key)
    return allowed


def query(queries):
    request = urllib.request.Request(
        "https://api.osv.dev/v1/querybatch", json.dumps({"queries": queries}).encode(),
        {"Content-Type": "application/json"},
    )
    for attempt in range(3):
        try:
            with urllib.request.urlopen(request, timeout=45) as response:
                return json.load(response)["results"]
        except (urllib.error.URLError, TimeoutError):
            if attempt == 2:
                raise
            time.sleep(2 ** attempt)


def scan(packages, lookup=query):
    findings = set()
    for start in range(0, len(packages), 500):
        batch = packages[start:start + 500]
        results = lookup([{"package": {"ecosystem": eco, "name": name}, "version": version}
                          for eco, name, version in batch])
        if not isinstance(results, list) or len(results) != len(batch):
            raise ValueError("Incomplete OSV response")
        for package, result in zip(batch, results):
            if not isinstance(result, dict) or set(result) - {"vulns"}:
                raise ValueError("Unexpected or paginated OSV response")
            if not isinstance(result.get("vulns", []), list):
                raise ValueError("Invalid advisory list")
            for advisory in result.get("vulns", []):
                if not isinstance(advisory.get("id"), str) or not advisory["id"]:
                    raise ValueError("Invalid advisory")
                findings.add((*package, advisory["id"]))
    return findings


def enforce(findings, allowed, report_only):
    if allowed - findings:
        raise ValueError("Remove stale dependency exceptions")
    blocking = {match for match in findings - allowed if match[:3] not in report_only}
    if blocking:
        # Keep detailed triage out of public CI logs.
        raise ValueError(f"{len(blocking)} unapproved advisory matches. Triage privately.")
    return len(findings - allowed)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--report-extras", action="store_true",
                        help="Report optional Python matches without blocking the base and Rust checks")
    parser.add_argument("--details", action="store_true", help="Show matches for private local triage")
    args = parser.parse_args()
    packages, optional = locked(ROOT)
    allowed = exceptions(json.loads(POLICY.read_text()), datetime.now(timezone.utc).date())
    findings = scan(packages)
    for eco in ("PyPI", "crates.io"):
        print(f"Checked {sum(p[0] == eco for p in packages)} unique {eco} package versions")
    if args.details:
        for match in sorted(findings):
            print(*match)
    count = enforce(findings, allowed, optional if args.report_extras else set())
    print(f"Approved advisory exceptions used: {len(allowed)}")
    if count:
        print(f"::warning::{count} optional Python advisory matches. Withhold extras sign-off pending triage.")
