"""Check a built source archive and wheel against the checkout's test inputs."""

import argparse
from pathlib import Path, PurePosixPath
import tarfile
import zipfile


ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sdist", type=Path)
    parser.add_argument("wheel", type=Path)
    args = parser.parse_args()

    required = {
        ".github/actions/verify/action.yml",
        "docs/schema.json",
        "docs/manifest.schema.json",
        "docs/cli.md",
        "examples/benchmark_detector.py",
        "examples/demo_agent.py",
        "examples/demo_agent_loop.py",
        "examples/operations_drill.py",
        "examples/host_access.py",
        "examples/verify_standalone.py",
        "tests/conftest.py",
        "scripts/soak_sessions.py",
        "scripts/worker_resources.py",
        "scripts/benchmark_capture.py",
        "scripts/capture_budget.py",
    }
    required.update(p.relative_to(ROOT).as_posix() for p in (ROOT / "tests").glob("test_*.py"))
    required.update(
        f"tests/compatibility/{version}/{filename}"
        for version in ("0.5.0", "0.5.1")
        for filename in ("case.ndjson", "case.manifest.json", "case.receipt.json", "public.hex")
    )
    with tarfile.open(args.sdist) as archive:
        files = {PurePosixPath(m.name) for m in archive if m.isfile()}
    roots = {path.parts[0] for path in files}
    if len(roots) != 1:
        raise SystemExit("Expected one project directory in the source distribution")
    root = PurePosixPath(roots.pop())
    missing = sorted(name for name in required if root / name not in files)
    if missing:
        raise SystemExit(f"Missing source test inputs: {', '.join(missing)}")

    with zipfile.ZipFile(args.wheel) as wheel:
        leaked = sorted(required.intersection(wheel.namelist()))
    if leaked:
        raise SystemExit(f"Test inputs in the runtime wheel: {', '.join(leaked)}")
    print(f"Verified {len(required)} test inputs in the source distribution only.")


if __name__ == "__main__":
    main()
