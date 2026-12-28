"""Fail closed before building a production upload. Run with Python 3.12."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import tomllib


REPO = "Agentboxx-dev/Agentboxx"


def check_source(package, version, env, main, run):
    if env["GITHUB_REPOSITORY"] != REPO or env["GITHUB_SHA"] != main:
        raise ValueError("Release must be the current upstream main commit")
    if run.get("head_sha") != main or run.get("conclusion") != "success":
        raise ValueError("Require successful main push CI for this exact commit")
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise ValueError("Expected a stable X.Y.Z version")
    if package == "agentboxx":
        if env["GITHUB_EVENT_NAME"] not in ("release", "workflow_dispatch"):
            raise ValueError("Expected release or manual dispatch")
        if env["GITHUB_REF"] != f"refs/tags/v{version}":
            raise ValueError("Release tag must match the base package version")
    elif package == "agentboxx-fast":
        if env["GITHUB_EVENT_NAME"] != "workflow_dispatch" or env["GITHUB_REF"] != "refs/heads/main":
            raise ValueError("Accelerator releases must be dispatched on main")
        if env["REQUESTED"] != version:
            raise ValueError("Requested version must match the accelerator version")
    else:
        raise ValueError("Unexpected package")


def github(path):
    return json.loads(subprocess.check_output(["gh", "api", f"repos/{REPO}/{path}"]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package", choices=["agentboxx", "agentboxx-fast"])
    package = parser.parse_args().package
    root = Path(".") if package == "agentboxx" else Path("rust/agentbox-fast")
    project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    if project["name"] != package:
        raise ValueError("Unexpected project metadata")
    sha = github("commits/main")["sha"]
    runs = github("actions/workflows/ci.yml/runs?event=push&branch=main&per_page=1")
    check_source(package, project["version"], os.environ, sha, runs["workflow_runs"][0])


if __name__ == "__main__":
    main()
