"""Offline release guard and workflow regressions. Run via unittest discovery."""

import hashlib
import importlib.util
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

import yaml

from release_guard import REPO, check_source


WORKFLOWS = Path(__file__).resolve().parents[1] / "workflows"


def workflow(name):
    return yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))


class SourceTests(unittest.TestCase):
    def setUp(self):
        self.env = dict(GITHUB_REPOSITORY=REPO, GITHUB_SHA="head",
                        GITHUB_EVENT_NAME="release", GITHUB_REF="refs/tags/v1.2.3")
        self.run = dict(head_sha="head", conclusion="success")

    def check(self, package="agentboxx"):
        check_source(package, "1.2.3", self.env, "head", self.run)

    def test_matching_release_and_manual_tag(self):
        self.check()
        self.env["GITHUB_EVENT_NAME"] = "workflow_dispatch"
        self.check()

    def test_manual_branch_and_wrong_tags(self):
        self.env["GITHUB_EVENT_NAME"] = "workflow_dispatch"
        for ref in ("refs/heads/main", "refs/heads/v1.2.3", "refs/tags/v1.2.4", "refs/tags/v1.2.3-rc1"):
            with self.subTest(ref=ref), self.assertRaises(ValueError):
                self.env["GITHUB_REF"] = ref
                self.check()

    def test_wrong_repo_event_or_commit(self):
        for key, value in (("GITHUB_REPOSITORY", "fork/repo"), ("GITHUB_SHA", "old"),
                           ("GITHUB_EVENT_NAME", "pull_request"), ("GITHUB_EVENT_NAME", "push")):
            with self.subTest(key=key), self.assertRaises(ValueError):
                check_source("agentboxx", "1.2.3", {**self.env, key: value}, "head", self.run)

    def test_stale_failed_pending_or_missing_ci(self):
        for result in ({"head_sha": "old"}, {"conclusion": "failure"}, {"conclusion": None}):
            with self.subTest(result=result), self.assertRaises(ValueError):
                check_source("agentboxx", "1.2.3", self.env, "head", {**self.run, **result})
        with self.assertRaises(ValueError):
            check_source("agentboxx", "1.2.3", self.env, "head", {})

    def test_fast_requires_manual_main_and_version(self):
        self.env.update(GITHUB_EVENT_NAME="workflow_dispatch", GITHUB_REF="refs/heads/main",
                        REQUESTED="1.2.3")
        self.check("agentboxx-fast")
        for key, value in (("REQUESTED", "1.2.4"), ("GITHUB_REF", "refs/tags/v1.2.3"),
                           ("GITHUB_EVENT_NAME", "release")):
            with self.subTest(key=key), self.assertRaises(ValueError):
                check_source("agentboxx-fast", "1.2.3", {**self.env, key: value}, "head", self.run)


class WorkflowTests(unittest.TestCase):
    def test_jobs_use_pinned_actions_and_scoped_credentials(self):
        for path in [*WORKFLOWS.glob("*.yml"), *WORKFLOWS.glob("*.yaml")]:
            doc = workflow(path.name)
            self.assertEqual(doc["permissions"], {"contents": "read"})
            for name, job in doc["jobs"].items():
                permissions = job.get("permissions", {})
                if name != "publish" or path.name not in ("publish.yml", "publish-fast.yml"):
                    self.assertNotIn("write", permissions.values())
                for step in job["steps"]:
                    if "uses" in step:
                        self.assertRegex(step["uses"], r"@[0-9a-f]{40}$")
                        if step["uses"].startswith("actions/checkout@"):
                            self.assertIs(step["with"]["persist-credentials"], False)

    def test_only_publishers_have_oidc_and_no_checkout(self):
        for path, environment in (("publish.yml", "pypi"), ("publish-fast.yml", "pypi-fast")):
            jobs = workflow(path)["jobs"]
            job = jobs["publish"]
            self.assertEqual(job["environment"]["name"], environment)
            self.assertEqual(job["permissions"], {"id-token": "write"})
            self.assertIn(REPO, job["if"])
            actions = [s["uses"].split("@")[0] for s in job["steps"] if "uses" in s]
            self.assertEqual(actions, ["actions/download-artifact", "pypa/gh-action-pypi-publish"])
            self.assertEqual(job["steps"][-1]["with"], {"attestations": True})
            self.assertTrue(any("release_guard.py" in s.get("run", "") for s in jobs["build"]["steps"]))

    def test_dry_run_checks_same_transfer(self):
        jobs = workflow("publish.yml")["jobs"]
        self.assertEqual(jobs["publish"]["needs"], ["build", "verify"])
        self.assertIn("refs/tags/v", jobs["publish"]["if"])
        self.assertEqual(jobs["verify"]["steps"], jobs["publish"]["steps"][:-1])
        fast = workflow("publish-fast.yml")["jobs"]
        self.assertEqual(fast["publish"]["needs"], ["test", "verify"])
        self.assertEqual(fast["verify"]["needs"], "test")
        self.assertEqual(fast["verify"]["steps"], fast["publish"]["steps"][:-1])
        self.assertIn("refs/heads/main", fast["publish"]["if"])


class NativeWheelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        script = WORKFLOWS.parents[1] / "rust/agentbox-fast/check_install.py"
        spec = importlib.util.spec_from_file_location("check_install", script)
        cls.check = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.check)
        cls.jobs = workflow("publish-fast.yml")["jobs"]

    def test_native_runners_and_public_matrix(self):
        build = self.jobs["build"]["strategy"]["matrix"]["include"]
        runners = {item["platform"]: item["os"] for item in build}
        self.assertEqual(set(runners), set(self.check.TARGETS))
        self.assertEqual(runners["linux-arm64"], "ubuntu-24.04-arm")
        self.assertEqual(runners["macos-arm64"], "macos-15")
        staged, public = self.jobs["test"], self.jobs["verify-public"]
        self.assertEqual(public["needs"], "publish")
        self.assertEqual(staged["env"]["SOURCE"], "staged")
        self.assertEqual(public["env"]["SOURCE"], "public")
        for key in ("runs-on", "strategy", "steps"):
            self.assertEqual(staged[key], public[key])
        matrix = staged["strategy"]["matrix"]
        self.assertCountEqual(matrix["platform"], runners)
        self.assertEqual(matrix["python"], ["3.10", "3.11", "3.12", "3.13", "3.14"])
        self.assertEqual({row["platform"]: row["os"] for row in matrix["include"]}, runners)

    def test_require_native_interpreter_and_exact_tags(self):
        for target, (system, arch, tag) in self.check.TARGETS.items():
            name = f"agentboxx_fast-0.1.1-cp310-abi3-{tag}.whl"
            self.assertEqual(self.check.check_target(name, target, system, arch), "0.1.1")
            for bad in (name.replace("cp310", "cp311"), name.replace(tag, "any")):
                with self.assertRaises(ValueError):
                    self.check.check_target(bad, target, system, arch)
            with self.assertRaises(ValueError):
                self.check.check_target(name, target, system, "other")

    def test_pip_report_must_match_origin_filename_and_hash(self):
        name = "candidate.whl"
        info = {"archive_info": {"hashes": {"sha256": "a" * 64}}}
        packages = [{"metadata": {"name": "agentboxx-fast"}, "download_info": info}]
        for staged, url in [(False, "https://files.pythonhosted.org/"), (True, "file:///dist/")]:
            info["url"] = url + name
            self.check.check_report(packages, name, "a" * 64, staged)
            for args in [(name, "b" * 64, staged), ("other.whl", "a" * 64, staged),
                         (name, "a" * 64, not staged)]:
                with self.assertRaises(ValueError):
                    self.check.check_report(packages, *args)

    def test_transfer_rejects_wrong_sets_and_changed_bytes(self):
        # Execute the exact isolated Python block used by both transfer jobs.
        command = self.jobs["verify"]["steps"][-1]["run"].splitlines()
        self.assertEqual(command[0], "python3 -I - <<'PY'")
        self.assertEqual(command[-1], "PY")
        script = "\n".join(command[1:-1])
        for fault in ("none", "missing", "wrong-tag", "mixed", "hash", "extra"):
            with self.subTest(fault=fault), TemporaryDirectory() as tmp:
                incoming = Path(tmp) / "incoming"
                incoming.mkdir()
                for target, (_, _, tag) in self.check.TARGETS.items():
                    version = "0.1.1"
                    if target == "macos-arm64":
                        if fault == "missing":
                            continue
                        if fault == "wrong-tag":
                            tag = "macosx_11_0_x86_64"
                        if fault == "mixed":
                            version = "0.1.2"
                    path = incoming / f"agentboxx_fast-{version}-cp310-abi3-{tag}.whl"
                    path.write_bytes(tag.encode())
                    digest = hashlib.sha256(path.read_bytes()).hexdigest()
                    path.with_suffix(".whl.sha256").write_text(digest)
                    if fault == "hash" and target == "linux-arm64":
                        path.write_bytes(b"changed")
                if fault == "extra":
                    (incoming / "unexpected").touch()
                result = subprocess.run([sys.executable, "-I", "-"], cwd=tmp,
                                        input=script, text=True, capture_output=True)
                if fault == "none":
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertCountEqual((Path(tmp) / "dist").iterdir(),
                                          [Path(tmp) / "dist" / p.name for p in incoming.glob("*.whl")])
                else:
                    self.assertNotEqual(result.returncode, 0)
