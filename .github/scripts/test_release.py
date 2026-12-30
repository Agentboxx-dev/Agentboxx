"""Offline release guard and workflow regressions. Run via unittest discovery."""

from pathlib import Path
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
        self.assertEqual(fast["publish"]["needs"], "test")
        self.assertIn("refs/heads/main", fast["publish"]["if"])
