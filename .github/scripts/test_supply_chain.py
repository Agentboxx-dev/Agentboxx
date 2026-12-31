"""Offline policy fixtures. No package installs, network, signing keys or publishing."""

from datetime import date
from io import BytesIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import tomllib
import unittest
from unittest.mock import patch

import yaml

import dependencies as deps
import inventory
import verify_release as verify


class DependencyTests(unittest.TestCase):
    package = ("PyPI", "demo", "1.0")
    entry = dict(ecosystem="PyPI", package="demo", version="1.0", advisory="TEST-001",
                 owner="reviewer", reason="synthetic fixture", issued="2026-01-01", expires="2026-01-31")
    today = date(2026, 1, 10)

    def test_block_by_default_and_require_exact_exception(self):
        def lookup(queries):
            self.assertEqual(queries, [{"package": {"ecosystem": "PyPI", "name": "demo"}, "version": "1.0"}])
            return [{"vulns": [{"id": "TEST-001"}]}]

        findings = deps.scan([self.package], lookup)
        with self.assertRaises(ValueError):
            deps.enforce(findings, set(), set())
        allowed = deps.exceptions([self.entry], self.today)
        self.assertEqual(deps.enforce(findings, allowed, set()), 0)
        for field, value in (("version", "1.1"), ("ecosystem", "crates.io"), ("advisory", "TEST-002")):
            with self.subTest(field=field), self.assertRaises(ValueError):
                deps.enforce(findings, deps.exceptions([{**self.entry, field: value}], self.today), set())
        with self.assertRaises(ValueError):
            deps.enforce(set(), allowed, set())

    def test_exceptions_are_bounded_and_reviewable(self):
        for field, value in (("expires", "2026-01-10"), ("expires", "2026-02-01"),
                             ("issued", "2026-01-11"), ("owner", " "), ("reason", ""), ("package", "*")):
            with self.subTest(field=field), self.assertRaises(ValueError):
                deps.exceptions([{**self.entry, field: value}], self.today)
        with self.assertRaises(ValueError):
            deps.exceptions([self.entry, self.entry], self.today)

    def test_incomplete_lookup_cannot_pass(self):
        for result in ([], [None], [{"next_page_token": "more"}], [{"vulns": None}], [{"vulns": [{}]}]):
            with self.subTest(result=result), self.assertRaises(ValueError):
                deps.scan([self.package], lambda _: result)
        with self.assertRaises(TimeoutError):
            deps.scan([self.package], unittest.mock.Mock(side_effect=TimeoutError))

    def test_reporting_an_extra_cannot_clear_core_or_rust_findings(self):
        findings = {(*self.package, "TEST-001")}
        self.assertEqual(deps.enforce(findings, set(), {self.package}), 1)
        for ecosystem in ("PyPI", "crates.io"):
            with self.assertRaises(ValueError):
                deps.enforce(findings | {(ecosystem, "other", "1", "TEST-002")}, set(), {self.package})

    def test_lock_and_update_coverage(self):
        packages, extras = deps.locked(deps.ROOT)
        self.assertTrue(extras)
        self.assertTrue(all(p[0] == "PyPI" and p[1] != "cryptography" for p in extras))
        self.assertTrue(any(p[0] == "crates.io" for p in packages))
        config = yaml.safe_load((deps.ROOT / ".github/dependabot.yml").read_text())
        updates = {u["package-ecosystem"]: u for u in config["updates"]}
        for name in ("pip", "github-actions"):
            self.assertEqual(updates[name]["directory"], "/")
        self.assertEqual(set(updates["cargo"]["directories"]), {
            "/" + path.parent.relative_to(deps.ROOT).as_posix()
            for pattern in ("rust/*/Cargo.lock", "verifiers/*/Cargo.lock")
            for path in deps.ROOT.glob(pattern)
        })

    def test_langchain_floor_applies_to_every_locked_python_branch(self):
        # A successful import on the CI interpreter misses fallback resolutions
        # selected by Poetry for other Python minors.
        with (deps.ROOT / "pyproject.toml").open("rb") as source:
            project = tomllib.load(source)["project"]
        self.assertIn("langchain-core>=1.3.3", project["optional-dependencies"]["langchain"])
        packages, optional = deps.locked(deps.ROOT)
        sdk = [p for p in packages if p[:2] == ("PyPI", "langchain-core")]
        self.assertTrue(sdk)
        for package in sdk:
            with self.subTest(version=package[2]):
                self.assertIn(package, optional)
                self.assertGreaterEqual(tuple(map(int, package[2].split("."))), (1, 3, 3))


class InventoryTests(unittest.TestCase):
    component = {"name": "demo_lib", "version": "1"}
    report = {"bomFormat": "CycloneDX", "components": [component]}

    def test_runtime_normalizes_names_but_requires_every_version_once(self):
        installed = [{"name": "Demo-Lib", "version": "1"}]
        inventory.check_runtime(self.report, installed)
        for items in ([], [self.component] * 2, [dict(self.component, version="2")],
                      [self.component, dict(self.component, name="other")]):
            with self.subTest(items=items), self.assertRaises(ValueError):
                inventory.check_runtime(dict(self.report, components=items), installed)

    def test_native_requires_correct_root_and_target_closure(self):
        root = ("app", "1")
        report = dict(self.report, metadata={"component": {"name": "app", "version": "1"}})
        graph = {root, ("demo_lib", "1")}
        inventory.check_native(report, root, graph)
        for expected in (graph | {("missing", "1")}, {root}, {root, ("demo_lib", "2")}):
            with self.assertRaises(ValueError):
                inventory.check_native(report, root, expected)
        with self.assertRaises(ValueError):
            inventory.check_native(report, ("other", "1"), graph)


class ProvenanceTests(unittest.TestCase):
    name = "demo-1.tar.gz"
    digest = "a" * 64
    file = dict(filename=name, yanked=False, digests={"sha256": digest},
                url="https://files.pythonhosted.org/" + name)

    def test_exact_file_set_and_metadata(self):
        approved = verify.checksums([self.digest + "  " + self.name])
        verify.match_files([self.file], approved)
        for files in ([], [self.file] * 2, [dict(self.file, yanked=True)],
                      [dict(self.file, digests={"sha256": "b" * 64})],
                      [dict(self.file, url="https://example.org/" + self.name)]):
            with self.subTest(files=files), self.assertRaises(ValueError):
                verify.match_files(files, approved)
        with self.assertRaises(ValueError):
            verify.checksums([self.digest + "  " + self.name] * 2)

    def test_bad_bytes_stop_before_attestation(self):
        with TemporaryDirectory() as tmp, patch.object(verify, "urlopen", return_value=BytesIO(b"test")):
            with self.assertRaisesRegex(ValueError, "checksum mismatch"):
                verify.verify_file(Path(tmp), "agentboxx", {}, self.file, self.digest)

    def test_publisher_is_bound_to_each_package(self):
        publisher = dict(repository=verify.REPO, kind="GitHub", workflow="publish.yml", environment="pypi")
        bundle = dict(publisher=publisher, attestations=[{}])
        provenance = dict(attestation_bundles=[bundle])
        verify.check_bundle(provenance, "agentboxx")
        with self.assertRaises(ValueError):
            verify.check_bundle(provenance, "agentboxx-fast")
        for field in publisher:
            with self.subTest(field=field), self.assertRaises(ValueError):
                verify.check_bundle(dict(attestation_bundles=[
                    dict(bundle, publisher={**publisher, field: "other"})
                ]), "agentboxx")

    def test_archive_covers_approved_files(self):
        approved = verify.checksums(verify.CHECKSUMS.read_text().splitlines())
        self.assertEqual({p.name.removesuffix(".provenance.json")
                          for p in verify.ARCHIVE.glob("*.provenance.json")}, set(approved))
        for name in approved:
            package = "agentboxx-fast" if name.startswith("agentboxx_fast-") else "agentboxx"
            data = json.loads((verify.ARCHIVE / f"{name}.provenance.json").read_bytes())
            verify.check_bundle(data, package)
