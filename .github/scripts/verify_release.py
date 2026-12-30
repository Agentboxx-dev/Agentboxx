"""Read-only consumer verification. Never install or execute a downloaded distribution."""

import hashlib
import json
from pathlib import Path
import re
import tempfile
from urllib.parse import urlsplit
from urllib.request import urlopen

from inventory import ROOT, check_runtime, wheel_inventory
from release_guard import REPO


ARCHIVE = ROOT / "docs/releases/prod-009"
CHECKSUMS = ARCHIVE.parent / "prod-002.sha256"
GITHUB = f"https://github.com/{REPO}"
PUBLISHERS = {
    "agentboxx": ("publish.yml", "pypi"),
    "agentboxx-fast": ("publish-fast.yml", "pypi-fast"),
}


def checksums(lines):
    result = {}
    for line in lines:
        digest, name = line.split()
        if (not re.fullmatch("[0-9a-f]{64}", digest) or name in result
                or not re.fullmatch(r"[\w.-]+\.(whl|tar\.gz)", name)):
            raise ValueError("Invalid or duplicate approved checksum")
        result[name] = digest
    return result


def match_files(files, approved):
    if not approved or len(files) != len(approved) or {f["filename"] for f in files} != set(approved):
        raise ValueError("PyPI file set differs from approval")
    for file in files:
        name = file["filename"]
        url = urlsplit(file["url"])
        if (file["yanked"] or file["digests"]["sha256"] != approved[name]
                or url.scheme != "https" or url.netloc != "files.pythonhosted.org"
                or not url.path.endswith("/" + name)):
            raise ValueError(f"Unapproved PyPI metadata for {name}")


def check_bundle(provenance, package):
    bundle, = provenance["attestation_bundles"]
    workflow, environment = PUBLISHERS[package]
    expected = dict(kind="GitHub", repository=REPO, workflow=workflow, environment=environment)
    if bundle["publisher"] != expected or len(bundle["attestations"]) != 1:
        raise ValueError("Unexpected publisher or attestation count")


def verify_signature(path, provenance, package, record):
    from pypi_attestations import AttestationType, Distribution, Provenance
    from sigstore.verify import policy

    check_bundle(provenance, package)
    bundle, = Provenance.model_validate(provenance).attestation_bundles
    attestation, = bundle.attestations
    workflow, _ = PUBLISHERS[package]
    ref = record["ref"]
    run = f"{GITHUB}/actions/runs/{record['run']}/attempts/{record['attempt']}"
    identity = policy.AllOf([
        policy.Identity(identity=f"{GITHUB}/.github/workflows/{workflow}@{ref}",
                        issuer="https://token.actions.githubusercontent.com"),
        policy.OIDCSourceRepositoryDigest(record["commit"]),
        policy.OIDCSourceRepositoryRef(ref),
        policy.OIDCRunInvocationURI(run),
    ])
    predicate, _ = attestation.verify(identity, Distribution.from_file(path))
    if predicate != AttestationType.PYPI_PUBLISH_V1:
        raise ValueError("Expected a PyPI publish attestation")


def fetch(url):
    with urlopen(url, timeout=45) as response:
        return json.load(response)


def verify_file(directory, package, record, file, digest):
    name = file["filename"]
    path = directory / name
    with urlopen(file["url"], timeout=60) as response, path.open("xb") as output:
        while chunk := response.read(1024 * 1024):
            output.write(chunk)
    with path.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
            raise ValueError(f"Download checksum mismatch for {name}")
    provenance = fetch(f"https://pypi.org/integrity/{package}/{record['version']}/{name}/provenance")
    if provenance != json.loads((ARCHIVE / f"{name}.provenance.json").read_bytes()):
        raise ValueError(f"Published provenance differs from archive for {name}")
    verify_signature(path, provenance, package, record)
    if package == "agentboxx-fast":
        if wheel_inventory(path) != json.loads((ARCHIVE / f"{name}.cdx.json").read_bytes()):
            raise ValueError(f"Embedded inventory differs from archive for {name}")
    print(f"Verified {name}  sha256:{digest}")


def main():
    records = json.loads((ARCHIVE / "release.json").read_bytes())
    remaining = checksums(CHECKSUMS.read_text().splitlines())
    installed = json.loads((ARCHIVE / "installed.json").read_bytes())
    check_runtime(json.loads((ARCHIVE / "runtime.cdx.json").read_bytes()), installed)
    if {"name": "agentboxx", "version": records["agentboxx"]["version"]} not in installed:
        raise ValueError("Wrong base inventory version")
    with tempfile.TemporaryDirectory() as tmp:
        for package in PUBLISHERS:
            record = records[package]
            version = record["version"]
            prefix = f"{package.replace('-', '_')}-{version}"
            approved = {n: d for n, d in remaining.items()
                        if n.startswith(prefix + "-") or n == prefix + ".tar.gz"}
            files = fetch(f"https://pypi.org/pypi/{package}/{version}/json")["urls"]
            match_files(files, approved)
            for file in files:
                verify_file(Path(tmp), package, record, file, remaining.pop(file["filename"]))
    if remaining:
        raise ValueError("Unverified entries in the approved checksum list")


if __name__ == "__main__":
    main()
