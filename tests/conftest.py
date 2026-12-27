"""Shared fixtures for contract security tests."""

import os
import sys
from pathlib import Path

import pytest


@pytest.fixture
def make_contract_symlink():
    """Create a real link or report a missing local Windows privilege."""
    def create(link: Path, target: Path) -> None:
        is_directory = target.is_dir()
        try:
            link.symlink_to(target, target_is_directory=is_directory)
        except OSError as exc:
            # Hosted CI must exercise the security assertions on real links.
            if (
                sys.platform == "win32"
                and getattr(exc, "winerror", None) == 1314
                and not os.environ.get("GITHUB_ACTIONS")
            ):
                pytest.skip("WinError 1314: Windows symlink creation privilege unavailable")
            raise

        assert link.is_symlink() and link.samefile(target)

    return create
