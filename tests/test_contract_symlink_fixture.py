"""Only a local Windows privilege error during link creation may skip a case."""

import sys
from pathlib import Path
from unittest.mock import Mock

import pytest


@pytest.mark.parametrize(
    "platform, actions, winerror, should_skip",
    [
        ("win32", False, 1314, True),
        ("win32", True, 1314, False),
        ("win32", False, 5, False),  # Access denied is not the specific privilege error.
        ("win32", False, None, False),
        ("linux", False, 1314, False),
    ],
)
def test_symlink_creation_errors(
    make_contract_symlink, monkeypatch, tmp_path, platform, actions, winerror, should_skip
):
    link = Mock(spec=Path)
    error = OSError("link creation failed")
    if winerror is not None:
        error.winerror = winerror
    link.symlink_to.side_effect = error
    monkeypatch.setattr(sys, "platform", platform)
    if actions:
        monkeypatch.setenv("GITHUB_ACTIONS", "true")
    else:
        monkeypatch.delenv("GITHUB_ACTIONS", raising=False)

    # Catch an unexpected skip too, so it fails this test instead of skipping it.
    with pytest.raises((OSError, pytest.skip.Exception)) as caught:
        make_contract_symlink(link, tmp_path)
    if should_skip:
        assert isinstance(caught.value, pytest.skip.Exception)
        assert "WinError 1314" in str(caught.value)
    else:
        assert caught.value is error
    link.symlink_to.assert_called_once_with(tmp_path, target_is_directory=True)


def test_symlink_validation_errors_never_skip(make_contract_symlink, monkeypatch, tmp_path):
    link = Mock(spec=Path)
    error = OSError("link inspection failed")
    error.winerror = 1314
    link.is_symlink.side_effect = error
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)

    with pytest.raises((OSError, pytest.skip.Exception)) as caught:
        make_contract_symlink(link, tmp_path)
    assert caught.value is error
