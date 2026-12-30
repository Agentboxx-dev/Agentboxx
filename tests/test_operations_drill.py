"""Run the operator guide without real credentials or a container runtime."""

import os
from pathlib import Path
import subprocess
import sys


def test_operator_drill_leaves_home_and_working_directory_untouched(tmp_path):
    script = Path(__file__).resolve().parents[1] / "examples/operations_drill.py"
    home = tmp_path / "home"
    private = home / ".agentbox"
    private.mkdir(parents=True)
    sentinel = private / "ed25519.key"
    sentinel.write_text("not a usable signing key")
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    env = dict(os.environ, HOME=str(home), USERPROFILE=str(home),
               AGENTBOX_ED25519_KEY=str(sentinel), TMPDIR=str(scratch),
               TEMP=str(scratch), TMP=str(scratch), PYTHONDONTWRITEBYTECODE="1")
    result = subprocess.run([sys.executable, str(script)], cwd=tmp_path, env=env,
                            capture_output=True, text=True, timeout=120, check=True)
    assert result.stdout.splitlines() == [
        "PASS missing signing files refused before recording",
        "PASS ended verified and restored byte for byte",
        "PASS interrupted verified and restored byte for byte",
        "PASS operational drill",
    ]
    assert result.stderr == ""
    assert sentinel.read_text() == "not a usable signing key"
    assert set(tmp_path.rglob("*")) == {home, private, sentinel, scratch}
