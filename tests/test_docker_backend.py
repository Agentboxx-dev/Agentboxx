import pytest

from agentbox.docker_backend import DockerSandbox, docker_available

pytestmark = pytest.mark.skipif(not docker_available(), reason="docker not available")


def test_utf8_capture_in_docker(tmp_path):
    sb = DockerSandbox(str(tmp_path), resource_stats=False)
    sb.start()
    try:
        obs = sb.run(r"printf '%1899s\342\202\254' '' >&2")
        assert obs["exit_code"] == 0
        assert obs["stderr"]["text"] == " " * 1899 + "€"
        assert obs["stderr"]["total_bytes"] == 1902
        assert not obs["stderr"]["truncated"]
    finally:
        sb.stop()


def test_runs_commands_and_blocks_writes_outside_workspace(tmp_path):
    sb = DockerSandbox(str(tmp_path))
    sb.start()
    try:
        ok = sb.run("echo hi")
        assert ok["exit_code"] == 0 and "hi" in ok["stdout"]["text"]
        assert sb.run("touch /etc/x")["exit_code"] != 0
    finally:
        sb.stop()

def test_mounts_host_path_with_spaces_and_non_ascii(tmp_path):
    ws = tmp_path / "work space é"
    ws.mkdir()
    (ws / "in.txt").write_text("héllo €", encoding="utf-8")

    sb = DockerSandbox(str(ws), resource_stats=False)
    sb.start()
    try:
        obs = sb.run("cat in.txt && echo written > /workspace/out.txt")
        assert obs["exit_code"] == 0, obs
        assert obs["stdout"]["text"] == "héllo €"
        assert (ws / "out.txt").read_text(encoding="utf-8").strip() == "written"

        res = sb.run_eval("cat /workspace/in.txt")
        assert res["exit_code"] == 0, res
        assert res["stdout"] == "héllo €"
        assert sb.run_eval("echo x > /workspace/in.txt")["exit_code"] != 0
        assert (ws / "in.txt").read_text(encoding="utf-8") == "héllo €"
    finally:
        sb.stop()