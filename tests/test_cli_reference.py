"""Keep the CLI reference in sync with the installed parser."""

from pathlib import Path
import re

from agentbox.cli import build_parser


def test_cli_reference_matches_parser():
    reference = Path(__file__).resolve().parents[1] / "docs" / "cli.md"
    text = reference.read_text(encoding="utf-8")
    parser = build_parser()
    commands = next(action.choices for action in parser._actions if action.dest == "cmd")
    sections = re.findall(r"## `agentbox ([\w-]+)`\s+~~~text\n(.*?)\n~~~", text, re.DOTALL)
    assert sorted(name for name, _ in sections) == sorted(commands)
    for name, synopsis in sections:
        assert synopsis.split()[:2] == ["agentbox", name]
        flags = set(re.findall(r"(?<!\w)--?[\w-]+", synopsis))
        expected = set()
        for action in commands[name]._actions:
            if action.dest == "help":
                continue  # The shared help flags are documented once.
            expected.update(action.option_strings)
            if not action.option_strings:
                assert action.dest.upper() in synopsis, name
            for choice in action.choices or ():
                assert choice in synopsis, name
        assert flags == expected, name
