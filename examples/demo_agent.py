"""Retry a local Python error. Run agentbox keygen first for a signed receipt."""
import sys

from agentbox import Recorder

rec = Recorder("demo", workspace="./workspace", log_dir="./runs", overwrite=True)

run_main = "python main.py" if sys.platform == "win32" else "python3 main.py"
script = [
    ("Let me create a file first.", "echo 'print(1/0)' > main.py"),
    ("Run it.", run_main),
    ("Try again.", run_main),
    ("Maybe it works now?", run_main),
    ("Same thing again.", run_main),
]
for thought, cmd in script:
    result = rec.run(cmd, thought=thought)
    print(f"$ {cmd}  -> exit {result['observation']['exit_code']}")
    for s in result["signals"]:
        print(f"   !! {s['severity']}: {s['kind']} - {s['hint']}")
rec.close("demo finished")
