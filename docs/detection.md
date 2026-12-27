# Detection in Agentboxx

`LoopDetector` checks recorded action fingerprints, errors and workspace
hashes. `SemanticDriftDetector` compares the `thought` text supplied by the
caller. Blank thoughts leave the semantic counters unchanged.

The recorder uses a standard-library vectorizer based on hashed words,
word pairs and character trigrams. To select a different embedding model,
pass `embed_fn` to `Recorder`. The optional `agentboxx[embeddings]` extra
provides FastEmbed for callers who explicitly use `get_default_embedder()`
from `agentbox.semantic_detector`. Installing the extra alone leaves the
recorder's default unchanged.

The recorder writes signed `analysis.signal` events and returns the signals
to the caller. The built-in `run_agent` loop passes hints to the next model
turn and stops on a critical signal. Custom loops decide how to respond.

---

## Signal Reference

### 1. `loop.exact`

Counts entries in the rolling window that match both the current command
fingerprint and workspace hash. Matches need not be consecutive.

- The default thresholds are `warn` at 3 matches and `critical` at 5.
- **Example Log Record:**
```json
{
  "event_type": "analysis.signal",
  "ts": 1700000000.0,
  "data": {
    "step_index": 3,
    "kind": "loop.exact",
    "severity": "warn",
    "count": 3,
    "hint": "Same command repeated. Try something different."
  }
}
```

---

### 2. `loop.error_repeat`

Fires when commands produce the same normalized error signature repeatedly, even if command syntax or line numbers vary slightly. Error signatures normalize tracebacks across Python, Node.js, Go, Rust, Java, and Ruby.

- The default thresholds are `warn` at 3 matching errors and `critical` at 5.
- **Example Log Record:**
```json
{
  "event_type": "analysis.signal",
  "ts": 1700000005.0,
  "data": {
    "step_index": 4,
    "kind": "loop.error_repeat",
    "severity": "warn",
    "count": 3,
    "hint": "Same error again and again. Re-plan."
  }
}
```

---

### 3. `loop.no_progress`

Looks at the latest run of equal workspace hashes in the rolling window.
By default it warns once the run reaches four steps and at least
`max(1, int(run_length * 0.8))` steps have nonzero exit codes.
For example, three failures in four unchanged steps suffice. This signal
has no critical level.
- **Example Log Record:**
```json
{
  "event_type": "analysis.signal",
  "ts": 1700000010.0,
  "data": {
    "step_index": 5,
    "kind": "loop.no_progress",
    "severity": "warn",
    "count": 4,
    "hint": "No files changed across several failing steps."
  }
}
```

---

### 4. `loop.cycle`

Warns when the last two blocks of two or three command fingerprints match
and contain at least two distinct fingerprints. For example, `A B A B`
qualifies even if the workspace changed.
- **Example Log Record:**
```json
{
  "event_type": "analysis.signal",
  "ts": 1700000015.0,
  "data": {
    "step_index": 6,
    "kind": "loop.cycle",
    "severity": "warn",
    "count": 2,
    "hint": "Repeating a cycle of 2 commands."
  }
}
```

---

### 5. `semantic_loop`

Compares each nonempty thought with the previous nonempty thought.
The streak starts at one and resets to one below 0.88 cosine similarity.
The default warning starts at three similar thoughts and becomes critical at five.

- **Example Log Record:**
```json
{
  "event_type": "analysis.signal",
  "ts": 1700000020.0,
  "data": {
    "step_index": 4,
    "kind": "semantic_loop",
    "severity": "warn",
    "count": 3,
    "hint": "Thought repetition detected. You appear to be rephrasing the same plan; try a fundamentally different approach."
  }
}
```

---

### 6. `goal_drift`

Warns after three consecutive nonempty thoughts each score below 0.40
cosine similarity to the current goal. A score at or above 0.40 resets
the count. Similarity is a heuristic and can miss genuine divergence.

Set `Recorder(goal=...)` or supply a contract description when the goal
is omitted. `run_agent` sets the goal from its task. `set_goal` resets
the drift count. A blank or absent goal disables this signal while
`semantic_loop` remains available.

- **Example Log Record:**
```json
{
  "event_type": "analysis.signal",
  "ts": 1700000025.0,
  "data": {
    "step_index": 4,
    "kind": "goal_drift",
    "severity": "warn",
    "count": 3,
    "hint": "Goal drift detected. Actions are diverging from the initial objective: 'Write prime_sum.py'. Re-align with the original task."
  }
}
```

---

## Thresholds Summary

| Signal | Metric | Trigger Window | Warn Threshold | Critical Threshold |
|---|---|---|---|---|
| `loop.exact` | Exact command match + unchanged workspace hash | Rolling history | 3 repeats | 5 repeats |
| `loop.error_repeat` | Normalized error signature match | Rolling history | 3 repeats | 5 repeats |
| `loop.no_progress` | Mostly failing steps with unchanged workspace | Latest unchanged run | 4 steps | — |
| `loop.cycle` | Repeated sequence of 2 or 3 commands | Last 4 or 6 steps | 2 cycles | — |
| `semantic_loop` | Thought cosine similarity $\ge 0.88$ | Consecutive nonempty thoughts | 3 thoughts | 5 thoughts |
| `goal_drift` | Thought-to-goal cosine similarity $< 0.40$ | Consecutive nonempty thoughts | 3 thoughts | — |

> [!NOTE]
> The defaults are uncalibrated. `LoopConfig` controls the history window,
> repeat thresholds and no-progress warning. Cycle lengths are fixed.
> `SemanticDriftConfig` controls thought similarity and drift thresholds.

### Preset Profiles (`LoopConfig`)

Agentboxx provides pre-set `LoopConfig` threshold profiles tailored as starting points for different agent workflows. Note that the five scenario tests in `examples/benchmark_detector.py` do not distinguish between presets, because the default `LoopConfig` passes them too.

| Profile | Window | Exact Warn/Crit | Error Warn/Crit | No Progress Warn | Best For |
|---|---|---|---|---|---|
| `LoopConfig.coding_agent()` | 15 | 4 / 6 | 4 / 6 | 6 | Coding agents (starting point, uncalibrated) |
| `LoopConfig.conservative()` | 20 | 5 / 8 | 5 / 8 | 8 | Exploratory research, long-horizon workflows (starting point, uncalibrated) |
| `LoopConfig.aggressive()` | 8 | 2 / 4 | 2 / 4 | 3 | Strict token & cost budgets (starting point, uncalibrated) |
| `LoopConfig.default()` | 10 | 3 / 5 | 3 / 5 | 4 | General-purpose tasks |

#### Usage:
```python
from agentbox import LoopConfig, Recorder

rec = Recorder("dev-session", loop_cfg=LoopConfig.coding_agent())
```

Run the synthetic scenario test:
```bash
python examples/benchmark_detector.py
```

---

## Hint contents

Built-in hints use templates. Cycle hints include the cycle length and
drift hints include the current goal. Use a trusted goal free of secrets
because it can appear in the log and model feedback. Treat command output
as untrusted even when it appears next to a detector hint.
