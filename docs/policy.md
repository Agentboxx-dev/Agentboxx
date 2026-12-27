# Security policy (pre-execution guardrails)

`Recorder(policy=...)` checks every command passed to `Recorder.run` **before** it reaches the sandbox or host shell.

~~~python
from agentbox import Recorder, SecurityPolicy

rec = Recorder("s1", policy=SecurityPolicy.default_strict())
out = rec.run("git push --force origin main")
out["blocked"]                       # True: the command never ran
out["observation"]["exit_code"]      # 126, with an explanation in stderr
~~~

`policy=None` (the default) changes nothing.

## What happens on a block

1. A signed `policy.blocked` event is appended to the hash chain (command redacted, rule name, reason).
2. The command is not executed.
3. `run()` returns a normal-shaped observation with exit code 126 and the reason in `stderr`, so the agent loop can react.
4. The attempt still takes a step index and feeds the loop detector.

## Rules

- `CommandRule(action, prefix="git push")` matches the start of any command segment (`;`, `&&`, `||`, `|` split a command; `sudo`, `env`, `VAR=x` are skipped).
- `CommandRule(action, pattern=r"...")` is a regex searched in the whole command and in each segment.
- The strongest match wins: `DENY` > `REQUIRE_APPROVAL` > `ALLOW`. `ALLOW` rules only matter in allowlist mode (`default_action=PolicyAction.DENY`), where every segment must match an `ALLOW` rule.
- `blocked_paths` are globs. Any command mentioning a matching path is denied (`.env`, CI files, `~/.ssh`, `~/.agentbox` and so on). Templates such as `.env.example` are allowed.
- `protect_env=True` denies `printenv`, bare `env`, `/proc/*/environ` and `$SOMETHING_TOKEN`-style variables.

## Approval

`REQUIRE_APPROVAL` triggers human-in-the-loop (HITL) authorization before an action executes:
- **Interactive Terminal Prompt (`InteractiveApprover`)**: Prompts the operator directly in the CLI terminal. In non-interactive environments (such as CI/CD runners), `on_unattended="deny"` fails closed without hanging, while `on_unattended="fail"` raises `UnattendedApprovalError`.
- **Programmatic Callback (`CallbackApprover`)**: Integrates with custom webhook bots, Slack/Discord alerts, or ticketing services.
- **Audit Ledger**: Every request and operator decision is recorded as signed `approval.requested` and `approval.decision` events in the tamper-evident `.ndjson` ledger. Approved commands log `policy.approved` before executing as a normal `step`.

### Direct recorder callbacks

Pass a synchronous function to `Recorder(approver=...)` to decide each
`REQUIRE_APPROVAL` request. The recorder calls it once with an `ApprovalRequest`.

~~~python
from agentbox import ApprovalRequest, CommandRule, PolicyAction, Recorder, SecurityPolicy


def decide(request: ApprovalRequest) -> tuple[bool, str]:
    if request.command == "echo ready":
        return True, "Approved readiness check"
    return False, "Outside the readiness check"


policy = SecurityPolicy(rules=[CommandRule(PolicyAction.REQUIRE_APPROVAL, prefix="echo")])
with Recorder("readiness", policy=policy, approver=decide) as recorder:
    recorder.run("echo ready")
~~~

Return a boolean, a pair of a boolean and a rationale string, or an
`ApprovalDecision` with a boolean `approved` field. A timed-out decision
cannot grant permission. Integer and string values such as `1` and `"yes"`
are invalid. Exceptions, awaitables and malformed results produce a signed
denial with a generic rationale. Keep sensitive details out of rationales
because the recorder logs them.

An explicit recorder approver takes precedence over the policy approver.
If an object implements both `request_approval(request)` and `__call__`,
the recorder uses the handler method. An explicit value other than a
handler, callable or `None` raises `TypeError` before creating session files.
Existing `CallbackApprover` handlers retain their own behavior.
The separate `SecurityPolicy(approver=...)` callback still receives
`(command, decision)` and only an exact `True` grants permission.

## Interaction with task contracts

An exhausted contract stops a new command before policy evaluation or an
approval prompt. A policy block still consumes one step. After an approval
wait, the recorder checks the remaining budget before writing `policy.approved`
and checks again at dispatch. A deadline can expire during either the wait or
the write. The signed log retains completed decisions, and the budget stop
adds no command step. Use the [contract verdict](log-format.md#contract-stops)
to distinguish refusals from policy blocks.

## Limits

This is a guardrail against accidents, not a boundary. Regex filtering of shell text cannot stop a determined or obfuscated command (encodings, scripts, shell expansion). Matching is deliberately conservative, so false positives are possible (for example a quoted `.env` in a commit message). The Docker container remains the ultimate boundary.

Only `Recorder.run` is gated. `record_step` and `record_tool_call` record actions that already happened.
