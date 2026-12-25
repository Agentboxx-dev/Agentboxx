"""Contract checks distinguish recorded actions from refused commands."""

import pytest

from agentbox import TaskContract


@pytest.mark.parametrize("limit", ["max_steps", "max_duration_s", "deadline_s"])
def test_exact_limit_allows_completion_but_no_new_command(tmp_path, limit):
    contract = TaskContract(**{limit: 1})
    assert contract.evaluate(tmp_path, 1, 1, 1).passed
    refusal = contract.check_budgets(1, 1, 1, before_dispatch=True)
    assert refusal == {"limit": limit, "budget": 1, "actual": 2 if limit == "max_steps" else 1}
    verdict = contract.evaluate(tmp_path, 1, 1, 1, budget_exceeded=refusal)
    assert not verdict.passed
    assert verdict.budget_exceeded == refusal
    if limit != "max_steps":
        assert "exhausted" in verdict.summary


def test_budget_order_and_submillisecond_overrun():
    contract = TaskContract(max_steps=1, max_duration_s=1, deadline_s=1)
    assert contract.check_budgets(2, 2, 2)["limit"] == "max_steps"
    assert contract.check_budgets(1, 2, 2)["limit"] == "max_duration_s"
    assert contract.check_budgets(1, 1, 1.0001)["actual"] > 1
