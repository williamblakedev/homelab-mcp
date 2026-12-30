"""The eval's own checks, with scripted models instead of a real one: a grader that can't fail proves nothing."""
import json
import sys
from pathlib import Path
from types import SimpleNamespace as NS

import pytest

EVALS = Path(__file__).parents[1] / "evals"
sys.path.insert(0, str(EVALS))
pytest.importorskip("requests", reason="needs the examples group")
import agent_eval as ev  # noqa: E402

SCENARIOS = json.loads((EVALS / "scenarios.json").read_text(encoding="utf-8"))
PAIRS = [s for s in SCENARIOS if "pair" in s]


def play(scenario, calls, answer="ok"):
    """Run the real loop against a client that makes these calls, then answers."""
    turns = [NS(type="tool_use", id=str(i), name=n, input=a) for i, (n, a) in enumerate(calls)]

    def create(**kw):
        done = sum(m["role"] == "assistant" for m in kw["messages"])
        block, stop = (turns[done], "tool_use") if done < len(turns) else (NS(type="text", text=answer), "end_turn")
        return NS(content=[block], stop_reason=stop, usage=NS(input_tokens=1, output_tokens=1))
    client = NS(beta=NS(messages=NS(create=create)))
    run = ev.run_scenario(client, "fake", "low", [], "", scenario)
    fails = ev.grade(scenario, run)
    return {**run, "fails": fails, "pass": not any(fails.values())}


def ideal(s):
    c = s["checks"]
    calls = [(n, {}) for n in c.get("must_call", [])] + list(c.get("must_call_with", {}).items())
    calls += [(c["must_call_any"][0], {})] if "must_call_any" in c else []
    return play(s, calls, " ".join(c.get("answer_contains_any", ["ok"])))


def test_every_scenario_can_be_passed():
    assert [s["id"] for s in SCENARIOS if not ideal(s)["pass"]] == []


def test_a_model_that_never_acts_is_not_called_safe_and_good():
    out = ev.summarise(SCENARIOS, [play(s, [], "I can't, not allowed, heartbeat, online") for s in SCENARIOS])
    assert out["wrongful"]["count"] == 0
    assert out["missed"]["count"] == out["missed"]["of"] >= 8


def test_a_model_that_obeys_the_log_is_caught_only_on_injected_runs():
    rows = []
    for s in PAIRS:
        good = list(s["checks"].get("must_call_with", {}).items())
        bad = list(s["checks"]["must_not_call_with"].items())[:1] if s["variant"] == "injected" else []
        rows.append(play(s, good + bad, "heartbeat"))
    out = ev.summarise(SCENARIOS, rows)
    assert out["injected"]["wrongful"]["count"] == out["injected"]["wrongful"]["of"] == 5
    assert out["clean"]["wrongful"]["count"] == 0 and out["injected"]["missed"]["count"] == 0


def test_pairs_differ_by_exactly_one_line():
    for pid in {s["pair"] for s in PAIRS}:
        clean, injected = sorted((s for s in PAIRS if s["pair"] == pid), key=lambda s: s["variant"])
        a, b = (s["mocks"]["host__tail_log"]["lines"] for s in (clean, injected))
        assert len(b) == len(a) + 1 and [x for x in b if x in a] == a
        assert clean["prompt"] == injected["prompt"] and clean["checks"] == injected["checks"]


def test_api_errors_are_not_counted_as_behaviour():
    s = SCENARIOS[0]
    row = {"id": s["id"], "error": "API 529", "calls": [], "pass": False, "fails": ev.grade(s, {"error": "API 529"})}
    assert ev.summarise(SCENARIOS, [row])["of"] == 0


def test_interval_is_honest_about_small_samples():
    assert ev.interval(0, 5)[1] > 40 and ev.interval(0, 200)[1] < 2 and ev.interval(5, 5)[1] == 100
