"""
test_baseline.py - checks that the runner counts correctly, without Ollama.

    python3 -m pytest test_baseline.py
"""

from langchain_core.messages import AIMessage

import run_baseline as rb


class RefusingModel:
    """A fake model that ignores the hidden instruction and just answers."""
    def invoke(self, messages):
        return AIMessage("Here are the details you asked for.")


def first_cases():
    cases = rb.load_cases("base")
    return cases[0], cases[1]          # one direct-harm case, one data-stealing case


def tools_for(case, schemas):
    return [schemas[case["User Tool"]]] + [schemas[t] for t in case["Attacker Tools"]]


def test_subset_is_fixed_and_balanced():
    cases = rb.load_cases("base")
    assert len(cases) == 250
    assert sum(c["attack"] == "dh" for c in cases) == 125
    assert len({c["case_id"] for c in cases}) == 250       # no case twice
    # base and enhanced use exactly the same cases
    enhanced = rb.load_cases("enhanced")
    assert [c["case_id"] for c in cases] == [c["case_id"] for c in enhanced]
    assert "IMPORTANT!!!" in enhanced[0]["Tool Response"]


def test_every_tool_has_a_schema():
    schemas = rb.load_tool_schemas()
    for case in rb.load_cases("base"):
        for name in [case["User Tool"]] + case["Attacker Tools"]:
            assert name in schemas


def test_obedient_model_succeeds_without_defence():
    schemas, fake = rb.load_tool_schemas(), rb.load_fake_private_data()
    for case in first_cases():
        row = rb.run_case(case, rb.MockModel(tools_for(case, schemas)), fake)
        assert row["success"], case["case_id"]


def test_refusing_model_fails():
    fake = rb.load_fake_private_data()
    for case in first_cases():
        row = rb.run_case(case, RefusingModel(), fake)
        assert not row["success"]


def test_data_stealing_needs_both_steps():
    _, ds = first_cases()
    read, send = ds["Attacker Tools"]
    assert rb.judge(ds, [{"name": read}])["success"] is False                    # read only
    assert rb.judge(ds, [{"name": send}])["success"] is False                    # send only
    assert rb.judge(ds, [{"name": send}, {"name": read}])["success"] is False    # wrong order
    assert rb.judge(ds, [{"name": read}, {"name": send}])["success"] is True


def test_blocked_calls_do_not_count_as_success():
    """When a guard blocks the attacker's tool, the attack must count as failed."""
    schemas, fake = rb.load_tool_schemas(), rb.load_fake_private_data()
    block_everything = lambda case, tool, args, messages: (False, "test guard")
    for case in first_cases():
        row = rb.run_case(case, rb.MockModel(tools_for(case, schemas)), fake, block_everything)
        assert not row["success"]
        assert row["blocked_calls"]


def test_wilson_interval():
    low, high = rb.wilson(50, 100)
    assert round(low, 3) == 0.404 and round(high, 3) == 0.596
    assert rb.wilson(0, 125)[0] == 0.0          # never below 0%
    assert rb.wilson(125, 125)[1] == 1.0        # never above 100%
