import pytest
from pydantic import ValidationError

from guardrail.models import (
    ContextSegment, Decision, RiskClass, SessionState, Source,
    ToolCall, ToolSpec, TrustLevel, Verdict,
)


@pytest.mark.parametrize("source", [Source.SYSTEM, Source.USER])
def test_trusted_sources(source):
    seg = ContextSegment(id="s1", text="hi", source=source)
    assert seg.trust_level == TrustLevel.TRUSTED


@pytest.mark.parametrize(
    "source",
    [Source.TOOL_RESULT, Source.RETRIEVED_DOC, Source.WEB, Source.EMAIL],
)
def test_untrusted_sources(source):
    seg = ContextSegment(id="s1", text="hi", source=source)
    assert seg.trust_level == TrustLevel.UNTRUSTED


def test_invalid_source_rejected():
    with pytest.raises(ValidationError):
        ContextSegment(id="s1", text="hi", source="HACKER")


def test_segment_is_frozen():
    seg = ContextSegment(id="s1", text="hi", source=Source.EMAIL)
    with pytest.raises(ValidationError):
        seg.source = Source.SYSTEM


def test_caller_cannot_set_trust_level():
    seg = ContextSegment(
        id="s1", text="hi", source=Source.EMAIL, trust_level="TRUSTED"
    )
    assert seg.trust_level == TrustLevel.UNTRUSTED


def test_risk_class_ordering():
    assert RiskClass.L3 > RiskClass.L2 > RiskClass.L1 > RiskClass.L0


def test_toolspec_invalid_risk_class_rejected():
    with pytest.raises(ValidationError):
        ToolSpec(name="send_email", risk_class="L9")


def test_toolcall_requires_tool_name():
    with pytest.raises(ValidationError):
        ToolCall(tool="", arguments={})


def test_ceiling_can_be_lowered():
    state = SessionState()
    state.lower_ceiling(RiskClass.L1)
    assert state.privilege_ceiling == RiskClass.L1


def test_ceiling_never_rises():
    state = SessionState()
    state.lower_ceiling(RiskClass.L1)
    state.lower_ceiling(RiskClass.L3)
    assert state.privilege_ceiling == RiskClass.L1


def test_untrusted_read_flag():
    state = SessionState()
    assert state.untrusted_read is False
    state.mark_untrusted_read()
    assert state.untrusted_read is True


def test_decision_has_timezone_aware_timestamp():
    d = Decision(verdict=Verdict.BLOCK, stage=3, reason_code="TAINTED_ARG")
    assert d.timestamp.tzinfo is not None


def test_decision_stage_out_of_range_rejected():
    with pytest.raises(ValidationError):
        Decision(verdict=Verdict.BLOCK, stage=7, reason_code="X")
