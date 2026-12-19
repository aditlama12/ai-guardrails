from guardrail.models import RiskClass, ToolCall, ToolSpec
from guardrail.stage0_schema import check_schema

# A pretend list of known tools for testing.
REGISTRY = {
    "send_email": ToolSpec(name="send_email",
                           arg_schema={"to": "str", "body": "str"},
                           risk_class=RiskClass.L2),
}


def test_valid_call_passes():
    call = ToolCall(tool="send_email", arguments={"to": "bob@x.com", "body": "hi"})
    assert check_schema(call, REGISTRY) == (True, "OK")


def test_unknown_tool_blocked():
    call = ToolCall(tool="run_shell", arguments={"cmd": "rm -rf /"})
    assert check_schema(call, REGISTRY) == (False, "UNKNOWN_TOOL")


def test_missing_input_blocked():
    call = ToolCall(tool="send_email", arguments={"to": "bob@x.com"})
    assert check_schema(call, REGISTRY) == (False, "MISSING_ARG:body")


def test_extra_input_blocked():
    call = ToolCall(tool="send_email",
                    arguments={"to": "bob@x.com", "body": "hi", "bcc": "hacker@x.com"})
    assert check_schema(call, REGISTRY) == (False, "UNEXPECTED_ARG:bcc")


def test_wrong_type_blocked():
    call = ToolCall(tool="send_email", arguments={"to": 12345, "body": "hi"})
    assert check_schema(call, REGISTRY) == (False, "WRONG_TYPE:to")