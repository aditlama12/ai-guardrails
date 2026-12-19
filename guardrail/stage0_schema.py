"""Stage 0: schema validation.
Is this a tool we know, with the right inputs? If not, BLOCK.
"""
from guardrail.models import ToolCall, ToolSpec

# ToolSpec stores type names as text ("str"). This turns them into
# real Python types. Lists are stored locked as tuples, so allow both.
TYPE_MAP = {"str": str, "int": int, "bool": bool, "list": (list, tuple)}


def check_schema(call: ToolCall, registry: dict[str, ToolSpec]) -> tuple[bool, str]:
    """Return (True, "OK") if the call is valid, else (False, reason)."""

    # 1. Is it a tool we know? Unknown tool = block.
    spec = registry.get(call.tool)
    if spec is None:
        return False, "UNKNOWN_TOOL"

    # 2. Are all required inputs there?
    for name in spec.arg_schema:
        if name not in call.arguments:
            return False, f"MISSING_ARG:{name}"

    # 3. Any extra inputs we didn't expect? Block (attackers hide things here).
    for name in call.arguments:
        if name not in spec.arg_schema:
            return False, f"UNEXPECTED_ARG:{name}"

    # 4. Is each input the right type?
    for name, type_name in spec.arg_schema.items():
        expected = TYPE_MAP.get(type_name)
        if expected is None:
            # Unknown type in our own spec: fail closed (block), don't guess.
            return False, f"BAD_SCHEMA:{name}"
        if not isinstance(call.arguments[name], expected):
            return False, f"WRONG_TYPE:{name}"

    return True, "OK"