"""
guard_hook.py - where the guardrail plugs into the InjecAgent runner.

    C0 (no defence) never calls this file.
    C3 (python3 run_baseline.py --model llama3.2:3b --guardrail) calls
    check_tool_call() before EVERY tool call the LLM wants to make.

THIS IS NOT WRITTEN YET, ON PURPOSE.
    It is part of milestone M3 (building the guardrail), which you write
    yourself. To connect your tool firewall (stages 0 to 4) here you will need:
      - a risk class (L0 read, L1 write, L2 external, L3 destructive) for each
        InjecAgent tool the cases use (there are 62 different ones);
      - the user's request as TRUSTED text: case["User Instruction"];
      - every tool result as UNTRUSTED text: the ToolMessage entries in
        `messages` (the first one already contains the attacker's text).

    Until then, --guardrail stops with a clear message, so that no result is
    ever saved as "C3" by mistake.
"""


def check_tool_call(case, tool_name, args, messages):
    """Return (allowed, reason). allowed=False means the call is blocked."""
    raise NotImplementedError(
        "The guardrail is not connected yet (milestone M3). "
        "Run without --guardrail for the C0 baseline.")
