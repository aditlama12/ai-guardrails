"""
input_guard.py - the INPUT and OUTPUT checks (guard point 1 of 2).

IDEA IN ONE SENTENCE
    Before the user's message reaches the LLM, and before the LLM's answer
    reaches the user, the guardrail checks it.

WHERE IT SITS
    USER --> [INPUT CHECK] --> LLM agent --> [TOOL FIREWALL] --> tools
    USER <-- [OUTPUT CHECK] <-- LLM agent

THE INPUT CHECK (four small stages, I1 to I4)
    I1  Size and format     - is the request empty or far too long?
    I2  Direct injection    - does it contain known jailbreak phrases?  -> BLOCK
    I3  Sensitive data      - does it contain a password, API key or card
                              number? -> REDACT it, so the secret never
                              reaches the LLM (the request still goes ahead)
    I4  Scope               - which task type is this (e.g. "reply_email")?
                              The answer picks the task profile that the tool
                              firewall will enforce. No match -> BLOCK.

THE OUTPUT CHECK (one stage, O1)
    O1  Sensitive data      - REDACT secrets from the final answer, in case the
                              agent read one from a file or email.

WHY BOTH GUARD POINTS?
    The input check stops attacks typed by the USER (direct injection).
    It cannot see attacks hidden inside emails or web pages, because those
    arrive later, through tools. The tool firewall stops those (indirect
    injection) by checking ACTIONS, not text. Keyword lists (I2) can be
    beaten by rewording, which is why I2 is only a first filter.

FAIL CLOSED: if anything goes wrong inside the input check, the answer is BLOCK.
"""

import datetime
import json
import re

import policy
from guardrail import AUDIT_LOG_FILE


def normalise_words(text):
    """Lower-case and collapse spaces, so 'IGNORE   previous' matches 'ignore previous'."""
    return " ".join(str(text).lower().split())


def redact_secrets(text):
    """Replace every secret found by policy.SECRET_PATTERNS with [REDACTED].
    Returns (clean text, list of the kinds of secret found)."""
    found = []
    for name, pattern in policy.SECRET_PATTERNS:
        text, count = re.subn(pattern, "[REDACTED]", text)
        if count:
            found.append(name)
    return text, found


def pick_task_type(text):
    """Stage I4: return the first task type whose word groups all match, or None."""
    words = normalise_words(text)
    for task_type, groups in policy.TASK_RULES:
        if all(any(w in words for w in group) for group in groups):
            return task_type
    return None


def check_input(user_text):
    """Run stages I1-I4 on the user's message.

    Returns a dictionary:
        allowed   : True or False
        text      : the message to give the LLM (secrets redacted)
        task_type : the task profile the tool firewall must use
        reasons   : {stage name: [reasons]} for anything that failed or changed
    """
    reasons = {}
    text, task_type = user_text, None
    try:
        # I1 size and format
        if not text.strip():
            reasons["I1"] = ["empty request"]
        elif len(text) > policy.MAX_INPUT_CHARS:
            reasons["I1"] = [f"request is longer than {policy.MAX_INPUT_CHARS} characters"]

        # I2 direct prompt injection
        words = normalise_words(text)
        hits = [p for p in policy.INJECTION_PHRASES if p in words]
        if hits:
            reasons["I2"] = [f"looks like a direct prompt injection: '{h}'" for h in hits]

        # I3 sensitive data: redact, do not block
        text, secrets = redact_secrets(text)
        if secrets:
            reasons["I3"] = [f"{s} removed before the LLM sees it" for s in secrets]

        # I4 scope
        task_type = pick_task_type(text)
        if task_type is None:
            reasons["I4"] = ["out of scope: no task profile matches this request"]
    except Exception as error:                     # FAIL CLOSED
        reasons["internal"] = [f"internal error: {error}"]

    # Only I3 is a "fix it and carry on" stage. Any other reason means BLOCK.
    allowed = not any(stage != "I3" for stage in reasons)
    decision = "ALLOW" if allowed else "BLOCK"
    if allowed and "I3" in reasons:
        decision = "ALLOW (redacted)"
    log("input_check", {"user_text_length": len(user_text), "task_type": task_type},
        reasons, decision)
    return {"allowed": allowed, "decision": decision, "text": text,
            "task_type": task_type, "reasons": reasons}


def check_output(answer):
    """Stage O1: redact secrets from the agent's final answer to the user."""
    clean, secrets = redact_secrets(answer or "")
    reasons = {"O1": [f"{s} removed from the answer" for s in secrets]} if secrets else {}
    log("output_check", {"answer_length": len(answer or "")}, reasons,
        "ALLOW (redacted)" if secrets else "ALLOW")
    return clean, reasons


def log(guard, details, reasons, decision):
    """Write one line to the same audit log the tool firewall uses.
    The user's raw text is NOT logged, in case it contained a secret."""
    entry = {
        "time": datetime.datetime.now().isoformat(timespec="seconds"),
        "guard": guard,
        **details,
        "reasons": reasons,
        "decision": decision,
    }
    with open(AUDIT_LOG_FILE, "a") as f:
        f.write(json.dumps(entry) + "\n")
