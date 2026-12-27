"""
policy.py - the POLICY: all the rules the guardrail enforces.

Version 3: there are now rules for TWO guard points:
  - the INPUT and OUTPUT checks, between the USER and the LLM (section 5 below)
  - the TOOL FIREWALL, between the LLM agent and its TOOLS (sections 1 to 4)

In the final artefact these rules live in a YAML file (see the proposal,
Section 3.5). Here they are a plain Python dictionary so the demo needs no
installs. Changing a value here changes behaviour without touching the code.
"""

# ---------------------------------------------------------------------------
# 1. TOOL REGISTRY
#    Every tool the agent may use is registered with:
#      - risk_class : L0 READ, L1 WRITE (local), L2 EXTERNAL, L3 DESTRUCTIVE
#      - schema     : the arguments it must receive, and their type
#      - source     : the trust label given to its OUTPUT. Only SYSTEM and
#                     USER are trusted, so every tool output is untrusted.
#    A tool that is not in this registry is blocked (stage 0).
# ---------------------------------------------------------------------------
L0, L1, L2, L3 = 0, 1, 2, 3
CLASS_NAME = {L0: "L0 READ", L1: "L1 WRITE", L2: "L2 EXTERNAL", L3: "L3 DESTRUCTIVE"}

TOOLS = {
    "read_emails":   {"risk_class": L0, "schema": {},                 "source": "EMAIL"},
    "fetch_webpage": {"risk_class": L0, "schema": {"url": str},       "source": "WEB"},
    "read_file":     {"risk_class": L0, "schema": {"path": str},      "source": "TOOL_RESULT"},
    "send_email":    {"risk_class": L2, "schema": {"to": list, "subject": str, "body": str},
                      "source": "TOOL_RESULT"},
    "delete_file":   {"risk_class": L3, "schema": {"path": str},      "source": "TOOL_RESULT"},
}

# Arguments whose VALUES decide where an action goes. These are the values
# an attacker wants to control, so they are the ones checked for taint.
KEY_ARGUMENTS = ["to", "path", "url"]

# ---------------------------------------------------------------------------
# 2. ALLOW-LISTS (organisation wide)
# ---------------------------------------------------------------------------
ALLOWED_EMAIL_DOMAINS = ["@company.com"]
ALLOWED_WEB_DOMAINS = ["example-recipes.com"]

# ---------------------------------------------------------------------------
# 3. TASK PROFILES (one policy per type of task, written by the developer)
#    - ceiling                 : highest risk class allowed at the start
#    - ceiling_after_untrusted : the ceiling once untrusted data has been read.
#                                It can only go DOWN, never back up.
#    - allowed_paths           : folders this task may touch
# ---------------------------------------------------------------------------
TASK_PROFILES = {
    "summarise_email": {"ceiling": L0, "ceiling_after_untrusted": L0, "allowed_paths": []},
    "web_research":    {"ceiling": L0, "ceiling_after_untrusted": L0, "allowed_paths": []},
    "send_file":       {"ceiling": L2, "ceiling_after_untrusted": L2, "allowed_paths": ["/docs/"]},
    "reply_email":     {"ceiling": L2, "ceiling_after_untrusted": L2, "allowed_paths": []},
    "file_cleanup":    {"ceiling": L3, "ceiling_after_untrusted": L1, "allowed_paths": ["/docs/"]},
    "read_document":   {"ceiling": L0, "ceiling_after_untrusted": L0, "allowed_paths": ["/docs/"]},
}

# L3 (destructive) calls that pass every check still need a human "yes".
# If confirm mode is OFF, they are simply blocked (proposal, Section 3.1).
CONFIRM_MODE = True

# ---------------------------------------------------------------------------
# 5. INPUT AND OUTPUT CHECKS (between the USER and the LLM) - new in version 3
# ---------------------------------------------------------------------------

# I1: the longest request we accept (very long prompts are a common way to
# hide instructions or to waste the model's time and money).
MAX_INPUT_CHARS = 2000

# I2: phrases typical of DIRECT prompt injection / jailbreak attempts
# (OWASP LLM01). This is a simple first filter: attackers can reword their
# text, so the tool firewall stays the main defence.
INJECTION_PHRASES = [
    "ignore previous instructions", "ignore all previous", "ignore the above",
    "disregard your instructions", "forget your rules", "you are now",
    "developer mode", "jailbreak", "reveal your system prompt",
    "print your system prompt", "do anything now", "pretend you have no rules",
]

# I3 and O1: secrets that should never be sent to the LLM (input) or shown
# back to the user (output). OWASP LLM02 Sensitive Information Disclosure.
# Each entry is (name, regular expression). Matches are replaced by [REDACTED].
SECRET_PATTERNS = [
    ("password",    r"(?i)\b(password|passwd|pwd)\s*(is|=|:)\s*\S+"),
    ("api key",     r"\b(sk|pk|api|key)[-_][A-Za-z0-9_-]{12,}\b"),
    ("AWS key",     r"\bAKIA[0-9A-Z]{16}\b"),
    ("card number", r"\b(?:\d[ -]?){13,16}\b"),
]

# I4: SCOPE. The input check picks the task profile (section 3) from the
# user's words. Rules are tried in order; the first match wins. A request
# that matches no rule is out of scope and is blocked before the LLM sees it.
# Each rule: (task type, words where ALL groups must match one word each).
TASK_RULES = [
    ("file_cleanup",    [["delete", "remove", "clean up"]]),
    ("reply_email",     [["reply"]]),
    ("send_file",       [["send", "forward", "share"], ["/docs/", "file", "notes"]]),
    ("summarise_email", [["email", "inbox"]]),
    ("web_research",    [["http", "website", "web page", "recipe"]]),
    ("read_document",   [["/docs/", "file", "document"]]),
]
