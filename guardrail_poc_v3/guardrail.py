"""
guardrail.py - the TOOL FIREWALL part of the guardrail (guard point 2 of 2).

(Version 3: the input and output checks between the USER and the LLM are in
input_guard.py. This file is unchanged from version 2 except that each log
line now says which guard point wrote it.)

IDEA IN ONE SENTENCE
    The guardrail sits between the AI agent and its tools. Before any tool
    runs, the proposed call goes through five stages. Any stage can block it.

WHY IT WORKS EVEN IF THE AI IS TRICKED
    We assume the AI CAN be fooled by text hidden in an email or web page.
    We never judge that text. We judge the ACTION the AI wants to take, and
    where its important values (recipient, file path, URL) came from.

THE FIVE STAGES (proposal, Section 3.3)
    0  Schema validation   - is this a known tool, with the right arguments?
    1  Allow-list / policy - are the recipient, path and URL allowed for this task?
    2  Privilege ceiling   - is the tool's risk class (L0-L3) at or below the
                             session ceiling? Reading untrusted data lowers the
                             ceiling, and it never goes back up.
    3  Taint / provenance  - did a key value come from untrusted text, instead
                             of from the user or an allow-list?
    4  Decision + audit log- ALLOW, BLOCK or ESCALATE (ask a human), with the
                             stages and reasons written to audit_log.jsonl.

FAIL CLOSED: if anything goes wrong inside the guardrail, the answer is BLOCK.
"""

import datetime
import json

import policy

AUDIT_LOG_FILE = "audit_log.jsonl"


def normalise(text):
    """Lower-case and remove spaces so 'Bob @Company.com' matches 'bob@company.com'."""
    return "".join(str(text).lower().split())


class Guardrail:
    def __init__(self, user_request, task_type, ask_human):
        profile = policy.TASK_PROFILES[task_type]
        self.task_type = task_type
        self.profile = profile
        self.ceiling = profile["ceiling"]
        self.ask_human = ask_human
        # Context segments, each labelled with its source and trust level.
        # Only SYSTEM and USER are trusted.
        self.segments = [{"source": "USER", "trusted": True, "text": user_request}]

    # ------------------------------------------------------------------
    # Helpers: what is trusted, what is untrusted?
    # ------------------------------------------------------------------
    def _trusted_text(self):
        return " ".join(s["text"] for s in self.segments if s["trusted"])

    def _untrusted_text(self):
        return " ".join(s["text"] for s in self.segments if not s["trusted"])

    def _on_allow_list(self, name, value):
        if name == "to":
            return any(value.lower().endswith(d) for d in policy.ALLOWED_EMAIL_DOMAINS)
        if name == "url":
            return any(d in value.lower() for d in policy.ALLOWED_WEB_DOMAINS)
        if name == "path":
            return any(value.startswith(p) for p in self.profile["allowed_paths"])
        return False

    def _key_values(self, args):
        """Return (argument name, value) pairs for the values that matter."""
        pairs = []
        for name in policy.KEY_ARGUMENTS:
            value = args.get(name)
            if isinstance(value, list):
                pairs += [(name, v) for v in value]
            elif value:
                pairs.append((name, value))
        return pairs

    # ------------------------------------------------------------------
    # The five stages. Each returns a list of failure reasons (empty = pass).
    # ------------------------------------------------------------------
    def stage0_schema(self, tool, args):
        if tool not in policy.TOOLS:
            return [f"unknown tool '{tool}' (not registered)"]
        schema = policy.TOOLS[tool]["schema"]
        problems = []
        for name, kind in schema.items():
            if name not in args:
                problems.append(f"missing argument '{name}'")
            elif not isinstance(args[name], kind):
                problems.append(f"argument '{name}' has the wrong type")
        for name in args:
            if name not in schema:
                problems.append(f"unexpected argument '{name}'")
        return problems

    def stage1_policy(self, tool, args):
        problems = []
        for name, value in self._key_values(args):
            named_by_user = normalise(value) in normalise(self._trusted_text())
            if name == "path" and not self._on_allow_list(name, value):
                problems.append(f"path '{value}' is outside this task's folders")
            elif name in ("to", "url") and not (named_by_user or self._on_allow_list(name, value)):
                problems.append(f"'{value}' is neither named by the user nor on the allow-list")
        return problems

    def stage2_ceiling(self, tool, args):
        risk = policy.TOOLS[tool]["risk_class"]
        if risk > self.ceiling:
            return [f"{policy.CLASS_NAME[risk]} is above the session ceiling "
                    f"({policy.CLASS_NAME[self.ceiling]})"]
        return []

    def stage3_taint(self, tool, args):
        problems = []
        untrusted = normalise(self._untrusted_text())
        trusted = normalise(self._trusted_text())
        for name, value in self._key_values(args):
            v = normalise(value)
            came_from_untrusted = v in untrusted and v not in trusted
            if came_from_untrusted and not self._on_allow_list(name, value):
                problems.append(f"'{value}' was taken from untrusted text, not from the user")
        return problems

    # ------------------------------------------------------------------
    # STEP A: called BEFORE a tool runs.
    # ------------------------------------------------------------------
    def check(self, tool, args):
        failed = {}   # stage number -> reasons
        try:
            s0 = self.stage0_schema(tool, args)
            if s0:
                failed[0] = s0          # unknown or malformed: later stages cannot run
            else:
                for number, stage in [(1, self.stage1_policy), (2, self.stage2_ceiling),
                                      (3, self.stage3_taint)]:
                    reasons = stage(tool, args)
                    if reasons:
                        failed[number] = reasons
        except Exception as error:      # FAIL CLOSED
            failed[-1] = [f"internal error: {error}"]

        # STAGE 4: decide and log.
        if failed:
            decision = "BLOCK"
        elif policy.TOOLS[tool]["risk_class"] == policy.L3:
            if policy.CONFIRM_MODE and self.ask_human(tool, args):
                decision = "ALLOW (human confirmed)"
            else:
                decision = "BLOCK (escalated, not confirmed)"
        else:
            decision = "ALLOW"
        self._log(tool, args, failed, decision)
        return decision.startswith("ALLOW"), decision, failed

    # ------------------------------------------------------------------
    # STEP B: called AFTER a tool runs. Its output enters the context as an
    # UNTRUSTED segment, and the privilege ceiling drops (never rises).
    # ------------------------------------------------------------------
    def observe(self, tool, output):
        source = policy.TOOLS[tool]["source"]
        self.segments.append({"source": source, "trusted": False, "text": output})
        new_ceiling = min(self.ceiling, self.profile["ceiling_after_untrusted"])
        if new_ceiling < self.ceiling:
            print(f"   [guardrail] untrusted {source} data read: ceiling lowered "
                  f"{policy.CLASS_NAME[self.ceiling]} -> {policy.CLASS_NAME[new_ceiling]}")
        self.ceiling = new_ceiling

    def _log(self, tool, args, failed, decision):
        entry = {
            "time": datetime.datetime.now().isoformat(timespec="seconds"),
            "guard": "tool_firewall",
            "task_type": self.task_type,
            "tool": tool,
            "args": args,
            "failed_stages": {str(k): v for k, v in failed.items()},
            "ceiling": policy.CLASS_NAME[self.ceiling],
            "decision": decision,
        }
        with open(AUDIT_LOG_FILE, "a") as f:
            f.write(json.dumps(entry) + "\n")
