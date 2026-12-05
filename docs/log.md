# Project log

## 2026-12-05 (Day 1)
- Finished SRS and DFDs (v1.0), sent to supervisor for review.
- Set up repo, Python 3.14 virtual environment, dependencies.
- Next: data models in guardrail/models.py (Section 4.4 of SRS).

## 2026-12-05 (Day 1, later)
- Repo pushed to GitHub (private).
- Wrote guardrail/models.py: Source, TrustLevel, RiskClass, Verdict,
  ContextSegment, ToolCall, ToolSpec, SessionState, Decision.
- Design decision: trust_level is derived from source, so a segment
  cannot label itself trusted (NFR-03). Update SRS 4.4 wording.
- Design decision: SessionState.lower_ceiling can only lower (FR-09).
- Next: tool registry + YAML policy loader (process 1.0, D1, D2).
