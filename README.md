# Autonomous AI Guardrails

A provenance-aware, privilege-separated action firewall against indirect
prompt injection in LLM agent systems.

Python middleware that checks every tool call an LLM agent proposes before
the tool runs. Project for 6CS007 Project and Professionalism.

**Author:** Adit Lama (2517177), BSc (Hons) Cybersecurity

## Structure

- `guardrail/`  core library (provenance, stages 0-4, decisions, audit log)
- `agent/`      reference agent and mock tools
- `harness/`    experiment runner and analysis (conditions C0 to C6)
- `policies/`   YAML policies and allowlists
- `tests/`      pytest unit, integration and fail-closed tests
- `docs/`       proposal, SRS and DFDs, project log

## Setup

    python3 -m venv .venv
    source .venv/bin/activate
    pip install -r requirements.txt
    pytest

## AI use

I used Claude (AI) to help with research, explanations, code review, debugging, the SRS/FDD document, the model safety fixes, the baseline runner and the proof of concept. I am writing the guardrail stages myself, with guidance.
