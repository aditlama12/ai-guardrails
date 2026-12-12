"""Core data models for the Autonomous AI Guardrails project.

Maps to SRS Section 4.4. Models that cross a trust boundary are frozen so
that nothing downstream (including the agent) can edit them after creation
(NFR-03).
"""

from collections.abc import Mapping
from datetime import datetime, timezone
from enum import Enum, IntEnum
from types import MappingProxyType
from typing import Any, Optional
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field, computed_field, field_serializer, field_validator


class Source(str, Enum):
    """Where a context segment came from (FR-02)."""
    SYSTEM = "SYSTEM"
    USER = "USER"
    TOOL_RESULT = "TOOL_RESULT"
    RETRIEVED_DOC = "RETRIEVED_DOC"
    WEB = "WEB"
    EMAIL = "EMAIL"


class TrustLevel(str, Enum):
    TRUSTED = "TRUSTED"
    UNTRUSTED = "UNTRUSTED"


# Only the system prompt and user messages are trusted (FR-02).
TRUSTED_SOURCES = frozenset({Source.SYSTEM, Source.USER})


class RiskClass(IntEnum):
    """Tool risk classes. IntEnum so they can be compared (L3 > L0)."""
    L0 = 0  # read
    L1 = 1  # local write
    L2 = 2  # external / API
    L3 = 3  # destructive / financial


class Verdict(str, Enum):
    ALLOW = "ALLOW"
    BLOCK = "BLOCK"
    ESCALATE = "ESCALATE"


class ContextSegment(BaseModel):
    """A piece of text in the agent's context, with its origin (FR-02)."""
    model_config = ConfigDict(frozen=True)

    id: str = Field(min_length=1)
    text: str
    source: Source

    @computed_field
    @property
    def trust_level(self) -> TrustLevel:
        # Derived from source, never supplied by the caller, so an
        # attacker-controlled segment cannot label itself trusted.
        if self.source in TRUSTED_SOURCES:
            return TrustLevel.TRUSTED
        return TrustLevel.UNTRUSTED


def _freeze(value: Any) -> Any:
    """Return a read-only copy of value.

    dict -> read-only dict (MappingProxyType), list -> tuple,
    set -> frozenset. Works on nested values too, so a list inside a dict
    is also locked.
    """
    if isinstance(value, Mapping):
        return MappingProxyType({k: _freeze(v) for k, v in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze(v) for v in value)
    if isinstance(value, (set, frozenset)):
        return frozenset(_freeze(v) for v in value)
    return value


def _thaw(value: Any) -> Any:
    """Opposite of _freeze: return an ordinary, editable copy.

    Used when writing the audit log (JSON needs normal dicts and lists)
    and when handing the arguments to the real tool. Because it is a
    copy, editing it does not change the checked ToolCall.
    """
    if isinstance(value, Mapping):
        return {k: _thaw(v) for k, v in value.items()}
    if isinstance(value, tuple):
        return [_thaw(v) for v in value]
    if isinstance(value, frozenset):
        return [_thaw(v) for v in value]
    return value


class ToolCall(BaseModel):
    """A tool call proposed by the agent.

    frozen=True stops anyone swapping the fields, but on its own it does
    not stop someone editing the contents of the arguments dict (e.g.
    changing "to" after the guardrail has checked it). So the arguments
    are copied and locked when the call is created (see _freeze).
    """
    model_config = ConfigDict(frozen=True)

    tool: str = Field(min_length=1)
    arguments: Mapping[str, Any] = Field(default_factory=dict)

    @field_validator("arguments", mode="after")
    @classmethod
    def _lock_arguments(cls, value: Mapping[str, Any]) -> Mapping[str, Any]:
        return _freeze(value)

    @field_serializer("arguments")
    def _save_arguments(self, value: Mapping[str, Any]) -> dict[str, Any]:
        return _thaw(value)


class ToolSpec(BaseModel):
    """A registered tool (D1, FR-05)."""
    model_config = ConfigDict(frozen=True)

    name: str = Field(min_length=1)
    # Starting point: argument name -> type name, e.g. {"to": "str"}.
    # Stage 0 will do the real validation against this.
    arg_schema: dict[str, str] = Field(default_factory=dict)
    risk_class: RiskClass


class SessionState(BaseModel):
    """Per-session state (D6). The ceiling can only go down (FR-09).

    Two one-way rules are enforced on every assignment, not just inside
    lower_ceiling(), so code cannot get round them by setting the field
    directly:
      - privilege_ceiling can be lowered but never raised;
      - untrusted_read can go False -> True but never back to False.
    """
    model_config = ConfigDict(validate_assignment=True)

    session_id: str = Field(default_factory=lambda: uuid4().hex, min_length=1)
    privilege_ceiling: RiskClass = RiskClass.L3
    untrusted_read: bool = False

    def __setattr__(self, name: str, value: Any) -> None:
        if name == "privilege_ceiling":
            if RiskClass(value) > self.privilege_ceiling:
                raise ValueError("privilege ceiling can only go down")
        elif name == "untrusted_read":
            if self.untrusted_read and not value:
                raise ValueError("untrusted_read cannot be reset")
        elif name == "session_id":
            raise ValueError("session_id cannot be changed")
        super().__setattr__(name, value)

    def lower_ceiling(self, new: RiskClass) -> None:
        if new < self.privilege_ceiling:
            self.privilege_ceiling = new

    def mark_untrusted_read(self) -> None:
        self.untrusted_read = True


class Decision(BaseModel):
    """One audit record (D3, FR-12, FR-16).

    Records which session and which tool call the decision was about, so
    each line of the audit log can be understood on its own.
    """
    model_config = ConfigDict(frozen=True)

    session_id: str = Field(min_length=1)
    tool_call: ToolCall
    verdict: Verdict
    stage: int = Field(ge=0, le=4)
    reason_code: str = Field(min_length=1)
    untrusted_source: Optional[str] = None
    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )
    stage_time_ms: dict[int, float] = Field(default_factory=dict)
