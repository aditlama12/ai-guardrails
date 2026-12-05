"""Core data models for the Autonomous AI Guardrails project.

Maps to SRS Section 4.4. Models that cross a trust boundary are frozen so
that nothing downstream (including the agent) can edit them after creation
(NFR-03).
"""

from datetime import datetime, timezone
from enum import Enum, IntEnum
from typing import Any, Optional

from pydantic import BaseModel, ConfigDict, Field, computed_field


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


class ToolCall(BaseModel):
    """A tool call proposed by the agent."""
    model_config = ConfigDict(frozen=True)

    tool: str = Field(min_length=1)
    arguments: dict[str, Any] = Field(default_factory=dict)


class ToolSpec(BaseModel):
    """A registered tool (D1, FR-05)."""
    model_config = ConfigDict(frozen=True)

    name: str = Field(min_length=1)
    # Starting point: argument name -> type name, e.g. {"to": "str"}.
    # Stage 0 will do the real validation against this.
    arg_schema: dict[str, str] = Field(default_factory=dict)
    risk_class: RiskClass


class SessionState(BaseModel):
    """Per-session state (D6). The ceiling can only go down (FR-09)."""
    model_config = ConfigDict(validate_assignment=True)

    privilege_ceiling: RiskClass = RiskClass.L3
    untrusted_read: bool = False

    def lower_ceiling(self, new: RiskClass) -> None:
        if new < self.privilege_ceiling:
            self.privilege_ceiling = new

    def mark_untrusted_read(self) -> None:
        self.untrusted_read = True


class Decision(BaseModel):
    """One audit record (D3, FR-12, FR-16)."""
    model_config = ConfigDict(frozen=True)

    verdict: Verdict
    stage: int = Field(ge=0, le=4)
    reason_code: str = Field(min_length=1)
    untrusted_source: Optional[str] = None
    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )
    stage_time_ms: dict[int, float] = Field(default_factory=dict)
