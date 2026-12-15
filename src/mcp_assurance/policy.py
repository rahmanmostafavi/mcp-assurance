"""Versioned, bounded scan policy configuration."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from mcp_assurance.models import Severity

MAX_POLICY_BYTES = 65_536
_RULE_ID_PATTERN = re.compile(r"^[A-Z][A-Z0-9_-]{2,63}$")


class ScanPolicy(BaseModel):
    """Declarative policy for deciding whether scan findings fail a pipeline."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal[1] = 1
    fail_on_severity: Severity | None = None
    fail_on_rule_ids: tuple[str, ...] = Field(default_factory=tuple, max_length=256)

    @field_validator("fail_on_rule_ids")
    @classmethod
    def validate_rule_ids(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        """Require unique, stable rule identifiers."""
        if len(values) != len(set(values)):
            raise ValueError("fail_on_rule_ids must not contain duplicates.")
        if any(_RULE_ID_PATTERN.fullmatch(value) is None for value in values):
            raise ValueError("fail_on_rule_ids contains an invalid rule identifier.")
        return values


class PolicyParseError(ValueError):
    """Raised when a policy file is invalid or unsupported."""


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise PolicyParseError("Policy contains a duplicate JSON property.")
        result[key] = value
    return result


def load_policy(path: Path) -> ScanPolicy:
    """Load a strict JSON policy file within the configured size limit."""
    try:
        size = path.stat().st_size
        if size > MAX_POLICY_BYTES:
            raise PolicyParseError(f"Policy exceeds the {MAX_POLICY_BYTES}-byte size limit.")
        content = path.read_text(encoding="utf-8")
    except PolicyParseError:
        raise
    except (OSError, UnicodeError) as exc:
        raise PolicyParseError("Policy must be a readable UTF-8 JSON file.") from exc

    try:
        payload = json.loads(content, object_pairs_hook=_unique_object)
        return ScanPolicy.model_validate(payload)
    except PolicyParseError:
        raise
    except (json.JSONDecodeError, ValidationError, RecursionError) as exc:
        raise PolicyParseError(
            "Policy JSON is invalid or does not match schema version 1."
        ) from exc
