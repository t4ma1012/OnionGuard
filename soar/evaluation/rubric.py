"""Rubric (config/eval/rubric.yaml) and per-row validation of a filled score row."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from pydantic import Field, model_validator

from soar.common.models import StrictModel
from soar.evaluation.store import EvalError


class Criterion(StrictModel):
    id: str
    type: str = Field(pattern=r"^(scale|choice)$")
    question: str
    anchors: dict[Any, str]
    min: int | None = None
    max: int | None = None
    values: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _ok(self) -> Criterion:
        if self.type == "scale" and not (self.min is not None and self.max is not None and self.min < self.max):
            raise ValueError(f"{self.id}: scale needs min < max")
        if self.type == "choice" and not self.values:
            raise ValueError(f"{self.id}: choice needs values")
        return self

    def check(self, raw: str) -> str | None:
        """Error text, or None when *raw* is a legal answer."""
        if self.type == "choice":
            return None if raw in self.values else f"{self.id}: {raw!r} not in {self.values}"
        try:
            n = int(raw)
        except ValueError:
            return f"{self.id}: {raw!r} is not an integer"
        assert self.min is not None and self.max is not None
        return None if self.min <= n <= self.max else f"{self.id}: {n} outside {self.min}..{self.max}"


class Rubric(StrictModel):
    version: int
    criteria: list[Criterion]

    def validate_row(self, row: dict[str, str], only: frozenset[str] | None = None) -> tuple[dict[str, Any], list[str]]:
        """(parsed scores, errors) over the criteria in *only* (default all). Nothing filled = `({}, [])`."""
        crits = [c for c in self.criteria if only is None or c.id in only]
        filled = [c for c in crits if row.get(c.id, "") != ""]
        if not filled:
            return {}, []
        errors = [f"{c.id}: required once a row is started" for c in crits if row.get(c.id, "") == ""]
        errors += [e for c in filled if (e := c.check(row[c.id])) is not None]
        if errors:
            return {}, errors
        return {c.id: int(row[c.id]) if c.type == "scale" else row[c.id] for c in filled}, []


def load_rubric(path: str | Path = "config/eval/rubric.yaml") -> Rubric:
    try:
        return Rubric.model_validate(yaml.safe_load(Path(path).read_text(encoding="utf-8")))
    except (OSError, ValueError) as e:
        raise EvalError(f"cannot load rubric {path}: {e}") from e
