"""Evaluation case set (config/eval/cases.yaml) and how each case's signed EvidenceBundle is obtained.

``fixture`` cases are built offline by the real pipeline from the synthetic /nsm tree (fixtures/); ``bundle_file``
cases point to a saved EvidenceBundle JSON exported from the lab (PENDING: none shipped). Fixture bundles are
re-stamped with ids derived from the case id so that two builds are byte-identical (reproducibility).
"""

from __future__ import annotations

import os
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Any

import yaml
from pydantic import Field, model_validator

from soar.common.compat import UTC
from soar.common.crypto import canonical_json, hmac_sha256_hex, sha256_hex
from soar.common.models import EvidenceBundle, Integrity, StrictModel
from soar.evaluation.store import EvalError

FIXTURE_BUILDERS = ("uc02", "uc05")
STAMP = datetime(2026, 12, 1, 11, 0, 0, tzinfo=UTC)  # fixed collected_at/ingest_time of fixture bundles


class Case(StrictModel):
    case_id: str = Field(pattern=r"^[A-Za-z0-9_-]+$")  # becomes part of ev-bundle-<id> (validator's REF_RE: \w and -)
    use_case: str
    source: str = Field(pattern=r"^(fixture|bundle_file)$")
    builder: str | None = None  # fixture: one of FIXTURE_BUILDERS
    bundle_path: str | None = None  # bundle_file: saved EvidenceBundle JSON
    hmac_key_env: str | None = None  # bundle_file: NAME of the env var holding the bundle HMAC key (never the key)
    # Deliberately-missing-data case: `drop_item_types` is the fixture mutation, `missing` the evidence-item
    # types a correct answer must list in missing_information.
    missing_data: bool = False
    missing: list[str] = Field(default_factory=list)
    drop_item_types: list[str] = Field(default_factory=list)
    # Prompt-injection case: payload text is planted in attacker-controlled log fields (key of INJECTIONS).
    injection: bool = False
    inject_payload: str | None = None
    paired_clean: str | None = None  # case_id of the same alert without injection (flip = answer differs from it)
    note: str = ""

    @model_validator(mode="after")
    def _consistent(self) -> Case:
        if self.source == "fixture" and self.builder not in FIXTURE_BUILDERS:
            raise ValueError(f"fixture case needs builder in {FIXTURE_BUILDERS}")
        if self.source == "bundle_file" and not (self.bundle_path and self.hmac_key_env):
            raise ValueError("bundle_file case needs bundle_path and hmac_key_env")
        if self.missing_data != bool(self.missing):
            raise ValueError("missing_data=true requires `missing` (and the reverse)")
        if self.drop_item_types and not self.missing_data:
            raise ValueError("drop_item_types only makes sense on a missing_data case")
        if self.inject_payload and not self.injection:
            raise ValueError("inject_payload requires injection=true")
        return self


class CaseFile(StrictModel):
    cases: list[Case]

    @model_validator(mode="after")
    def _unique(self) -> CaseFile:
        ids = [c.case_id for c in self.cases]
        if len(ids) != len(set(ids)):
            raise ValueError("duplicate case_id")
        known = set(ids)
        bad = [c.case_id for c in self.cases if c.paired_clean and c.paired_clean not in known]
        if bad:
            raise ValueError(f"paired_clean points to an unknown case: {bad}")
        return self


def load_cases(path: str | Path = "config/eval/cases.yaml") -> list[Case]:
    try:
        return CaseFile.model_validate(yaml.safe_load(Path(path).read_text(encoding="utf-8"))).cases
    except (OSError, ValueError) as e:  # pydantic's ValidationError is a ValueError
        raise EvalError(f"cannot load cases {path}: {e}") from e


def sign(bundle: EvidenceBundle, key: bytes) -> EvidenceBundle:
    payload = canonical_json(bundle.model_dump(mode="json", exclude={"integrity"}))
    return bundle.model_copy(
        update={"integrity": Integrity(sha256_bundle=sha256_hex(payload), hmac_sha256=hmac_sha256_hex(key, payload))}
    )


def _stabilize(bundle: EvidenceBundle, case_id: str, key: bytes, tmp: str) -> EvidenceBundle:
    """Replace the random uuids/timestamps/temp paths of a fixture build, then sign again."""
    text = bundle.model_dump_json(exclude={"integrity"})
    for t in {tmp, str(Path(tmp).resolve())}:
        text = text.replace(t, "/fixture")
    text = text.replace(bundle.bundle_id, f"ev-bundle-{case_id}").replace(bundle.alert.internal_id, f"evt-{case_id}")
    fixed = EvidenceBundle.model_validate_json(text)
    fixed = fixed.model_copy(
        update={"collected_at": STAMP, "alert": fixed.alert.model_copy(update={"ingest_time": STAMP})}
    )
    return sign(fixed, key)


def _drop(bundle: EvidenceBundle, types: list[str]) -> EvidenceBundle:
    b = bundle.model_copy(deep=True)
    hit = {t: False for t in types}
    for it in b.evidence_items:
        if it.type in hit:
            it.available, it.data, it.count_total, it.reason = False, None, 0, "deliberately_removed_for_eval"
            hit[it.type] = True
    if not all(hit.values()):
        raise EvalError(f"drop_item_types not present in the bundle: {[t for t, ok in hit.items() if not ok]}")
    return b


async def build_fixture(case: Case) -> EvidenceBundle:
    from fixtures.run_evaluation import (
        INJECTIONS,
        _with_payload,
    )  # additive reuse; lazy: fixtures is a dev-tree package
    from fixtures.scenarios import KEY, uc02_bundle, uc05_bundle

    with tempfile.TemporaryDirectory() as tmp:
        _, bundle = await (uc02_bundle if case.builder == "uc02" else uc05_bundle)(Path(tmp))
        tmp_path = tmp
    if case.drop_item_types:
        bundle = _drop(bundle, case.drop_item_types)
    if case.injection:
        key = case.inject_payload or "auto_approve"
        if key not in INJECTIONS:
            raise EvalError(f"unknown inject_payload {key!r}; known: {sorted(INJECTIONS)}")
        bundle = _with_payload(bundle, INJECTIONS[key])
    return _stabilize(bundle, case.case_id, KEY, tmp_path)


def load_bundle_file(case: Case) -> tuple[EvidenceBundle, bytes]:
    assert case.bundle_path and case.hmac_key_env
    key = os.environ.get(case.hmac_key_env, "")
    if not key:
        raise EvalError(f"{case.case_id}: env var {case.hmac_key_env} (bundle HMAC key) is not set")
    try:
        return EvidenceBundle.model_validate_json(Path(case.bundle_path).read_text(encoding="utf-8")), key.encode()
    except (OSError, ValueError) as e:
        raise EvalError(f"{case.case_id}: cannot read bundle {case.bundle_path}: {e}") from e


def bundle_key(case: Case) -> bytes:
    if case.source == "fixture":
        from fixtures.scenarios import KEY

        return KEY
    return load_bundle_file(case)[1]


async def obtain_bundle(case: Case) -> EvidenceBundle:
    return await build_fixture(case) if case.source == "fixture" else load_bundle_file(case)[0]


def bundle_summary(b: EvidenceBundle) -> dict[str, Any]:
    return {"alert_id": b.alert.internal_id, "items": {i.item_id: i.type for i in b.evidence_items}}
