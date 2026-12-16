
from pathlib import Path

import pytest

from scarecrow_pqc.collectors.terraform_plan import (
    PlanError,
    load_plan,
)


FIXTURES_DIR = Path(__file__).parent / "fixtures" / "plans"


def test_empty_file_is_rejected():
    with pytest.raises(PlanError):
        load_plan(FIXTURES_DIR / "empty.json")


def test_top_level_array_is_rejected():
    with pytest.raises(PlanError):
        load_plan(FIXTURES_DIR / "array.json")


def test_missing_resource_changes_is_rejected():
    with pytest.raises(PlanError):
        load_plan(FIXTURES_DIR / "missing_changes.json")


def test_resource_changes_wrong_type_is_rejected():
    with pytest.raises(PlanError):
        load_plan(FIXTURES_DIR / "wrong_changes.json")


def test_invalid_json_is_rejected():
    with pytest.raises(PlanError):
        load_plan(FIXTURES_DIR / "invalid.json")


def test_valid_minimal_plan_is_loaded():
    plan = load_plan(FIXTURES_DIR / "valid_minimal.json")

    assert plan["format_version"] == "1.2"
    assert plan["resource_changes"] == []


def test_missing_file_is_rejected():
    with pytest.raises(PlanError):
        load_plan(FIXTURES_DIR / "does_not_exist.json")


def test_unsupported_major_version_is_rejected(tmp_path):
    plan_file = tmp_path / "unsupported.json"
    plan_file.write_text(
        '{"format_version":"2.0","resource_changes":[]}',
        encoding="utf-8",
    )

    with pytest.raises(PlanError):
        load_plan(plan_file)


def test_oversized_file_is_rejected(tmp_path):
    plan_file = tmp_path / "large.json"
    plan_file.write_bytes(b" " * (10 * 1024 * 1024 + 1))

    with pytest.raises(PlanError):
        load_plan(plan_file)
