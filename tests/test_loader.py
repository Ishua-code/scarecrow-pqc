
import yaml
import pytest

from scarecrow_pqc.rules.loader import load_rules, RuleError


RULES_PATH = "src/scarecrow_pqc/rules/kms_rules.yaml"


def read_rules():
    """Read the existing valid KMS rules."""
    with open(RULES_PATH, encoding="utf-8") as file:
        return yaml.safe_load(file)


def write_rules(tmp_path, rules):
    """Write test rules into a temporary YAML file."""
    test_file = tmp_path / "test_rules.yaml"
    test_file.write_text(
        yaml.safe_dump(rules),
        encoding="utf-8",
    )
    return test_file


def test_duplicate_algorithm_is_rejected(tmp_path):
    rules = read_rules()

    duplicate = dict(rules[0])
    duplicate["id"] = "R-999"
    duplicate["title"] = "Duplicate RSA rule"

    rules.append(duplicate)

    test_file = write_rules(tmp_path, rules)

    with pytest.raises(RuleError, match="matches both"):
        load_rules(test_file)


def test_invalid_claim_source_is_rejected(tmp_path):
    rules = read_rules()
    rules[2]["claim_source"] = "not-a-valid-url"

    test_file = write_rules(tmp_path, rules)

    with pytest.raises(RuleError, match="claim_source"):
        load_rules(test_file)


def test_missing_id_is_rejected(tmp_path):
    rules = read_rules()
    del rules[0]["id"]

    test_file = write_rules(tmp_path, rules)

    with pytest.raises(RuleError, match="id"):
        load_rules(test_file)


def test_invalid_risk_class_is_rejected(tmp_path):
    rules = read_rules()
    rules[0]["risk_class"] = "vulnrable"

    test_file = write_rules(tmp_path, rules)

    with pytest.raises(RuleError, match="risk_class"):
        load_rules(test_file)


def test_duplicate_rule_id_is_rejected(tmp_path):
    rules = read_rules()

    duplicate = dict(rules[0])
    duplicate["match"] = {"equals": "RSA_TEST_ONLY"}
    rules.append(duplicate)

    test_file = write_rules(tmp_path, rules)

    with pytest.raises(RuleError, match="duplicate rule ID"):
        load_rules(test_file)


def test_empty_yaml_file_is_rejected(tmp_path):
    test_file = tmp_path / "empty.yaml"
    test_file.write_text("", encoding="utf-8")

    with pytest.raises(RuleError, match="non-empty YAML list"):
        load_rules(test_file)


def test_python_object_yaml_tag_is_rejected(tmp_path):
    test_file = tmp_path / "unsafe.yaml"
    test_file.write_text(
        "!!python/object/apply:os.system ['echo unsafe']",
        encoding="utf-8",
    )

    with pytest.raises(RuleError, match="Invalid YAML"):
        load_rules(test_file)


def test_unknown_rule_key_is_rejected(tmp_path):
    rules = read_rules()
    rules[0]["unexpected_key"] = "something"

    test_file = write_rules(tmp_path, rules)

    with pytest.raises(RuleError, match="unknown fields"):
        load_rules(test_file)


def test_invalid_risk_is_rejected(tmp_path):
    rules = read_rules()
    rules[0]["risk"] = "extreme"

    test_file = write_rules(tmp_path, rules)

    with pytest.raises(RuleError, match="risk level"):
        load_rules(test_file)


def test_unknown_field_is_rejected(tmp_path):
    rules = read_rules()
    rules[0]["field"] = "unknown_field"

    test_file = write_rules(tmp_path, rules)

    with pytest.raises(RuleError, match="unsupported field"):
        load_rules(test_file)


def test_placeholder_is_rejected(tmp_path):
    rules = read_rules()
    rules[0]["recommendation"] = "FILL_IN recommendation"

    test_file = write_rules(tmp_path, rules)

    with pytest.raises(RuleError, match="placeholder"):
        load_rules(test_file)


def test_notes_are_preserved():
    rules = load_rules(RULES_PATH)

    symmetric_rule = next(
        rule for rule in rules if rule.id == "R-003"
    )

    assert symmetric_rule.notes == (
        "AWS KMS uses SYMMETRIC_DEFAULT for its default symmetric encryption key specification."
    )

def test_match_with_both_equals_and_in_is_rejected(tmp_path):
    rules = read_rules()
    rules[0]["match"] = {
        "equals": "RSA_2048",
        "in": ["RSA_3072"],
    }

    test_file = write_rules(tmp_path, rules)

    with pytest.raises(RuleError, match="exactly one"):
        load_rules(test_file)