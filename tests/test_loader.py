
import yaml
import pytest

from scarecrow_pqc.rules.loader import load_rules, RuleError


RULES_PATH = "src/scarecrow_pqc/rules/kms_rules.yaml"


def test_duplicate_algorithm_is_rejected(tmp_path):
    with open(RULES_PATH, encoding="utf-8") as file:
        rules = yaml.safe_load(file)

    # Add a second rule claiming RSA_2048.
    duplicate = dict(rules[0])
    duplicate["id"] = "R-999"
    duplicate["title"] = "Duplicate RSA rule"

    rules.append(duplicate)

    test_file = tmp_path / "duplicate_rules.yaml"
    test_file.write_text(yaml.safe_dump(rules), encoding="utf-8")

    with pytest.raises(RuleError, match="matches both"):
        load_rules(test_file)


def test_invalid_claim_source_is_rejected(tmp_path):
    with open(RULES_PATH, encoding="utf-8") as file:
        rules = yaml.safe_load(file)

    # R-003 is resistant, but claim_source must still be validated.
    rules[2]["claim_source"] = "not-a-valid-url"

    test_file = tmp_path / "invalid_claim_source.yaml"
    test_file.write_text(yaml.safe_dump(rules), encoding="utf-8")

    with pytest.raises(RuleError, match="claim_source"):
        load_rules(test_file)
