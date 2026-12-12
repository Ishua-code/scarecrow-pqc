from dataclasses import FrozenInstanceError

import pytest

from scarecrow_pqc.models.asset import CryptoAsset, RiskClass
from scarecrow_pqc.rules.classify import RULES, classify
from scarecrow_pqc.rules.engine import RuleConflictError, evaluate
from scarecrow_pqc.rules.loader import Rule


def make_asset(
    algorithm,
    algorithm_known=True,
    service="kms",
    service_known=True,
):
    return CryptoAsset(
        service=service,
        resource_id="test-key",
        algorithm=algorithm,
        key_size=None,
        key_usage="SIGN_VERIFY",
        tls_policy=None,
        source="terraform_plan",
        environment="test",
        service_known=service_known,
        algorithm_known=algorithm_known,
        key_size_known=False,
        key_usage_known=True,
        tls_policy_known=False,
        environment_known=True,
    )


def make_rule(rule_id, algorithm):
    return Rule(
        id=rule_id,
        title="test rule",
        service="kms",
        field="algorithm",
        match_equals=algorithm,
        match_in=None,
        risk_class=RiskClass.VULNERABLE,
        risk="high",
        recommendation="test",
        source="https://example.com/source",
        claim_source="https://example.com/claim",
        notes=None,
    )


# --- Known algorithms ---

@pytest.mark.parametrize("algorithm", ["RSA_2048", "RSA_3072", "RSA_4096"])
def test_rsa_specs_are_vulnerable(algorithm):
    assert classify(make_asset(algorithm)) == RiskClass.VULNERABLE


@pytest.mark.parametrize(
    "algorithm",
    ["ECC_NIST_P256", "ECC_NIST_P384", "ECC_NIST_P521", "ECC_NIST_EDWARDS25519"],
)
def test_nist_ecc_specs_are_vulnerable(algorithm):
    assert classify(make_asset(algorithm)) == RiskClass.VULNERABLE


def test_symmetric_default_is_resistant():
    assert classify(make_asset("SYMMETRIC_DEFAULT")) == RiskClass.RESISTANT


@pytest.mark.parametrize("algorithm", ["ML_DSA_44", "ML_DSA_65", "ML_DSA_87"])
def test_ml_dsa_specs_are_pq_capable(algorithm):
    assert classify(make_asset(algorithm)) == RiskClass.PQ_CAPABLE


@pytest.mark.parametrize("algorithm", ["ML_KEM_512", "ML_KEM_768", "ML_KEM_1024"])
def test_ml_kem_specs_are_pq_capable(algorithm):
    assert classify(make_asset(algorithm)) == RiskClass.PQ_CAPABLE


# --- Fail closed: anything not exactly recognised is UNKNOWN ---

@pytest.mark.parametrize(
    "algorithm",
    [
        None,
        "",
        "FOO_999",
        "rsa_2048",              # wrong case
        " RSA_2048",             # leading space
        "RSA_2048 ",             # trailing space
        "RSA_",                  # bare prefix
        "RSA_1024",              # not a listed spec
        "SYMMETRIC_DEFAULT_X",   # not an exact match
        "ML_KEM_9999",
    ],
)
def test_unrecognised_algorithm_is_unknown(algorithm):
    assert classify(make_asset(algorithm)) == RiskClass.UNKNOWN


def test_unreadable_algorithm_is_unknown_even_if_value_would_match():
    asset = make_asset("RSA_2048", algorithm_known=False)
    assert classify(asset) == RiskClass.UNKNOWN


def test_unreadable_service_is_unknown():
    asset = make_asset("RSA_2048", service_known=False)
    assert classify(asset) == RiskClass.UNKNOWN


def test_service_without_rules_is_unknown():
    asset = make_asset("RSA_2048", service="s3")
    assert classify(asset) == RiskClass.UNKNOWN


# --- Verdict carries evidence ---

def test_verdict_names_the_rule_and_sources():
    verdict = evaluate(make_asset("RSA_2048"), RULES)
    assert verdict.rule_id == "R-001"
    assert verdict.source
    assert verdict.claim_source


def test_unknown_verdict_has_no_rule():
    verdict = evaluate(make_asset("FOO_999"), RULES)
    assert verdict.risk_class == RiskClass.UNKNOWN
    assert verdict.rule_id is None


def test_rule_order_does_not_change_result():
    asset = make_asset("RSA_2048")
    assert evaluate(asset, RULES) == evaluate(asset, list(reversed(RULES)))


# --- Engine refuses to guess between rules ---

def test_two_matching_rules_raise_conflict():
    rules = [make_rule("T-1", "RSA_2048"), make_rule("T-2", "RSA_2048")]
    with pytest.raises(RuleConflictError):
        evaluate(make_asset("RSA_2048"), rules)


# --- Evidence cannot be edited ---

def test_asset_is_immutable():
    asset = make_asset("RSA_2048")
    with pytest.raises(FrozenInstanceError):
        asset.algorithm = "AES"