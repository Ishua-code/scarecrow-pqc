from scarecrow_pqc.models.asset import CryptoAsset, RiskClass
from scarecrow_pqc.rules.classify import classify

def make_asset(algorithm, algorithm_known=True):
     return CryptoAsset(
        service="kms",
        resource_id="test-key",
        algorithm=algorithm,
        key_size=None,
        key_usage="SIGN_VERIFY",
        tls_policy=None,
        source="terraform_plan",
        environment="test",
        service_known=True,
        algorithm_known=algorithm_known,
        key_size_known=False,
        key_usage_known=True,
        tls_policy_known=False,
        environment_known=True,
    )

def test_rsa_2048_is_vulnerable():
    asset = make_asset("RSA_2048")
    assert classify(asset) == RiskClass.VULNERABLE


def test_rsa_4096_is_vulnerable():
    asset = make_asset("RSA_4096")
    assert classify(asset) == RiskClass.VULNERABLE


def test_symmetric_default_is_resistant():
    asset = make_asset("SYMMETRIC_DEFAULT")
    assert classify(asset) == RiskClass.RESISTANT


def test_ecc_is_unknown_for_now():
    asset = make_asset("ECC_NIST_P256")
    assert classify(asset) == RiskClass.UNKNOWN


def test_ml_kem_is_unknown_for_now():
    asset = make_asset("ML_KEM_768")
    assert classify(asset) == RiskClass.UNKNOWN


def test_unknown_algorithm_is_unknown():
    asset = make_asset("RSA_2048", algorithm_known=False)
    assert classify(asset) == RiskClass.UNKNOWN

def test_none_algorithm_is_unknown():
    asset = make_asset(None)
    assert classify(asset) == RiskClass.UNKNOWN


def test_unrecognized_algorithm_is_unknown():
    asset = make_asset("FOO_999")
    assert classify(asset) == RiskClass.UNKNOWN