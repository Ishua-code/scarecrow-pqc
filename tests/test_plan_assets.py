
import pytest

from scarecrow_pqc.collectors.plan_assets import extract_assets
from scarecrow_pqc.collectors.terraform_plan import PlanError
from scarecrow_pqc.models.change import Change
from scarecrow_pqc.models.asset import RiskClass
from scarecrow_pqc.rules.classify import classify


def kms_change(actions, before=None, after=None, after_unknown=None):
    return {
        "address": "aws_kms_key.example",
        "mode": "managed",
        "type": "aws_kms_key",
        "change": {
            "actions": actions,
            "before": before,
            "after": after,
            "after_unknown": after_unknown or {},
        },
    }


def plan_with(entry):
    return {"resource_changes": [entry]}


RSA = {
    "customer_master_key_spec": "RSA_2048",
    "key_usage": "ENCRYPT_DECRYPT",
}

SYM = {
    "customer_master_key_spec": "SYMMETRIC_DEFAULT",
    "key_usage": "ENCRYPT_DECRYPT",
}


def test_known_rsa_is_extracted_and_classified():
    result = extract_assets(
        plan_with(kms_change(["create"], after=RSA))
    )
    asset = result.changes[0].after
    assert asset.algorithm == "RSA_2048"
    assert classify(asset) == RiskClass.VULNERABLE


def test_unknown_algorithm_is_not_read():
    result = extract_assets(
        plan_with(
            kms_change(
                ["create"],
                after=RSA,
                after_unknown={"customer_master_key_spec": True},
            )
        )
    )
    assert result.changes[0].after.algorithm is None
    assert result.changes[0].after.algorithm_known is False


def test_unknown_flag_beats_present_value():
    result = extract_assets(
        plan_with(
            kms_change(
                ["create"],
                after=RSA,
                after_unknown={"customer_master_key_spec": True},
            )
        )
    )
    assert classify(result.changes[0].after) == RiskClass.UNKNOWN


def test_missing_algorithm_is_unknown_not_default():
    result = extract_assets(
        plan_with(kms_change(["create"], after={"key_usage": "ENCRYPT_DECRYPT"}))
    )
    assert result.changes[0].after.algorithm is None
    assert result.changes[0].after.algorithm_known is False


def test_delete_has_before_and_no_after():
    result = extract_assets(
        plan_with(kms_change(["delete"], before=RSA))
    )
    change = result.changes[0]
    assert change.before.algorithm == "RSA_2048"
    assert change.after is None


def test_update_has_both_sides():
    result = extract_assets(
        plan_with(kms_change(["update"], before=RSA, after=SYM))
    )
    change = result.changes[0]
    assert change.before.algorithm == "RSA_2048"
    assert change.after.algorithm == "SYMMETRIC_DEFAULT"


@pytest.mark.parametrize(
    "actions",
    [["delete", "create"], ["create", "delete"]],
)
def test_replacement_has_both_sides(actions):
    result = extract_assets(
        plan_with(kms_change(actions, before=RSA, after=SYM))
    )
    assert result.changes[0].before.algorithm == "RSA_2048"
    assert result.changes[0].after.algorithm == "SYMMETRIC_DEFAULT"


def test_no_op_has_both_sides():
    result = extract_assets(
        plan_with(kms_change(["no-op"], before=RSA, after=RSA))
    )
    assert result.changes[0].before is not None
    assert result.changes[0].after is not None


def test_unsupported_action_is_rejected():
    with pytest.raises(PlanError):
        extract_assets(
            plan_with(kms_change(["destroy"], before=RSA))
        )


def test_create_with_before_is_rejected():
    with pytest.raises(PlanError):
        extract_assets(
            plan_with(kms_change(["create"], before=RSA, after=SYM))
        )


def test_delete_with_after_is_rejected():
    with pytest.raises(PlanError):
        extract_assets(
            plan_with(kms_change(["delete"], before=RSA, after=SYM))
        )


def test_after_string_is_rejected():
    entry = kms_change(["create"], after=RSA)
    entry["change"]["after"] = "invalid"

    with pytest.raises(PlanError):
        extract_assets(plan_with(entry))


def test_malformed_change_is_rejected():
    entry = kms_change(["create"], after=RSA)
    entry["change"] = None

    with pytest.raises(PlanError):
        extract_assets(plan_with(entry))


def test_actions_wrong_type_is_rejected():
    entry = kms_change(["create"], after=RSA)
    entry["change"]["actions"] = "create"

    with pytest.raises(PlanError):
        extract_assets(plan_with(entry))


def test_after_unknown_wrong_type_is_rejected():
    entry = kms_change(["create"], after=RSA)
    entry["change"]["after_unknown"] = []

    with pytest.raises(PlanError):
        extract_assets(plan_with(entry))


def test_missing_address_is_rejected():
    entry = kms_change(["create"], after=RSA)
    del entry["address"]

    with pytest.raises(PlanError):
        extract_assets(plan_with(entry))


def test_data_source_is_ignored():
    entry = kms_change(["no-op"], before=RSA, after=RSA)
    entry["mode"] = "data"

    result = extract_assets(plan_with(entry))
    assert result.changes == ()
    assert result.skipped == ()


def test_unsupported_resource_is_listed_as_skipped():
    entry = kms_change(["create"], after=RSA)
    entry["type"] = "aws_s3_bucket"
    entry["address"] = "aws_s3_bucket.example"

    result = extract_assets(plan_with(entry))
    assert result.changes == ()
    assert result.skipped == (("aws_s3_bucket", "aws_s3_bucket.example"),)


def test_change_is_immutable():
    change = Change(
        address="aws_kms_key.example",
        actions=("create",),
        before=None,
        after=None,
    )

    with pytest.raises(AttributeError):
        change.address = "modified"
