
from dataclasses import dataclass

from ..models.asset import CryptoAsset
from ..models.change import Change
from .terraform_plan import PlanError


ALGORITHM_FIELD = "customer_master_key_spec"
USAGE_FIELD = "key_usage"

SUPPORTED_TYPES = {"aws_kms_key": "kms"}

ALLOWED_ACTIONS = {
    ("no-op",),
    ("create",),
    ("update",),
    ("delete",),
    ("delete", "create"),
    ("create", "delete"),
}


@dataclass(frozen=True)
class ExtractResult:
    changes: tuple[Change, ...]
    skipped: tuple[tuple[str, str], ...]


def _clean(value):
    """Return a non-empty string, or None for anything else."""
    if isinstance(value, str) and value.strip():
        return value
    return None


def _build_asset(address, service, values, unknown):
    algorithm = (
        None
        if unknown.get(ALGORITHM_FIELD) is True
        else _clean(values.get(ALGORITHM_FIELD))
    )

    usage = (
        None
        if unknown.get(USAGE_FIELD) is True
        else _clean(values.get(USAGE_FIELD))
    )

    return CryptoAsset(
        service=service,
        resource_id=address,
        algorithm=algorithm,
        key_size=None,
        key_usage=usage,
        tls_policy=None,
        source="terraform_plan",
        environment=None,
        service_known=True,
        algorithm_known=algorithm is not None,
        key_size_known=False,
        key_usage_known=usage is not None,
        tls_policy_known=False,
        environment_known=False,
    )


def extract_assets(plan: dict) -> ExtractResult:
    entries = plan.get("resource_changes")

    if not isinstance(entries, list):
        raise PlanError("resource_changes must be a list.")

    changes = []
    skipped = []

    for index, entry in enumerate(entries):
        where = f"resource_changes[{index}]"

        if not isinstance(entry, dict):
            raise PlanError(f"{where} must be an object.")

        address = entry.get("address")

        if not isinstance(address, str) or not address:
            raise PlanError(f"{where} has no valid address.")

        mode = entry.get("mode")

        if mode == "data":
            continue

        if mode != "managed":
            raise PlanError(f"{where} has unrecognised mode: {mode!r}.")

        resource_type = entry.get("type")

        if resource_type not in SUPPORTED_TYPES:
            skipped.append((str(resource_type), address))
            continue

        change = entry.get("change")

        if not isinstance(change, dict):
            raise PlanError(f"{where} change must be an object.")

        raw_actions = change.get("actions")

        if not isinstance(raw_actions, list) or not all(
            isinstance(a, str) for a in raw_actions
        ):
            raise PlanError(f"{where} actions must be a list of strings.")

        actions = tuple(raw_actions)

        if actions not in ALLOWED_ACTIONS:
            raise PlanError(
                f"{where} has unsupported actions: {list(actions)}."
            )

        before_values = change.get("before")
        after_values = change.get("after")

        for name, value in (
            ("before", before_values),
            ("after", after_values),
        ):
            if value is not None and not isinstance(value, dict):
                raise PlanError(
                    f"{where} {name} must be an object or null."
                )

        needs_before = actions != ("create",)
        needs_after = actions != ("delete",)

        if needs_before != (before_values is not None):
            raise PlanError(
                f"{where} before does not fit actions {list(actions)}."
            )

        if needs_after != (after_values is not None):
            raise PlanError(
                f"{where} after does not fit actions {list(actions)}."
            )

        after_unknown = change.get("after_unknown", {})

        if after_values is not None and not isinstance(after_unknown, dict):
            raise PlanError(
                f"{where} after_unknown must be an object."
            )

        if after_values is None:
            after_unknown = {}

        service = SUPPORTED_TYPES[resource_type]

        before = (
            _build_asset(address, service, before_values, {})
            if before_values is not None
            else None
        )

        after = (
            _build_asset(address, service, after_values, after_unknown)
            if after_values is not None
            else None
        )

        changes.append(
            Change(
                address=address,
                actions=actions,
                before=before,
                after=after,
            )
        )

    return ExtractResult(
        changes=tuple(changes),
        skipped=tuple(skipped),
    )
