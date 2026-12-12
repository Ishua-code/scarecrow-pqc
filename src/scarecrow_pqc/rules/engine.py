from dataclasses import dataclass

from ..models.asset import CryptoAsset, RiskClass
from .loader import Rule


class RuleConflictError(Exception):
    """Raised when multiple rules match the same asset."""


@dataclass(frozen=True)
class Verdict:
    risk_class: RiskClass
    rule_id: str | None = None
    title: str | None = None
    risk: str | None = None
    recommendation: str | None = None
    source: str | None = None
    claim_source: str | None = None
    notes: str | None = None


def evaluate(
    asset: CryptoAsset,
    rules: list[Rule],
) -> Verdict:
    """Evaluate a crypto asset against the loaded YAML rules."""

    # Fail closed if important asset information is unknown.
    if not asset.service_known or not asset.algorithm_known:
        return Verdict(risk_class=RiskClass.UNKNOWN)

    if not asset.service or not asset.algorithm:
        return Verdict(risk_class=RiskClass.UNKNOWN)

    matches = []

    for rule in rules:

        # Only compare rules for the same service.
        if rule.service != asset.service:
            continue

        # This engine currently supports algorithm matching.
        if rule.field != "algorithm":
            continue

        if rule.match_equals is not None:
            matched = asset.algorithm == rule.match_equals

        elif rule.match_in is not None:
            matched = asset.algorithm in rule.match_in

        else:
            matched = False

        if matched:
            matches.append(rule)

    # No matching rule means unknown classification.
    if not matches:
        return Verdict(risk_class=RiskClass.UNKNOWN)

    # Never silently choose between multiple matching rules.
    if len(matches) > 1:
        rule_ids = [rule.id for rule in matches]
        raise RuleConflictError(
            f"Asset {asset.resource_id} matched multiple rules: {rule_ids}"
        )

    rule = matches[0]

    # Return the classification and its supporting rule information.
    return Verdict(
        risk_class=rule.risk_class,
        rule_id=rule.id,
        title=rule.title,
        risk=rule.risk,
        recommendation=rule.recommendation,
        source=rule.source,
        claim_source=rule.claim_source,
        notes=rule.notes,
    )