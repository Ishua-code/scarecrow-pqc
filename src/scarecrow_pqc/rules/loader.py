
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

import yaml

from ..models.asset import RiskClass


class RuleError(Exception):
    """Raised when a rule file contains invalid rules."""


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    service: str
    field: str
    match_equals: str | None
    match_in: tuple[str, ...] | None
    risk_class: RiskClass
    risk: str
    recommendation: str
    source: str
    claim_source: str | None = None
    notes: str | None = None


REQUIRED_FIELDS = {
    "id",
    "title",
    "service",
    "field",
    "risk_class",
    "risk",
    "recommendation",
    "source",
}

MATCH_FIELDS = {"equals", "in"}

OPTIONAL_FIELDS = {
    "claim_source",
    "notes",
}

ALLOWED_SERVICES = {"kms"}
ALLOWED_FIELDS = {"algorithm"}
ALLOWED_RISKS = {"low", "medium", "high", "critical"}

ALLOWED_RISK_CLASSES = {
    "vulnerable": RiskClass.VULNERABLE,
    "resistant": RiskClass.RESISTANT,
    "pq_capable": RiskClass.PQ_CAPABLE,
    "unknown": RiskClass.UNKNOWN,
}


def _validate_url(value: str, location: str, field: str) -> None:
    """Require a valid HTTPS URL."""

    parsed = urlparse(value)

    if (
        parsed.scheme != "https"
        or not parsed.netloc
        or any(character.isspace() for character in value)
    ):
        raise RuleError(
            f"{location}: {field} must be a valid HTTPS URL."
        )


def _validate_string(
    value: object,
    location: str,
    field: str,
) -> str:
    """Validate a required non-empty string."""

    if not isinstance(value, str) or not value.strip():
        raise RuleError(
            f"{location}: '{field}' must be a non-empty string."
        )

    if value.strip().startswith("FILL_IN"):
        raise RuleError(
            f"{location}: '{field}' is still a placeholder."
        )

    return value.strip()


def load_rules(path: str | Path) -> list[Rule]:
    """Load and validate YAML rules."""

    path = Path(path)

    try:
        with path.open("r", encoding="utf-8") as file:
            data = yaml.safe_load(file)
    except yaml.YAMLError as exc:
        raise RuleError(
            f"Invalid YAML in {path}: {exc}"
        ) from exc
    except OSError as exc:
        raise RuleError(
            f"Could not read rule file {path}: {exc}"
        ) from exc

    if not isinstance(data, list) or not data:
        raise RuleError(
            "Rule file must contain a non-empty YAML list."
        )

    rules = []
    seen_ids = set()
    seen_matches = {}

    for index, item in enumerate(data):
        location = f"{path}, rule #{index + 1}"

        if not isinstance(item, dict):
            raise RuleError(
                f"{location}: each rule must be a mapping."
            )

        allowed_fields = REQUIRED_FIELDS | OPTIONAL_FIELDS | {"match"}

        unknown_fields = set(item) - allowed_fields

        if unknown_fields:
            raise RuleError(
                f"{location}: unknown fields: "
                f"{sorted(unknown_fields)}"
            )

        missing_fields = REQUIRED_FIELDS - set(item)

        if missing_fields:
            raise RuleError(
                f"{location}: missing required fields: "
                f"{sorted(missing_fields)}"
            )

        rule_id = _validate_string(item["id"], location, "id")
        title = _validate_string(item["title"], location, "title")
        service = _validate_string(
            item["service"], location, "service"
        )
        field = _validate_string(item["field"], location, "field")
        risk_name = _validate_string(
            item["risk"], location, "risk"
        )
        recommendation = _validate_string(
            item["recommendation"], location, "recommendation"
        )
        source = _validate_string(
            item["source"], location, "source"
        )

        if rule_id in seen_ids:
            raise RuleError(
                f"{location}: duplicate rule ID '{rule_id}'."
            )

        seen_ids.add(rule_id)

        if service not in ALLOWED_SERVICES:
            raise RuleError(
                f"{location}: unsupported service '{service}'."
            )

        if field not in ALLOWED_FIELDS:
            raise RuleError(
                f"{location}: unsupported field '{field}'."
            )

        if risk_name not in ALLOWED_RISKS:
            raise RuleError(
                f"{location}: invalid risk level '{risk_name}'."
            )

        risk_class_name = _validate_string(
            item["risk_class"], location, "risk_class"
        )

        if risk_class_name not in ALLOWED_RISK_CLASSES:
            raise RuleError(
                f"{location}: invalid risk_class "
                f"'{risk_class_name}'."
            )

        risk_class = ALLOWED_RISK_CLASSES[risk_class_name]

        _validate_url(source, location, "source")

        claim_source = item.get("claim_source")

        if risk_class == RiskClass.VULNERABLE:
            if (
                not isinstance(claim_source, str)
                or not claim_source.strip()
            ):
                raise RuleError(
                    f"{location}: vulnerable rules require claim_source."
                )

        if claim_source is not None:
            claim_source = _validate_string(
                claim_source, location, "claim_source"
            )
            _validate_url(
                claim_source, location, "claim_source"
            )

        notes = item.get("notes")

        if notes is not None:
            notes = _validate_string(notes, location, "notes")

        match = item.get("match")

        if not isinstance(match, dict):
            raise RuleError(
                f"{location}: 'match' must be a mapping."
            )

        unknown_match_fields = set(match) - MATCH_FIELDS

        if unknown_match_fields:
            raise RuleError(
                f"{location}: unknown match fields: "
                f"{sorted(unknown_match_fields)}"
            )

        if len(match) != 1:
            raise RuleError(
                f"{location}: match must contain exactly one "
                "'equals' or 'in' condition."
            )

        match_equals = None
        match_in = None

        if "equals" in match:
            match_equals = _validate_string(
                match["equals"], location, "match.equals"
            )

        elif "in" in match:
            values = match["in"]

            if not isinstance(values, list) or not values:
                raise RuleError(
                    f"{location}: match.in must be a non-empty list."
                )

            validated_values = [
                _validate_string(
                    value, location, "match.in item"
                )
                for value in values
            ]

            if len(validated_values) != len(set(validated_values)):
                raise RuleError(
                    f"{location}: match.in contains duplicate values."
                )

            match_in = tuple(validated_values)

        algorithms = (
            [match_equals]
            if match_equals is not None
            else match_in
        )

        for algorithm in algorithms:
            match_key = (service, field, algorithm)

            if match_key in seen_matches:
                previous_rule = seen_matches[match_key]

                raise RuleError(
                    f"{location}: algorithm '{algorithm}' matches both "
                    f"{previous_rule} and {rule_id}."
                )

            seen_matches[match_key] = rule_id

        rules.append(
            Rule(
                id=rule_id,
                title=title,
                service=service,
                field=field,
                match_equals=match_equals,
                match_in=match_in,
                risk_class=risk_class,
                risk=risk_name,
                recommendation=recommendation,
                source=source,
                claim_source=claim_source,
                notes=notes,
            )
        )

    return rules
