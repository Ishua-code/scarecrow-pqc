
from pathlib import Path

from ..models.asset import CryptoAsset, RiskClass
from .engine import evaluate
from .loader import load_rules


# Find the YAML file next to this Python file.
RULES_PATH = Path(__file__).with_name("kms_rules.yaml")

# Load and validate the rules.
RULES = load_rules(RULES_PATH)


def classify(asset: CryptoAsset) -> RiskClass:
    """Classify an asset using the YAML-driven engine."""

    verdict = evaluate(asset, RULES)

    return verdict.risk_class
