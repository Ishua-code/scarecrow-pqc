from dataclasses import dataclass
from enum import Enum

class RiskClass(Enum):
    VULNERABLE = "vulnerable"
    RESISTANT = "resistant"
    PQ_CAPABLE= "pq_capable"
    UNKNOWN = "unknown"

@dataclass(frozen=True)
class CryptoAsset:
    service: str
    resource_id: str

    algorithm: str | None
    key_size: int | None
    key_usage: str | None
    tls_policy: str | None

    source: str
    environment: str | None

    # Tracks whether we actually know each value.
    service_known: bool
    algorithm_known: bool
    key_size_known: bool
    key_usage_known: bool
    tls_policy_known: bool
    environment_known: bool