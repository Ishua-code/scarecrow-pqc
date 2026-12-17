from dataclasses import dataclass

from .asset import CryptoAsset

@dataclass(frozen=True)
class Change:
    address: str
    actions: tuple[str, ...]
    before: CryptoAsset | None
    after: CryptoAsset | None