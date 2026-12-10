from ..models.asset import CryptoAsset, RiskClass

def classify(asset: CryptoAsset)->RiskClass:
    if not asset.algorithm_known or not asset.algorithm:
        return RiskClass.UNKNOWN
    if asset.algorithm.startswith("RSA_"):
        return RiskClass.VULNERABLE
    if asset.algorithm.startswith("SYMMETRIC_DEFAULT"):
        return RiskClass.RESISTANT
    return RiskClass.UNKNOWN
