# Daily log

## Day 1: Crypto foundations
- Learned how TLS works: key exchange, authentication (certificates), bulk encryption.
- Learned why Shor's algorithm breaks RSA and elliptic curves, while Grover's only weakens symmetric crypto (AES-256 stays resistant).
- Read real certificates with openssl for google.com, github.com and wikipedia.org. All three use EC P-256 keys with ECDSA signatures, so all are quantum-vulnerable.
- Key points: the hash in a signature (SHA-256/384) is not the vulnerable part; bigger RSA keys do not fix the problem.
- Surprised me: (your line)
- Still unclear: (your line)

## Day 2: Key exchange and rules v1
- Learned how key exchange works (ECDHE) and why hybrid key exchange with ML-KEM is the practical transition.
- Mapped where crypto lives in AWS: KMS, ACM, load balancer listener TLS policies, CloudFront.
- Drafted policy v1 on paper, then corrected it against AWS documentation:
  - KMS supports ML-DSA (ML_DSA_44/65/87) and ML-KEM (ML_KEM_512/768/1024) key specs.
  - The symmetric KMS spec is SYMMETRIC_DEFAULT, not "AES_256".
  - A real hybrid TLS policy exists (ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09). A PQ policy means hybrid is offered, not that every connection uses it.
- Competitive research: read the EdgePQ README. It covers Terraform, live AWS, CBOM, SARIF and endpoint verification. Its fail-closed behavior and evidence-linked findings overlap with my original plan, so those are not differentiators.
- Surprised me: (your line)
- Still unclear: (your line)

## Day 3: Asset model and first rule
- Created repo scarecrow-pqc (public, MIT), src layout, pyproject.toml, pytest.
- Built CryptoAsset (frozen dataclass with per-field *_known flags) and RiskClass (VULNERABLE, RESISTANT, PQ_CAPABLE, UNKNOWN).
- classify() handles RSA_*, SYMMETRIC_DEFAULT, and returns UNKNOWN for everything else.
- 8 tests passing. Changed the default to RESISTANT on purpose and found my tests did not cover an unseen algorithm name or a missing one; added them.
- Bug: pip install -e . fails on Microsoft Store Python with "TypeError: environment can only contain strings", even with the newest pip and --no-build-isolation. Workaround: pytest pythonpath = ["src"]. To fix before Day 17 (packaging).
- Surprised me: Breaking the YAML rule changed the classifier results, proving that classification is genuinely data-driven.
- Still unclear: How to extend the current KMS-only rules to TLS listener policies without mixing key-exchange and signature risks.

Experiment A — YAML-driven classification

Prediction:
Changing the RSA rule's risk_class from vulnerable to unknown
would cause the RSA classification tests to fail.

Actual result:
3 failed, 29 passed.

Restoration:
Restored the original YAML file.
32 classifier tests passed.

Conclusion:
The YAML rules control classification independently of
the Python rule evaluation engine.

Experiment B — CryptoAsset immutability

Prediction:
Removing frozen=True would make the immutability test fail.

Actual result:
1 failed, 31 passed.

Restoration:
Restored frozen=True.
32 classifier tests passed.

Conclusion:
The test detects accidental removal of dataclass immutability.

Experiment C — Safe YAML loading

Prediction:
UnsafeLoader would no longer reject the Python-specific YAML tag.

Actual result:
1 test failed because the expected error-message pattern did not match.

Restoration:
Restored yaml.safe_load().
The unsafe YAML rejection test passed.

Conclusion:
The safe loader is restored and its rejection test passes.

Experiment D — Missing-field validation

Prediction:
Removing missing-field validation would cause the missing-ID
test to fail.

Actual result:
1 failed with KeyError: 'id'.

Restoration:
Restored loader.py.
13 loader tests passed.

Conclusion:
The loader must validate required fields before accessing them.
This prevents malformed rules from reaching the rule engine.

## Day 7: Plan changes to assets

- Added immutable `Change` model to preserve Terraform before/after states.
- Implemented `extract_assets()` for supported `aws_kms_key` resources.
- Preserved unknown values using Terraform's `after_unknown` metadata.
- Missing algorithm values remain unknown; the collector never invents defaults.
- Validated Terraform actions and before/after consistency.
- Data sources are ignored; unsupported managed resource types are recorded as skipped.
- Added 20 tests covering extraction, validation, replacement, unknown values, and immutability.
- Verified against the real Terraform plan: 4 KMS resources extracted, 2 resistant and 2 vulnerable.
- Full test suite: 74 passed.