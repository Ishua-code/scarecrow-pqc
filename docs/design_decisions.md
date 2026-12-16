# Design decisions

## D1. Classify by algorithm family, not key size or hash (Day 1)
Shor's algorithm breaks RSA and elliptic curves at any key size, and hashes are not the weak part of a signature. So rules look at the key type and signature algorithm only. Key size is kept for reports and the CBOM, not for the verdict.

## D2. Key exchange is rated higher than certificate signatures (Day 2)
Recorded traffic can be decrypted later (harvest now, decrypt later), but a forged signature only works at connection time. So TLS policy findings (key exchange) outrank certificate findings (signatures).

## D3. Four risk classes, not three (Days 1 to 3)
VULNERABLE, RESISTANT, PQ_CAPABLE, UNKNOWN. Resistant means an old algorithm that survives (AES-256). Post-quantum capable means a new algorithm built to replace the vulnerable ones (ML-KEM, ML-DSA). UNKNOWN exists so the tool is never forced to call something safe or unsafe when it cannot tell.

## D4. Unknown is never safe (Day 3)
classify() returns UNKNOWN for missing, unreadable or unrecognized algorithms. Each asset field has a *_known flag, so "does not apply" and "could not read" are different cases, and the known flag is checked first. Matching uses exact names where AWS has a fixed spec name. (Prefix matching for RSA_ is temporary; it moves to explicit lists in YAML on Day 4.)

## D5. Assets are frozen (Day 3)
CryptoAsset is an immutable dataclass so a rule cannot quietly change the evidence it is judging. A test covers this.

## D6. Names and PQ policy lists are data, not code (Day 2)
AWS adds new post-quantum policy names over time, so the list of hybrid policies lives in a YAML file. A policy name not on the list is UNKNOWN, never safe. Having a PQ policy configured means hybrid is offered, not that every connection uses it.

## D7. Differentiators after reading EdgePQ (Day 2)
Fail-closed behavior and evidence-linked findings are not unique (the EdgePQ README describes both). Scarecrow's two differentiators are:
1. Gate coverage map: live AWS vs Terraform state, showing which crypto assets sit outside the PR gate. The EdgePQ README does not describe one.
2. Delta gate: the PR check fails only on new or worsened risk, by comparing plan before/after. To confirm against EdgePQ's code, not only its README.

Decision 1: Rule matching

Scarecrow supports two matching conditions:

equals: Exact value matching.

in: Matching against an explicit list of values.

We will not support prefix in the initial version because exact matching makes rules more predictable and avoids accidental matches.

Decision 2: Multiple matching rules

If more than one rule matches the same asset, Scarecrow will raise a rule-conflict error.

It will not silently select the first or last matching rule.

Decision 3: Unknown values

If an asset field is unknown or unreadable, Scarecrow returns UNKNOWN rather than guessing.

Decision 4: Fail-closed rule loading

If any rule is invalid, the entire YAML file must fail to load. Scarecrow must never silently skip invalid rules.

## D8. ECC_SECG_P256K1 classification (Day 5)

ECC_SECG_P256K1 is classified as VULNERABLE under the ECC-family rule.

AWS KMS supports this key specification for SIGN_VERIFY operations only. Scarecrow therefore records the key usage so reports can show how the vulnerable algorithm is being used.

The classification is based on the broader quantum vulnerability of elliptic-curve cryptography. NIST IR 8547 discusses the vulnerability of elliptic-curve signature algorithms, but does not explicitly name AWS's ECC_SECG_P256K1 key specification. This is an evidence limitation and should not be presented as a specification-specific NIST statement.

Future work: strengthen the evidence mapping with specification-specific documentation.

Your tested format is 1.2, so the major version is 1.

For the first implementation, I recommend accepting major version 1 and rejecting other major versions. Minor versions can add fields, so our loader should ignore fields it doesn't need rather than reject every additional field.



### D9: Terraform Plan JSON Version Support

- Scarecrow currently supports Terraform Plan JSON major version 1.
- The loader accepts minor versions within major version 1.
- Unsupported major versions are rejected.
- Additional JSON fields are tolerated for forward compatibility.
- Plan files larger than 10 MB are rejected to limit memory consumption.
- Invalid or incomplete plans raise PlanError.