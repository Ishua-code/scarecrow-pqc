
# AWS KMS Key Specifications

Source: [AWS KMS Key Spec Reference](https://docs.aws.amazon.com/kms/latest/developerguide/symm-asymm-choose-key-spec.html)

| Key spec | Family | Supported usage |
|---|---|---|
| SYMMETRIC_DEFAULT | Symmetric | ENCRYPT_DECRYPT |
| RSA_2048 | RSA | ENCRYPT_DECRYPT, SIGN_VERIFY |
| RSA_3072 | RSA | ENCRYPT_DECRYPT, SIGN_VERIFY |
| RSA_4096 | RSA | ENCRYPT_DECRYPT, SIGN_VERIFY |
| ECC_NIST_P256 | ECC | SIGN_VERIFY, KEY_AGREEMENT |
| ECC_NIST_P384 | ECC | SIGN_VERIFY, KEY_AGREEMENT |
| ECC_NIST_P521 | ECC | SIGN_VERIFY, KEY_AGREEMENT |
| ECC_NIST_EDWARDS25519 | ECC | SIGN_VERIFY |
| ECC_SECG_P256K1 | ECC | SIGN_VERIFY |
| HMAC_224 | HMAC | GENERATE_VERIFY_MAC |
| HMAC_256 | HMAC | GENERATE_VERIFY_MAC |
| HMAC_384 | HMAC | GENERATE_VERIFY_MAC |
| HMAC_512 | HMAC | GENERATE_VERIFY_MAC |
| ML_DSA_44 | ML-DSA | SIGN_VERIFY |
| ML_DSA_65 | ML-DSA | SIGN_VERIFY |
| ML_DSA_87 | ML-DSA | SIGN_VERIFY |
| ML_KEM_512 | ML-KEM | ENCAPSULATE_DECAPSULATE |
| ML_KEM_768 | ML-KEM | ENCAPSULATE_DECAPSULATE |
| ML_KEM_1024 | ML-KEM | ENCAPSULATE_DECAPSULATE |

Additional reference: [AWS KMS Supported Algorithms](https://docs.aws.amazon.com/kms/latest/developerguide/supported-algorithms.html)

## Open questions

1. How should Scarecrow classify HMAC keys?
2. Should SM2 support be included in the initial scope? AWS documents it as China-Region-only.

## Initial scope

The first KMS rules cover:

- RSA
- ECC
- SYMMETRIC_DEFAULT
- ML-DSA
- ML-KEM

HMAC and SM2 classification decisions remain outside the initial rule set until their security implications and evidence are documented.

## Quantum-vulnerability evidence

### NIST IR 8547

**Document:** NIST IR 8547, *Transition to Post-Quantum Cryptography Standards*  
**Status:** Final  
**Published:** October 2026  
**Official publication:** https://csrc.nist.gov/pubs/ir/8547/final  
**DOI:** https://doi.org/10.6028/NIST.IR.8547

Relevant sections in the final PDF:

- **Section 2.1.1, page 3 — Digital Signature Algorithms:** identifies RSA, ECDSA and EdDSA as vulnerable to Shor's algorithm on a cryptanalytically relevant quantum computer.
- **Section 2.1.2, page 4 — Key Establishment:** identifies specified elliptic-curve and RSA key-establishment schemes as vulnerable to Shor's algorithm.
- **Section 4.1.1, page 15 — Digital Signatures:** describes NIST's transition schedule for quantum-vulnerable signature algorithms.
- **Section 4.1.2, page 16 — Key Establishment:** describes NIST's transition schedule for quantum-vulnerable key-establishment schemes.

### Scope of the migration dates

NIST's general standards schedule calls for deprecation of quantum-vulnerable public-key cryptography after 2030 and disallowance under NIST standards and guidelines after 2035.

The earlier deadlines of December 31, 2030 for key establishment and December 31, 2031 for digital signatures apply to specified high-value, high-impact and other highly sensitive U.S. federal systems under federal directives.

These dates must not be presented as universal deadlines for all organizations.

Scarecrow uses these dates as standards and policy context, not as automatic compliance deadlines for every scanned AWS account.

## Scarecrow's initial classification decisions

The initial YAML rules are located in:

`src/scarecrow_pqc/rules/kms_rules.yaml`

| Rule | Algorithm family | Classification | Reason |
|---|---|---|---|
| R-001 | RSA | VULNERABLE | RSA public-key cryptography is vulnerable to sufficiently capable quantum computers. |
| R-002 | ECC | VULNERABLE | ECC-based signing and key-agreement operations are vulnerable to sufficiently capable quantum computers. |
| R-003 | SYMMETRIC_DEFAULT | RESISTANT | Symmetric cryptography is not broken by Shor's algorithm in the same way as RSA and ECC. |
| R-004 | ML-DSA | PQ_CAPABLE | NIST-standardized post-quantum digital signature algorithm family. |
| R-005 | ML-KEM | PQ_CAPABLE | NIST-standardized post-quantum key-encapsulation mechanism family. |

### R-001 — RSA

Scarecrow classifies the supported RSA KMS key specifications as vulnerable.

NIST identifies RSA digital signatures and specified RSA key-establishment schemes as vulnerable to Shor's algorithm.

**Important limitation:** An RSA KMS key's existence does not prove that it is being used for TLS key exchange. Scarecrow's KMS classification identifies cryptographic exposure, not the complete protocol context.

### R-002 — ECC

Scarecrow initially classifies the listed ECC KMS key specifications as vulnerable:

- ECC_NIST_P256
- ECC_NIST_P384
- ECC_NIST_P521
- ECC_NIST_EDWARDS25519
- ECC_SECG_P256K1

The supported operations differ by key specification:

- P-256, P-384 and P-521 support signing and key agreement.
- Edwards25519 and secp256k1 support signing.

NIST's findings about ECDSA, EdDSA and specified ECC key-establishment schemes provide the basis for the algorithm-family classification.

**Evidence limitation:** This is a conservative initial classification. The NIST findings should not be interpreted as a separate, explicit assessment of every AWS KMS key specification and every possible use. In particular, the exact mapping for ECC_SECG_P256K1 should be treated as an area for further evidence and refinement.

### R-003 — SYMMETRIC_DEFAULT

Scarecrow classifies the AWS KMS symmetric default key specification as RESISTANT to the quantum attacks considered by these initial rules.

This does not mean that all symmetric cryptography is immune to quantum attacks. Grover's algorithm can provide a quadratic speedup against brute-force search, so key sizes and security margins still matter.

This classification also does not establish that the complete application or protocol using the key is quantum-safe.

### R-004 — ML-DSA

ML-DSA is a post-quantum digital signature algorithm standardized by NIST.

Scarecrow classifies the supported ML-DSA KMS key specifications as PQ_CAPABLE.

### R-005 — ML-KEM

ML-KEM is a post-quantum key-encapsulation mechanism standardized by NIST.

Scarecrow classifies the supported ML-KEM KMS key specifications as PQ_CAPABLE.

ML-KEM is used to establish shared secrets. It is not a bulk data-encryption algorithm. A symmetric algorithm such as AES is used for bulk encryption after key establishment.

## Classification limitations

The initial KMS rules classify assets using their key specification.

They do not yet determine:

- Whether an RSA or ECC key is actively used in a vulnerable protocol.
- Whether a key participates in TLS key exchange or only digital signatures.
- Whether an application uses a hybrid classical and post-quantum key exchange.
- Whether the surrounding system has quantum-safe certificate chains and protocol configurations.
- Whether an asset is actively used or merely exists.

These limitations will be addressed as Scarecrow adds richer asset metadata and additional collectors, particularly for ACM certificates and ELB listener TLS policies.

## Future work

- Decide and document HMAC classification.
- Investigate SM2 support and China Region requirements.
- Refine ECC classification using key usage and stronger specification-specific evidence.
- Add TLS protocol and listener-policy analysis.
- Distinguish cryptographic inventory findings from confirmed protocol-level exposure.
