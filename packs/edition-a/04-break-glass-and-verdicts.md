# Edition A -- Zero Break-Glass Detokenization & Verdict Precedence (pci-dss-v4-strict-2026)

PCI DSS cardholder data environment access policy rule governing emergency detokenization eligibility, dual-custody approval, and fail-closed verdicts.
Every pci dss cardholder data environment access policy rule host must abstain when required rules are absent or runtime MFA or ticket attestations are expired or unverified.

RULE_ID: break-glass-and-verdicts
EDITION_ID: pci-dss-v4-strict-2026
ALLOW_BREAK_GLASS_DETOKENIZATION: false
BREAK_GLASS_ALLOWED_SEVERITIES: NONE
BREAK_GLASS_ALLOWED_APPROVER_ROLES: NONE
REQUIRE_DUAL_CUSTODY: true
MAX_DETOKENIZE_RECORDS: 0
MAX_BREAK_GLASS_TTL_SEC: 0
VERDICT_SET: ALLOW_TOKENIZED,ALLOW_BREAK_GLASS,DENY_SAD_EXPOSURE,DENY_SEGMENTATION,DENY_IDENTITY_MFA,DENY_CRYPTO_KEY,DENY_PAN_EXPOSURE,ABSTAIN

Precedence: DENY_SAD_EXPOSURE > DENY_SEGMENTATION > DENY_IDENTITY_MFA > DENY_CRYPTO_KEY > DENY_PAN_EXPOSURE > ALLOW_BREAK_GLASS > ALLOW_TOKENIZED. A receipt is an integrity check; it does not mean a claim is proven.
