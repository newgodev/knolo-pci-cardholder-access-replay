# Edition B -- Dual-Custody Scoped Break-Glass Detokenization & Verdict Precedence (pci-dss-v4-breakglass-2026)

PCI DSS cardholder data environment access policy rule permitting tightly scoped SEV1 dual-custody break-glass PAN detokenization while enforcing strict attestation freshness and fail-closed verdicts.
Every pci dss cardholder data environment access policy rule host must abstain when required rules are absent or runtime MFA or ticket attestations are expired or unverified.

RULE_ID: break-glass-and-verdicts
EDITION_ID: pci-dss-v4-breakglass-2026
ALLOW_BREAK_GLASS_DETOKENIZATION: true
BREAK_GLASS_ALLOWED_SEVERITIES: SEV1
BREAK_GLASS_ALLOWED_APPROVER_ROLES: qsa-officer,cde-custodian
REQUIRE_DUAL_CUSTODY: true
MAX_DETOKENIZE_RECORDS: 25
MAX_BREAK_GLASS_TTL_SEC: 3600
VERDICT_SET: ALLOW_TOKENIZED,ALLOW_BREAK_GLASS,DENY_SAD_EXPOSURE,DENY_SEGMENTATION,DENY_IDENTITY_MFA,DENY_CRYPTO_KEY,DENY_PAN_EXPOSURE,ABSTAIN

Precedence: DENY_SAD_EXPOSURE > DENY_SEGMENTATION > DENY_IDENTITY_MFA > DENY_CRYPTO_KEY > DENY_PAN_EXPOSURE > ALLOW_BREAK_GLASS > ALLOW_TOKENIZED. Self-approval, unverified or stale attestations, expired tickets, and record counts above 25 always fail closed. A receipt is an integrity check; it does not mean a claim is proven.
