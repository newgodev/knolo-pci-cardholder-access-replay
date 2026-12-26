# Edition A -- SAD Prohibition, PAN Presentation & Vault Crypto (pci-dss-v4-strict-2026)

PCI DSS cardholder data environment access policy rule governing Sensitive Authentication Data (SAD) prohibition, Primary Account Number (PAN) masking, tokenization, and HSM key lifecycle controls.

RULE_ID: sad-pan-and-tokenization
EDITION_ID: pci-dss-v4-strict-2026
FORBID_SAD_EXPOSURE: true
FORBID_BULK_PAN_EXPORT: true
ALLOW_CLEAR_PAN_WITHOUT_BREAK_GLASS: false
ALLOWED_STANDARD_OPERATIONS: TOKEN_LOOKUP,MASKED_PAN_VIEW
ALLOWED_STANDARD_PRESENTATIONS: TOKEN_ONLY,MASKED_LAST4,TRUNCATED_FIRST6_LAST4
REQUIRE_HSM_BACKED: true
ALLOWED_KEY_STATUSES: ACTIVE,ROTATING
ALLOWED_CIPHERS: AES-256-GCM

Post-authorization SAD access (CVV, CVC, PIN blocks, track data) and bulk PAN export are strictly non-exemptable under every edition. Standard CDE requests must remain tokenized or masked and backed by active or rotating HSM AES-256-GCM keys.
