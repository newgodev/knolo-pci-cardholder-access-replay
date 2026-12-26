# Edition B -- Operator Identity, Phishing-Resistant MFA & Attestation Freshness (pci-dss-v4-breakglass-2026)

PCI DSS cardholder data environment access policy rule governing unique operator identity, phishing-resistant MFA, annual security awareness training, and strict runtime attestation freshness windows.

RULE_ID: identity-mfa-and-attestation
EDITION_ID: pci-dss-v4-breakglass-2026
FORBID_SHARED_ACCOUNT: true
REQUIRE_PHISHING_RESISTANT_MFA: true
REQUIRE_PCI_TRAINING: true
ALLOWED_OPERATOR_ROLES: cde-vault-admin,incident-responder
MAX_MFA_AGE_SEC: 900
MAX_TICKET_ATTESTATION_AGE_SEC: 1800

Shared or generic interactive credentials remain strictly forbidden. Every CDE request must carry a verified phishing-resistant MFA assertion aged at most 900 seconds and every break-glass request must carry a verified change-ticket assertion aged at most 1800 seconds.
