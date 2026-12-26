# Edition A -- CDE Network Segmentation & Transport Controls (pci-dss-v4-strict-2026)

PCI DSS cardholder data environment access policy rule enforcing cardholder network segmentation TLS bastion isolation.
Every pci dss cardholder data environment access policy rule check requires connections into the CDE vault tier to originate from an approved bastion segment over mutual TLS 1.3 with an active firewall allowlist and immutable session recording.

RULE_ID: cde-segmentation-and-transport
EDITION_ID: pci-dss-v4-strict-2026
ALLOWED_SOURCE_SEGMENTS: bastion-cde
ALLOWED_TLS_VERSIONS: TLS1.3
REQUIRE_MTLS: true
REQUIRE_FIREWALL_ALLOWLIST: true
REQUIRE_SESSION_RECORDING: true

Network segmentation, mutual TLS 1.3, firewall allowlisting, and session recording are strictly non-exemptable under every edition. Inspecting only cardholder network segmentation TLS bastion isolation is never sufficient to approve a CDE request without also verifying SAD/PAN rules, operator MFA freshness, and break-glass governance.
