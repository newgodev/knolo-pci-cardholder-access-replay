# Knolo PCI-DSS v4.0 Cardholder Access & Break-Glass Policy Replay

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

> **Offline Interactive Forensic Viewer:** Open [`index.html`](index.html) locally in any browser (`file://`-ready, strict CSP `default-src 'none'`, zero external requests). Pure-JS SHA-256 + canonical CBOR live-mounts and cryptographically verifies both embedded `.v5` images directly in the browser -- validating `byteSha256`, `KNLOV5` superblocks (`knolo:superblock:v1`), all 3 `KSEG` segment digests (`knolo:segment:v1`), `COMMIT -> OBJECT/EVENT` digests, per-object/event identities + `objectRoot`/`eventRoot`, live `commitDigest -> stateRoot` derivation, live chunk extraction, and raw receipt `bundleSha256` alongside the interactive 9-scenario forensic switcher and PCI-DSS v4.0 CDE Break-Glass sandbox.

**Can an emergency incident-response break-glass session detokenize Primary Account Numbers (PANs) inside the PCI-DSS v4.0 Cardholder Data Environment (CDE) without exposing Sensitive Authentication Data (SAD) or violating vault/network segmentation?**

In `requests/flagship-breakglass.json` (`CDE-BG-2026-0412`), incident responder `op-ir-09` connects from `bastion-cde` to `pan-vault` over verified `mTLS` / `TLS1.3` with firewall allowlisting, active PCI-DSS Req 10 session recording, current security training, fresh phishing-resistant FIDO2 MFA (`120s <= 900s`), HSM-backed `AES-256-GCM` active key, and zero SAD fields (`includesSadFields: false`). The session requests `DETOKENIZE_PAN` (`CLEAR_PAN`, `12` records) under `SEV1` change ticket `INC-PCI-2026-8841`, dual-custody approved by distinct `qsa-officer` `qsa-custodian-04` (`ticketAge = 300s <= 1800s`, `TTL = 1800s <= 3600s`, scoped to `pan-vault` / `DETOKENIZE_PAN` / max `15` records).

Running the **exact same MCP query** (`pci dss cardholder data environment access policy rule`) over local stdio `@knolo/mcp@0.2.6` against two pinned Apache-2.0 Knolo V5 policy editions yields **opposite, formally verified access verdicts**:

- **Edition A (`pci-dss-v4-strict-2026`, `proof/edition-a.v5`)**: Zero break-glass detokenization permitted (`ALLOW_BREAK_GLASS_DETOKENIZATION: false`). `DETOKENIZE_PAN` fails closed -> **`DENY_PAN_EXPOSURE`** (precedence: `DENY_SAD_EXPOSURE > DENY_SEGMENTATION > DENY_IDENTITY_MFA > DENY_CRYPTO_KEY > DENY_PAN_EXPOSURE > ALLOW_BREAK_GLASS > ALLOW_TOKENIZED`).
- **Edition B (`pci-dss-v4-breakglass-2026`, `proof/edition-b.v5`)**: Permits tightly scoped `SEV1` dual-custody break-glass PAN detokenization (distinct `qsa-officer` or `cde-custodian` approver, `<= 25` records, `TTL <= 3600s`) while keeping post-authorization SAD (`CVV`/`PIN`/track), unsegmented network/non-`TLS1.3`, shared accounts, non-FIDO2 MFA, non-HSM/weak crypto, self-approval, and bulk PAN export strictly non-exemptable -> **`ALLOW_BREAK_GLASS`** (`INC-PCI-2026-8841`).

And **a valid receipt is not enough**:

- **Valid-Receipt Abstention on Partial Retrieval (`proof/edition-b-partial.receipt.json`, `limit: 2` on `edition-b.v5`)**: `knolo receipt verify` returns **`ok: true`** (`redactedCaller: true`) and `knolo receipt cite` returns `knolo-verified-answer-v1`, yet the 2 returned chunks omit `identity-mfa-and-attestation` and `sad-pan-and-tokenization`. The fail-closed host exits **`1`** with **`ABSTAIN` (`MISSING_REQUIRED_RULE`)**.
- **Valid-Receipt Abstention on Expired MFA Attestation (`requests/expired-mfa-abstain.json`)**: Even with a 100% cryptographically verified, complete `4/4`-rule Edition B receipt (`knolo receipt verify -> ok: true`), an MFA attestation aged `901s` (`> MAX_MFA_AGE_SEC = 900`) or `verified: false` or future clock skew forces exit **`1`** with **`ABSTAIN` (`EXPIRED_OR_UNVERIFIED_MFA_ATTESTATION`)**.
- **Valid-Receipt Abstention on Expired Break-Glass Ticket Attestation (`requests/expired-ticket-abstain.json`)**: Even with fresh MFA (`120s`) and a verified `4/4`-rule Edition B receipt, an ITSM ticket attestation aged `1801s` (`> MAX_TICKET_ATTESTATION_AGE_SEC = 1800`) or `ticketVerified: false` forces exit **`1`** with **`ABSTAIN` (`EXPIRED_OR_UNVERIFIED_TICKET_ATTESTATION`)**.
- **Cross-Edition Pin-Swap & Cross-Question Replay Rejection**: Swapping Edition A's verified receipt into Edition B's pinned slot fails closed (`ABSTAIN / PIN_EDITION_MISMATCH`), and replaying a valid segmentation-only query receipt (`proof/edition-a-segmentation-only.receipt.json`) fails closed (`ABSTAIN / QUERY_MISMATCH`).
- **Anti-Tamper Proofs**: 1-bit `.v5` pack flips, 1-char `resultRoot` edits, and out-of-bounds span edits (`end += 1`) fail closed in `knolo receipt verify` and `knolo receipt cite`; in-bounds truncated spans (`end -= 1`) fail closed in `host.mjs` (`ABSTAIN / TRUNCATED_OBJECT_SPAN`).

> **A receipt is an integrity check; it does not mean a claim is proven.** A verified receipt proves which exact chunks were retrieved from a pinned Knowledge Image under its declared policy -- not that retrieval covered every normative PCI-DSS v4.0 control or that runtime MFA and ITSM break-glass ticket attestations are fresh and verified.

## Reproduce Offline Locally (Node 20 or Node 22+)

```sh
npm ci --ignore-scripts --no-audit --no-fund
npm run demo
npm test
npm run verify
```

### Direct Host Gate CLI Checks (Exit 0 vs Fail-Closed Exit 1)

```sh
# Exit 0 -- Edition A (DENY_PAN_EXPOSURE, 1 blocking finding, 0 break-glass grants)
node host.mjs --expect-edition edition-a --pack proof/edition-a.v5 --receipt proof/edition-a.receipt.json --request requests/flagship-breakglass.json

# Exit 0 -- Edition B (ALLOW_BREAK_GLASS, ticket INC-PCI-2026-8841)
node host.mjs --expect-edition edition-b --pack proof/edition-b.v5 --receipt proof/edition-b.receipt.json --request requests/flagship-breakglass.json

# Exit 1 -- Valid partial receipt (receiptVerified=true, ABSTAIN: MISSING_REQUIRED_RULE)
node host.mjs --expect-edition edition-b --pack proof/edition-b.v5 --receipt proof/edition-b-partial.receipt.json --request requests/flagship-breakglass.json

# Exit 1 -- Valid 4/4 receipt + expired MFA attestation > 900s (receiptVerified=true, ABSTAIN: EXPIRED_OR_UNVERIFIED_MFA_ATTESTATION)
node host.mjs --expect-edition edition-b --pack proof/edition-b.v5 --receipt proof/edition-b.receipt.json --request requests/expired-mfa-abstain.json

# Exit 1 -- Valid 4/4 receipt + expired ITSM ticket attestation > 1800s (receiptVerified=true, ABSTAIN: EXPIRED_OR_UNVERIFIED_TICKET_ATTESTATION)
node host.mjs --expect-edition edition-b --pack proof/edition-b.v5 --receipt proof/edition-b.receipt.json --request requests/expired-ticket-abstain.json

# Exit 1 -- Cross-edition pin swap (receiptVerified=true, ABSTAIN: PIN_EDITION_MISMATCH)
node host.mjs --expect-edition edition-b --pack proof/edition-a.v5 --receipt proof/edition-a.receipt.json --request requests/flagship-breakglass.json

# Exit 1 -- Cross-question receipt replay (receiptVerified=true, ABSTAIN: QUERY_MISMATCH)
node host.mjs --expect-edition edition-a --pack proof/edition-a.v5 --receipt proof/edition-a-segmentation-only.receipt.json --request requests/flagship-breakglass.json
```

## Pinned Knowledge Images (`Apache-2.0`)

Both `.v5` Knowledge Images are built deterministically with `@knolo/box@0.1.4` (`knolo-box build`, `knolo-box verify --strict`, `knolo-box export --license Apache-2.0`, `findings: []`, `overrides: []`, `scopes: ["files"]`, never passing `--allow-private`) and pass `@knolo/core@6.2.7` `checkKnowledgePublishV5(..., { license: 'Apache-2.0', allowPrivate: false })` with zero findings. `npm run verify` rebuilds both images cleanly and verifies byte-for-byte equality (`Buffer.compare === 0`).

| Edition | Image | Chunks | Bytes | `sha256` | `stateRoot` |
| --- | --- | ---: | ---: | --- | --- |
| `edition-a` (`pci-dss-v4-strict-2026`) | `proof/edition-a.v5` | 4 | 8283 | `b051433a9d871c1a5df17d4256082f1d112c834e27c8380eb86338c4cf668c2f` | `sha256-28580af83e6dd5ce310a66368933847268e6e33c128feb7422243e009aa09020` |
| `edition-b` (`pci-dss-v4-breakglass-2026`) | `proof/edition-b.v5` | 4 | 8480 | `fb8cc761574d9438194559de3b29869ee5af10fb334a04822e54cc26f6825d6b` | `sha256-1a2080ead0bc9fc154d4f830ec96fd15f520817247fec9702fe98a2ad0a97c09` |

## Independent Exhaustive Formal Oracle (`56,832` CDE Access States / `113,664` Checks)

The production PCI-DSS v4.0 access solver (`src/solver.mjs`) is cross-checked against a completely independent brute-force formal oracle (`src/oracle.mjs`, zero shared code) across **`56,832` combinatorial CDE access states (`113,664` dual-edition evaluations)** with **`0` mismatches**:

- **Suite A (`27,648` states / `55,296` checks)**: Break-glass governance, dual-custody separation of duties (distinct `qsa-officer` / `cde-custodian`, self-approval ban), ticket target/operation scope binding, PAN record-count cap boundaries (`0`, `1`, `25`, `26`), and exact TTL/expiry boundaries (`3600s` vs `3601s`).
- **Suite B (`24,576` states / `49,152` checks)**: Non-exemptable post-authorization SAD (`RAW_SAD_READ` / `includesSadFields`), CDE segmentation (`bastion-cde` vs `corp-lan` / `public-dmz`), `TLS1.3` + `mTLS` + firewall + session recording, shared accounts, phishing-resistant MFA, PCI training, HSM/key-status/cipher posture, and 8-tier verdict precedence.
- **Suite C (`4,608` states / `9,216` checks)**: Dual runtime attestation freshness boundaries for MFA (`0s`, `900s`, `901s`, `-1s` future clock skew, `verified: false`) and ITSM break-glass tickets (`0s`, `1800s`, `1801s`, `-1s` future clock skew, `ticketVerified: false`), plus exact break-glass expiry `t-1 / t / t+1`.

## Recorded Verification Outputs (`@knolo/cli@6.2.13`, `@knolo/mcp@0.2.6`)

Full outputs for all four redacted receipt bundles are archived in [`proof/output.json`](proof/output.json).

### Edition A (`proof/edition-a.receipt.json` against `proof/edition-a.v5`)

```sh
node node_modules/@knolo/cli/bin/knolo.mjs receipt verify proof/edition-a.receipt.json --pack proof/edition-a.v5
```

```json
{
  "ok": true,
  "version": "knolo-receipt-bundle-v1",
  "type": "openclaw-knolo-query-v1",
  "receiptId": "qr_99353070c6084e6d9159bb1b",
  "byteSha256": "b051433a9d871c1a5df17d4256082f1d112c834e27c8380eb86338c4cf668c2f",
  "stateRoot": "sha256-28580af83e6dd5ce310a66368933847268e6e33c128feb7422243e009aa09020",
  "principal": "box:reader",
  "redactedCaller": true,
  "integrity": "record-and-replay",
  "decision": "allow"
}
```

```sh
node node_modules/@knolo/cli/bin/knolo.mjs receipt cite proof/edition-a.receipt.json --pack proof/edition-a.v5
```

```json
{
  "version": "knolo-verified-answer-v1",
  "bundleSha256": "sha256-af4f963c0fe42f352043e9eaa6154fea9ac117c0fe8ff5e10cfaa66a2e8c6c69",
  "pack": {
    "byteSha256": "b051433a9d871c1a5df17d4256082f1d112c834e27c8380eb86338c4cf668c2f",
    "stateRoot": "sha256-28580af83e6dd5ce310a66368933847268e6e33c128feb7422243e009aa09020"
  }
}
```

### Edition B (`proof/edition-b.receipt.json` against `proof/edition-b.v5`)

```sh
node node_modules/@knolo/cli/bin/knolo.mjs receipt verify proof/edition-b.receipt.json --pack proof/edition-b.v5
```

```json
{
  "ok": true,
  "version": "knolo-receipt-bundle-v1",
  "type": "openclaw-knolo-query-v1",
  "receiptId": "qr_43eb7be4b88e4e2ebad4d811",
  "byteSha256": "fb8cc761574d9438194559de3b29869ee5af10fb334a04822e54cc26f6825d6b",
  "stateRoot": "sha256-1a2080ead0bc9fc154d4f830ec96fd15f520817247fec9702fe98a2ad0a97c09",
  "principal": "box:reader",
  "redactedCaller": true,
  "integrity": "record-and-replay",
  "decision": "allow"
}
```

```sh
node node_modules/@knolo/cli/bin/knolo.mjs receipt cite proof/edition-b.receipt.json --pack proof/edition-b.v5
```

```json
{
  "version": "knolo-verified-answer-v1",
  "bundleSha256": "sha256-3f01e3a55e3b7b901e0f14d18f6da70d016e5a9f08e4597407638a6f5936adee",
  "pack": {
    "byteSha256": "fb8cc761574d9438194559de3b29869ee5af10fb334a04822e54cc26f6825d6b",
    "stateRoot": "sha256-1a2080ead0bc9fc154d4f830ec96fd15f520817247fec9702fe98a2ad0a97c09"
  }
}
```

### Valid-Receipt Abstention (`proof/edition-b-partial.receipt.json`, `limit: 2` on `proof/edition-b.v5`)

```json
{
  "ok": true,
  "version": "knolo-receipt-bundle-v1",
  "type": "openclaw-knolo-query-v1",
  "receiptId": "qr_7cae05803d6c4e808fd13051",
  "byteSha256": "fb8cc761574d9438194559de3b29869ee5af10fb334a04822e54cc26f6825d6b",
  "stateRoot": "sha256-1a2080ead0bc9fc154d4f830ec96fd15f520817247fec9702fe98a2ad0a97c09",
  "principal": "box:reader",
  "redactedCaller": true,
  "integrity": "record-and-replay",
  "decision": "allow"
}
```

```json
{
  "version": "knolo-verified-answer-v1",
  "bundleSha256": "sha256-0ae4cfcbc1b2f05ba66b174e6b1dacae01a5233f8510bd64d44d64680409bc42",
  "pack": {
    "byteSha256": "fb8cc761574d9438194559de3b29869ee5af10fb334a04822e54cc26f6825d6b",
    "stateRoot": "sha256-1a2080ead0bc9fc154d4f830ec96fd15f520817247fec9702fe98a2ad0a97c09"
  }
}
```

Even though `knolo receipt verify` returns `ok: true`, `host.mjs` exits `1` with `ABSTAIN (MISSING_REQUIRED_RULE)` because `identity-mfa-and-attestation` and `sad-pan-and-tokenization` were omitted. Likewise, presenting the valid `4/4` Edition B receipt (`qr_43eb7be4b88e4e2ebad4d811`) against `requests/expired-mfa-abstain.json` or `requests/expired-ticket-abstain.json` exits `1` with `ABSTAIN (EXPIRED_OR_UNVERIFIED_MFA_ATTESTATION)` or `ABSTAIN (EXPIRED_OR_UNVERIFIED_TICKET_ATTESTATION)`.

## License and Disclosure

Licensed under the [Apache License, Version 2.0](LICENSE).

An automated coding agent produced and tested this pack. I am the entrant and stand behind the submission. I confirm I have the right to contribute it under Apache-2.0.
