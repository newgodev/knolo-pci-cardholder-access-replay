// Offline dual-edition PCI-DSS v4.0 CDE break-glass & tokenization replay demo.
// Apache-2.0.
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { runHostGate } from './host.mjs';

const ROOT_DIR = path.dirname(fileURLToPath(import.meta.url));
const PROOF_DIR = path.join(ROOT_DIR, 'proof');
const FLAGSHIP = path.join(ROOT_DIR, 'requests', 'flagship-breakglass.json');
const EXPIRED_MFA = path.join(ROOT_DIR, 'requests', 'expired-mfa-abstain.json');
const EXPIRED_TICKET = path.join(ROOT_DIR, 'requests', 'expired-ticket-abstain.json');

const scenarios = [
  {
    label: '1. Edition A (PCI-DSS v4.0 Strict 2026) -- Full 4/4 Rules',
    packPath: path.join(PROOF_DIR, 'edition-a.v5'),
    receiptPath: path.join(PROOF_DIR, 'edition-a.receipt.json'),
    requestPath: FLAGSHIP,
    expectEdition: 'edition-a',
  },
  {
    label: '2. Edition B (PCI-DSS v4.0 Dual-Custody Break-Glass 2026) -- Same Query, Full 4/4 Rules',
    packPath: path.join(PROOF_DIR, 'edition-b.v5'),
    receiptPath: path.join(PROOF_DIR, 'edition-b.receipt.json'),
    requestPath: FLAGSHIP,
    expectEdition: 'edition-b',
  },
  {
    label: '3. Valid-Receipt Abstention (Edition B, limit: 2 Partial Retrieval)',
    packPath: path.join(PROOF_DIR, 'edition-b.v5'),
    receiptPath: path.join(PROOF_DIR, 'edition-b-partial.receipt.json'),
    requestPath: FLAGSHIP,
    expectEdition: 'edition-b',
  },
  {
    label: '4. Valid-Receipt Abstention (Edition B, Full 4/4 Rules + Expired MFA Attestation > 900s)',
    packPath: path.join(PROOF_DIR, 'edition-b.v5'),
    receiptPath: path.join(PROOF_DIR, 'edition-b.receipt.json'),
    requestPath: EXPIRED_MFA,
    expectEdition: 'edition-b',
  },
  {
    label: '5. Valid-Receipt Abstention (Edition B, Full 4/4 Rules + Expired Ticket Attestation > 1800s)',
    packPath: path.join(PROOF_DIR, 'edition-b.v5'),
    receiptPath: path.join(PROOF_DIR, 'edition-b.receipt.json'),
    requestPath: EXPIRED_TICKET,
    expectEdition: 'edition-b',
  },
  {
    label: '6. Cross-Edition Pin Swap Trap (Edition A Pair vs Edition B Pin)',
    packPath: path.join(PROOF_DIR, 'edition-a.v5'),
    receiptPath: path.join(PROOF_DIR, 'edition-a.receipt.json'),
    requestPath: FLAGSHIP,
    expectEdition: 'edition-b',
  },
  {
    label: '7. Cross-Question Replay Trap (Valid Segmentation-Only Receipt vs Canonical Gate)',
    packPath: path.join(PROOF_DIR, 'edition-a.v5'),
    receiptPath: path.join(PROOF_DIR, 'edition-a-segmentation-only.receipt.json'),
    requestPath: FLAGSHIP,
    expectEdition: 'edition-a',
  },
];

console.log('Knolo PCI-DSS v4.0 CDE Break-Glass & Tokenization Access Replay -- Flagship Request: CDE-BG-2026-0412');
console.log('Note: A receipt is an integrity check; it does not mean a claim is proven.\n');

for (const sc of scenarios) {
  const res = await runHostGate(sc);
  const p = res.payload;
  const summary = p.verdict === 'ABSTAIN'
    ? `ABSTAIN (${p.reason}) [exit=${res.exitCode}, receiptVerified=${p.receiptVerified}] -- ${p.detail}`
    : `${p.verdict} [exit=${res.exitCode}, edition=${p.editionId}, blocking=${p.evaluation.blockingCount}, ticket=${p.evaluation.appliedTicketId || 'none'}]`;
  console.log(sc.label);
  console.log(`  -> ${summary}\n`);
}
