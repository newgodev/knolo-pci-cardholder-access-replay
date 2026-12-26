// Exhaustive formal oracle (56,832 states / 113,664 dual-edition checks),
// domain invariants, security boundaries, and receipt extraction tests for
// knolo-pci-cardholder-access-replay.
// Apache-2.0.
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  CANONICAL_QUERY,
  CROSS_QUESTION_QUERY,
  extractRulesFromReceipt,
  parseRuleChunk,
} from './src/rules.mjs';
import { evaluateAccessRequest } from './src/solver.mjs';
import {
  assertSolverMatchesOracle,
  oracleEvaluateAccessRequest,
  runExhaustiveOracle,
} from './src/oracle.mjs';

const ROOT_DIR = path.dirname(fileURLToPath(import.meta.url));
const PROOF_DIR = path.join(ROOT_DIR, 'proof');
const REQUESTS_DIR = path.join(ROOT_DIR, 'requests');
const EPOCH = 1775000000;

async function loadEditionRules(editionKey) {
  const [packBytes, bundleRaw, pins] = await Promise.all([
    readFile(path.join(PROOF_DIR, `${editionKey}.v5`)),
    readFile(path.join(PROOF_DIR, `${editionKey}.receipt.json`), 'utf8'),
    readFile(path.join(PROOF_DIR, 'pins.json'), 'utf8').then(JSON.parse),
  ]);
  const pin = pins.editions[editionKey];
  const ext = extractRulesFromReceipt({
    bundle: JSON.parse(bundleRaw),
    packBytes,
    expectedPin: { edition: editionKey, sha256: pin.sha256, stateRoot: pin.stateRoot },
    expectedQuery: CANONICAL_QUERY,
  });
  assert.equal(ext.ok, true, `Failed extracting ${editionKey}: ${ext.reason} ${ext.detail}`);
  return ext.rules;
}

test('All 7 PCI-DSS CDE access request fixtures match exact dual-edition verdicts and oracle', async () => {
  const [rulesA, rulesB] = await Promise.all([loadEditionRules('edition-a'), loadEditionRules('edition-b')]);
  const expected = [
    ['flagship-breakglass.json', 'DENY_PAN_EXPOSURE', 'ALLOW_BREAK_GLASS'],
    ['clean-tokenized-lookup.json', 'ALLOW_TOKENIZED', 'ALLOW_TOKENIZED'],
    ['expired-mfa-abstain.json', 'ABSTAIN', 'ABSTAIN'],
    ['expired-ticket-abstain.json', 'ABSTAIN', 'ABSTAIN'],
    ['sad-cvv-blocked.json', 'DENY_SAD_EXPOSURE', 'DENY_SAD_EXPOSURE'],
    ['self-approval-blocked.json', 'DENY_PAN_EXPOSURE', 'DENY_PAN_EXPOSURE'],
    ['corp-lan-unsegmented-blocked.json', 'DENY_SEGMENTATION', 'DENY_SEGMENTATION'],
  ];

  for (const [file, expA, expB] of expected) {
    const req = JSON.parse(await readFile(path.join(REQUESTS_DIR, file), 'utf8'));
    const rA = assertSolverMatchesOracle(req, rulesA, `${file}/A`);
    const rB = assertSolverMatchesOracle(req, rulesB, `${file}/B`);
    assert.equal(rA.verdict, expA, `${file} Edition A expected ${expA}, got ${rA.verdict}`);
    assert.equal(rB.verdict, expB, `${file} Edition B expected ${expB}, got ${rB.verdict}`);
  }
});

test('Exhaustive independent formal oracle across 56,832 states (113,664 evaluations) yields 0 mismatches', async () => {
  const [rulesA, rulesB] = await Promise.all([loadEditionRules('edition-a'), loadEditionRules('edition-b')]);
  const summary = runExhaustiveOracle(rulesA, rulesB, { verifyAgainstOracle: true });
  assert.equal(summary.totalStates, 56_832);
  assert.equal(summary.totalEvaluations, 113_664);
  assert.equal(summary.mismatches, 0);
  assert.ok(summary.totalDivergentStates > 0, 'Editions A and B must diverge on valid break-glass detokenization states');
  assert.equal(summary.suites[0].verdictsA.ALLOW_BREAK_GLASS, 0, 'Edition A must never allow break-glass detokenization');
  assert.ok(summary.suites[0].verdictsB.ALLOW_BREAK_GLASS > 0, 'Edition B must allow properly scoped SEV1 break-glass');
  assert.ok(summary.suites[1].verdictsA.DENY_SAD_EXPOSURE > 0);
  assert.ok(summary.suites[1].verdictsB.DENY_SAD_EXPOSURE > 0);
  assert.ok(summary.suites[2].verdictsA.ABSTAIN > 0);
  assert.ok(summary.suites[2].verdictsB.ABSTAIN > 0);
});

test('Separation of duties, exact TTL/expiry/age boundaries, and non-exemptability invariants hold', async () => {
  const [rulesA, rulesB] = await Promise.all([loadEditionRules('edition-a'), loadEditionRules('edition-b')]);
  const base = JSON.parse(await readFile(path.join(REQUESTS_DIR, 'flagship-breakglass.json'), 'utf8'));

  // Exact MFA boundary: 900s passes, 901s ABSTAINS, future (-1s) ABSTAINS
  const mfa900 = structuredClone(base);
  mfa900.principal.mfa.verifiedAtEpoch = EPOCH - 900;
  assert.equal(assertSolverMatchesOracle(mfa900, rulesB, 'mfa-900').verdict, 'ALLOW_BREAK_GLASS');

  const mfa901 = structuredClone(base);
  mfa901.principal.mfa.verifiedAtEpoch = EPOCH - 901;
  const r901 = assertSolverMatchesOracle(mfa901, rulesB, 'mfa-901');
  assert.equal(r901.verdict, 'ABSTAIN');
  assert.equal(r901.reason, 'EXPIRED_OR_UNVERIFIED_MFA_ATTESTATION');

  const mfaFuture = structuredClone(base);
  mfaFuture.principal.mfa.verifiedAtEpoch = EPOCH + 1;
  assert.equal(assertSolverMatchesOracle(mfaFuture, rulesB, 'mfa-future').reason, 'EXPIRED_OR_UNVERIFIED_MFA_ATTESTATION');

  // Exact Ticket boundary: 1800s passes, 1801s ABSTAINS, future (-1s) ABSTAINS
  const tkt1800 = structuredClone(base);
  tkt1800.breakGlass.ticketIssuedAtEpoch = EPOCH - 1800;
  tkt1800.breakGlass.expiresAtEpoch = EPOCH + 1800; // TTL = 3600 exact
  assert.equal(assertSolverMatchesOracle(tkt1800, rulesB, 'tkt-1800').verdict, 'ALLOW_BREAK_GLASS');

  const tkt1801 = structuredClone(base);
  tkt1801.breakGlass.ticketIssuedAtEpoch = EPOCH - 1801;
  tkt1801.breakGlass.expiresAtEpoch = EPOCH + 1000;
  assert.equal(assertSolverMatchesOracle(tkt1801, rulesB, 'tkt-1801').reason, 'EXPIRED_OR_UNVERIFIED_TICKET_ATTESTATION');

  const tktTtl3601 = structuredClone(base);
  tktTtl3601.breakGlass.ticketIssuedAtEpoch = EPOCH - 100;
  tktTtl3601.breakGlass.expiresAtEpoch = EPOCH + 3501; // TTL = 3601 > 3600
  assert.equal(assertSolverMatchesOracle(tktTtl3601, rulesB, 'ttl-3601').verdict, 'DENY_PAN_EXPOSURE');

  // Exact record cap boundary: 25 passes (when scopedMaxRecords=25), 26 fails, 0 fails
  const rec25 = structuredClone(base);
  rec25.dataAccess.recordCount = 25;
  rec25.breakGlass.scopedMaxRecords = 25;
  assert.equal(assertSolverMatchesOracle(rec25, rulesB, 'rec-25').verdict, 'ALLOW_BREAK_GLASS');

  const rec26 = structuredClone(base);
  rec26.dataAccess.recordCount = 26;
  rec26.breakGlass.scopedMaxRecords = 30;
  assert.equal(assertSolverMatchesOracle(rec26, rulesB, 'rec-26').verdict, 'DENY_PAN_EXPOSURE');

  const rec0 = structuredClone(base);
  rec0.dataAccess.recordCount = 0;
  assert.equal(assertSolverMatchesOracle(rec0, rulesB, 'rec-0').verdict, 'DENY_PAN_EXPOSURE');

  // Whitespace-padded self-approval must still be caught!
  const selfPad = structuredClone(base);
  selfPad.breakGlass.approverId = '  op-ir-09  ';
  assert.equal(assertSolverMatchesOracle(selfPad, rulesB, 'self-pad').verdict, 'DENY_PAN_EXPOSURE');

  // Prototype pollution key safety
  const protoReq = structuredClone(base);
  protoReq.principal.operatorId = '__proto__';
  protoReq.breakGlass.approverId = 'constructor';
  protoReq.breakGlass.ticketId = 'toString';
  assert.equal(assertSolverMatchesOracle(protoReq, rulesB, 'proto').verdict, 'ALLOW_BREAK_GLASS');
  assert.equal(assertSolverMatchesOracle(protoReq, rulesA, 'proto-a').verdict, 'DENY_PAN_EXPOSURE');

  // Precedence: SAD beats Segmentation beats Identity beats Crypto beats PAN
  const multiDeny = structuredClone(base);
  multiDeny.dataAccess.includesSadFields = true;
  multiDeny.zone.sourceSegment = 'public-dmz';
  multiDeny.principal.sharedAccount = true;
  multiDeny.dataAccess.crypto.hsmBacked = false;
  assert.equal(oracleEvaluateAccessRequest(multiDeny, rulesB).verdict, 'DENY_SAD_EXPOSURE');
  assert.equal(evaluateAccessRequest(multiDeny, rulesB).verdict, 'DENY_SAD_EXPOSURE');

  multiDeny.dataAccess.includesSadFields = false;
  assert.equal(assertSolverMatchesOracle(multiDeny, rulesB, 'tier2').verdict, 'DENY_SEGMENTATION');

  multiDeny.zone.sourceSegment = 'bastion-cde';
  assert.equal(assertSolverMatchesOracle(multiDeny, rulesB, 'tier3').verdict, 'DENY_IDENTITY_MFA');

  multiDeny.principal.sharedAccount = false;
  assert.equal(assertSolverMatchesOracle(multiDeny, rulesB, 'tier4').verdict, 'DENY_CRYPTO_KEY');
});

test('Rule parser and fail-closed Knolo V5 receipt extractor reject partial, cross-edition, cross-question, and tampered inputs', async () => {
  assert.throws(() => parseRuleChunk(''), /non-empty string/);
  assert.throws(() => parseRuleChunk('RULE_ID: x\nRULE_ID: y\nEDITION_ID: z'), /Duplicate directive/);
  assert.throws(() => evaluateAccessRequest(null, {}), /object required/);

  const [packA, packB, bundleARaw, bundleBPartialRaw, bundleASegRaw, pins] = await Promise.all([
    readFile(path.join(PROOF_DIR, 'edition-a.v5')),
    readFile(path.join(PROOF_DIR, 'edition-b.v5')),
    readFile(path.join(PROOF_DIR, 'edition-a.receipt.json'), 'utf8'),
    readFile(path.join(PROOF_DIR, 'edition-b-partial.receipt.json'), 'utf8'),
    readFile(path.join(PROOF_DIR, 'edition-a-segmentation-only.receipt.json'), 'utf8'),
    readFile(path.join(PROOF_DIR, 'pins.json'), 'utf8').then(JSON.parse),
  ]);

  const bundleA = JSON.parse(bundleARaw);
  const bundleBPartial = JSON.parse(bundleBPartialRaw);
  const bundleASeg = JSON.parse(bundleASegRaw);

  const okA = extractRulesFromReceipt({
    bundle: bundleA,
    packBytes: packA,
    expectedPin: { edition: 'edition-a', sha256: pins.editions['edition-a'].sha256, stateRoot: pins.editions['edition-a'].stateRoot },
    expectedQuery: CANONICAL_QUERY,
  });
  assert.equal(okA.ok, true);
  assert.equal(okA.retrievedRuleIds.length, 4);

  const partial = extractRulesFromReceipt({ bundle: bundleBPartial, packBytes: packB, expectedQuery: CANONICAL_QUERY });
  assert.equal(partial.ok, false);
  assert.equal(partial.reason, 'MISSING_REQUIRED_RULE');
  assert.equal(partial.missingRules.length, 2);

  const crossQ = extractRulesFromReceipt({ bundle: bundleASeg, packBytes: packA, expectedQuery: CANONICAL_QUERY });
  assert.equal(crossQ.ok, false);
  assert.equal(crossQ.reason, 'QUERY_MISMATCH');

  const crossOwn = extractRulesFromReceipt({ bundle: bundleASeg, packBytes: packA, expectedQuery: CROSS_QUESTION_QUERY });
  assert.equal(crossOwn.ok, false);
  assert.equal(crossOwn.reason, 'MISSING_REQUIRED_RULE');

  const swap = extractRulesFromReceipt({
    bundle: bundleA,
    packBytes: packA,
    expectedPin: { edition: 'edition-b', sha256: pins.editions['edition-b'].sha256, stateRoot: pins.editions['edition-b'].stateRoot },
  });
  assert.equal(swap.reason, 'PIN_EDITION_MISMATCH');

  const badMatch = structuredClone(bundleA);
  badMatch.receipt.match = 'any';
  assert.equal(extractRulesFromReceipt({ bundle: badMatch, packBytes: packA }).reason, 'MATCH_MODE_MISMATCH');

  const trunc = structuredClone(bundleA);
  trunc.receipt.returned[0].end -= 1;
  assert.equal(extractRulesFromReceipt({ bundle: trunc, packBytes: packA }).reason, 'TRUNCATED_OBJECT_SPAN');

  const dup = structuredClone(bundleA);
  dup.receipt.returned[1] = { ...dup.receipt.returned[0] };
  assert.equal(extractRulesFromReceipt({ bundle: dup, packBytes: packA }).reason, 'DUPLICATE_RETURNED_SPAN');

  const corrupt = Buffer.from(packA);
  corrupt[0] ^= 0xff;
  assert.equal(extractRulesFromReceipt({ bundle: bundleA, packBytes: corrupt }).reason, 'PACK_MOUNT_FAILED');
});
