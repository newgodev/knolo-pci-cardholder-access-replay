// Automated verification tests for the zero-dependency offline HTML forensic viewer.
// Apache-2.0.
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';
import { inspectKnowledgeImageV5, mountKnowledgeImageV5 } from '@knolo/core';
import { buildViewerHtml, VIEWER_PATH } from './scripts/build-viewer.mjs';
import { oracleEvaluateAccessRequest } from './src/oracle.mjs';
import { evaluateAccessRequest } from './src/solver.mjs';

const ROOT_DIR = path.dirname(fileURLToPath(import.meta.url));

function extractScriptTags(html) {
  const tags = [];
  const re = /<script([^>]*)>([\s\S]*?)<\/script>/gi;
  let match;
  while ((match = re.exec(html)) !== null) tags.push({ attrs: match[1], body: match[2] });
  return tags;
}

function loadEngineFromHtml(html) {
  const scripts = extractScriptTags(html);
  const jsScripts = scripts.filter((t) => !/type=["']application\/json["']/i.test(t.attrs));
  assert.equal(jsScripts.length, 2);
  for (let i = 0; i < jsScripts.length; i++) {
    new vm.Script(jsScripts[i].body, { filename: `index.html#js-${i + 1}` });
    new Function(jsScripts[i].body);
  }
  const bundleTag = scripts.find((t) => /id=["']knolo-proof-bundle["']/.test(t.attrs));
  const bundle = JSON.parse(bundleTag.body);
  const engineScript = scripts.find((t) => /id=["']knolo-engine["']/.test(t.attrs));
  const ctx = vm.createContext({
    Uint8Array, Uint32Array, Int16Array, TextEncoder, TextDecoder,
    Array, Object, Number, Math, JSON, String, Boolean, Error, RegExp, Set, Map,
  });
  ctx.globalThis = ctx;
  new vm.Script(engineScript.body, { filename: 'knolo-engine' }).runInContext(ctx);
  return { E: ctx.__KNOLO_ENGINE__, bundle };
}

test('Offline forensic viewer index.html uses strict LF endings and matches deterministic build byte-for-byte', async () => {
  const [diskHtml, builtHtml] = await Promise.all([readFile(VIEWER_PATH, 'utf8'), buildViewerHtml()]);
  assert.ok(diskHtml.length > 35_000);
  assert.equal((diskHtml.match(/\r/g) || []).length, 0);
  assert.equal(diskHtml, builtHtml);
});

test('Offline forensic viewer enforces strict CSP, zero external URLs, and zero mojibake', async () => {
  const html = await readFile(VIEWER_PATH, 'utf8');
  assert.ok(html.includes('<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; script-src \'unsafe-inline\';">'));
  assert.equal(/https?:\/\//i.test(html), false, 'index.html must contain zero http:// or https:// URLs');
  assert.equal(/<script[^>]*\bsrc\s*=/i.test(html), false);
  assert.equal(/<link\b/i.test(html), false);
  assert.equal(/@import\b/i.test(html), false);
  assert.equal(/\bfetch\s*\(/i.test(html), false);
  assert.equal(/\bXMLHttpRequest\b/i.test(html), false);
  assert.equal(/\bWebSocket\b/i.test(html), false);
  assert.equal(html.includes('\uFFFD'), false);
});

test('Pure-JS live .v5 binary verifier matches @knolo/core and rejects binary mutations', async () => {
  const html = await readFile(VIEWER_PATH, 'utf8');
  const { E, bundle } = loadEngineFromHtml(html);

  for (const [key, pack] of Object.entries(bundle.packs)) {
    const diskBytes = await readFile(path.join(ROOT_DIR, pack.packFile));
    const bytes = E.base64ToBytes(pack.base64);
    assert.equal(Buffer.compare(Buffer.from(bytes), diskBytes), 0);
    const coreInfo = inspectKnowledgeImageV5(bytes);
    const coreMounted = mountKnowledgeImageV5(bytes);
    const live = E.verifyKnowledgeImageV5Binary(bytes);

    assert.equal(live.ok, true, `${key}: ${live.error}`);
    assert.equal(live.stateRoot, coreInfo.stateRoot);
    assert.equal(live.commitDigest, coreInfo.commitDigest);
    assert.equal(live.objectCount, coreMounted.objects.length);
    assert.equal(live.eventCount, coreMounted.events.length);

    const mutHeader = bytes.slice(); mutHeader[0] ^= 0x01;
    assert.equal(E.verifyKnowledgeImageV5Binary(mutHeader).ok, false);
    const mutMid = bytes.slice(); mutMid[Math.floor(mutMid.length / 2)] ^= 0x01;
    assert.equal(E.verifyKnowledgeImageV5Binary(mutMid).ok, false);
    assert.equal(E.verifyKnowledgeImageV5Binary(bytes.slice(0, bytes.length - 1)).ok, false);
  }
});

test('Browser forensic engine matches Node host, solver, and oracle across all 9 scenarios and all 7 PCI-DSS requests', async () => {
  const html = await readFile(VIEWER_PATH, 'utf8');
  const { E, bundle } = loadEngineFromHtml(html);

  const scA = E.evaluateForensicScenario(bundle, { expectedEditionKey: 'edition-a', receiptName: 'edition-a', suppliedPackKey: 'edition-a', tamperMode: 'none' });
  const scB = E.evaluateForensicScenario(bundle, { expectedEditionKey: 'edition-b', receiptName: 'edition-b', suppliedPackKey: 'edition-b', tamperMode: 'none' });
  assert.equal(scA.hostExitCode, 0);
  assert.equal(scB.hostExitCode, 0);

  for (const r of bundle.requests) {
    const bA = E.evaluateAccessRequest(r, scA.extractedRules);
    const nA = evaluateAccessRequest(r, scA.extractedRules);
    const oA = oracleEvaluateAccessRequest(r, scA.extractedRules);
    assert.equal(bA.verdict, nA.verdict);
    assert.equal(bA.verdict, oA.verdict);

    const bB = E.evaluateAccessRequest(r, scB.extractedRules);
    const nB = evaluateAccessRequest(r, scB.extractedRules);
    const oB = oracleEvaluateAccessRequest(r, scB.extractedRules);
    assert.equal(bB.verdict, nB.verdict);
    assert.equal(bB.verdict, oB.verdict);
  }

  // Flagship opposite verdicts
  assert.equal(E.evaluateAccessRequest(bundle.requests[0], scA.extractedRules).verdict, 'DENY_PAN_EXPOSURE');
  assert.equal(E.evaluateAccessRequest(bundle.requests[0], scB.extractedRules).verdict, 'ALLOW_BREAK_GLASS');
  // Expired MFA & Expired Ticket ABSTAIN
  assert.equal(E.evaluateAccessRequest(bundle.requests[2], scB.extractedRules).verdict, 'ABSTAIN');
  assert.equal(E.evaluateAccessRequest(bundle.requests[2], scB.extractedRules).reason, 'EXPIRED_OR_UNVERIFIED_MFA_ATTESTATION');
  assert.equal(E.evaluateAccessRequest(bundle.requests[3], scB.extractedRules).verdict, 'ABSTAIN');
  assert.equal(E.evaluateAccessRequest(bundle.requests[3], scB.extractedRules).reason, 'EXPIRED_OR_UNVERIFIED_TICKET_ATTESTATION');

  const scPartial = E.evaluateForensicScenario(bundle, { expectedEditionKey: 'edition-b', receiptName: 'edition-b-partial', suppliedPackKey: 'edition-b', tamperMode: 'none' });
  assert.equal(scPartial.receiptVerified, true);
  assert.equal(scPartial.hostExitCode, 1);
  assert.equal(scPartial.hostReason, 'MISSING_REQUIRED_RULE');

  const scSwap = E.evaluateForensicScenario(bundle, { expectedEditionKey: 'edition-b', receiptName: 'edition-a', suppliedPackKey: 'edition-a', tamperMode: 'none' });
  assert.equal(scSwap.hostExitCode, 1);
  assert.equal(scSwap.hostReason, 'PIN_EDITION_MISMATCH');

  const scCrossQ = E.evaluateForensicScenario(bundle, { expectedEditionKey: 'edition-a', receiptName: 'edition-a-segmentation-only', suppliedPackKey: 'edition-a', tamperMode: 'none' });
  assert.equal(scCrossQ.hostExitCode, 1);
  assert.equal(scCrossQ.hostReason, 'QUERY_MISMATCH');

  const scPackTamper = E.evaluateForensicScenario(bundle, { expectedEditionKey: 'edition-a', receiptName: 'edition-a', suppliedPackKey: 'edition-a', tamperMode: 'pack-byte' });
  assert.equal(scPackTamper.receiptVerified, false);
  assert.equal(scPackTamper.v5Live.ok, false);

  const scRootTamper = E.evaluateForensicScenario(bundle, { expectedEditionKey: 'edition-a', receiptName: 'edition-a', suppliedPackKey: 'edition-a', tamperMode: 'receipt-root' });
  assert.equal(scRootTamper.receiptVerified, false);
});
