// Deterministic builder & sync checker for the zero-dependency offline HTML
// forensic viewer (index.html) for knolo-pci-cardholder-access-replay.
// Apache-2.0.
import assert from 'node:assert/strict';
import { readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { mountKnowledgeImageV5 } from '@knolo/core';
import { CANONICAL_QUERY, CROSS_QUESTION_QUERY, extractRulesFromReceipt, sha256Hex } from '../src/rules.mjs';
import { runExhaustiveOracle } from '../src/oracle.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const ROOT_DIR = path.resolve(HERE, '..');
export const TEMPLATE_PATH = path.join(HERE, 'viewer-template.html');
export const VIEWER_PATH = path.join(ROOT_DIR, 'index.html');
const PROOF_DIR = path.join(ROOT_DIR, 'proof');
const REQUESTS_DIR = path.join(ROOT_DIR, 'requests');
const BUNDLE_MARKER = '<!-- __KNOLO_PROOF_BUNDLE__ -->';

const EDITION_KEYS = ['edition-a', 'edition-b'];
const RECEIPT_KEYS = ['edition-a', 'edition-b', 'edition-b-partial', 'edition-a-segmentation-only'];
const REQUEST_FILES = [
  'flagship-breakglass.json',
  'clean-tokenized-lookup.json',
  'expired-mfa-abstain.json',
  'expired-ticket-abstain.json',
  'sad-cvv-blocked.json',
  'self-approval-blocked.json',
  'corp-lan-unsegmented-blocked.json',
];

function escapeJsonForHtmlScript(value) {
  return JSON.stringify(value)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
}

export async function collectProofBundle() {
  const pkg = JSON.parse(await readFile(path.join(ROOT_DIR, 'package.json'), 'utf8'));
  const pins = JSON.parse(await readFile(path.join(PROOF_DIR, 'pins.json'), 'utf8'));
  const output = JSON.parse(await readFile(path.join(PROOF_DIR, 'output.json'), 'utf8'));
  assert.deepEqual(output.pins, pins);

  const packs = {};
  const packBytesByKey = {};
  for (const key of EDITION_KEYS) {
    const pin = pins.editions[key];
    const packBytes = await readFile(path.join(ROOT_DIR, pin.pack));
    packBytesByKey[key] = packBytes;
    const actualSha = sha256Hex(packBytes);
    assert.equal(actualSha, pin.sha256);
    const mounted = mountKnowledgeImageV5(packBytes);
    assert.equal(mounted.stateRoot, pin.stateRoot);
    packs[key] = {
      key,
      editionId: pin.editionId,
      title: pin.title,
      packFile: pin.pack,
      sha256: actualSha,
      stateRoot: mounted.stateRoot,
      bytes: packBytes.length,
      chunks: pin.chunks,
      base64: packBytes.toString('base64'),
    };
  }

  const receipts = {};
  for (const name of RECEIPT_KEYS) {
    const recMeta = output.receipts[name];
    const rawBuffer = await readFile(path.join(ROOT_DIR, recMeta.bundleFile));
    const rawText = rawBuffer.toString('utf8');
    const computedBundleSha256 = `sha256-${sha256Hex(rawBuffer)}`;
    assert.equal(computedBundleSha256, recMeta.cite.bundleSha256);
    receipts[name] = {
      editionKey: recMeta.editionKey,
      bundleFile: recMeta.bundleFile,
      query: recMeta.query,
      limit: recMeta.limit,
      retrievedRuleIds: recMeta.retrievedRuleIds,
      missingRuleIds: recMeta.missingRuleIds,
      bundleSha256: computedBundleSha256,
      verify: recMeta.verify,
      cite: recMeta.cite,
      raw: rawText,
    };
  }

  const requests = [];
  for (const file of REQUEST_FILES) {
    const obj = JSON.parse(await readFile(path.join(REQUESTS_DIR, file), 'utf8'));
    requests.push({ file: `requests/${file}`, ...obj });
  }

  const extA = extractRulesFromReceipt({
    bundle: JSON.parse(receipts['edition-a'].raw),
    packBytes: packBytesByKey['edition-a'],
    expectedQuery: CANONICAL_QUERY,
  });
  const extB = extractRulesFromReceipt({
    bundle: JSON.parse(receipts['edition-b'].raw),
    packBytes: packBytesByKey['edition-b'],
    expectedQuery: CANONICAL_QUERY,
  });
  assert.equal(extA.ok, true);
  assert.equal(extB.ok, true);
  const proofSpace = runExhaustiveOracle(extA.rules, extB.rules, { verifyAgainstOracle: false });

  return {
    meta: { canonicalQuery: CANONICAL_QUERY, crossQuestionQuery: CROSS_QUESTION_QUERY, dependencies: pkg.dependencies },
    pins,
    packs,
    receipts,
    requests,
    proofSpace,
  };
}

export async function buildViewerHtml() {
  const [templateRaw, bundle] = await Promise.all([readFile(TEMPLATE_PATH, 'utf8'), collectProofBundle()]);
  const template = templateRaw.replace(/\r\n/g, '\n');
  assert.ok(template.includes(BUNDLE_MARKER));
  const scriptTag = `<script id="knolo-proof-bundle" type="application/json">${escapeJsonForHtmlScript(bundle)}</script>`;
  return template.replace(BUNDLE_MARKER, () => scriptTag);
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
if (isMain) {
  const html = await buildViewerHtml();
  if (process.argv.includes('--check')) {
    const existing = await readFile(VIEWER_PATH, 'utf8');
    if (existing !== html) {
      console.error('index.html is out of sync. Run: npm run build:viewer');
      process.exit(1);
    }
    console.log(`Verified index.html matches deterministic build byte-for-byte (${Buffer.byteLength(html, 'utf8')} bytes).`);
  } else {
    await writeFile(VIEWER_PATH, html, 'utf8');
    console.log(`Wrote offline forensic viewer to index.html (${Buffer.byteLength(html, 'utf8')} bytes).`);
  }
}
