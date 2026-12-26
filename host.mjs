// Fail-closed PCI-DSS v4.0 CDE access & break-glass gate CLI host.
// Apache-2.0.
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { cliReceiptVerify } from './src/knolo-harness.mjs';
import { CANONICAL_QUERY, extractRulesFromReceipt } from './src/rules.mjs';
import { evaluateAccessRequest } from './src/solver.mjs';

const ROOT_DIR = path.dirname(fileURLToPath(import.meta.url));
const PINS_PATH = path.join(ROOT_DIR, 'proof', 'pins.json');

function parseArgs(argv) {
  const out = Object.create(null);
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--pack' || a === '--receipt' || a === '--request' || a === '--expect-edition' || a === '--query') {
      const val = argv[++i];
      if (!val || val.startsWith('--')) throw new Error(`Missing value for ${a}`);
      out[a.slice(2)] = val;
    } else {
      throw new Error(`Unknown argument: ${a}`);
    }
  }
  if (!out.pack || !out.receipt || !out.request) {
    throw new Error('Usage: node host.mjs --pack <file.v5> --receipt <bundle.json> --request <request.json> [--expect-edition edition-a|edition-b]');
  }
  return out;
}

export async function runHostGate({
  packPath,
  receiptPath,
  requestPath,
  expectEdition = null,
  expectedQuery = CANONICAL_QUERY,
}) {
  const cliVerify = await cliReceiptVerify(receiptPath, packPath);
  if (!cliVerify.ok || !cliVerify.json || cliVerify.json.ok !== true) {
    return {
      exitCode: 1,
      payload: {
        verdict: 'ABSTAIN',
        reason: 'RECEIPT_VERIFY_FAILED',
        detail: (cliVerify.stderr || cliVerify.stdout || 'knolo receipt verify failed').trim(),
        receiptVerified: false,
      },
    };
  }

  let expectedPin = null;
  if (expectEdition) {
    const pins = JSON.parse(await readFile(PINS_PATH, 'utf8'));
    const entry = pins.editions?.[expectEdition];
    if (!entry) {
      return {
        exitCode: 1,
        payload: { verdict: 'ABSTAIN', reason: 'UNKNOWN_EXPECTED_EDITION', detail: `Unknown edition "${expectEdition}"`, receiptVerified: true },
      };
    }
    expectedPin = { edition: expectEdition, sha256: entry.sha256, stateRoot: entry.stateRoot };
  }

  const [packBytes, bundleText, requestText] = await Promise.all([
    readFile(packPath),
    readFile(receiptPath, 'utf8'),
    readFile(requestPath, 'utf8'),
  ]);
  const bundle = JSON.parse(bundleText);
  const accessRequest = JSON.parse(requestText);

  const extracted = extractRulesFromReceipt({ bundle, packBytes, expectedPin, expectedQuery });
  if (!extracted.ok) {
    return {
      exitCode: 1,
      payload: {
        verdict: 'ABSTAIN',
        reason: extracted.reason,
        detail: extracted.detail,
        receiptVerified: true,
        receiptId: cliVerify.json.receiptId,
        redactedCaller: cliVerify.json.redactedCaller,
        retrievedRuleIds: extracted.retrievedRuleIds ?? [],
        missingRules: extracted.missingRules ?? [],
        pin: extracted.pin ?? null,
      },
    };
  }

  const evaluation = evaluateAccessRequest(accessRequest, extracted.rules);
  if (evaluation.verdict === 'ABSTAIN') {
    return {
      exitCode: 1,
      payload: {
        verdict: 'ABSTAIN',
        reason: evaluation.reason,
        detail: evaluation.detail,
        editionId: extracted.editionId,
        receiptVerified: true,
        receiptId: cliVerify.json.receiptId,
        redactedCaller: cliVerify.json.redactedCaller,
        retrievedRuleIds: extracted.retrievedRuleIds,
        pin: extracted.pin,
      },
    };
  }

  return {
    exitCode: 0,
    payload: {
      verdict: evaluation.verdict,
      allowed: evaluation.allowed,
      editionId: extracted.editionId,
      receiptVerified: true,
      receiptId: cliVerify.json.receiptId,
      redactedCaller: cliVerify.json.redactedCaller,
      pin: extracted.pin,
      retrievedRuleIds: extracted.retrievedRuleIds,
      evaluation,
    },
  };
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
if (isMain) {
  try {
    const args = parseArgs(process.argv.slice(2));
    const result = await runHostGate({
      packPath: path.resolve(args.pack),
      receiptPath: path.resolve(args.receipt),
      requestPath: path.resolve(args.request),
      expectEdition: args['expect-edition'] ?? null,
      expectedQuery: args.query ?? CANONICAL_QUERY,
    });
    console.log(JSON.stringify(result.payload, null, 2));
    process.exit(result.exitCode);
  } catch (error) {
    console.error(JSON.stringify({ verdict: 'ABSTAIN', reason: 'HOST_ERROR', detail: error instanceof Error ? error.message : String(error) }, null, 2));
    process.exit(1);
  }
}
