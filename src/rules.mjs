// Deterministic normative PCI-DSS v4.0 CDE access rule parser and fail-closed
// Knolo V5 receipt extractor for knolo-pci-cardholder-access-replay.
// Apache-2.0.
import { createHash } from 'node:crypto';
import { mountKnowledgeImageV5 } from '@knolo/core';

export const CANONICAL_QUERY = 'pci dss cardholder data environment access policy rule';
export const CROSS_QUESTION_QUERY = 'cardholder network segmentation tls bastion isolation';

export const REQUIRED_RULE_IDS = Object.freeze([
  'break-glass-and-verdicts',
  'cde-segmentation-and-transport',
  'identity-mfa-and-attestation',
  'sad-pan-and-tokenization',
]);

const REQUIRED_RULE_ID_SET = new Set(REQUIRED_RULE_IDS);

export const EXPECTED_VERDICT_SET = Object.freeze([
  'ALLOW_TOKENIZED',
  'ALLOW_BREAK_GLASS',
  'DENY_SAD_EXPOSURE',
  'DENY_SEGMENTATION',
  'DENY_IDENTITY_MFA',
  'DENY_CRYPTO_KEY',
  'DENY_PAN_EXPOSURE',
  'ABSTAIN',
]);

export function sha256Hex(bytes) {
  return createHash('sha256').update(bytes).digest('hex');
}

export function queryTerms(query) {
  return String(query)
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
}

export function parseRuleChunk(chunkText) {
  if (typeof chunkText !== 'string' || chunkText.length === 0) {
    throw new Error('Rule chunk content must be a non-empty string');
  }
  const fields = Object.create(null);
  const lines = chunkText.split(/\r?\n/);
  for (const rawLine of lines) {
    const emptyMatch = /^([A-Z][A-Z0-9_]+):\s*$/.exec(rawLine);
    if (emptyMatch) {
      throw new Error(`Empty value for directive "${emptyMatch[1]}" inside rule chunk`);
    }
    const match = /^([A-Z][A-Z0-9_]+):\s*(.+?)\s*$/.exec(rawLine);
    if (!match) continue;
    const key = match[1];
    const value = match[2];
    if (Object.prototype.hasOwnProperty.call(fields, key)) {
      throw new Error(`Duplicate directive "${key}" inside rule chunk`);
    }
    fields[key] = value;
  }
  if (!fields.RULE_ID || !fields.EDITION_ID) {
    throw new Error('Rule chunk is missing mandatory RULE_ID or EDITION_ID directive');
  }
  return { ruleId: fields.RULE_ID, editionId: fields.EDITION_ID, fields };
}

function parseStrictNonNegativeInt(raw, fieldName, maxVal = Number.MAX_SAFE_INTEGER) {
  if (typeof raw !== 'string' || !/^(0|[1-9][0-9]*)$/.test(raw)) {
    throw new Error(`Directive ${fieldName} must be a canonical non-negative integer, got "${String(raw)}"`);
  }
  const num = Number(raw);
  if (!Number.isSafeInteger(num) || num < 0 || num > maxVal) {
    throw new Error(`Directive ${fieldName} out of range [0, ${maxVal}]: ${raw}`);
  }
  return num;
}

function parseStrictBoolean(raw, fieldName) {
  if (raw === 'true') return true;
  if (raw === 'false') return false;
  throw new Error(`Directive ${fieldName} must be "true" or "false", got "${String(raw)}"`);
}

function parseTokenList(raw, fieldName, allowNone = false) {
  if (typeof raw !== 'string' || raw.trim().length === 0) {
    throw new Error(`Directive ${fieldName} must be non-empty`);
  }
  if (allowNone && raw.trim() === 'NONE') return [];
  const items = raw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  if (items.length === 0) {
    throw new Error(`Directive ${fieldName} yielded empty list`);
  }
  const seen = new Set();
  for (const item of items) {
    if (!/^[A-Za-z0-9._/-]+$/.test(item)) {
      throw new Error(`Directive ${fieldName} contains invalid token "${item}"`);
    }
    if (seen.has(item)) {
      throw new Error(`Directive ${fieldName} contains duplicate token "${item}"`);
    }
    seen.add(item);
  }
  return items;
}

export function extractRulesFromReceipt({
  bundle,
  packBytes,
  expectedPin = null,
  expectedQuery = CANONICAL_QUERY,
}) {
  const actualSha256 = sha256Hex(packBytes);
  let mounted;
  try {
    mounted = mountKnowledgeImageV5(packBytes);
  } catch (error) {
    return {
      ok: false,
      verdict: 'ABSTAIN',
      reason: 'PACK_MOUNT_FAILED',
      detail: error instanceof Error ? error.message : String(error),
      pin: { sha256: actualSha256, stateRoot: null },
    };
  }

  const packPin = { sha256: actualSha256, stateRoot: mounted.stateRoot };

  if (!bundle || typeof bundle !== 'object' || Array.isArray(bundle)) {
    return { ok: false, verdict: 'ABSTAIN', reason: 'INVALID_RECEIPT_BUNDLE', detail: 'Receipt bundle must be a JSON object', pin: packPin };
  }
  if (expectedPin !== null && expectedPin !== undefined) {
    if (typeof expectedPin !== 'object' || !expectedPin.sha256 || !expectedPin.stateRoot) {
      return { ok: false, verdict: 'ABSTAIN', reason: 'INVALID_EXPECTED_PIN', detail: 'expectedPin requires sha256 and stateRoot', pin: packPin };
    }
  }
  if (bundle.version !== 'knolo-receipt-bundle-v1' || bundle.type !== 'openclaw-knolo-query-v1') {
    return { ok: false, verdict: 'ABSTAIN', reason: 'UNSUPPORTED_RECEIPT_VERSION', detail: 'Unexpected bundle version/type', pin: packPin };
  }
  if (!bundle.pack || bundle.pack.byteSha256 !== actualSha256 || bundle.pack.stateRoot !== mounted.stateRoot) {
    return { ok: false, verdict: 'ABSTAIN', reason: 'RECEIPT_PACK_MISMATCH', detail: 'Receipt pack pin disagrees with supplied .v5 bytes', pin: packPin };
  }
  if (expectedPin && (actualSha256 !== expectedPin.sha256 || mounted.stateRoot !== expectedPin.stateRoot)) {
    return {
      ok: false,
      verdict: 'ABSTAIN',
      reason: 'PIN_EDITION_MISMATCH',
      detail: `Expected pin ${expectedPin.edition || 'pinned'} (${expectedPin.sha256.slice(0, 12)}...), got ${actualSha256.slice(0, 12)}...`,
      expectedPin: { sha256: expectedPin.sha256, stateRoot: expectedPin.stateRoot },
      actualPin: packPin,
    };
  }

  const receipt = bundle.receipt;
  if (!receipt || typeof receipt !== 'object' || Array.isArray(receipt)) {
    return { ok: false, verdict: 'ABSTAIN', reason: 'MISSING_RECEIPT_RECORD', detail: 'Missing receipt record', pin: packPin };
  }
  if (
    receipt.byteSha256 !== actualSha256 ||
    receipt.stateRoot !== mounted.stateRoot ||
    !receipt.queryResult ||
    receipt.queryResult.stateRoot !== mounted.stateRoot ||
    !receipt.authorization ||
    receipt.authorization.stateRoot !== mounted.stateRoot
  ) {
    return { ok: false, verdict: 'ABSTAIN', reason: 'RECEIPT_INNER_PIN_MISMATCH', detail: 'Inner receipt pins disagree with mounted image', pin: packPin };
  }
  if (receipt.authorization.decision !== 'allow') {
    return { ok: false, verdict: 'ABSTAIN', reason: 'RECEIPT_DECISION_NOT_ALLOW', detail: `Decision was "${String(receipt.authorization.decision)}"`, pin: packPin };
  }
  const deniedHits = receipt.authorization.deniedHits;
  if (!Array.isArray(deniedHits) || deniedHits.length > 0) {
    return { ok: false, verdict: 'ABSTAIN', reason: 'POLICY_DENIED_HITS', detail: 'Authorization policy denied matching hit(s)', pin: packPin };
  }
  if (receipt.query !== expectedQuery) {
    return { ok: false, verdict: 'ABSTAIN', reason: 'QUERY_MISMATCH', detail: `Expected canonical query "${expectedQuery}", got "${String(receipt.query)}"`, pin: packPin };
  }
  if (receipt.match !== 'all') {
    return { ok: false, verdict: 'ABSTAIN', reason: 'MATCH_MODE_MISMATCH', detail: `Expected match "all", got "${String(receipt.match)}"`, pin: packPin };
  }

  const plan = receipt.queryResult.plan;
  if (!plan || plan.source !== 'knowledge-image-v5' || plan.kind !== 'chunk' || !Array.isArray(plan.filters) || plan.filters.length !== 0 || plan.search !== null) {
    return { ok: false, verdict: 'ABSTAIN', reason: 'PLAN_FILTER_UNSUPPORTED', detail: 'Query plan must be unfiltered chunk textQuery', pin: packPin };
  }

  const expectedTerms = queryTerms(expectedQuery);
  const planTextQuery = plan.textQuery;
  const rawPlanTerms = Array.isArray(planTextQuery?.terms) ? planTextQuery.terms : [];
  const planTerms = rawPlanTerms.map((t) => String(t?.text ?? '').toLowerCase());
  const allNonPhrase = rawPlanTerms.every((t) => t && t.phrase === false);
  if (!planTextQuery || planTextQuery.mode !== 'all' || !allNonPhrase || planTerms.length !== expectedTerms.length || !expectedTerms.every((t, i) => planTerms[i] === t)) {
    return { ok: false, verdict: 'ABSTAIN', reason: 'PLAN_QUERY_MISMATCH', detail: 'Replayed query plan terms disagree with expected query', pin: packPin };
  }

  const allowedHits = receipt.authorization.allowedHits;
  if (!Array.isArray(allowedHits) || !Array.isArray(receipt.returned) || receipt.returned.length === 0) {
    return { ok: false, verdict: 'ABSTAIN', reason: 'EMPTY_RECEIPT_HITS', detail: 'Receipt returned zero hits', pin: packPin };
  }

  const allowedIds = new Set();
  for (const hit of allowedHits) {
    const hitId = hit?.objectId;
    if (typeof hitId !== 'string' || allowedIds.has(hitId)) {
      return { ok: false, verdict: 'ABSTAIN', reason: 'DUPLICATE_ALLOWED_HIT', detail: 'Duplicate or invalid allowedHit', pin: packPin };
    }
    allowedIds.add(hitId);
  }
  if (receipt.returned.length !== allowedIds.size) {
    return { ok: false, verdict: 'ABSTAIN', reason: 'RETURNED_AUTH_COUNT_MISMATCH', detail: 'Returned span count disagrees with allowedHits', pin: packPin };
  }

  const objectById = new Map(mounted.objects.map((o) => [o.id, o]));
  const seenObjectIds = new Set();
  const parsedByRuleId = Object.create(null);
  let editionId = null;

  for (const span of receipt.returned) {
    if (!span || typeof span !== 'object' || typeof span.objectId !== 'string') {
      return { ok: false, verdict: 'ABSTAIN', reason: 'MALFORMED_RETURNED_SPAN', detail: 'Malformed span entry', pin: packPin };
    }
    if (seenObjectIds.has(span.objectId)) {
      return { ok: false, verdict: 'ABSTAIN', reason: 'DUPLICATE_RETURNED_SPAN', detail: `Duplicate objectId "${span.objectId}"`, pin: packPin };
    }
    if (!allowedIds.has(span.objectId)) {
      return { ok: false, verdict: 'ABSTAIN', reason: 'UNAUTHORIZED_RETURNED_SPAN', detail: `Unauthorized objectId "${span.objectId}"`, pin: packPin };
    }
    seenObjectIds.add(span.objectId);

    const obj = objectById.get(span.objectId);
    if (!obj) {
      return { ok: false, verdict: 'ABSTAIN', reason: 'UNKNOWN_RETURNED_OBJECT', detail: `Missing object "${span.objectId}"`, pin: packPin };
    }
    const content = Buffer.from(obj.bytes).toString('utf8');
    const actualByteLength = Buffer.byteLength(content, 'utf8');
    if (!Number.isSafeInteger(span.start) || !Number.isSafeInteger(span.end) || span.start !== 0 || span.end !== actualByteLength) {
      return { ok: false, verdict: 'ABSTAIN', reason: 'TRUNCATED_OBJECT_SPAN', detail: `Returned span [${span.start}, ${span.end}] != [0, ${actualByteLength}]`, pin: packPin };
    }
    const lower = content.toLowerCase();
    for (const term of expectedTerms) {
      if (!lower.includes(term)) {
        return { ok: false, verdict: 'ABSTAIN', reason: 'UNMATCHED_QUERY_TERM', detail: `Chunk missing term "${term}"`, pin: packPin };
      }
    }

    let parsed;
    try {
      parsed = parseRuleChunk(content);
    } catch (error) {
      return { ok: false, verdict: 'ABSTAIN', reason: 'MALFORMED_RULE_CHUNK', detail: error instanceof Error ? error.message : String(error), pin: packPin };
    }
    if (!REQUIRED_RULE_ID_SET.has(parsed.ruleId)) {
      return { ok: false, verdict: 'ABSTAIN', reason: 'UNSUPPORTED_RULE_ID', detail: `Unknown RULE_ID "${parsed.ruleId}"`, pin: packPin };
    }
    if (editionId === null) editionId = parsed.editionId;
    else if (editionId !== parsed.editionId) {
      return { ok: false, verdict: 'ABSTAIN', reason: 'INCONSISTENT_EDITION_RULES', detail: `Conflicting EDITION_ID "${editionId}" vs "${parsed.editionId}"`, pin: packPin };
    }
    if (Object.prototype.hasOwnProperty.call(parsedByRuleId, parsed.ruleId)) {
      return { ok: false, verdict: 'ABSTAIN', reason: 'DUPLICATE_RULE_ID', detail: `Duplicate RULE_ID "${parsed.ruleId}"`, pin: packPin };
    }
    parsedByRuleId[parsed.ruleId] = parsed;
  }

  const retrievedRuleIds = Object.keys(parsedByRuleId).sort();
  const missingRules = REQUIRED_RULE_IDS.filter((id) => !Object.prototype.hasOwnProperty.call(parsedByRuleId, id));
  if (missingRules.length > 0) {
    return {
      ok: false,
      verdict: 'ABSTAIN',
      reason: 'MISSING_REQUIRED_RULE',
      detail: `Verified receipt returned ${retrievedRuleIds.length}/${REQUIRED_RULE_IDS.length} required rules; omitted: ${missingRules.join(', ')}`,
      editionId,
      retrievedRuleIds,
      missingRules,
      pin: packPin,
    };
  }

  try {
    const seg = parsedByRuleId['cde-segmentation-and-transport'].fields;
    const sad = parsedByRuleId['sad-pan-and-tokenization'].fields;
    const idm = parsedByRuleId['identity-mfa-and-attestation'].fields;
    const brk = parsedByRuleId['break-glass-and-verdicts'].fields;

    const allowBreakGlassDetokenization = parseStrictBoolean(brk.ALLOW_BREAK_GLASS_DETOKENIZATION, 'ALLOW_BREAK_GLASS_DETOKENIZATION');
    const breakGlassAllowedSeverities = parseTokenList(brk.BREAK_GLASS_ALLOWED_SEVERITIES, 'BREAK_GLASS_ALLOWED_SEVERITIES', true);
    const breakGlassAllowedApproverRoles = parseTokenList(brk.BREAK_GLASS_ALLOWED_APPROVER_ROLES, 'BREAK_GLASS_ALLOWED_APPROVER_ROLES', true);
    const maxDetokenizeRecords = parseStrictNonNegativeInt(brk.MAX_DETOKENIZE_RECORDS, 'MAX_DETOKENIZE_RECORDS', 10000);
    const maxBreakGlassTtlSec = parseStrictNonNegativeInt(brk.MAX_BREAK_GLASS_TTL_SEC, 'MAX_BREAK_GLASS_TTL_SEC', 86400 * 7);

    if (!allowBreakGlassDetokenization) {
      if (breakGlassAllowedSeverities.length > 0 || breakGlassAllowedApproverRoles.length > 0 || maxDetokenizeRecords !== 0 || maxBreakGlassTtlSec !== 0) {
        throw new Error('Strict edition with ALLOW_BREAK_GLASS_DETOKENIZATION=false must disable severities, approvers, record cap, and TTL');
      }
    }

    const verdictSet = String(brk.VERDICT_SET ?? '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    if (verdictSet.length !== EXPECTED_VERDICT_SET.length || !EXPECTED_VERDICT_SET.every((v) => verdictSet.includes(v))) {
      throw new Error('VERDICT_SET mismatch');
    }

    return {
      ok: true,
      editionId,
      retrievedRuleIds,
      missingRules: [],
      pin: packPin,
      rules: {
        editionId,
        allowedSourceSegments: parseTokenList(seg.ALLOWED_SOURCE_SEGMENTS, 'ALLOWED_SOURCE_SEGMENTS'),
        allowedTlsVersions: parseTokenList(seg.ALLOWED_TLS_VERSIONS, 'ALLOWED_TLS_VERSIONS'),
        requireMtls: parseStrictBoolean(seg.REQUIRE_MTLS, 'REQUIRE_MTLS'),
        requireFirewallAllowlist: parseStrictBoolean(seg.REQUIRE_FIREWALL_ALLOWLIST, 'REQUIRE_FIREWALL_ALLOWLIST'),
        requireSessionRecording: parseStrictBoolean(seg.REQUIRE_SESSION_RECORDING, 'REQUIRE_SESSION_RECORDING'),
        forbidSadExposure: parseStrictBoolean(sad.FORBID_SAD_EXPOSURE, 'FORBID_SAD_EXPOSURE'),
        forbidBulkPanExport: parseStrictBoolean(sad.FORBID_BULK_PAN_EXPORT, 'FORBID_BULK_PAN_EXPORT'),
        allowClearPanWithoutBreakGlass: parseStrictBoolean(sad.ALLOW_CLEAR_PAN_WITHOUT_BREAK_GLASS, 'ALLOW_CLEAR_PAN_WITHOUT_BREAK_GLASS'),
        allowedStandardOperations: parseTokenList(sad.ALLOWED_STANDARD_OPERATIONS, 'ALLOWED_STANDARD_OPERATIONS'),
        allowedStandardPresentations: parseTokenList(sad.ALLOWED_STANDARD_PRESENTATIONS, 'ALLOWED_STANDARD_PRESENTATIONS'),
        requireHsmBacked: parseStrictBoolean(sad.REQUIRE_HSM_BACKED, 'REQUIRE_HSM_BACKED'),
        allowedKeyStatuses: parseTokenList(sad.ALLOWED_KEY_STATUSES, 'ALLOWED_KEY_STATUSES'),
        allowedCiphers: parseTokenList(sad.ALLOWED_CIPHERS, 'ALLOWED_CIPHERS'),
        forbidSharedAccount: parseStrictBoolean(idm.FORBID_SHARED_ACCOUNT, 'FORBID_SHARED_ACCOUNT'),
        requirePhishingResistantMfa: parseStrictBoolean(idm.REQUIRE_PHISHING_RESISTANT_MFA, 'REQUIRE_PHISHING_RESISTANT_MFA'),
        requirePciTraining: parseStrictBoolean(idm.REQUIRE_PCI_TRAINING, 'REQUIRE_PCI_TRAINING'),
        allowedOperatorRoles: parseTokenList(idm.ALLOWED_OPERATOR_ROLES, 'ALLOWED_OPERATOR_ROLES'),
        maxMfaAgeSec: parseStrictNonNegativeInt(idm.MAX_MFA_AGE_SEC, 'MAX_MFA_AGE_SEC', 86400),
        maxTicketAttestationAgeSec: parseStrictNonNegativeInt(idm.MAX_TICKET_ATTESTATION_AGE_SEC, 'MAX_TICKET_ATTESTATION_AGE_SEC', 86400 * 7),
        allowBreakGlassDetokenization,
        breakGlassAllowedSeverities,
        breakGlassAllowedApproverRoles,
        requireDualCustody: parseStrictBoolean(brk.REQUIRE_DUAL_CUSTODY, 'REQUIRE_DUAL_CUSTODY'),
        maxDetokenizeRecords,
        maxBreakGlassTtlSec,
        verdictSet,
      },
    };
  } catch (error) {
    return {
      ok: false,
      verdict: 'ABSTAIN',
      reason: 'INVALID_RULE_DIRECTIVES',
      detail: error instanceof Error ? error.message : String(error),
      editionId,
      retrievedRuleIds,
      missingRules: [],
      pin: packPin,
    };
  }
}
