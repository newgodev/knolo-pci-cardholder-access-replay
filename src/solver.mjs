// Deterministic PCI-DSS v4.0 Cardholder Data Environment (CDE) break-glass &
// tokenization access policy solver.
// Enforces MFA & change-ticket runtime attestation freshness abstention,
// non-exemptable SAD/segmentation/identity/HSM controls, dual-custody separation
// of duties, record-cap & TTL governance, and strict 8-tier verdict precedence.
// Apache-2.0.

const DENY_PRECEDENCE = Object.freeze([
  'DENY_SAD_EXPOSURE',
  'DENY_SEGMENTATION',
  'DENY_IDENTITY_MFA',
  'DENY_CRYPTO_KEY',
  'DENY_PAN_EXPOSURE',
]);

function assertBool(v, name) {
  if (typeof v !== 'boolean') throw new Error(`${name} must be boolean`);
}

function assertNonEmptyStr(v, name) {
  if (typeof v !== 'string' || v.trim().length === 0) throw new Error(`${name} must be non-empty string`);
}

function assertSafeNonNegInt(v, name) {
  if (typeof v !== 'number' || !Number.isSafeInteger(v) || v < 0) {
    throw new Error(`${name} must be non-negative safe integer, got ${String(v)}`);
  }
}

export function validateRules(rules) {
  if (!rules || typeof rules !== 'object' || Array.isArray(rules)) throw new Error('Policy rules object required');
  for (const k of [
    'requireMtls', 'requireFirewallAllowlist', 'requireSessionRecording',
    'forbidSadExposure', 'forbidBulkPanExport', 'allowClearPanWithoutBreakGlass', 'requireHsmBacked',
    'forbidSharedAccount', 'requirePhishingResistantMfa', 'requirePciTraining',
    'allowBreakGlassDetokenization', 'requireDualCustody',
  ]) {
    assertBool(rules[k], `rules.${k}`);
  }
  for (const k of [
    'allowedSourceSegments', 'allowedTlsVersions', 'allowedStandardOperations',
    'allowedStandardPresentations', 'allowedKeyStatuses', 'allowedCiphers',
    'allowedOperatorRoles', 'breakGlassAllowedSeverities', 'breakGlassAllowedApproverRoles',
  ]) {
    if (!Array.isArray(rules[k])) throw new Error(`rules.${k} must be array`);
  }
  for (const k of ['maxMfaAgeSec', 'maxTicketAttestationAgeSec', 'maxDetokenizeRecords', 'maxBreakGlassTtlSec']) {
    assertSafeNonNegInt(rules[k], `rules.${k}`);
  }
}

export function validateAccessRequest(req) {
  if (!req || typeof req !== 'object' || Array.isArray(req)) throw new Error('Access request object required');
  assertNonEmptyStr(req.requestId, 'request.requestId');
  assertNonEmptyStr(req.environment, 'request.environment');
  assertSafeNonNegInt(req.evaluationEpoch, 'request.evaluationEpoch');

  if (!req.zone || typeof req.zone !== 'object' || Array.isArray(req.zone)) throw new Error('request.zone required');
  assertNonEmptyStr(req.zone.sourceSegment, 'request.zone.sourceSegment');
  assertNonEmptyStr(req.zone.targetSegment, 'request.zone.targetSegment');
  assertBool(req.zone.mtlsVerified, 'request.zone.mtlsVerified');
  assertNonEmptyStr(req.zone.tlsVersion, 'request.zone.tlsVersion');
  assertBool(req.zone.firewallAllowlisted, 'request.zone.firewallAllowlisted');
  assertBool(req.zone.sessionRecordingActive, 'request.zone.sessionRecordingActive');

  if (!req.dataAccess || typeof req.dataAccess !== 'object' || Array.isArray(req.dataAccess)) throw new Error('request.dataAccess required');
  assertNonEmptyStr(req.dataAccess.operation, 'request.dataAccess.operation');
  assertBool(req.dataAccess.includesSadFields, 'request.dataAccess.includesSadFields');
  assertNonEmptyStr(req.dataAccess.panPresentation, 'request.dataAccess.panPresentation');
  assertSafeNonNegInt(req.dataAccess.recordCount, 'request.dataAccess.recordCount');
  if (!req.dataAccess.crypto || typeof req.dataAccess.crypto !== 'object' || Array.isArray(req.dataAccess.crypto)) {
    throw new Error('request.dataAccess.crypto required');
  }
  assertBool(req.dataAccess.crypto.hsmBacked, 'request.dataAccess.crypto.hsmBacked');
  assertNonEmptyStr(req.dataAccess.crypto.keyStatus, 'request.dataAccess.crypto.keyStatus');
  assertNonEmptyStr(req.dataAccess.crypto.cipher, 'request.dataAccess.crypto.cipher');

  if (!req.principal || typeof req.principal !== 'object' || Array.isArray(req.principal)) throw new Error('request.principal required');
  assertNonEmptyStr(req.principal.operatorId, 'request.principal.operatorId');
  assertNonEmptyStr(req.principal.role, 'request.principal.role');
  assertBool(req.principal.pciTrainingCurrent, 'request.principal.pciTrainingCurrent');
  assertBool(req.principal.sharedAccount, 'request.principal.sharedAccount');
  if (!req.principal.mfa || typeof req.principal.mfa !== 'object' || Array.isArray(req.principal.mfa)) {
    throw new Error('request.principal.mfa required');
  }
  assertBool(req.principal.mfa.phishingResistant, 'request.principal.mfa.phishingResistant');
  assertBool(req.principal.mfa.verified, 'request.principal.mfa.verified');
  assertSafeNonNegInt(req.principal.mfa.verifiedAtEpoch, 'request.principal.mfa.verifiedAtEpoch');

  if (!req.breakGlass || typeof req.breakGlass !== 'object' || Array.isArray(req.breakGlass)) throw new Error('request.breakGlass required');
  assertBool(req.breakGlass.requested, 'request.breakGlass.requested');
  if (req.breakGlass.ticketId !== null && typeof req.breakGlass.ticketId !== 'string') {
    throw new Error('request.breakGlass.ticketId must be string or null');
  }
  assertNonEmptyStr(req.breakGlass.severity, 'request.breakGlass.severity');
  assertBool(req.breakGlass.dualCustodyApproved, 'request.breakGlass.dualCustodyApproved');
  if (req.breakGlass.approverId !== null && typeof req.breakGlass.approverId !== 'string') {
    throw new Error('request.breakGlass.approverId must be string or null');
  }
  assertNonEmptyStr(req.breakGlass.approverRole, 'request.breakGlass.approverRole');
  assertBool(req.breakGlass.ticketVerified, 'request.breakGlass.ticketVerified');
  assertSafeNonNegInt(req.breakGlass.ticketIssuedAtEpoch, 'request.breakGlass.ticketIssuedAtEpoch');
  assertSafeNonNegInt(req.breakGlass.expiresAtEpoch, 'request.breakGlass.expiresAtEpoch');
  if (typeof req.breakGlass.scopedTargetSegment !== 'string') throw new Error('request.breakGlass.scopedTargetSegment must be string');
  if (typeof req.breakGlass.scopedOperation !== 'string') throw new Error('request.breakGlass.scopedOperation must be string');
  assertSafeNonNegInt(req.breakGlass.scopedMaxRecords, 'request.breakGlass.scopedMaxRecords');
}

export function evaluateAccessRequest(req, rules) {
  validateAccessRequest(req);
  validateRules(rules);

  const mfaAgeSec = req.evaluationEpoch - req.principal.mfa.verifiedAtEpoch;
  if (!req.principal.mfa.verified || mfaAgeSec < 0 || mfaAgeSec > rules.maxMfaAgeSec) {
    const why = !req.principal.mfa.verified
      ? 'MFA attestation verified=false'
      : mfaAgeSec < 0
        ? `MFA verifiedAtEpoch (${req.principal.mfa.verifiedAtEpoch}) is in the future relative to evaluationEpoch (${req.evaluationEpoch})`
        : `MFA attestation age ${mfaAgeSec}s exceeds MAX_MFA_AGE_SEC (${rules.maxMfaAgeSec}s)`;
    return {
      requestId: req.requestId,
      verdict: 'ABSTAIN',
      allowed: false,
      reason: 'EXPIRED_OR_UNVERIFIED_MFA_ATTESTATION',
      detail: why,
      mfaAgeSec,
      ticketAgeSec: null,
      blockingCount: 0,
      findings: [],
      appliedTicketId: null,
    };
  }

  let ticketAgeSec = null;
  if (req.breakGlass.requested) {
    ticketAgeSec = req.evaluationEpoch - req.breakGlass.ticketIssuedAtEpoch;
    if (!req.breakGlass.ticketVerified || ticketAgeSec < 0 || ticketAgeSec > rules.maxTicketAttestationAgeSec) {
      const why = !req.breakGlass.ticketVerified
        ? 'Break-glass ITSM ticket attestation ticketVerified=false'
        : ticketAgeSec < 0
          ? `Break-glass ticketIssuedAtEpoch (${req.breakGlass.ticketIssuedAtEpoch}) is in the future relative to evaluationEpoch (${req.evaluationEpoch})`
          : `Break-glass ticket attestation age ${ticketAgeSec}s exceeds MAX_TICKET_ATTESTATION_AGE_SEC (${rules.maxTicketAttestationAgeSec}s)`;
      return {
        requestId: req.requestId,
        verdict: 'ABSTAIN',
        allowed: false,
        reason: 'EXPIRED_OR_UNVERIFIED_TICKET_ATTESTATION',
        detail: why,
        mfaAgeSec,
        ticketAgeSec,
        blockingCount: 0,
        findings: [],
        appliedTicketId: null,
      };
    }
  }

  const allowedSourceSegments = new Set(rules.allowedSourceSegments);
  const allowedTlsVersions = new Set(rules.allowedTlsVersions);
  const allowedStandardOperations = new Set(rules.allowedStandardOperations);
  const allowedStandardPresentations = new Set(rules.allowedStandardPresentations);
  const allowedKeyStatuses = new Set(rules.allowedKeyStatuses);
  const allowedCiphers = new Set(rules.allowedCiphers);
  const allowedOperatorRoles = new Set(rules.allowedOperatorRoles);
  const allowedSeverities = new Set(rules.breakGlassAllowedSeverities);
  const allowedApproverRoles = new Set(rules.breakGlassAllowedApproverRoles);

  const findings = [];
  const addFinding = (category, code, detail) => {
    findings.push({ category, code, detail, exemptable: false });
  };

  if (rules.forbidSadExposure && req.dataAccess.includesSadFields) {
    addFinding('DENY_SAD_EXPOSURE', 'SAD_FIELDS_REQUESTED', 'Post-authorization Sensitive Authentication Data (CVV/PIN/track) is strictly forbidden.');
  }
  if (rules.forbidSadExposure && req.dataAccess.operation === 'RAW_SAD_READ') {
    addFinding('DENY_SAD_EXPOSURE', 'RAW_SAD_OPERATION_FORBIDDEN', 'RAW_SAD_READ operation is strictly non-exemptable under PCI-DSS v4.0 Req 3.3.');
  }

  if (!allowedSourceSegments.has(req.zone.sourceSegment)) {
    addFinding('DENY_SEGMENTATION', 'UNTRUSTED_SOURCE_SEGMENT', `Source segment "${req.zone.sourceSegment}" is outside CDE bastion allowlist.`);
  }
  if (rules.requireMtls && !req.zone.mtlsVerified) {
    addFinding('DENY_SEGMENTATION', 'MTLS_NOT_VERIFIED', 'Mutual TLS authentication to CDE vault tier is not verified.');
  }
  if (!allowedTlsVersions.has(req.zone.tlsVersion)) {
    addFinding('DENY_SEGMENTATION', 'DISALLOWED_TLS_VERSION', `Transport "${req.zone.tlsVersion}" is disallowed (requires ${rules.allowedTlsVersions.join(',')}).`);
  }
  if (rules.requireFirewallAllowlist && !req.zone.firewallAllowlisted) {
    addFinding('DENY_SEGMENTATION', 'FIREWALL_NOT_ALLOWLISTED', 'CDE segmentation firewall rule is not allowlisted.');
  }
  if (rules.requireSessionRecording && !req.zone.sessionRecordingActive) {
    addFinding('DENY_SEGMENTATION', 'SESSION_RECORDING_INACTIVE', 'Immutable PCI-DSS Req 10 session recording is inactive.');
  }

  if (rules.forbidSharedAccount && req.principal.sharedAccount) {
    addFinding('DENY_IDENTITY_MFA', 'SHARED_ACCOUNT_FORBIDDEN', 'Shared/generic interactive credentials violate PCI-DSS Req 8.2.2.');
  }
  if (rules.requirePhishingResistantMfa && !req.principal.mfa.phishingResistant) {
    addFinding('DENY_IDENTITY_MFA', 'NON_PHISHING_RESISTANT_MFA', 'CDE access requires phishing-resistant FIDO2/WebAuthn MFA.');
  }
  if (rules.requirePciTraining && !req.principal.pciTrainingCurrent) {
    addFinding('DENY_IDENTITY_MFA', 'PCI_TRAINING_LAPSED', 'Operator PCI-DSS security awareness training is not current.');
  }
  if (!allowedOperatorRoles.has(req.principal.role)) {
    addFinding('DENY_IDENTITY_MFA', 'UNAUTHORIZED_OPERATOR_ROLE', `Operator role "${req.principal.role}" is not authorized for CDE vault access.`);
  }

  if (rules.requireHsmBacked && !req.dataAccess.crypto.hsmBacked) {
    addFinding('DENY_CRYPTO_KEY', 'HSM_BACKING_REQUIRED', 'PAN vault key must be backed by FIPS-validated HSM.');
  }
  if (!allowedKeyStatuses.has(req.dataAccess.crypto.keyStatus)) {
    addFinding('DENY_CRYPTO_KEY', 'INVALID_VAULT_KEY_STATUS', `Vault key status "${req.dataAccess.crypto.keyStatus}" is not active/rotating.`);
  }
  if (!allowedCiphers.has(req.dataAccess.crypto.cipher)) {
    addFinding('DENY_CRYPTO_KEY', 'DISALLOWED_CRYPTO_CIPHER', `Cipher "${req.dataAccess.crypto.cipher}" is disallowed for CDE vault protection.`);
  }

  let breakGlassApplied = false;
  let candidateTicketId = null;
  const op = req.dataAccess.operation;

  if (rules.forbidBulkPanExport && op === 'BULK_PAN_EXPORT') {
    addFinding('DENY_PAN_EXPOSURE', 'BULK_PAN_EXPORT_FORBIDDEN', 'Unmasked bulk PAN export is strictly forbidden across all editions.');
  } else if (op === 'DETOKENIZE_PAN') {
    const bgErrors = [];
    if (!rules.allowBreakGlassDetokenization) {
      bgErrors.push(['BREAK_GLASS_DISABLED_BY_EDITION', 'Active policy edition disables break-glass PAN detokenization.']);
    } else {
      if (!req.breakGlass.requested) {
        bgErrors.push(['BREAK_GLASS_NOT_REQUESTED', 'DETOKENIZE_PAN requires an explicit break-glass request.']);
      }
      const ticketIdTrim = typeof req.breakGlass.ticketId === 'string' ? req.breakGlass.ticketId.trim() : '';
      if (ticketIdTrim.length === 0) {
        bgErrors.push(['MISSING_TICKET_ID', 'Break-glass detokenization requires a non-empty change/incident ticket ID.']);
      }
      if (!allowedSeverities.has(req.breakGlass.severity)) {
        bgErrors.push(['BREAK_GLASS_SEVERITY_INSUFFICIENT', `Break-glass severity "${req.breakGlass.severity}" is not permitted.`]);
      }
      if (rules.requireDualCustody) {
        if (!req.breakGlass.dualCustodyApproved) {
          bgErrors.push(['DUAL_CUSTODY_NOT_APPROVED', 'Dual-custody peer approval is required for break-glass detokenization.']);
        }
        const approverTrim = typeof req.breakGlass.approverId === 'string' ? req.breakGlass.approverId.trim() : '';
        if (approverTrim.length === 0) {
          bgErrors.push(['MISSING_APPROVER_ID', 'Dual-custody break-glass requires a non-empty approverId.']);
        } else if (approverTrim === req.principal.operatorId.trim()) {
          bgErrors.push(['SELF_APPROVAL_FORBIDDEN', `Operator "${req.principal.operatorId}" cannot self-approve break-glass detokenization.`]);
        }
        if (!allowedApproverRoles.has(req.breakGlass.approverRole)) {
          bgErrors.push(['UNAUTHORIZED_APPROVER_ROLE', `Approver role "${req.breakGlass.approverRole}" cannot authorize CDE break-glass.`]);
        }
      }
      if (req.breakGlass.scopedTargetSegment !== req.zone.targetSegment || req.breakGlass.scopedOperation !== op) {
        bgErrors.push(['BREAK_GLASS_SCOPE_MISMATCH', 'Break-glass ticket target segment or operation does not match the request.']);
      }
      if (req.dataAccess.recordCount < 1) {
        bgErrors.push(['INVALID_DETOKENIZE_RECORD_COUNT', 'DETOKENIZE_PAN requires recordCount >= 1.']);
      }
      if (req.dataAccess.recordCount > rules.maxDetokenizeRecords) {
        bgErrors.push(['DETOKENIZE_RECORD_CAP_EXCEEDED', `Requested ${req.dataAccess.recordCount} PAN records exceeds edition cap ${rules.maxDetokenizeRecords}.`]);
      }
      if (req.dataAccess.recordCount > req.breakGlass.scopedMaxRecords) {
        bgErrors.push(['BREAK_GLASS_SCOPED_CAP_EXCEEDED', `Requested ${req.dataAccess.recordCount} records exceeds ticket scopedMaxRecords ${req.breakGlass.scopedMaxRecords}.`]);
      }
      if (req.evaluationEpoch >= req.breakGlass.expiresAtEpoch) {
        bgErrors.push(['BREAK_GLASS_EXPIRED', 'Break-glass grant has expired at evaluationEpoch.']);
      }
      if (
        req.breakGlass.expiresAtEpoch < req.breakGlass.ticketIssuedAtEpoch ||
        (req.breakGlass.expiresAtEpoch - req.breakGlass.ticketIssuedAtEpoch) > rules.maxBreakGlassTtlSec
      ) {
        bgErrors.push(['BREAK_GLASS_TTL_EXCEEDED', `Break-glass TTL exceeds MAX_BREAK_GLASS_TTL_SEC (${rules.maxBreakGlassTtlSec}s).`]);
      }
      if (bgErrors.length === 0) {
        breakGlassApplied = true;
        candidateTicketId = ticketIdTrim;
      }
    }
    for (const [code, detail] of bgErrors) {
      addFinding('DENY_PAN_EXPOSURE', code, detail);
    }
  } else if (allowedStandardOperations.has(op)) {
    if (!allowedStandardPresentations.has(req.dataAccess.panPresentation) && !rules.allowClearPanWithoutBreakGlass) {
      addFinding('DENY_PAN_EXPOSURE', 'CLEAR_PAN_WITHOUT_BREAK_GLASS', `Presentation "${req.dataAccess.panPresentation}" is forbidden on standard operation "${op}".`);
    }
  } else if (op !== 'RAW_SAD_READ') {
    addFinding('DENY_PAN_EXPOSURE', 'UNAPPROVED_DATA_OPERATION', `Operation "${op}" is not permitted under active policy.`);
  }

  let verdict = breakGlassApplied ? 'ALLOW_BREAK_GLASS' : 'ALLOW_TOKENIZED';
  for (const tier of DENY_PRECEDENCE) {
    if (findings.some((f) => f.category === tier)) {
      verdict = tier;
      break;
    }
  }

  const allowed = verdict === 'ALLOW_TOKENIZED' || verdict === 'ALLOW_BREAK_GLASS';
  return {
    requestId: req.requestId,
    verdict,
    allowed,
    reason: null,
    detail: allowed
      ? (verdict === 'ALLOW_BREAK_GLASS'
        ? `Break-glass detokenization approved under ticket ${candidateTicketId} (${req.dataAccess.recordCount} PAN records).`
        : `Standard tokenized/masked CDE access permitted (${op}, ${req.dataAccess.panPresentation}).`)
      : `${verdict}: ${findings.length} blocking control finding(s).`,
    mfaAgeSec,
    ticketAgeSec,
    blockingCount: findings.length,
    findings,
    appliedTicketId: verdict === 'ALLOW_BREAK_GLASS' ? candidateTicketId : null,
  };
}
