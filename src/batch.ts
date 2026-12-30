import { isUintString } from './challenge.js';
import { isPlainObject } from './codec.js';
import { inspectFlow, type FlowOptions, type FlowReport } from './flow.js';
import type { Finding } from './findings.js';
import { findKiteNetwork } from './networks.js';

export interface BatchAttemptInput {
  id?: string;
  challenge: string | unknown;
  payment: string | unknown;
  settlement: string | unknown;
}

export interface BatchAttemptReport {
  index: number;
  id?: string;
  ok: boolean;
  findings: Finding[];
  flow: FlowReport;
}

/** Totals for the attempts that share one network and settlement asset. */
export interface BatchTotal {
  /** Canonical CAIP-2 network id when the challenge names a Kite network. */
  network: string;
  asset: string;
  attemptCount: number;
  okCount: number;
  failedCount: number;
  /** Sum of the challenge amounts, in token base units, as a decimal string. */
  totalAmount: string;
}

export interface BatchSummary {
  okCount: number;
  failedCount: number;
  /**
   * Attempts whose challenge carried no usable network, asset, and amount,
   * so they are counted above but appear in no entry of `totals`.
   */
  unclassifiedCount: number;
  /** Per network+asset totals, sorted by network then asset. */
  totals: BatchTotal[];
}

export interface BatchReport {
  ok: boolean;
  attemptCount: number;
  failedCount: number;
  summary: BatchSummary;
  findings: Finding[];
  attempts: BatchAttemptReport[];
}

function summarize(attempts: BatchAttemptReport[]): BatchSummary {
  const groups = new Map<string, BatchTotal & { sum: bigint }>();
  let unclassifiedCount = 0;

  for (const attempt of attempts) {
    const requirements = attempt.flow.challenge.requirements;
    const network = requirements
      ? findKiteNetwork(requirements.network)?.network ??
        (typeof requirements.network === 'string' && requirements.network !== '' ? requirements.network : undefined)
      : undefined;
    const asset = requirements && typeof requirements.asset === 'string' && requirements.asset !== ''
      ? requirements.asset
      : undefined;
    if (!requirements || !network || !asset || !isUintString(requirements.amount)) {
      unclassifiedCount++;
      continue;
    }
    const key = network + ':' + asset.toLowerCase();
    let group = groups.get(key);
    if (!group) {
      group = { network, asset, attemptCount: 0, okCount: 0, failedCount: 0, totalAmount: '0', sum: 0n };
      groups.set(key, group);
    }
    group.attemptCount++;
    if (attempt.ok) group.okCount++;
    else group.failedCount++;
    group.sum += BigInt(requirements.amount);
  }

  const totals = [...groups.values()]
    .sort((a, b) => a.network.localeCompare(b.network) || a.asset.toLowerCase().localeCompare(b.asset.toLowerCase()))
    .map(({ sum, ...total }) => ({ ...total, totalAmount: sum.toString() }));

  return {
    okCount: attempts.filter((attempt) => attempt.ok).length,
    failedCount: attempts.filter((attempt) => !attempt.ok).length,
    unclassifiedCount,
    totals,
  };
}

function attemptLabel(index: number, id: string | undefined): string {
  return id ? `attempt ${id}` : `attempt[${index}]`;
}

function nonceScope(flow: FlowReport): string | undefined {
  const auth = flow.payment.authorization;
  if (!auth || typeof auth.nonce !== 'string' || !/^0x[0-9a-fA-F]{64}$/.test(auth.nonce)) return undefined;
  const payer = (auth.from || flow.payment.payer || '').toLowerCase();
  if (!payer) return undefined;
  const network = (flow.payment.kiteNetwork || flow.payment.network || '').toLowerCase();
  return [network, payer, auth.nonce.toLowerCase()].join(':');
}

/**
 * Inspects several payment attempts and reports EIP-3009 nonce reuse across them.
 * A nonce is scoped to the payer and network, matching how EIP-3009 authorization
 * state is tracked per authorizer.
 */
export async function inspectBatch(input: unknown, options: FlowOptions = {}): Promise<BatchReport> {
  const attemptsInput = Array.isArray(input)
    ? input
    : isPlainObject(input) && Array.isArray(input.attempts)
      ? input.attempts
      : undefined;

  if (!attemptsInput) {
    return {
      ok: false,
      attemptCount: 0,
      failedCount: 0,
      summary: summarize([]),
      findings: [{
        severity: 'error',
        code: 'BATCH_NOT_ARRAY',
        message: 'batch input must be a JSON array of attempts, or an object with an attempts array',
      }],
      attempts: [],
    };
  }

  if (attemptsInput.length === 0) {
    return {
      ok: false,
      attemptCount: 0,
      failedCount: 0,
      summary: summarize([]),
      findings: [{
        severity: 'error',
        code: 'BATCH_EMPTY',
        message: 'batch input does not contain any payment attempts',
      }],
      attempts: [],
    };
  }

  const attempts: BatchAttemptReport[] = [];
  const findings: Finding[] = [];
  const seen = new Map<string, { index: number; id?: string }>();

  for (let index = 0; index < attemptsInput.length; index++) {
    const raw = attemptsInput[index];
    if (!isPlainObject(raw) || raw.challenge === undefined || raw.payment === undefined || raw.settlement === undefined) {
      const finding: Finding = {
        severity: 'error',
        code: 'BATCH_ATTEMPT_INVALID',
        message: `${attemptLabel(index, undefined)} must be an object with challenge, payment, and settlement`,
        path: `attempts[${index}]`,
      };
      findings.push(finding);
      attempts.push({
        index,
        ok: false,
        findings: [finding],
        flow: {
          ok: false,
          findings: [finding],
          challenge: { ok: false, findings: [] },
          payment: { ok: false, findings: [] },
          settlement: { ok: false, findings: [] },
        },
      });
      continue;
    }

    const id = typeof raw.id === 'string' && raw.id.trim() !== '' ? raw.id : undefined;
    const flow = await inspectFlow({
      challenge: raw.challenge as string | unknown,
      payment: raw.payment as string | unknown,
      settlement: raw.settlement as string | unknown,
    }, options);

    const local: Finding[] = [];
    const scope = nonceScope(flow);
    if (scope) {
      const previous = seen.get(scope);
      if (previous) {
        const finding: Finding = {
          severity: 'error',
          code: 'DUPLICATE_NONCE',
          message: `${attemptLabel(index, id)} reuses the EIP-3009 nonce already used by ${attemptLabel(previous.index, previous.id)}`,
          path: `attempts[${index}].payment`,
        };
        local.push(finding);
        findings.push(finding);
      } else {
        seen.set(scope, { index, ...(id ? { id } : {}) });
      }
    }

    attempts.push({
      index,
      ...(id ? { id } : {}),
      ok: flow.ok && local.length === 0,
      findings: local,
      flow,
    });
  }

  const failedCount = attempts.filter((attempt) => !attempt.ok).length;
  return {
    ok: failedCount === 0 && findings.every((finding) => finding.severity !== 'error'),
    attemptCount: attempts.length,
    failedCount,
    summary: summarize(attempts),
    findings,
    attempts,
  };
}
