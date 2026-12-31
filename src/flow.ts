import { Findings, type Finding } from './findings.js';
import {
  inspectChallengeHeader,
  inspectChallengeObject,
  isUintString,
  type ChallengeOptions,
  type ChallengeReport,
} from './challenge.js';
import {
  inspectAuthorizationHeader,
  inspectAuthorizationObject,
  type AuthorizationReport,
} from './authorization.js';
import {
  inspectSettlementHeader,
  inspectSettlementObject,
  settlementPaymentRef,
  type SettlementReport,
} from './settlement.js';
import { findKiteNetwork } from './networks.js';

export interface FlowInput {
  challenge: string | unknown;
  payment: string | unknown;
  settlement: string | unknown;
}

export interface FlowOptions {
  /** Unix seconds used for the payment validity-window check. Defaults to now. */
  now?: number;
  /** EXPIRING_SOON threshold in seconds for the payment check. Defaults to 60; 0 disables. */
  expiringSoonSeconds?: number;
  /** Which accepts[] entry of the challenge to inspect. */
  acceptIndex?: number;
}

export interface FlowReport {
  ok: boolean;
  /** Cross-stage findings that the per-header commands do not report on their own. */
  findings: Finding[];
  challenge: ChallengeReport;
  payment: AuthorizationReport;
  settlement: SettlementReport;
}

function parseJsonObject(text: string): unknown | undefined {
  const trimmed = text.trim();
  if (!trimmed.startsWith('{')) return undefined;
  try {
    return JSON.parse(trimmed);
  } catch {
    return undefined;
  }
}

async function readChallenge(input: string | unknown, options: ChallengeOptions): Promise<ChallengeReport> {
  if (typeof input === 'string') {
    const obj = parseJsonObject(input);
    if (obj !== undefined) return inspectChallengeObject(obj, options);
    return inspectChallengeHeader(input, options);
  }
  return inspectChallengeObject(input, options);
}

async function readPayment(
  input: string | unknown,
  options: { now?: number; expiringSoonSeconds?: number; requirements?: ChallengeReport['requirements'] },
): Promise<AuthorizationReport> {
  if (typeof input === 'string') {
    const obj = parseJsonObject(input);
    if (obj !== undefined) return inspectAuthorizationObject(obj, options);
    return inspectAuthorizationHeader(input, options);
  }
  return inspectAuthorizationObject(input, options);
}

function readSettlement(input: string | unknown, payment: AuthorizationReport): SettlementReport {
  const options = { payment: settlementPaymentRef(payment) };
  if (typeof input === 'string') {
    const obj = parseJsonObject(input);
    if (obj !== undefined) return inspectSettlementObject(obj, options);
    return inspectSettlementHeader(input, options);
  }
  return inspectSettlementObject(input, options);
}

function canonicalNetwork(network: string | undefined): string | undefined {
  if (!network) return undefined;
  return findKiteNetwork(network)?.network ?? network;
}

/**
 * Inspects one x402 payment attempt end to end: the 402 challenge, the signed
 * authorization, and the settlement response.
 *
 * Each stage is checked with the existing inspectors, and the payment is
 * compared with the challenge. The settlement is also compared with the
 * challenge amount and network. Pairwise commands only compare a settlement
 * with the payment authorization, so a settlement can match a payment that
 * itself does not match the challenge.
 */
export async function inspectFlow(input: FlowInput, options: FlowOptions = {}): Promise<FlowReport> {
  const challengeOptions: ChallengeOptions = options.acceptIndex !== undefined ? { acceptIndex: options.acceptIndex } : {};
  const challenge = await readChallenge(input.challenge, challengeOptions);
  const payment = await readPayment(input.payment, {
    ...(options.now !== undefined ? { now: options.now } : {}),
    ...(options.expiringSoonSeconds !== undefined ? { expiringSoonSeconds: options.expiringSoonSeconds } : {}),
    ...(challenge.requirements ? { requirements: challenge.requirements } : {}),
  });
  const settlement = readSettlement(input.settlement, payment);

  const out = new Findings();
  const requirements = challenge.requirements;

  if (requirements && settlement.network && settlement.network !== '') {
    const settled = canonicalNetwork(settlement.network);
    const expected = canonicalNetwork(typeof requirements.network === 'string' ? requirements.network : undefined);
    if (expected && settled && settled !== expected) {
      out.error(
        'SETTLEMENT_CHALLENGE_NETWORK_MISMATCH',
        `settlement network ${settlement.network} does not match the challenge network ${requirements.network}`,
        'settlement.network',
      );
    }
  }

  if (
    requirements &&
    isUintString(requirements.amount) &&
    settlement.amount !== undefined &&
    isUintString(settlement.amount) &&
    settlement.amount !== requirements.amount
  ) {
    out.error(
      'SETTLEMENT_CHALLENGE_AMOUNT_MISMATCH',
      `settlement amount ${settlement.amount} does not match the challenge amount ${requirements.amount}`,
      'settlement.amount',
    );
  }

  if (settlement.success === true && !payment.ok) {
    out.error(
      'SETTLED_INVALID_PAYMENT',
      'settlement reports success, but the payment authorization has errors',
      'payment',
    );
  }

  if (settlement.success === true && !challenge.ok) {
    out.warning(
      'SETTLED_INVALID_CHALLENGE',
      'settlement reports success, but the challenge itself has errors',
      'challenge',
    );
  }

  return {
    ok: challenge.ok && payment.ok && settlement.ok && out.ok,
    findings: out.items,
    challenge,
    payment,
    settlement,
  };
}
