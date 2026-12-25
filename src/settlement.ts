import { decodeHeaderJson, DecodeError, isPlainObject } from './codec.js';
import { Findings, type Finding } from './findings.js';
import { findKiteNetwork, sameAddress, type KiteNetwork } from './networks.js';
import { isAddress, isUintString } from './challenge.js';

const TX_HASH = /^0x[0-9a-fA-F]{64}$/;

export interface SettlementReport {
  ok: boolean;
  findings: Finding[];
  success?: boolean;
  transaction?: string;
  network?: string;
  kiteNetwork?: KiteNetwork['network'];
  payer?: string;
  amount?: string;
  errorReason?: string;
}

export interface SettlementPaymentRef {
  payer?: string;
  network?: string;
  value?: string;
}

export interface SettlementOptions {
  /** Authorization fields to compare the settlement response against. */
  payment?: SettlementPaymentRef;
}

function readOptionalString(value: unknown): string | undefined {
  return typeof value === 'string' ? value : undefined;
}

/** Inspects a decoded PAYMENT-RESPONSE (SettleResponse) JSON object. */
export function inspectSettlementObject(payload: unknown, options: SettlementOptions = {}): SettlementReport {
  const out = new Findings();
  if (!isPlainObject(payload)) {
    out.error('NOT_OBJECT', 'PAYMENT-RESPONSE must decode to a JSON object');
    return { ok: false, findings: out.items };
  }

  const report: SettlementReport = { ok: false, findings: out.items };

  if (typeof payload.success !== 'boolean') {
    out.error('INVALID_SUCCESS', `success must be a boolean, got ${JSON.stringify(payload.success)}`, 'success');
  } else {
    report.success = payload.success;
  }

  const errorReason = payload.errorReason;
  if (errorReason !== undefined && typeof errorReason !== 'string') {
    out.error('INVALID_ERROR_REASON', 'errorReason must be a string when present', 'errorReason');
  } else if (typeof errorReason === 'string') {
    report.errorReason = errorReason;
  }
  if (payload.errorMessage !== undefined && typeof payload.errorMessage !== 'string') {
    out.error('INVALID_ERROR_MESSAGE', 'errorMessage must be a string when present', 'errorMessage');
  }

  if (report.success === true && typeof errorReason === 'string' && errorReason !== '') {
    out.warning('SUCCESS_WITH_ERROR_REASON', `success is true but errorReason is ${JSON.stringify(errorReason)}`, 'errorReason');
  }
  if (report.success === false && (typeof errorReason !== 'string' || errorReason === '')) {
    out.warning('FAILURE_WITHOUT_REASON', 'success is false but errorReason is missing', 'errorReason');
  }
  if (report.success === false) {
    out.error('SETTLEMENT_FAILED', typeof errorReason === 'string' && errorReason !== ''
      ? `settlement failed: ${errorReason}`
      : 'settlement failed', 'success');
  }

  const pending = errorReason === 'settlement_pending';
  if (pending) {
    out.warning('SETTLEMENT_PENDING', 'settlement_pending is non-terminal; the transaction may still confirm on chain', 'errorReason');
  }

  if (!('transaction' in payload)) {
    out.error('MISSING_TRANSACTION', 'transaction is required (use an empty string when no transaction was broadcast)', 'transaction');
  } else if (typeof payload.transaction !== 'string') {
    out.error('INVALID_TRANSACTION', 'transaction must be a string', 'transaction');
  } else {
    report.transaction = payload.transaction;
    if (payload.transaction === '') {
      if (report.success === true) {
        out.error('EMPTY_TRANSACTION', 'a successful settlement must include the transaction hash', 'transaction');
      } else if (pending) {
        out.error('PENDING_WITHOUT_TRANSACTION', 'settlement_pending must carry the broadcast transaction hash', 'transaction');
      }
    } else if (!TX_HASH.test(payload.transaction)) {
      out.error('INVALID_TRANSACTION', 'transaction must be a 0x-prefixed 32-byte hash, or an empty string when nothing was broadcast', 'transaction');
    }
  }

  if (!('network' in payload)) {
    out.error('MISSING_NETWORK', 'network is required', 'network');
  } else if (typeof payload.network !== 'string') {
    out.error('INVALID_NETWORK', 'network must be a CAIP-2 string', 'network');
  } else {
    report.network = payload.network;
    if (payload.network === '') {
      if (report.success === true || pending) {
        out.error('EMPTY_NETWORK', 'network is empty, but this settlement response must name the CAIP-2 network', 'network');
      } else {
        out.warning('EMPTY_NETWORK', 'network is empty; allowed only when settlement failed before broadcast', 'network');
      }
    } else {
      const kite = findKiteNetwork(payload.network);
      if (!kite) {
        out.error('NOT_KITE_NETWORK', `network ${JSON.stringify(payload.network)} is not a Kite network (eip155:2366 mainnet or eip155:2368 testnet)`, 'network');
      } else {
        report.kiteNetwork = kite.network;
        if (payload.network !== kite.network) {
          out.warning('NETWORK_ALIAS', `network ${JSON.stringify(payload.network)} is an alias; x402 v2 expects the CAIP-2 id ${kite.network}`, 'network');
        }
      }
    }
  }

  if (payload.payer !== undefined) {
    if (!isAddress(payload.payer)) {
      out.error('INVALID_PAYER', 'payer must be a 20-byte 0x address when present', 'payer');
    } else {
      report.payer = payload.payer;
    }
  }

  if (payload.amount !== undefined) {
    if (!isUintString(payload.amount)) {
      out.error('INVALID_AMOUNT', 'amount must be a canonical decimal uint256 string in token base units', 'amount');
    } else {
      report.amount = payload.amount;
    }
  }

  if (payload.extensions !== undefined && !isPlainObject(payload.extensions)) {
    out.error('INVALID_EXTENSIONS', 'extensions must be an object when present', 'extensions');
  }

  const payment = options.payment;
  if (payment) {
    if (payment.payer && report.payer && !sameAddress(payment.payer, report.payer)) {
      out.error('PAYER_MISMATCH', `settlement payer ${report.payer} does not match authorization.from ${payment.payer}`, 'payer');
    }
    if (payment.network && report.network && report.network !== '') {
      const settled = findKiteNetwork(report.network)?.network ?? report.network;
      const expected = findKiteNetwork(payment.network)?.network ?? payment.network;
      if (settled !== expected) {
        out.error('NETWORK_MISMATCH', `settlement network ${report.network} does not match the payment network ${payment.network}`, 'network');
      }
    }
    if (payment.value !== undefined && report.amount !== undefined && payment.value !== report.amount) {
      out.error('AMOUNT_MISMATCH', `settlement amount ${report.amount} does not match authorization.value ${payment.value}`, 'amount');
    }
  }

  report.ok = out.ok;
  report.findings = out.items;
  return report;
}

/** Inspects a base64 PAYMENT-RESPONSE header value (or a "PAYMENT-RESPONSE: ..." line). */
export function inspectSettlementHeader(header: string, options: SettlementOptions = {}): SettlementReport {
  try {
    return inspectSettlementObject(decodeHeaderJson(header, 'payment-response'), options);
  } catch (error) {
    const message = error instanceof DecodeError ? error.message : String(error);
    return { ok: false, findings: [{ severity: 'error', code: 'DECODE_FAILED', message: 'PAYMENT-RESPONSE: ' + message }] };
  }
}

export function settlementPaymentRef(report: {
  payer?: string;
  network?: string;
  authorization?: { from: string; value: string };
}): SettlementPaymentRef {
  return {
    ...(report.authorization?.from ? { payer: report.authorization.from } : report.payer ? { payer: report.payer } : {}),
    ...(report.network ? { network: report.network } : {}),
    ...(report.authorization?.value ? { value: report.authorization.value } : {}),
  };
}
