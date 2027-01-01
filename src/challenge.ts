import { decodeHeaderJson, DecodeError, isPlainObject } from './codec.js';
import { checkExtensions, Findings, type Finding } from './findings.js';
import { findKiteNetwork, sameAddress, type KiteNetwork } from './networks.js';

export interface PaymentRequirements {
  scheme: string;
  network: string;
  amount: string;
  asset: string;
  payTo: string;
  maxTimeoutSeconds?: number;
  extra?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface ChallengeReport {
  ok: boolean;
  findings: Finding[];
  x402Version?: number;
  /** Index in accepts[] of the option this report describes. */
  acceptIndex?: number;
  requirements?: PaymentRequirements;
  kiteNetwork?: KiteNetwork['network'];
  /** Human-readable amount in the Kite settlement token. */
  amountFormatted?: string;
}

const ADDRESS = /^0x[0-9a-fA-F]{40}$/;
const ZERO_ADDRESS = /^0x0{40}$/;
const UINT = /^(?:0|[1-9][0-9]*)$/;
const UINT256_MAX = 2n ** 256n - 1n;

export function isAddress(value: unknown): value is string {
  return typeof value === 'string' && ADDRESS.test(value);
}

export function isUintString(value: unknown): value is string {
  return typeof value === 'string' && UINT.test(value) && value.length <= 78 && BigInt(value) <= UINT256_MAX;
}

/** Formats base units as an exact decimal token amount, trimming trailing zeros. */
export function formatUnits(amount: bigint, decimals: number, symbol?: string): string {
  const digits = amount.toString().padStart(decimals + 1, '0');
  const whole = digits.slice(0, digits.length - decimals);
  const fraction = decimals === 0 ? '' : digits.slice(digits.length - decimals).replace(/0+$/, '');
  return whole + (fraction ? '.' + fraction : '') + (symbol ? ' ' + symbol : '');
}

export interface ChallengeOptions {
  /** Which accepts[] entry to inspect. Defaults to the first Kite option, else index 0. */
  acceptIndex?: number;
}

function checkRequirements(req: Record<string, unknown>, path: string, out: Findings): KiteNetwork | undefined {
  if (req.scheme !== 'exact') {
    out.error('UNSUPPORTED_SCHEME', `Only the "exact" scheme is used by Kite x402 services, got ${JSON.stringify(req.scheme)}`, path + '.scheme');
  }
  const kite = findKiteNetwork(req.network);
  if (!kite) {
    out.error('NOT_KITE_NETWORK', `network ${JSON.stringify(req.network)} is not a Kite network (eip155:2366 mainnet or eip155:2368 testnet)`, path + '.network');
  } else if (req.network !== kite.network) {
    out.warning('NETWORK_ALIAS', `network ${JSON.stringify(req.network)} is an alias; x402 v2 expects the CAIP-2 id ${kite.network}`, path + '.network');
  }

  if (!isUintString(req.amount)) {
    out.error('INVALID_AMOUNT', 'amount must be a canonical decimal uint256 string in token base units', path + '.amount');
  } else if (req.amount === '0') {
    out.warning('ZERO_AMOUNT', 'amount is zero', path + '.amount');
  }

  if (!isAddress(req.asset)) {
    out.error('INVALID_ASSET', 'asset must be a 20-byte 0x address', path + '.asset');
  } else if (kite && !sameAddress(req.asset, kite.asset.address)) {
    out.error('ASSET_MISMATCH', `asset ${req.asset} is not the ${kite.name} settlement token ${kite.asset.symbol} (${kite.asset.address})`, path + '.asset');
  }

  if (!isAddress(req.payTo)) {
    out.error('INVALID_PAY_TO', 'payTo must be a 20-byte 0x address', path + '.payTo');
  } else if (ZERO_ADDRESS.test(req.payTo)) {
    out.error('ZERO_PAY_TO', 'payTo is the zero address; the draft registry placeholder was not replaced', path + '.payTo');
  }

  if (req.maxTimeoutSeconds !== undefined &&
      (typeof req.maxTimeoutSeconds !== 'number' || !Number.isSafeInteger(req.maxTimeoutSeconds) || req.maxTimeoutSeconds <= 0)) {
    out.error('INVALID_TIMEOUT', 'maxTimeoutSeconds must be a positive integer', path + '.maxTimeoutSeconds');
  }

  if (kite) {
    const extra = req.extra;
    if (extra === undefined) {
      out.warning('MISSING_EIP712_DOMAIN', `extra.name/extra.version are missing; payers need the ${kite.asset.symbol} EIP-712 domain ("${kite.asset.eip712.name}", "${kite.asset.eip712.version}") to sign`, path + '.extra');
    } else if (!isPlainObject(extra)) {
      out.error('INVALID_EXTRA', 'extra must be an object', path + '.extra');
    } else {
      if (extra.name !== undefined && extra.name !== kite.asset.eip712.name) {
        out.error('EIP712_NAME_MISMATCH', `extra.name ${JSON.stringify(extra.name)} differs from the ${kite.asset.symbol} domain name "${kite.asset.eip712.name}"; signatures over it will not verify`, path + '.extra.name');
      }
      if (extra.version !== undefined && String(extra.version) !== kite.asset.eip712.version) {
        out.error('EIP712_VERSION_MISMATCH', `extra.version ${JSON.stringify(extra.version)} differs from the ${kite.asset.symbol} domain version "${kite.asset.eip712.version}"`, path + '.extra.version');
      }
      if (extra.assetTransferMethod !== undefined && extra.assetTransferMethod !== 'eip-3009' && extra.assetTransferMethod !== 'eip3009') {
        out.warning('TRANSFER_METHOD', `extra.assetTransferMethod ${JSON.stringify(extra.assetTransferMethod)} is not eip-3009`, path + '.extra.assetTransferMethod');
      }
    }
  }
  return kite;
}


function checkResource(payload: Record<string, unknown>, out: Findings): void {
  const resource = payload.resource;
  if (resource === undefined) {
    out.error('MISSING_RESOURCE', 'resource is required and must name the paid URL', 'resource');
    return;
  }
  if (!isPlainObject(resource)) {
    out.error('INVALID_RESOURCE', 'resource must be an object with a url', 'resource');
    return;
  }
  if (resource.url === undefined) {
    out.error('MISSING_RESOURCE_URL', 'resource.url is required', 'resource.url');
  } else if (typeof resource.url !== 'string' || resource.url.trim() === '') {
    out.error('INVALID_RESOURCE_URL', 'resource.url must be an absolute http or https URL', 'resource.url');
  } else {
    let parsed: URL | undefined;
    try {
      parsed = new URL(resource.url);
    } catch {
      parsed = undefined;
    }
    if (!parsed || (parsed.protocol !== 'http:' && parsed.protocol !== 'https:')) {
      out.error('INVALID_RESOURCE_URL', 'resource.url must be an absolute http or https URL, got ' + JSON.stringify(resource.url), 'resource.url');
    }
  }
  if (resource.description !== undefined && typeof resource.description !== 'string') {
    out.error('INVALID_RESOURCE_DESCRIPTION', 'resource.description must be a string when present', 'resource.description');
  }
  if (resource.mimeType !== undefined && typeof resource.mimeType !== 'string') {
    out.error('INVALID_RESOURCE_MIME_TYPE', 'resource.mimeType must be a string when present', 'resource.mimeType');
  }
}

function checkDuplicateAccepts(accepts: unknown[], out: Findings): void {
  const seen = new Map<string, number>();
  accepts.forEach((entry, index) => {
    if (!isPlainObject(entry)) return;
    const { network, asset, payTo, amount } = entry;
    if (typeof network !== 'string' || typeof asset !== 'string' ||
        typeof payTo !== 'string' || typeof amount !== 'string') return;
    const key = [network.toLowerCase(), asset.toLowerCase(), payTo.toLowerCase(), amount].join('|');
    const first = seen.get(key);
    if (first === undefined) {
      seen.set(key, index);
    } else {
      out.warning('DUPLICATE_ACCEPT', `accepts[${index}] duplicates accepts[${first}] (same network, asset, payTo and amount); payers cannot tell the options apart`, `accepts[${index}]`);
    }
  });
}

/** Inspects a decoded PAYMENT-REQUIRED (PaymentRequired) JSON object. */
export function inspectChallengeObject(payload: unknown, options: ChallengeOptions = {}): ChallengeReport {
  const out = new Findings();
  if (!isPlainObject(payload)) {
    out.error('NOT_OBJECT', 'PAYMENT-REQUIRED must decode to a JSON object');
    return { ok: false, findings: out.items };
  }
  const version = payload.x402Version;
  if (version !== 2) {
    out.error('UNSUPPORTED_VERSION', `x402Version must be 2, got ${JSON.stringify(version)}`, 'x402Version');
  }
  checkResource(payload, out);
  checkExtensions(payload.extensions, out);
  const accepts = payload.accepts;
  if (!Array.isArray(accepts) || accepts.length === 0) {
    out.error('NO_ACCEPTS', 'accepts must be a non-empty array', 'accepts');
    return { ok: false, findings: out.items, ...(typeof version === 'number' ? { x402Version: version } : {}) };
  }
  checkDuplicateAccepts(accepts, out);

  let index = options.acceptIndex;
  if (index !== undefined) {
    if (!Number.isInteger(index) || index < 0 || index >= accepts.length) {
      out.error('ACCEPT_INDEX_RANGE', `accept index ${index} is outside accepts[0..${accepts.length - 1}]`);
      return { ok: false, findings: out.items };
    }
  } else {
    const kiteIndex = accepts.findIndex((a) => isPlainObject(a) && findKiteNetwork(a.network));
    index = kiteIndex >= 0 ? kiteIndex : 0;
    if (kiteIndex > 0) {
      out.warning('KITE_OPTION_NOT_FIRST', `The first Kite payment option is accepts[${kiteIndex}], not accepts[0]`, 'accepts');
    }
  }

  const chosen = accepts[index];
  if (!isPlainObject(chosen)) {
    out.error('INVALID_ACCEPT', `accepts[${index}] must be an object`, `accepts[${index}]`);
    return { ok: false, findings: out.items, acceptIndex: index };
  }
  const kite = checkRequirements(chosen, `accepts[${index}]`, out);
  const report: ChallengeReport = {
    ok: out.ok,
    findings: out.items,
    acceptIndex: index,
    requirements: chosen as PaymentRequirements,
  };
  if (typeof version === 'number') report.x402Version = version;
  if (kite) {
    report.kiteNetwork = kite.network;
    if (isUintString(chosen.amount) && sameAddress(chosen.asset, kite.asset.address)) {
      report.amountFormatted = formatUnits(BigInt(chosen.amount), kite.asset.decimals, kite.asset.symbol);
    }
  }
  return report;
}

/** Inspects a base64 PAYMENT-REQUIRED header value (or a "PAYMENT-REQUIRED: ..." line). */
export function inspectChallengeHeader(header: string, options: ChallengeOptions = {}): ChallengeReport {
  try {
    return inspectChallengeObject(decodeHeaderJson(header, 'payment-required'), options);
  } catch (error) {
    if (error instanceof DecodeError) {
      return { ok: false, findings: [{ severity: 'error', code: 'DECODE_FAILED', message: 'PAYMENT-REQUIRED: ' + error.message }] };
    }
    throw error;
  }
}
