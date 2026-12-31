import { recoverTypedDataAddress, type Hex } from 'viem';
import { decodeHeaderJson, DecodeError, isPlainObject } from './codec.js';
import { checkExtensions, Findings, type Finding } from './findings.js';
import { findKiteNetwork, sameAddress, type KiteNetwork } from './networks.js';
import { formatUnits, isAddress, isUintString, type PaymentRequirements } from './challenge.js';

export const EIP3009_TYPES = {
  TransferWithAuthorization: [
    { name: 'from', type: 'address' },
    { name: 'to', type: 'address' },
    { name: 'value', type: 'uint256' },
    { name: 'validAfter', type: 'uint256' },
    { name: 'validBefore', type: 'uint256' },
    { name: 'nonce', type: 'bytes32' },
  ],
} as const;

// secp256k1 group order and the EIP-2 low-s bound.
const SECP256K1_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const SECP256K1_HALF_N = SECP256K1_N >> 1n;
const BYTES32 = /^0x[0-9a-fA-F]{64}$/;
const SIGNATURE = /^0x[0-9a-fA-F]{130}$/;

export type PayloadLayout = 'x402-v2' | 'kite-flat-v-r-s';

export interface AuthorizationReport {
  ok: boolean;
  findings: Finding[];
  layout?: PayloadLayout;
  network?: string;
  kiteNetwork?: KiteNetwork['network'];
  payer?: string;
  /** Address recovered from the EIP-712 signature, when recovery succeeded. */
  recoveredSigner?: string;
  authorization?: {
    from: string;
    to: string;
    value: string;
    validAfter: string;
    validBefore: string;
    nonce: string;
  };
  signature?: string;
  amountFormatted?: string;
  /** The requirements the payer says it accepted (x402 v2 "accepted"). */
  accepted?: PaymentRequirements;
}

export interface AuthorizationOptions {
  /** Unix seconds used for the validity-window check. Defaults to now. */
  now?: number;
  /**
   * Warn EXPIRING_SOON when validBefore is this many seconds ahead or less.
   * Defaults to 60; set 0 to disable the warning.
   */
  expiringSoonSeconds?: number;
  /** Challenge requirements to compare the authorization against. */
  requirements?: PaymentRequirements;
}

interface ParsedSignature {
  signature: Hex;
  r: bigint;
  s: bigint;
  v: number;
}

function parseSignature(value: unknown, path: string, out: Findings): ParsedSignature | undefined {
  if (typeof value !== 'string' || !SIGNATURE.test(value)) {
    out.error('INVALID_SIGNATURE', 'signature must be 65 bytes of hex (r, s, v)', path);
    return undefined;
  }
  const r = BigInt('0x' + value.slice(2, 66));
  const s = BigInt('0x' + value.slice(66, 130));
  let v = parseInt(value.slice(130, 132), 16);
  if (v === 0 || v === 1) v += 27;
  if (r === 0n || r >= SECP256K1_N) out.error('INVALID_SIGNATURE_R', 'signature r is zero or outside the curve order', path);
  if (s === 0n || s >= SECP256K1_N) out.error('INVALID_SIGNATURE_S', 'signature s is zero or outside the curve order', path);
  else if (s > SECP256K1_HALF_N) out.error('HIGH_S_SIGNATURE', 'signature uses a high-s value, which EIP-2 and Kite verifiers reject as malleable', path);
  if (v !== 27 && v !== 28) out.error('INVALID_SIGNATURE_V', `signature v must be 27/28 (or 0/1), got ${parseInt(value.slice(130, 132), 16)}`, path);
  return { signature: value as Hex, r, s, v };
}

function timeField(value: unknown): bigint | undefined {
  if (typeof value === 'number') return Number.isSafeInteger(value) && value >= 0 ? BigInt(value) : undefined;
  if (isUintString(value)) return BigInt(value);
  return undefined;
}

/** Inspects a decoded PAYMENT-SIGNATURE (PaymentPayload) JSON object. */
export async function inspectAuthorizationObject(payload: unknown, options: AuthorizationOptions = {}): Promise<AuthorizationReport> {
  const out = new Findings();
  if (!isPlainObject(payload)) {
    out.error('NOT_OBJECT', 'PAYMENT-SIGNATURE must decode to a JSON object');
    return { ok: false, findings: out.items };
  }
  if (payload.x402Version !== 2) {
    out.error('UNSUPPORTED_VERSION', `x402Version must be 2, got ${JSON.stringify(payload.x402Version)}`, 'x402Version');
  }

  checkExtensions(payload.extensions, out);

  let layout: PayloadLayout;
  let network: unknown;
  let accepted: Record<string, unknown> | undefined;
  let auth: unknown;
  let signatureValue: unknown;
  let authPath: string;

  if (isPlainObject(payload.payload) || payload.accepted !== undefined) {
    layout = 'x402-v2';
    accepted = isPlainObject(payload.accepted) ? payload.accepted : undefined;
    if (!accepted) out.error('MISSING_ACCEPTED', 'accepted must be the PaymentRequirements entry the payer chose', 'accepted');
    network = accepted?.network;
    const inner = isPlainObject(payload.payload) ? payload.payload : undefined;
    if (!inner) out.error('MISSING_PAYLOAD', 'payload must contain the signature and authorization', 'payload');
    if (inner && (inner.permit2Authorization !== undefined || inner.delegation !== undefined)) {
      out.error('UNSUPPORTED_TRANSFER_METHOD', 'Only EIP-3009 authorizations are supported on Kite today', 'payload');
    }
    auth = inner?.authorization;
    signatureValue = inner?.signature;
    authPath = 'payload.authorization';
  } else {
    // Flat layout emitted by some Kite demos: scheme/network at the top level and v/r/s inside authorization.
    layout = 'kite-flat-v-r-s';
    network = payload.network;
    if (payload.scheme !== undefined && payload.scheme !== 'exact') {
      out.error('UNSUPPORTED_SCHEME', `scheme must be "exact", got ${JSON.stringify(payload.scheme)}`, 'scheme');
    }
    auth = payload.authorization;
    authPath = 'authorization';
    if (isPlainObject(auth) && typeof auth.r === 'string' && typeof auth.s === 'string') {
      const vNum = typeof auth.v === 'number' ? auth.v : NaN;
      if (/^0x[0-9a-fA-F]{64}$/.test(auth.r) && /^0x[0-9a-fA-F]{64}$/.test(auth.s) && Number.isInteger(vNum) && vNum >= 0 && vNum <= 255) {
        signatureValue = auth.r + auth.s.slice(2) + vNum.toString(16).padStart(2, '0');
      }
    }
    out.warning('FLAT_LAYOUT', 'Payload uses the flat scheme/network + v/r/s layout rather than the x402 v2 accepted/payload layout', undefined);
  }

  const report: AuthorizationReport = { ok: false, findings: out.items, layout };
  if (typeof network === 'string') report.network = network;
  if (accepted) report.accepted = accepted as PaymentRequirements;

  const kite = findKiteNetwork(network);
  if (!kite) {
    out.error('NOT_KITE_NETWORK', `network ${JSON.stringify(network)} is not a Kite network (eip155:2366 or eip155:2368)`);
  } else {
    report.kiteNetwork = kite.network;
  }

  if (!isPlainObject(auth)) {
    out.error('MISSING_AUTHORIZATION', 'EIP-3009 authorization is missing', authPath);
    return report;
  }

  const from = auth.from;
  const to = auth.to;
  if (!isAddress(from)) out.error('INVALID_FROM', 'authorization.from must be a 20-byte 0x address', authPath + '.from');
  if (!isAddress(to)) out.error('INVALID_TO', 'authorization.to must be a 20-byte 0x address', authPath + '.to');
  const value = isUintString(auth.value) ? BigInt(auth.value) : undefined;
  if (value === undefined) out.error('INVALID_VALUE', 'authorization.value must be a canonical decimal uint256 string', authPath + '.value');
  const validAfter = timeField(auth.validAfter);
  const validBefore = timeField(auth.validBefore);
  if (validAfter === undefined) out.error('INVALID_VALID_AFTER', 'authorization.validAfter must be a non-negative integer (unix seconds)', authPath + '.validAfter');
  if (validBefore === undefined) out.error('INVALID_VALID_BEFORE', 'authorization.validBefore must be a non-negative integer (unix seconds)', authPath + '.validBefore');
  if (typeof auth.nonce !== 'string' || !BYTES32.test(auth.nonce)) {
    out.error('INVALID_NONCE', 'authorization.nonce must be 32 bytes of hex', authPath + '.nonce');
  }

  if (typeof from === 'string') report.payer = from;
  if (isAddress(from) && isAddress(to) && value !== undefined && validAfter !== undefined && validBefore !== undefined &&
      typeof auth.nonce === 'string' && BYTES32.test(auth.nonce)) {
    report.authorization = {
      from, to, value: value.toString(), validAfter: validAfter.toString(), validBefore: validBefore.toString(), nonce: auth.nonce,
    };
    if (kite && sameAddress(accepted?.asset ?? kite.asset.address, kite.asset.address)) {
      report.amountFormatted = formatUnits(value, kite.asset.decimals, kite.asset.symbol);
    }
  }

  const now = BigInt(options.now ?? Math.floor(Date.now() / 1000));
  if (validAfter !== undefined && validAfter > now) {
    out.error('NOT_YET_VALID', `authorization is not valid before ${validAfter} (now ${now})`, authPath + '.validAfter');
  }
  if (validBefore !== undefined && validBefore <= now) {
    out.error('EXPIRED', `authorization expired at ${validBefore} (now ${now})`, authPath + '.validBefore');
  } else if (validBefore !== undefined) {
    const threshold = options.expiringSoonSeconds ?? 60;
    const remaining = validBefore - now;
    if (Number.isFinite(threshold) && threshold > 0 && remaining <= BigInt(Math.floor(threshold))) {
      out.warning('EXPIRING_SOON', `authorization expires in ${remaining}s at ${validBefore} (now ${now}); settle promptly or re-sign`, authPath + '.validBefore');
    }
  }
  if (validAfter !== undefined && validBefore !== undefined && validBefore <= validAfter) {
    out.error('EMPTY_VALIDITY_WINDOW', 'validBefore must be later than validAfter', authPath + '.validBefore');
  }

  const parsedSig = parseSignature(signatureValue, layout === 'x402-v2' ? 'payload.signature' : authPath, out);
  if (parsedSig) report.signature = parsedSig.signature;

  // Requirements comparison: explicit option wins, otherwise the payload's own "accepted".
  const requirements = options.requirements ?? (accepted as PaymentRequirements | undefined);
  if (requirements && report.authorization) {
    const reqPath = options.requirements ? 'challenge' : 'accepted';
    if (typeof requirements.network === 'string' && typeof network === 'string') {
      const a = findKiteNetwork(requirements.network)?.network ?? requirements.network;
      const b = findKiteNetwork(network)?.network ?? network;
      if (a !== b) out.error('NETWORK_MISMATCH', `payment is for ${network}, but the requirements ask for ${requirements.network}`, reqPath + '.network');
    }
    if (kite && isAddress(requirements.asset) && !sameAddress(requirements.asset, kite.asset.address)) {
      out.error('ASSET_MISMATCH', `requirements asset ${requirements.asset} is not ${kite.asset.symbol}`, reqPath + '.asset');
    }
    if (isAddress(requirements.payTo) && !sameAddress(requirements.payTo, report.authorization.to)) {
      out.error('RECIPIENT_MISMATCH', `authorization pays ${report.authorization.to}, but requirements payTo is ${requirements.payTo}`, authPath + '.to');
    }
    if (requirements.scheme !== undefined && requirements.scheme !== 'exact') {
      out.error('UNSUPPORTED_SCHEME', `requirements scheme ${JSON.stringify(requirements.scheme)} is not "exact"`, reqPath + '.scheme');
    }
    if (isUintString(requirements.amount)) {
      const required = BigInt(requirements.amount);
      const signed = BigInt(report.authorization.value);
      if (signed !== required) {
        out.error('VALUE_MISMATCH', `authorization value ${signed} does not equal the required amount ${required}`, authPath + '.value');
      }
    }
    if (typeof requirements.maxTimeoutSeconds === 'number' && validBefore !== undefined &&
        validBefore > now + BigInt(requirements.maxTimeoutSeconds) + 6n) {
      out.warning('VALIDITY_EXCEEDS_TIMEOUT', `validBefore is more than maxTimeoutSeconds (${requirements.maxTimeoutSeconds}s) ahead`, authPath + '.validBefore');
    }
  }
  if (options.requirements && accepted) {
    for (const field of ['network', 'asset', 'payTo', 'amount'] as const) {
      const a = options.requirements[field];
      const b = accepted[field];
      const equal = field === 'network'
        ? (findKiteNetwork(a)?.network ?? a) === (findKiteNetwork(b)?.network ?? b)
        : field === 'amount' ? a === b : sameAddress(a, b);
      if (a !== undefined && b !== undefined && !equal) {
        out.error('ACCEPTED_DIFFERS_FROM_CHALLENGE', `payload accepted.${field} ${JSON.stringify(b)} differs from the challenge ${JSON.stringify(a)}`, 'accepted.' + field);
      }
    }
  }

  if (parsedSig && kite && report.authorization && out.items.every((f) => !f.code.startsWith('INVALID_SIGNATURE') && f.code !== 'HIGH_S_SIGNATURE')) {
    const domainName = typeof accepted?.extra === 'object' && accepted.extra && typeof (accepted.extra as Record<string, unknown>).name === 'string'
      ? ((accepted.extra as Record<string, unknown>).name as string) : kite.asset.eip712.name;
    const domainVersion = typeof accepted?.extra === 'object' && accepted.extra && (accepted.extra as Record<string, unknown>).version !== undefined
      ? String((accepted.extra as Record<string, unknown>).version) : kite.asset.eip712.version;
    const verifyingContract = isAddress(accepted?.asset) ? accepted!.asset : kite.asset.address;
    try {
      const recovered = await recoverTypedDataAddress({
        domain: { name: domainName, version: domainVersion, chainId: kite.chainId, verifyingContract: verifyingContract as `0x${string}` },
        types: EIP3009_TYPES,
        primaryType: 'TransferWithAuthorization',
        message: {
          from: report.authorization.from as `0x${string}`,
          to: report.authorization.to as `0x${string}`,
          value: BigInt(report.authorization.value),
          validAfter: BigInt(report.authorization.validAfter),
          validBefore: BigInt(report.authorization.validBefore),
          nonce: report.authorization.nonce as `0x${string}`,
        },
        signature: parsedSig.signature,
      });
      report.recoveredSigner = recovered;
      if (!sameAddress(recovered, report.authorization.from)) {
        out.error('SIGNER_MISMATCH', `signature recovers ${recovered}, not authorization.from ${report.authorization.from}; wrong signer, domain, or altered fields`, 'signature');
      }
    } catch (error) {
      out.error('RECOVERY_FAILED', 'signature could not be recovered: ' + (error instanceof Error ? error.message.split('\n')[0] : String(error)), 'signature');
    }
  }

  report.ok = out.ok;
  return report;
}

/** Inspects a base64 PAYMENT-SIGNATURE header value (or a "PAYMENT-SIGNATURE: ..." line). */
export async function inspectAuthorizationHeader(header: string, options: AuthorizationOptions = {}): Promise<AuthorizationReport> {
  let decoded: unknown;
  try {
    decoded = decodeHeaderJson(header, 'payment-signature');
  } catch (error) {
    if (error instanceof DecodeError) {
      return { ok: false, findings: [{ severity: 'error', code: 'DECODE_FAILED', message: 'PAYMENT-SIGNATURE: ' + error.message }] };
    }
    throw error;
  }
  return inspectAuthorizationObject(decoded, options);
}
