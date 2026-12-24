import { privateKeyToAccount } from 'viem/accounts';
import { EIP3009_TYPES } from '../src/authorization.js';
import { encodeHeaderJson } from '../src/codec.js';
import { KITE_MAINNET, KITE_TESTNET, type KiteNetwork } from '../src/networks.js';

// Well-known Hardhat/Anvil test keys. Never funded on Kite; used only to sign fixtures.
export const payer = privateKeyToAccount('0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80');
export const stranger = privateKeyToAccount('0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d');
export const MERCHANT = '0x2222222222222222222222222222222222222222';
export const NOW = 1_798_083_000;

export function challenge(chain: KiteNetwork = KITE_TESTNET, overrides: Record<string, unknown> = {}) {
  return {
    x402Version: 2,
    resource: { url: 'https://seller.example/v1/forecast' },
    accepts: [{
      scheme: 'exact',
      network: chain.network,
      asset: chain.asset.address,
      amount: chain === KITE_MAINNET ? '1000' : '1000000000000000',
      payTo: MERCHANT,
      maxTimeoutSeconds: 60,
      extra: { name: chain.asset.eip712.name, version: chain.asset.eip712.version },
      ...overrides,
    }],
  };
}

export interface AuthOverrides {
  to?: string;
  value?: string;
  validAfter?: number;
  validBefore?: number;
  signer?: typeof payer;
  domainName?: string;
  chain?: KiteNetwork;
}

export async function signedPayment(o: AuthOverrides = {}) {
  const chain = o.chain ?? KITE_TESTNET;
  const signer = o.signer ?? payer;
  const authorization = {
    from: payer.address,
    to: o.to ?? MERCHANT,
    value: BigInt(o.value ?? (chain === KITE_MAINNET ? '1000' : '1000000000000000')),
    validAfter: BigInt(o.validAfter ?? 0),
    validBefore: BigInt(o.validBefore ?? NOW + 60),
    nonce: ('0x' + 'ab'.repeat(32)) as `0x${string}`,
  };
  const signature = await signer.signTypedData({
    domain: {
      name: o.domainName ?? chain.asset.eip712.name,
      version: chain.asset.eip712.version,
      chainId: chain.chainId,
      verifyingContract: chain.asset.address,
    },
    types: EIP3009_TYPES,
    primaryType: 'TransferWithAuthorization',
    message: authorization,
  });
  const accepted = (challenge(chain).accepts[0]) as Record<string, unknown>;
  const payload = {
    x402Version: 2,
    accepted,
    payload: {
      signature,
      authorization: {
        from: authorization.from,
        to: authorization.to,
        value: authorization.value.toString(),
        validAfter: authorization.validAfter.toString(),
        validBefore: authorization.validBefore.toString(),
        nonce: authorization.nonce,
      },
    },
  };
  return { payload, header: encodeHeaderJson(payload), signature, authorization };
}

export function flatPayload(payload: Awaited<ReturnType<typeof signedPayment>>['payload'], chain: KiteNetwork = KITE_TESTNET) {
  const sig = payload.payload.signature;
  const a = payload.payload.authorization;
  return {
    x402Version: 2,
    scheme: 'exact',
    network: chain.network,
    authorization: { ...a, v: parseInt(sig.slice(130, 132), 16), r: sig.slice(0, 66), s: '0x' + sig.slice(66, 130) },
  };
}
