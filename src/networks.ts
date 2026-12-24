/**
 * Kite chain and settlement-token constants.
 *
 * Values match the Kite x402 service registry and the Kite x402 Explorer
 * (src/types/kite.ts): mainnet eip155:2366 settles in USDC.e (6 decimals),
 * testnet eip155:2368 settles in pieUSD (18 decimals). The EIP-712 domain
 * name/version are the token contract's, which payers sign over.
 */

export interface KiteNetwork {
  /** Canonical CAIP-2 id. */
  readonly network: 'eip155:2366' | 'eip155:2368';
  readonly name: 'mainnet' | 'testnet';
  readonly chainId: number;
  readonly rpcUrl: string;
  readonly explorerUrl: string;
  readonly asset: {
    readonly address: `0x${string}`;
    readonly symbol: 'USDC.e' | 'pieUSD';
    readonly decimals: number;
    readonly eip712: { readonly name: string; readonly version: string };
  };
}

export const KITE_MAINNET: KiteNetwork = Object.freeze({
  network: 'eip155:2366',
  name: 'mainnet',
  chainId: 2366,
  rpcUrl: 'https://rpc.gokite.ai',
  explorerUrl: 'https://kitescan.ai',
  asset: Object.freeze({
    address: '0x7aB6f3ed87C42eF0aDb67Ed95090f8bF5240149e',
    symbol: 'USDC.e',
    decimals: 6,
    eip712: Object.freeze({ name: 'Bridged USDC (Kite AI)', version: '2' }),
  }),
} as const);

export const KITE_TESTNET: KiteNetwork = Object.freeze({
  network: 'eip155:2368',
  name: 'testnet',
  chainId: 2368,
  rpcUrl: 'https://rpc-testnet.gokite.ai',
  explorerUrl: 'https://testnet.kitescan.ai',
  asset: Object.freeze({
    address: '0x38129cf4CE5E183eFF248F42A7D345Bb1B47621A',
    symbol: 'pieUSD',
    decimals: 18,
    eip712: Object.freeze({ name: 'pieUSD', version: '1' }),
  }),
} as const);

export const KITE_NETWORKS: readonly KiteNetwork[] = Object.freeze([KITE_MAINNET, KITE_TESTNET]);

/** Resolves a CAIP-2 id or the "mainnet"/"testnet" alias to a Kite network. */
export function findKiteNetwork(value: unknown): KiteNetwork | undefined {
  if (typeof value !== 'string') return undefined;
  return KITE_NETWORKS.find((n) => n.network === value || n.name === value);
}

export function sameAddress(a: unknown, b: unknown): boolean {
  return typeof a === 'string' && typeof b === 'string' && a.toLowerCase() === b.toLowerCase();
}
