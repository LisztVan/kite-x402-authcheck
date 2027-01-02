# kite-x402-authcheck

Offline checks for **Kite x402** payment challenges and signed payment authorizations.

Kite services that follow the [x402](https://www.x402.org) protocol answer unpaid
requests with `402 Payment Required` and a base64 `PAYMENT-REQUIRED` header. The
buyer (for example a Kite Passport agent) signs an EIP-3009
`TransferWithAuthorization` and retries with a base64 `PAYMENT-SIGNATURE` header.
When a payment is rejected, it is often hard to tell *why*: wrong network, wrong
token, wrong recipient, a non-canonical amount, an expired validity window, a
signature over the wrong EIP-712 domain, or a malleable high-s signature.

`kite-x402-authcheck` decodes both headers locally and explains each problem with
a stable code. It never contacts a facilitator, RPC node, or wallet, and it never
needs a private key.

## Relationship to KiteAI

- Knows both Kite networks: `eip155:2366` (mainnet, USDC.e, 6 decimals) and
  `eip155:2368` (testnet, pieUSD, 18 decimals), including their settlement token
  addresses and EIP-712 domains, as published by
  [`gokite-ai/kite-x402-services`](https://github.com/gokite-ai/kite-x402-services).
- Recovers the EIP-712 signer of the EIP-3009 authorization with the Kite token
  domain (`Bridged USDC (Kite AI)` v2 on mainnet, `pieUSD` v1 on testnet) and
  checks it equals `authorization.from`.
- Understands the x402 v2 `accepted`/`payload.signature` layout and the flat
  `scheme`/`network` + `v`/`r`/`s` layout emitted by some Kite demos.
- The public Kite facilitator `https://facilitator.pieverse.io/v2/supported`
  advertises x402 v2 `exact` on both Kite networks (checked read-only on
  2026-12-24).

## Install and run

Requires Node.js 20 or newer.

```bash
npm install
npm run build

# Inspect a 402 challenge (base64 header value, "PAYMENT-REQUIRED: ..." line, file, or - for stdin)
node dist/cli.js challenge "<base64 PAYMENT-REQUIRED>"

# Inspect a signed payment, optionally comparing it with the challenge it answers
node dist/cli.js payment "<base64 PAYMENT-SIGNATURE>" --challenge "<base64 PAYMENT-REQUIRED>"

# Inspect a settlement response, optionally comparing it with the payment it settles
node dist/cli.js settlement "<base64 PAYMENT-RESPONSE>" --payment "<base64 PAYMENT-SIGNATURE>"

# Inspect one payment attempt end to end: challenge, authorization, and settlement
node dist/cli.js flow --challenge "<base64 PAYMENT-REQUIRED>" --payment "<base64 PAYMENT-SIGNATURE>" --settlement "<base64 PAYMENT-RESPONSE>"

# Inspect several payment attempts, flag a reused EIP-3009 nonce, and total amounts per network+asset
node dist/cli.js batch attempts.json

# Machine-readable output
node dist/cli.js payment payment.txt --json

# Show the built-in Kite network constants
node dist/cli.js networks
```

Exit codes: `0` no errors, `1` errors found, `2` usage error. Warnings alone keep exit code `0`.

## Example

```text
$ node dist/cli.js payment fixtures/payment-wrong-recipient.txt --challenge fixtures/challenge.txt
Payment authorization: PROBLEMS FOUND
  layout:   x402-v2
  network:  eip155:2368
  from:     0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266
  to:       0x3333333333333333333333333333333333333333
  value:    1000000000000000 = 0.001 pieUSD
  window:   0 .. 1893456000
  nonce:    0xabababababababababababababababababababababababababababababababab
  signer:   0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266
  [error] RECIPIENT_MISMATCH (payload.authorization.to): authorization pays 0x3333333333333333333333333333333333333333, but requirements payTo is 0x2222222222222222222222222222222222222222
  [warning] VALIDITY_EXCEEDS_TIMEOUT (payload.authorization.validBefore): validBefore is more than maxTimeoutSeconds (60s) ahead
```

The example authorizations stay valid until 2030 so the fixtures do not
expire, which is why the `VALIDITY_EXCEEDS_TIMEOUT` warning appears; a real
authorization should use a window close to the challenge timeout. The other
shipped fixtures cover the remaining commands:

```bash
node dist/cli.js payment fixtures/payment.txt --challenge fixtures/challenge.txt   # OK, exit 0
node dist/cli.js settlement fixtures/settlement.txt --payment fixtures/payment.txt
node dist/cli.js flow --challenge fixtures/challenge.txt --payment fixtures/payment.txt --settlement fixtures/settlement.txt
node dist/cli.js batch fixtures/batch.json
```

## Checks

| Area | Codes |
| --- | --- |
| Header decoding | `DECODE_FAILED`, `NOT_OBJECT` |
| Challenge | `MISSING_RESOURCE`, `INVALID_RESOURCE`, `MISSING_RESOURCE_URL`, `INVALID_RESOURCE_URL`, `INVALID_RESOURCE_DESCRIPTION`, `INVALID_RESOURCE_MIME_TYPE`, `UNSUPPORTED_VERSION`, `NO_ACCEPTS`, `UNSUPPORTED_SCHEME`, `NOT_KITE_NETWORK`, `NETWORK_ALIAS`, `INVALID_AMOUNT`, `ZERO_AMOUNT`, `INVALID_ASSET`, `ASSET_MISMATCH`, `INVALID_PAY_TO`, `ZERO_PAY_TO`, `INVALID_TIMEOUT`, `MISSING_EIP712_DOMAIN`, `EIP712_NAME_MISMATCH`, `EIP712_VERSION_MISMATCH`, `KITE_OPTION_NOT_FIRST`, `ACCEPT_INDEX_RANGE`, `DUPLICATE_ACCEPT`, `INVALID_EXTENSIONS`, `INVALID_EXTENSION_VALUE` |
| Payment authorization | `MISSING_ACCEPTED`, `MISSING_PAYLOAD`, `MISSING_AUTHORIZATION`, `UNSUPPORTED_TRANSFER_METHOD`, `FLAT_LAYOUT`, `INVALID_FROM`, `INVALID_TO`, `INVALID_VALUE`, `INVALID_VALID_AFTER`, `INVALID_VALID_BEFORE`, `INVALID_NONCE`, `NOT_YET_VALID`, `EXPIRED`, `EXPIRING_SOON`, `EMPTY_VALIDITY_WINDOW`, `INVALID_SIGNATURE`, `INVALID_SIGNATURE_R`, `INVALID_SIGNATURE_S`, `INVALID_SIGNATURE_V`, `HIGH_S_SIGNATURE`, `SIGNER_MISMATCH`, `RECOVERY_FAILED`, `INVALID_EXTENSIONS`, `INVALID_EXTENSION_VALUE` |
| Payment vs. requirements | `NETWORK_MISMATCH`, `RECIPIENT_MISMATCH`, `VALUE_MISMATCH`, `VALIDITY_EXCEEDS_TIMEOUT`, `ACCEPTED_DIFFERS_FROM_CHALLENGE` |
| Settlement response | `INVALID_SUCCESS`, `SETTLEMENT_FAILED`, `SETTLEMENT_PENDING`, `INVALID_ERROR_REASON`, `INVALID_ERROR_MESSAGE`, `SUCCESS_WITH_ERROR_REASON`, `FAILURE_WITHOUT_REASON`, `MISSING_TRANSACTION`, `INVALID_TRANSACTION`, `EMPTY_TRANSACTION`, `PENDING_WITHOUT_TRANSACTION`, `MISSING_NETWORK`, `INVALID_NETWORK`, `EMPTY_NETWORK`, `INVALID_PAYER`, `INVALID_AMOUNT`, `INVALID_EXTENSIONS`, `PAYER_MISMATCH`, `NETWORK_MISMATCH`, `AMOUNT_MISMATCH` |
| End-to-end flow | `SETTLEMENT_CHALLENGE_NETWORK_MISMATCH`, `SETTLEMENT_CHALLENGE_AMOUNT_MISMATCH`, `SETTLED_INVALID_PAYMENT`, `SETTLED_INVALID_CHALLENGE` |
| Batch attempts | `BATCH_NOT_ARRAY`, `BATCH_EMPTY`, `BATCH_ATTEMPT_INVALID`, `DUPLICATE_NONCE` |

## Library

```ts
import { inspectChallengeHeader, inspectAuthorizationHeader, inspectSettlementHeader, inspectFlow } from 'kite-x402-authcheck';

const challenge = inspectChallengeHeader(paymentRequiredHeader);
const payment = await inspectAuthorizationHeader(paymentSignatureHeader, {
  requirements: challenge.requirements,
});
console.log(payment.ok, payment.findings);
```

## Tests

```bash
npm test        # builds with tsc, then runs node --test
npm run typecheck
```

Tests sign real EIP-3009 authorizations with well-known public test keys
(Hardhat/Anvil accounts) that are not funded on Kite. No network access is used.

## Limitations

- Offline only: it does not check on-chain nonce usage (`authorizationState`),
  balances, or facilitator decisions. A passing report means the payload is
  well-formed and correctly signed, not that settlement will succeed.
- Permit2 and ERC-7710 payment payloads are reported as unsupported.
- Treat `PAYMENT-SIGNATURE` values as sensitive payment authorizations; the tool
  prints authorization fields but never signatures' private material (there is none).

## License

MIT
