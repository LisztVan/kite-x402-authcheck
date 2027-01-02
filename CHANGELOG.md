# Changelog

## 0.10.0 — 2027-01-02

- Complete the shipped fixtures: re-sign the example payments with a validity window to 2030 (the old ones had expired, so the README example reported EXPIRED), and add fixtures/settlement.txt and fixtures/batch.json so every CLI command has a working example.
- Align the README example output with the actual CLI output and add shipped-fixture tests that fail if the fixtures expire or the documented output drifts again.

## 0.9.0 — 2027-01-01

- Warn DUPLICATE_ACCEPT when two accepts[] options share the same network, asset, payTo and amount (address casing ignored), so redundant payment options are flagged instead of silently offered twice.

## 0.8.0 — 2026-12-31

- Warn EXPIRING_SOON when an authorization's validBefore is within a configurable threshold (default 60 seconds), so a payment about to lapse is flagged before settlement instead of failing as EXPIRED.
- Configure it with the expiringSoonSeconds option (0 disables), the flow option of the same name, or --expiring-soon on the payment and flow CLI commands.

## 0.7.0 — 2026-12-30

- Add a batch summary: ok/failed counts plus per network+asset totals of the challenge amounts in base units.
- Attempts without a usable network, asset, and amount are counted as unclassified instead of entering a total.
- Print the summary in the batch CLI output; it is also part of the JSON report.

## 0.6.0 — 2026-12-29

- Validate x402 extensions on the challenge and payment headers, matching the settlement check.
- Report INVALID_EXTENSIONS when extensions is present but not an object, and INVALID_EXTENSION_VALUE as a warning when an extension value is not an object.

## 0.5.0 — 2026-12-28

- Validate the x402 v2 challenge resource: require resource.url and reject non-http(s) URLs.
- Report INVALID_RESOURCE_DESCRIPTION and INVALID_RESOURCE_MIME_TYPE when those optional fields are not strings.

## 0.4.0 — 2026-12-27

- Add a batch check for several challenge, payment, and settlement attempts.
- Report DUPLICATE_NONCE when the same payer reuses an EIP-3009 nonce across attempts on the same network.
- Add the batch CLI command with human and JSON output.

## 0.3.0 — 2026-12-26

- Add an end-to-end flow check across a PAYMENT-REQUIRED challenge, a PAYMENT-SIGNATURE authorization, and a PAYMENT-RESPONSE settlement.
- Compare the settlement network and amount with the challenge, which the pairwise settlement check does not do.
- Report SETTLED_INVALID_PAYMENT when a settlement claims success for an authorization that fails offline checks.
- Add the flow CLI command with human and JSON output.

## 0.2.0 — 2026-12-25

- Decode and validate x402 v2 PAYMENT-RESPONSE settlement results: success flag, transaction hash, CAIP-2 Kite network, payer, and settled amount.
- Distinguish a failed settlement with no broadcast hash from settlement_pending, which must carry the broadcast hash.
- Compare a settlement response with the payment authorization it settles (payer, network, and amount).
- Add the settlement CLI command with human and JSON output.


## 0.1.0 — 2026-12-24

- Decode base64 / base64url `PAYMENT-REQUIRED` and `PAYMENT-SIGNATURE` headers, including header lines and JSON files.
- Validate Kite x402 v2 challenge requirements: scheme, network, canonical amount, Kite settlement asset, payTo, timeout, and EIP-712 domain hints.
- Validate EIP-3009 payment authorizations in the x402 v2 layout and the flat Kite demo layout.
- Recover the EIP-712 signer with the Kite token domain and compare it with `authorization.from`.
- Check validity windows, canonical low-s signatures, and compare payments with challenge requirements.
- CLI with human and JSON output and documented exit codes.
