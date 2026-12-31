import assert from 'node:assert/strict';
import test from 'node:test';
import { inspectAuthorizationHeader, inspectAuthorizationObject } from '../src/authorization.js';
import { encodeHeaderJson } from '../src/codec.js';
import { KITE_MAINNET, KITE_TESTNET } from '../src/networks.js';
import { challenge, flatPayload, MERCHANT, NOW, payer, signedPayment, stranger } from './fixtures.js';

const codes = (r: { findings: { code: string }[] }) => r.findings.map((f) => f.code);

test('a valid x402 v2 testnet payment recovers the payer', async () => {
  const { header } = await signedPayment();
  const report = await inspectAuthorizationHeader('payment-signature: ' + header, { now: NOW });
  assert.equal(report.ok, true, JSON.stringify(report.findings));
  assert.equal(report.layout, 'x402-v2');
  assert.equal(report.recoveredSigner?.toLowerCase(), payer.address.toLowerCase());
  assert.equal(report.amountFormatted, '0.001 pieUSD');
});

test('mainnet payments verify against the USDC.e domain', async () => {
  const { payload } = await signedPayment({ chain: KITE_MAINNET });
  const report = await inspectAuthorizationObject(payload, { now: NOW });
  assert.equal(report.ok, true, JSON.stringify(report.findings));
  assert.equal(report.amountFormatted, '0.001 USDC.e');
});

test('the flat Kite demo layout with v/r/s verifies with a warning', async () => {
  const { payload } = await signedPayment();
  const report = await inspectAuthorizationObject(flatPayload(payload), { now: NOW });
  assert.equal(report.ok, true, JSON.stringify(report.findings));
  assert.equal(report.layout, 'kite-flat-v-r-s');
  assert.ok(codes(report).includes('FLAT_LAYOUT'));
});

test('a signature from another key is a signer mismatch', async () => {
  const { payload } = await signedPayment({ signer: stranger });
  const report = await inspectAuthorizationObject(payload, { now: NOW });
  assert.equal(report.ok, false);
  assert.ok(codes(report).includes('SIGNER_MISMATCH'));
});

test('signing over the wrong EIP-712 domain is detected', async () => {
  const { payload } = await signedPayment({ domainName: 'USD Coin' });
  assert.ok(codes(await inspectAuthorizationObject(payload, { now: NOW })).includes('SIGNER_MISMATCH'));
});

test('tampering with the amount after signing is detected', async () => {
  const { payload } = await signedPayment();
  payload.payload.authorization.value = '2000000000000000';
  const report = await inspectAuthorizationObject(payload, { now: NOW });
  assert.ok(codes(report).includes('SIGNER_MISMATCH'));
  assert.ok(codes(report).includes('VALUE_MISMATCH'));
});

test('expired and not-yet-valid authorizations are errors', async () => {
  const expired = await signedPayment({ validBefore: NOW - 1 });
  assert.ok(codes(await inspectAuthorizationObject(expired.payload, { now: NOW })).includes('EXPIRED'));
  const future = await signedPayment({ validAfter: NOW + 10 });
  assert.ok(codes(await inspectAuthorizationObject(future.payload, { now: NOW })).includes('NOT_YET_VALID'));
});

test('comparison with a challenge catches recipient and amount differences', async () => {
  const { payload } = await signedPayment({ to: '0x3333333333333333333333333333333333333333' });
  const requirements = challenge(KITE_TESTNET).accepts[0] as never;
  const report = await inspectAuthorizationObject(payload, { now: NOW, requirements });
  assert.ok(codes(report).includes('RECIPIENT_MISMATCH'));

  const ok = await signedPayment();
  assert.equal((await inspectAuthorizationObject(ok.payload, { now: NOW, requirements })).ok, true);
  assert.equal(MERCHANT, ok.authorization.to);
});

test('a high-s signature is rejected as malleable', async () => {
  const { payload, signature } = await signedPayment();
  const n = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
  const s = BigInt('0x' + signature.slice(66, 130));
  const v = parseInt(signature.slice(130, 132), 16);
  const highS = signature.slice(0, 66) + (n - s).toString(16).padStart(64, '0') + (v === 27 ? 28 : 27).toString(16);
  payload.payload.signature = highS as typeof payload.payload.signature;
  assert.ok(codes(await inspectAuthorizationObject(payload, { now: NOW })).includes('HIGH_S_SIGNATURE'));
});

test('malformed payment headers fail cleanly', async () => {
  assert.ok(codes(await inspectAuthorizationHeader('%%%')).includes('DECODE_FAILED'));
  assert.ok(codes(await inspectAuthorizationObject({ x402Version: 2, accepted: {}, payload: {} })).includes('MISSING_AUTHORIZATION'));
  assert.ok(codes(await inspectAuthorizationHeader(encodeHeaderJson([1, 2]))).includes('NOT_OBJECT'));
});

test('a payment extensions object with object values passes', async () => {
  const { payload } = await signedPayment();
  const report = await inspectAuthorizationObject(
    { ...payload, extensions: { 'eip2612-gas-sponsoring': { info: {} } } }, { now: NOW });
  assert.equal(report.ok, true, JSON.stringify(report.findings));
  assert.ok(!codes(report).includes('INVALID_EXTENSIONS'));
  assert.ok(!codes(report).includes('INVALID_EXTENSION_VALUE'));
});

test('payment extensions must be an object, not an array or null', async () => {
  const { payload } = await signedPayment();
  for (const extensions of [[], null, 'x']) {
    const report = await inspectAuthorizationObject({ ...payload, extensions }, { now: NOW });
    assert.equal(report.ok, false, JSON.stringify(extensions));
    assert.ok(codes(report).includes('INVALID_EXTENSIONS'), JSON.stringify(extensions));
  }
});

test('a non-object payment extension value is a warning, not an error', async () => {
  const { payload } = await signedPayment();
  const report = await inspectAuthorizationObject(
    { ...payload, extensions: { custom: 1 } }, { now: NOW });
  assert.equal(report.ok, true, JSON.stringify(report.findings));
  const finding = report.findings.find((f) => f.code === 'INVALID_EXTENSION_VALUE');
  assert.equal(finding?.severity, 'warning');
  assert.equal(finding?.path, 'extensions.custom');
});

test('an authorization expiring within the default 60s threshold warns but stays ok', async () => {
  const soon = await signedPayment({ validBefore: NOW + 30 });
  const report = await inspectAuthorizationObject(soon.payload, { now: NOW });
  assert.equal(report.ok, true, JSON.stringify(report.findings));
  const finding = report.findings.find((f) => f.code === 'EXPIRING_SOON');
  assert.ok(finding);
  assert.equal(finding.severity, 'warning');
  assert.match(finding.message, /expires in 30s/);
});

test('no EXPIRING_SOON beyond the threshold, at a custom threshold, or when disabled', async () => {
  const later = await signedPayment({ validBefore: NOW + 3600 });
  assert.equal(codes(await inspectAuthorizationObject(later.payload, { now: NOW })).includes('EXPIRING_SOON'), false);

  const soon = await signedPayment({ validBefore: NOW + 30 });
  assert.equal(
    codes(await inspectAuthorizationObject(soon.payload, { now: NOW, expiringSoonSeconds: 10 })).includes('EXPIRING_SOON'),
    false,
  );
  assert.ok(
    codes(await inspectAuthorizationObject(soon.payload, { now: NOW, expiringSoonSeconds: 30 })).includes('EXPIRING_SOON'),
  );
  assert.equal(
    codes(await inspectAuthorizationObject(soon.payload, { now: NOW, expiringSoonSeconds: 0 })).includes('EXPIRING_SOON'),
    false,
  );
});

test('an already-expired authorization reports EXPIRED, not EXPIRING_SOON', async () => {
  const expired = await signedPayment({ validBefore: NOW - 1 });
  const found = codes(await inspectAuthorizationObject(expired.payload, { now: NOW }));
  assert.ok(found.includes('EXPIRED'));
  assert.equal(found.includes('EXPIRING_SOON'), false);
});
