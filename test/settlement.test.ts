import assert from 'node:assert/strict';
import test from 'node:test';
import { encodeHeaderJson } from '../src/codec.js';
import { inspectSettlementHeader, inspectSettlementObject } from '../src/settlement.js';
import { inspectAuthorizationHeader } from '../src/authorization.js';
import { settlementPaymentRef } from '../src/settlement.js';
import { KITE_MAINNET, KITE_TESTNET } from '../src/networks.js';
import { NOW, payer, signedPayment } from './fixtures.js';

const TX = '0x' + '11'.repeat(32);

function settled(overrides: Record<string, unknown> = {}) {
  return {
    success: true,
    transaction: TX,
    network: KITE_TESTNET.network,
    payer: payer.address,
    amount: '1000000000000000',
    ...overrides,
  };
}

test('a successful Kite settlement response is accepted', () => {
  const report = inspectSettlementObject(settled());
  assert.equal(report.ok, true, JSON.stringify(report.findings));
  assert.equal(report.transaction, TX);
  assert.equal(report.kiteNetwork, 'eip155:2368');
});

test('a base64 PAYMENT-RESPONSE header and header line decode', () => {
  const header = encodeHeaderJson(settled({ network: KITE_MAINNET.network, amount: '1000' }));
  const direct = inspectSettlementHeader(header);
  assert.equal(direct.ok, true, JSON.stringify(direct.findings));
  const line = inspectSettlementHeader('PAYMENT-RESPONSE: ' + header);
  assert.equal(line.ok, true, JSON.stringify(line.findings));
  assert.equal(line.kiteNetwork, 'eip155:2366');
});

test('a failed settlement without a broadcast hash is reported as failed', () => {
  const report = inspectSettlementObject({
    success: false,
    errorReason: 'insufficient_funds',
    transaction: '',
    network: '',
  });
  assert.equal(report.ok, false);
  assert.ok(report.findings.some((f) => f.code === 'SETTLEMENT_FAILED'));
  assert.ok(!report.findings.some((f) => f.code === 'EMPTY_TRANSACTION'));
});

test('settlement_pending requires the broadcast transaction hash', () => {
  const report = inspectSettlementObject({
    success: false,
    errorReason: 'settlement_pending',
    transaction: '',
    network: KITE_TESTNET.network,
  });
  assert.ok(report.findings.some((f) => f.code === 'PENDING_WITHOUT_TRANSACTION'));
  assert.ok(report.findings.some((f) => f.code === 'SETTLEMENT_PENDING'));
});

test('a successful settlement with an empty or malformed hash is rejected', () => {
  const empty = inspectSettlementObject(settled({ transaction: '' }));
  assert.ok(empty.findings.some((f) => f.code === 'EMPTY_TRANSACTION'));
  const bad = inspectSettlementObject(settled({ transaction: '0x1234' }));
  assert.ok(bad.findings.some((f) => f.code === 'INVALID_TRANSACTION'));
});

test('non-Kite networks and malformed fields are errors', () => {
  const foreign = inspectSettlementObject(settled({ network: 'eip155:8453' }));
  assert.ok(foreign.findings.some((f) => f.code === 'NOT_KITE_NETWORK'));
  const bad = inspectSettlementObject(settled({ success: 'yes', payer: '0x123', amount: '01' }));
  assert.ok(bad.findings.some((f) => f.code === 'INVALID_SUCCESS'));
  assert.ok(bad.findings.some((f) => f.code === 'INVALID_PAYER'));
  assert.ok(bad.findings.some((f) => f.code === 'INVALID_AMOUNT'));
});

test('settlement is compared with the payment authorization it settles', async () => {
  const { header } = await signedPayment();
  const payment = await inspectAuthorizationHeader(header, { now: NOW });
  assert.ok(payment.authorization);
  const ref = settlementPaymentRef(payment);

  const match = inspectSettlementObject(settled(), { payment: ref });
  assert.equal(match.ok, true, JSON.stringify(match.findings));

  const mismatch = inspectSettlementObject(settled({
    payer: '0x3333333333333333333333333333333333333333',
    network: KITE_MAINNET.network,
    amount: '1000',
  }), { payment: ref });
  const codes = mismatch.findings.map((f) => f.code);
  assert.ok(codes.includes('PAYER_MISMATCH'));
  assert.ok(codes.includes('NETWORK_MISMATCH'));
  assert.ok(codes.includes('AMOUNT_MISMATCH'));
});

test('malformed settlement headers fail cleanly', () => {
  const report = inspectSettlementHeader('not-base64!');
  assert.equal(report.ok, false);
  assert.equal(report.findings[0]?.code, 'DECODE_FAILED');
});
