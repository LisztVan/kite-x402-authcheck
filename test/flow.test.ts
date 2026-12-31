import assert from 'node:assert/strict';
import test from 'node:test';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { encodeHeaderJson } from '../src/codec.js';
import { inspectFlow } from '../src/flow.js';
import { KITE_MAINNET, KITE_TESTNET } from '../src/networks.js';
import { challenge, NOW, payer, signedPayment } from './fixtures.js';

const cli = fileURLToPath(new URL('../src/cli.ts', import.meta.url));
const tsx = fileURLToPath(new URL('../node_modules/tsx/dist/cli.mjs', import.meta.url));

function run(args: string[]) {
  const result = spawnSync(process.execPath, [tsx, cli, ...args], { encoding: 'utf8' });
  return { code: result.status, stdout: result.stdout, stderr: result.stderr };
}

function settlement(overrides: Record<string, unknown> = {}) {
  return {
    success: true,
    transaction: '0x' + '11'.repeat(32),
    network: KITE_TESTNET.network,
    payer: payer.address,
    amount: '1000000000000000',
    ...overrides,
  };
}

test('flow accepts a matching challenge, payment, and settlement', async () => {
  const payment = await signedPayment();
  const report = await inspectFlow({
    challenge: encodeHeaderJson(challenge(KITE_TESTNET)),
    payment: payment.header,
    settlement: encodeHeaderJson(settlement()),
  }, { now: NOW });
  assert.equal(report.ok, true, JSON.stringify(report.findings));
  assert.equal(report.challenge.ok, true);
  assert.equal(report.payment.ok, true);
  assert.equal(report.settlement.ok, true);
  assert.deepEqual(report.findings, []);
});

test('flow flags a settlement amount that matches the payment but not the challenge', async () => {
  const payment = await signedPayment({ value: '2000000000000000' });
  const report = await inspectFlow({
    challenge: challenge(KITE_TESTNET),
    payment: payment.payload,
    settlement: settlement({ amount: '2000000000000000' }),
  }, { now: NOW });
  assert.equal(report.ok, false);
  assert.ok(report.payment.findings.some((f) => f.code === 'VALUE_MISMATCH'));
  assert.ok(report.findings.some((f) => f.code === 'SETTLEMENT_CHALLENGE_AMOUNT_MISMATCH'));
  assert.equal(report.settlement.findings.some((f) => f.code === 'AMOUNT_MISMATCH'), false);
});

test('flow flags a settlement network that differs from the challenge', async () => {
  const payment = await signedPayment();
  const report = await inspectFlow({
    challenge: encodeHeaderJson(challenge(KITE_TESTNET)),
    payment: payment.header,
    settlement: encodeHeaderJson(settlement({ network: KITE_MAINNET.network })),
  }, { now: NOW });
  assert.equal(report.ok, false);
  assert.ok(report.findings.some((f) => f.code === 'SETTLEMENT_CHALLENGE_NETWORK_MISMATCH'));
});

test('flow flags a successful settlement of a payment with authorization errors', async () => {
  const bad = await signedPayment({ to: '0x3333333333333333333333333333333333333333' });
  const report = await inspectFlow({
    challenge: encodeHeaderJson(challenge(KITE_TESTNET)),
    payment: bad.header,
    settlement: encodeHeaderJson(settlement()),
  }, { now: NOW });
  assert.equal(report.payment.ok, false);
  assert.equal(report.settlement.success, true);
  assert.ok(report.findings.some((f) => f.code === 'SETTLED_INVALID_PAYMENT'));
});

test('flow command prints a combined verdict and exits 0 for a matching flow', async () => {
  const payment = await signedPayment();
  const result = run([
    'flow',
    '--challenge', encodeHeaderJson(challenge(KITE_TESTNET)),
    '--payment', payment.header,
    '--settlement', encodeHeaderJson(settlement()),
    '--at', String(NOW),
  ]);
  assert.equal(result.code, 0, result.stdout + result.stderr);
  assert.match(result.stdout, /Payment flow: OK/);
});

test('flow command exits 2 when a required header is missing', () => {
  const result = run(['flow', '--challenge', encodeHeaderJson(challenge(KITE_TESTNET))]);
  assert.equal(result.code, 2);
  assert.match(result.stderr, /flow needs --challenge, --payment, and --settlement/);
});

test('flow command returns JSON and exit 1 when the settlement amount misses the challenge', async () => {
  const payment = await signedPayment({ value: '2000000000000000' });
  const result = run([
    'flow',
    '--challenge', encodeHeaderJson(challenge(KITE_TESTNET)),
    '--payment', payment.header,
    '--settlement', encodeHeaderJson(settlement({ amount: '2000000000000000' })),
    '--at', String(NOW),
    '--json',
  ]);
  assert.equal(result.code, 1, result.stdout + result.stderr);
  const report = JSON.parse(result.stdout);
  assert.equal(report.ok, false);
  assert.ok(report.findings.some((f: { code: string }) => f.code === 'SETTLEMENT_CHALLENGE_AMOUNT_MISMATCH'));
});

test('flow passes the expiring-soon threshold through to the payment check', async () => {
  const payment = await signedPayment({ validBefore: NOW + 30 });
  const input = {
    challenge: challenge(KITE_TESTNET),
    payment: payment.payload,
    settlement: settlement(),
  };
  const warned = await inspectFlow(input, { now: NOW });
  assert.equal(warned.ok, true, JSON.stringify(warned.payment.findings));
  assert.ok(warned.payment.findings.some((f) => f.code === 'EXPIRING_SOON'));

  const disabled = await inspectFlow(input, { now: NOW, expiringSoonSeconds: 0 });
  assert.equal(disabled.payment.findings.some((f) => f.code === 'EXPIRING_SOON'), false);
});
