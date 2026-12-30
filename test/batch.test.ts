import assert from 'node:assert/strict';
import test from 'node:test';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { EIP3009_TYPES } from '../src/authorization.js';
import { inspectBatch } from '../src/batch.js';
import { KITE_MAINNET, KITE_TESTNET } from '../src/networks.js';
import { challenge, NOW, payer, MERCHANT, signedPayment } from './fixtures.js';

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

async function paymentWithNonce(nonce: string) {
  const signed = await signedPayment();
  const authorization = {
    from: payer.address,
    to: MERCHANT,
    value: 1000000000000000n,
    validAfter: 0n,
    validBefore: BigInt(NOW + 60),
    nonce: nonce as `0x${string}`,
  };
  const signature = await payer.signTypedData({
    domain: {
      name: KITE_TESTNET.asset.eip712.name,
      version: KITE_TESTNET.asset.eip712.version,
      chainId: KITE_TESTNET.chainId,
      verifyingContract: KITE_TESTNET.asset.address,
    },
    types: EIP3009_TYPES,
    primaryType: 'TransferWithAuthorization',
    message: authorization,
  });
  return {
    ...signed.payload,
    payload: {
      signature,
      authorization: {
        from: authorization.from,
        to: authorization.to,
        value: authorization.value.toString(),
        validAfter: authorization.validAfter.toString(),
        validBefore: authorization.validBefore.toString(),
        nonce,
      },
    },
  };
}

test('batch accepts distinct nonces across valid attempts', async () => {
  const first = await paymentWithNonce('0x' + 'ab'.repeat(32));
  const second = await paymentWithNonce('0x' + 'cd'.repeat(32));
  const report = await inspectBatch([
    { id: 'one', challenge: challenge(), payment: first, settlement: settlement() },
    { id: 'two', challenge: challenge(), payment: second, settlement: settlement() },
  ], { now: NOW });
  assert.equal(report.ok, true, JSON.stringify(report, null, 2));
  assert.equal(report.attemptCount, 2);
  assert.equal(report.failedCount, 0);
  assert.deepEqual(report.findings, []);
});

test('batch flags a reused EIP-3009 nonce on the later attempt', async () => {
  const payment = await signedPayment();
  const report = await inspectBatch({
    attempts: [
      { id: 'original', challenge: challenge(), payment: payment.payload, settlement: settlement() },
      { id: 'replay', challenge: challenge(), payment: payment.payload, settlement: settlement() },
    ],
  }, { now: NOW });
  assert.equal(report.ok, false);
  assert.equal(report.attempts[0]?.ok, true);
  assert.equal(report.attempts[1]?.ok, false);
  assert.equal(report.findings.some((f) => f.code === 'DUPLICATE_NONCE'), true);
  assert.match(report.findings.find((f) => f.code === 'DUPLICATE_NONCE')?.message ?? '', /original/);
});

test('batch rejects empty input and malformed attempts', async () => {
  const empty = await inspectBatch([]);
  assert.equal(empty.ok, false);
  assert.equal(empty.findings[0]?.code, 'BATCH_EMPTY');

  const bad = await inspectBatch({ nope: true });
  assert.equal(bad.findings[0]?.code, 'BATCH_NOT_ARRAY');

  const malformed = await inspectBatch([{ id: 'missing' }]);
  assert.equal(malformed.ok, false);
  assert.equal(malformed.attempts[0]?.findings[0]?.code, 'BATCH_ATTEMPT_INVALID');
});

test('batch CLI reports duplicate nonces and exits 1', async () => {
  const payment = await signedPayment();
  const dir = mkdtempSync(join(tmpdir(), 'authcheck-batch-'));
  const file = join(dir, 'batch.json');
  writeFileSync(file, JSON.stringify([
    { id: 'a', challenge: challenge(), payment: payment.payload, settlement: settlement() },
    { id: 'b', challenge: challenge(), payment: payment.payload, settlement: settlement() },
  ]));
  const result = run(['batch', file, '--at', String(NOW), '--json']);
  assert.equal(result.code, 1, result.stderr + result.stdout);
  const parsed = JSON.parse(result.stdout);
  assert.equal(parsed.ok, false);
  assert.equal(parsed.findings[0].code, 'DUPLICATE_NONCE');
});

test('batch summary totals amounts per network and asset', async () => {
  const first = await paymentWithNonce('0x' + 'ab'.repeat(32));
  const second = await paymentWithNonce('0x' + 'cd'.repeat(32));
  const mainnet = await signedPayment({ chain: KITE_MAINNET });
  const report = await inspectBatch([
    { id: 'one', challenge: challenge(), payment: first, settlement: settlement() },
    { id: 'two', challenge: challenge(), payment: second, settlement: settlement() },
    {
      id: 'main',
      challenge: challenge(KITE_MAINNET),
      payment: mainnet.payload,
      settlement: settlement({ network: KITE_MAINNET.network, amount: '1000' }),
    },
  ], { now: NOW });
  assert.equal(report.ok, true, JSON.stringify(report, null, 2));
  assert.deepEqual(report.summary, {
    okCount: 3,
    failedCount: 0,
    unclassifiedCount: 0,
    totals: [
      {
        network: KITE_MAINNET.network,
        asset: KITE_MAINNET.asset.address,
        attemptCount: 1,
        okCount: 1,
        failedCount: 0,
        totalAmount: '1000',
      },
      {
        network: KITE_TESTNET.network,
        asset: KITE_TESTNET.asset.address,
        attemptCount: 2,
        okCount: 2,
        failedCount: 0,
        totalAmount: '2000000000000000',
      },
    ],
  });
});

test('batch summary counts failures and unclassified attempts', async () => {
  const payment = await signedPayment();
  const report = await inspectBatch([
    { id: 'original', challenge: challenge(), payment: payment.payload, settlement: settlement() },
    { id: 'replay', challenge: challenge(), payment: payment.payload, settlement: settlement() },
    { id: 'broken' },
  ], { now: NOW });
  assert.equal(report.summary.okCount, 1);
  assert.equal(report.summary.failedCount, 2);
  assert.equal(report.summary.unclassifiedCount, 1);
  assert.deepEqual(report.summary.totals, [{
    network: KITE_TESTNET.network,
    asset: KITE_TESTNET.asset.address,
    attemptCount: 2,
    okCount: 1,
    failedCount: 1,
    totalAmount: '2000000000000000',
  }]);

  const empty = await inspectBatch([]);
  assert.deepEqual(empty.summary, { okCount: 0, failedCount: 0, unclassifiedCount: 0, totals: [] });
});

test('batch CLI prints the summary totals', async () => {
  const first = await paymentWithNonce('0x' + 'ab'.repeat(32));
  const second = await paymentWithNonce('0x' + 'cd'.repeat(32));
  const dir = mkdtempSync(join(tmpdir(), 'authcheck-batch-'));
  const file = join(dir, 'batch.json');
  writeFileSync(file, JSON.stringify([
    { id: 'a', challenge: challenge(), payment: first, settlement: settlement() },
    { id: 'b', challenge: challenge(), payment: second, settlement: settlement() },
  ]));
  const human = run(['batch', file, '--at', String(NOW)]);
  assert.equal(human.code, 0, human.stderr + human.stdout);
  assert.match(human.stdout, /attempts: 2 \(2 ok, 0 failed\)/);
  assert.match(
    human.stdout,
    new RegExp(`total ${KITE_TESTNET.network} ${KITE_TESTNET.asset.address}: 2000000000000000 base units across 2 attempt\\(s\\)`),
  );
  const json = run(['batch', file, '--at', String(NOW), '--json']);
  assert.equal(JSON.parse(json.stdout).summary.totals[0].totalAmount, '2000000000000000');
});
