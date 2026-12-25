import assert from 'node:assert/strict';
import test from 'node:test';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { encodeHeaderJson } from '../src/codec.js';
import { KITE_TESTNET } from '../src/networks.js';
import { challenge, NOW, signedPayment } from './fixtures.js';

const cli = fileURLToPath(new URL('../src/cli.ts', import.meta.url));
const tsx = fileURLToPath(new URL('../node_modules/tsx/dist/cli.mjs', import.meta.url));

function run(args: string[], input?: string) {
  const result = spawnSync(process.execPath, [tsx, cli, ...args], { encoding: 'utf8', input });
  return { code: result.status, stdout: result.stdout, stderr: result.stderr };
}

test('challenge command reports a valid header and exits 0', () => {
  const result = run(['challenge', encodeHeaderJson(challenge(KITE_TESTNET))]);
  assert.equal(result.code, 0, result.stdout + result.stderr);
  assert.match(result.stdout, /Challenge: OK/);
  assert.match(result.stdout, /0\.001 pieUSD/);
});

test('challenge command reads files and JSON output, exiting 1 on errors', () => {
  const dir = mkdtempSync(join(tmpdir(), 'authcheck-'));
  const file = join(dir, 'challenge.txt');
  writeFileSync(file, 'PAYMENT-REQUIRED: ' + encodeHeaderJson(challenge(KITE_TESTNET, { payTo: '0x' + '0'.repeat(40) })));
  const result = run(['challenge', file, '--json']);
  assert.equal(result.code, 1);
  const report = JSON.parse(result.stdout);
  assert.equal(report.ok, false);
  assert.ok(report.findings.some((f: { code: string }) => f.code === 'ZERO_PAY_TO'));
});

test('payment command checks a signature against a challenge from stdin', async () => {
  const { header } = await signedPayment();
  const ok = run(['payment', '-', '--challenge', encodeHeaderJson(challenge(KITE_TESTNET)), '--at', String(NOW)], header);
  assert.equal(ok.code, 0, ok.stdout + ok.stderr);
  assert.match(ok.stdout, /Payment authorization: OK/);

  const other = challenge(KITE_TESTNET, { payTo: '0x4444444444444444444444444444444444444444' });
  const bad = run(['payment', header, '--challenge', encodeHeaderJson(other), '--at', String(NOW)]);
  assert.equal(bad.code, 1);
  assert.match(bad.stdout, /RECIPIENT_MISMATCH/);
});

test('usage errors exit 2 and networks lists both Kite chains', () => {
  assert.equal(run([]).code, 2);
  assert.equal(run(['challenge']).code, 2);
  assert.equal(run(['challenge', encodeHeaderJson(challenge()), '--accept', 'x']).code, 2);
  const networks = run(['networks']);
  assert.equal(networks.code, 0);
  assert.match(networks.stdout, /eip155:2366/);
  assert.match(networks.stdout, /eip155:2368/);
});

test('settlement command accepts a successful response and compares it with a payment', async () => {
  const { encodeHeaderJson } = await import('../src/codec.js');
  const { payer, signedPayment } = await import('./fixtures.js');
  const response = encodeHeaderJson({
    success: true,
    transaction: '0x' + '11'.repeat(32),
    network: KITE_TESTNET.network,
    payer: payer.address,
    amount: '1000000000000000',
  });
  const ok = run(['settlement', response]);
  assert.equal(ok.code, 0, ok.stdout + ok.stderr);
  assert.match(ok.stdout, /Settlement response: OK/);

  const payment = await signedPayment();
  const compared = run(['settlement', 'PAYMENT-RESPONSE: ' + response, '--payment', payment.header]);
  assert.equal(compared.code, 0, compared.stdout + compared.stderr);

  const failed = encodeHeaderJson({
    success: false,
    errorReason: 'insufficient_funds',
    transaction: '',
    network: KITE_TESTNET.network,
  });
  const bad = run(['settlement', failed, '--json']);
  assert.equal(bad.code, 1);
  const report = JSON.parse(bad.stdout);
  assert.equal(report.ok, false);
  assert.ok(report.findings.some((f: { code: string }) => f.code === 'SETTLEMENT_FAILED'));
});
