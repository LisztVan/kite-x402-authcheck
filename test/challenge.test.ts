import assert from 'node:assert/strict';
import test from 'node:test';
import { inspectChallengeHeader, inspectChallengeObject, formatUnits } from '../src/challenge.js';
import { encodeHeaderJson } from '../src/codec.js';
import { KITE_MAINNET, KITE_TESTNET } from '../src/networks.js';
import { challenge } from './fixtures.js';

const codes = (r: { findings: { code: string }[] }) => r.findings.map((f) => f.code);

test('a well-formed Kite testnet challenge passes and formats pieUSD', () => {
  const report = inspectChallengeHeader(encodeHeaderJson(challenge(KITE_TESTNET)));
  assert.equal(report.ok, true, JSON.stringify(report.findings));
  assert.equal(report.kiteNetwork, 'eip155:2368');
  assert.equal(report.amountFormatted, '0.001 pieUSD');
});

test('a PAYMENT-REQUIRED header line and base64url are accepted', () => {
  const header = encodeHeaderJson(challenge(KITE_MAINNET));
  const report = inspectChallengeHeader('PAYMENT-REQUIRED: ' + header);
  assert.equal(report.ok, true);
  assert.equal(report.amountFormatted, '0.001 USDC.e');
  const url = header.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  assert.equal(inspectChallengeHeader(url).ok, true);
});

test('non-Kite networks, wrong assets and zero payTo are errors', () => {
  assert.ok(codes(inspectChallengeObject(challenge(KITE_TESTNET, { network: 'eip155:8453' }))).includes('NOT_KITE_NETWORK'));
  assert.ok(codes(inspectChallengeObject(challenge(KITE_TESTNET, { asset: KITE_MAINNET.asset.address }))).includes('ASSET_MISMATCH'));
  assert.ok(codes(inspectChallengeObject(challenge(KITE_TESTNET, { payTo: '0x' + '0'.repeat(40) }))).includes('ZERO_PAY_TO'));
});

test('amounts must be canonical decimal base units', () => {
  for (const amount of ['-5', '0x10', ' 12 ', '1e3', '01', 1000]) {
    const report = inspectChallengeObject(challenge(KITE_TESTNET, { amount }));
    assert.equal(report.ok, false, String(amount));
    assert.ok(codes(report).includes('INVALID_AMOUNT'), String(amount));
  }
});

test('a wrong EIP-712 domain in extra is reported', () => {
  const report = inspectChallengeObject(challenge(KITE_MAINNET, { extra: { name: 'USD Coin', version: '2' } }));
  assert.ok(codes(report).includes('EIP712_NAME_MISMATCH'));
  const version = inspectChallengeObject(challenge(KITE_TESTNET, { extra: { name: 'pieUSD', version: '2' } }));
  assert.ok(codes(version).includes('EIP712_VERSION_MISMATCH'));
});

test('the Kite option is selected when it is not first', () => {
  const c = challenge(KITE_TESTNET);
  c.accepts.unshift({ ...c.accepts[0], network: 'eip155:8453' });
  const report = inspectChallengeObject(c);
  assert.equal(report.acceptIndex, 1);
  assert.equal(report.ok, true);
  assert.ok(codes(report).includes('KITE_OPTION_NOT_FIRST'));
  assert.equal(inspectChallengeObject(c, { acceptIndex: 0 }).ok, false);
  assert.ok(codes(inspectChallengeObject(c, { acceptIndex: 5 })).includes('ACCEPT_INDEX_RANGE'));
});

test('malformed headers fail cleanly', () => {
  assert.ok(codes(inspectChallengeHeader('!!!')).includes('DECODE_FAILED'));
  assert.ok(codes(inspectChallengeHeader(Buffer.from('not json').toString('base64'))).includes('DECODE_FAILED'));
  assert.ok(codes(inspectChallengeObject({ x402Version: 1, accepts: [] })).includes('NO_ACCEPTS'));
  assert.ok(codes(inspectChallengeObject([])).includes('NOT_OBJECT'));
});

test('formatUnits is exact for 18-decimal amounts', () => {
  assert.equal(formatUnits(123456789012345678901n, 18), '123.456789012345678901');
  assert.equal(formatUnits(0n, 6, 'USDC.e'), '0 USDC.e');
});

test('a challenge extensions object with object values passes', () => {
  const c = { ...challenge(KITE_TESTNET), extensions: { 'eip2612-gas-sponsoring': { info: {} } } };
  const report = inspectChallengeObject(c);
  assert.equal(report.ok, true, JSON.stringify(report.findings));
  assert.ok(!codes(report).includes('INVALID_EXTENSIONS'));
  assert.ok(!codes(report).includes('INVALID_EXTENSION_VALUE'));
});

test('challenge extensions must be an object, not an array or null', () => {
  for (const extensions of [[], null, 'x']) {
    const report = inspectChallengeObject({ ...challenge(KITE_TESTNET), extensions });
    assert.equal(report.ok, false, JSON.stringify(extensions));
    assert.ok(codes(report).includes('INVALID_EXTENSIONS'), JSON.stringify(extensions));
  }
});

test('a non-object challenge extension value is a warning, not an error', () => {
  const report = inspectChallengeObject({ ...challenge(KITE_TESTNET), extensions: { custom: 'enabled' } });
  assert.equal(report.ok, true, JSON.stringify(report.findings));
  const finding = report.findings.find((f) => f.code === 'INVALID_EXTENSION_VALUE');
  assert.equal(finding?.severity, 'warning');
  assert.equal(finding?.path, 'extensions.custom');
});

test('duplicate accepts options are a warning, not an error', () => {
  const c = challenge(KITE_TESTNET);
  c.accepts.push({ ...c.accepts[0] });
  const report = inspectChallengeObject(c);
  assert.equal(report.ok, true, JSON.stringify(report.findings));
  const finding = report.findings.find((f) => f.code === 'DUPLICATE_ACCEPT');
  assert.equal(finding?.severity, 'warning');
  assert.equal(finding?.path, 'accepts[1]');
});

test('duplicate detection ignores address casing and flags every repeat', () => {
  const c = challenge(KITE_TESTNET);
  const upper = { ...c.accepts[0], asset: String(c.accepts[0].asset).toUpperCase().replace('0X', '0x'), payTo: String(c.accepts[0].payTo).toUpperCase().replace('0X', '0x') };
  c.accepts.push(upper, { ...c.accepts[0] });
  const dupes = inspectChallengeObject(c).findings.filter((f) => f.code === 'DUPLICATE_ACCEPT');
  assert.deepEqual(dupes.map((f) => f.path), ['accepts[1]', 'accepts[2]']);
});

test('accepts differing in amount, payTo or network are not duplicates', () => {
  const c = challenge(KITE_TESTNET);
  c.accepts.push(
    { ...c.accepts[0], amount: '2000' },
    { ...c.accepts[0], payTo: '0x1111111111111111111111111111111111111111' },
    { ...c.accepts[0], network: 'eip155:2366' },
  );
  assert.ok(!codes(inspectChallengeObject(c)).includes('DUPLICATE_ACCEPT'));
});
