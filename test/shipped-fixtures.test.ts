import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { inspectChallengeHeader } from '../src/challenge.js';
import { inspectAuthorizationHeader } from '../src/authorization.js';
import { inspectSettlementHeader, settlementPaymentRef } from '../src/settlement.js';
import { inspectFlow } from '../src/flow.js';
import { inspectBatch } from '../src/batch.js';

// The shipped fixtures are the README examples, so they must keep working
// as documented instead of silently expiring or drifting from the output.
const NOW = 1_800_000_000; // 2027-01-15, inside the fixtures' validity window

function fixture(name: string): string {
  return readFileSync(new URL('../fixtures/' + name, import.meta.url), 'utf8');
}

test('shipped challenge and payment fixtures pass against each other', async () => {
  const challenge = inspectChallengeHeader(fixture('challenge.txt'));
  assert.equal(challenge.ok, true, JSON.stringify(challenge.findings));

  const payment = await inspectAuthorizationHeader(fixture('payment.txt'), {
    requirements: challenge.requirements,
    now: NOW,
  });
  assert.equal(payment.ok, true, JSON.stringify(payment.findings));
  // Long-lived on purpose so the example does not expire; the only finding
  // is the warning that its window exceeds the challenge timeout.
  assert.equal(payment.authorization?.validBefore, '1893456000');
  assert.deepEqual(payment.findings.map((f) => f.code), ['VALIDITY_EXCEEDS_TIMEOUT']);
});

test('shipped wrong-recipient fixture fails only on the recipient', async () => {
  const challenge = inspectChallengeHeader(fixture('challenge.txt'));
  const payment = await inspectAuthorizationHeader(fixture('payment-wrong-recipient.txt'), {
    requirements: challenge.requirements,
    now: NOW,
  });
  assert.equal(payment.ok, false);
  assert.deepEqual(
    payment.findings.filter((f) => f.severity === 'error').map((f) => f.code),
    ['RECIPIENT_MISMATCH'],
  );
});

test('shipped settlement, flow, and batch fixtures agree with the payment', async () => {
  const payment = await inspectAuthorizationHeader(fixture('payment.txt'), { now: NOW });
  const settlement = inspectSettlementHeader(fixture('settlement.txt'), {
    payment: settlementPaymentRef(payment),
  });
  assert.equal(settlement.ok, true, JSON.stringify(settlement.findings));

  const flow = await inspectFlow(
    {
      challenge: fixture('challenge.txt'),
      payment: fixture('payment.txt'),
      settlement: fixture('settlement.txt'),
    },
    { now: NOW },
  );
  assert.equal(flow.ok, true, JSON.stringify(flow.findings));

  const batch = await inspectBatch(JSON.parse(fixture('batch.json')), { now: NOW });
  assert.equal(batch.ok, true, JSON.stringify(batch.findings));
  assert.equal(batch.summary.okCount, 1);
  assert.equal(batch.summary.totals[0]?.totalAmount, '1000000000000000');
});

test('README example output matches the shipped fixtures', () => {
  const readme = readFileSync(new URL('../README.md', import.meta.url), 'utf8');
  assert.match(readme, /window:\s+0 \.\. 1893456000/);
  assert.match(readme, /nonce:\s+0xabababababababababababababababababababababababababababababababab/);
  assert.match(readme, /RECIPIENT_MISMATCH \(payload\.authorization\.to\)/);
  assert.match(readme, /fixtures\/settlement\.txt/);
  assert.match(readme, /fixtures\/batch\.json/);
});
