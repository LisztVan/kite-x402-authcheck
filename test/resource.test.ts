import assert from 'node:assert/strict';
import test from 'node:test';
import { inspectChallengeObject } from '../src/challenge.js';
import { challenge } from './fixtures.js';

const codes = (r: { findings: { code: string }[] }) => r.findings.map((f) => f.code);

test('a challenge without a resource URL is rejected', () => {
  const missing = challenge();
  delete (missing as { resource?: unknown }).resource;
  const report = inspectChallengeObject(missing);
  assert.equal(report.ok, false);
  assert.ok(codes(report).includes('MISSING_RESOURCE'));
});

test('a malformed resource or non-http resource URL is rejected', () => {
  const notObject = { ...challenge(), resource: 'https://seller.example/v1/forecast' };
  assert.ok(codes(inspectChallengeObject(notObject)).includes('INVALID_RESOURCE'));

  const missingUrl = { ...challenge(), resource: { description: 'forecast' } };
  assert.ok(codes(inspectChallengeObject(missingUrl)).includes('MISSING_RESOURCE_URL'));

  for (const url of ['', 'seller.example/v1', 'ftp://seller.example/v1', 12]) {
    const report = inspectChallengeObject({ ...challenge(), resource: { url } });
    assert.equal(report.ok, false, String(url));
    assert.ok(codes(report).includes('INVALID_RESOURCE_URL'), String(url));
  }
});

test('resource description and mimeType must be strings when present', () => {
  const report = inspectChallengeObject({
    ...challenge(),
    resource: { url: 'https://seller.example/v1/forecast', description: 1, mimeType: false },
  });
  assert.equal(report.ok, false);
  assert.ok(codes(report).includes('INVALID_RESOURCE_DESCRIPTION'));
  assert.ok(codes(report).includes('INVALID_RESOURCE_MIME_TYPE'));
});

test('an https resource with optional string metadata still passes', () => {
  const report = inspectChallengeObject({
    ...challenge(),
    resource: {
      url: 'https://seller.example/v1/forecast',
      description: 'forecast',
      mimeType: 'application/json',
    },
  });
  assert.equal(report.ok, true, JSON.stringify(report.findings));
});
