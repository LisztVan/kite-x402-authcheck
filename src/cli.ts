#!/usr/bin/env node
import { readFileSync } from 'node:fs';
import { inspectChallengeHeader, inspectChallengeObject, type ChallengeReport } from './challenge.js';
import { inspectAuthorizationHeader, inspectAuthorizationObject, type AuthorizationReport } from './authorization.js';
import { inspectSettlementHeader, inspectSettlementObject, settlementPaymentRef, type SettlementReport } from './settlement.js';
import { inspectFlow, type FlowReport } from './flow.js';
import { inspectBatch, type BatchReport } from './batch.js';
import { isPlainObject } from './codec.js';
import type { Finding } from './findings.js';

const USAGE = `kite-x402-authcheck — offline checks for Kite x402 challenges, payment authorizations, and settlement responses

Usage:
  kite-x402-authcheck challenge <header|file|-> [--accept <index>] [--json]
  kite-x402-authcheck payment <header|file|-> [--challenge <header|file|->] [--at <unix>] [--expiring-soon <seconds>] [--json]
  kite-x402-authcheck settlement <header|file|-> [--payment <header|file|->] [--json]
  kite-x402-authcheck flow --challenge <header|file|-> --payment <header|file|-> --settlement <header|file|-> [--accept <index>] [--at <unix>] [--expiring-soon <seconds>] [--json]
  kite-x402-authcheck batch <file|-> [--at <unix>] [--json]
  kite-x402-authcheck networks [--json]

Inputs may be a base64 header value, a "PAYMENT-REQUIRED: ..." line, a path to a
file holding either, or "-" to read stdin. Nothing is sent to the network.

Exit codes: 0 = no errors, 1 = errors found, 2 = usage error.
`;

interface Args {
  command?: string;
  positional: string[];
  flags: Map<string, string | true>;
}

function parseArgs(argv: string[]): Args {
  const flags = new Map<string, string | true>();
  const positional: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg.startsWith('--')) {
      const [rawName, inline] = arg.slice(2).split('=', 2);
      const name = rawName ?? '';
      if (inline !== undefined) flags.set(name, inline);
      else if ((name === 'accept' || name === 'challenge' || name === 'at' || name === 'expiring-soon' || name === 'payment' || name === 'settlement') && argv[i + 1] !== undefined) flags.set(name, argv[++i]!);
      else flags.set(name, true);
    } else positional.push(arg);
  }
  return { command: positional.shift(), positional, flags };
}

function secondsFlag(args: Args, name: string): number | undefined | null {
  const raw = args.flags.get(name);
  if (raw === undefined) return undefined;
  if (typeof raw !== 'string' || !/^\d+$/.test(raw)) return null;
  return Number(raw);
}

function readInput(source: string): string {
  if (source === '-') return readFileSync(0, 'utf8');
  try {
    return readFileSync(source, 'utf8');
  } catch {
    return source;
  }
}

/** JSON files may hold the decoded object directly; otherwise treat as a header. */
function asObject(text: string): unknown | undefined {
  const trimmed = text.trim();
  if (!trimmed.startsWith('{')) return undefined;
  try {
    return JSON.parse(trimmed);
  } catch {
    return undefined;
  }
}

function printFindings(findings: Finding[]): void {
  if (findings.length === 0) {
    console.log('  no problems found');
    return;
  }
  for (const f of findings) {
    console.log(`  [${f.severity}] ${f.code}${f.path ? ' (' + f.path + ')' : ''}: ${f.message}`);
  }
}

function printChallenge(report: ChallengeReport): void {
  console.log(`Challenge: ${report.ok ? 'OK' : 'PROBLEMS FOUND'}`);
  const req = report.requirements;
  if (req) {
    console.log(`  option:   accepts[${report.acceptIndex}]`);
    console.log(`  network:  ${req.network}${report.kiteNetwork ? ' (' + report.kiteNetwork + ')' : ''}`);
    console.log(`  asset:    ${req.asset}`);
    console.log(`  amount:   ${req.amount}${report.amountFormatted ? ' = ' + report.amountFormatted : ''}`);
    console.log(`  payTo:    ${req.payTo}`);
  }
  printFindings(report.findings);
}

function printSettlement(report: SettlementReport): void {
  console.log(`Settlement response: ${report.ok ? 'OK' : 'PROBLEMS FOUND'}`);
  if (report.success !== undefined) console.log(`  success:  ${report.success}`);
  if (report.network) console.log(`  network:  ${report.network}`);
  if (report.transaction !== undefined) console.log(`  tx:       ${report.transaction || '(none broadcast)'}`);
  if (report.payer) console.log(`  payer:    ${report.payer}`);
  if (report.amount) console.log(`  amount:   ${report.amount}`);
  if (report.errorReason) console.log(`  reason:   ${report.errorReason}`);
  printFindings(report.findings);
}


function printFlow(report: FlowReport): void {
  console.log(`Payment flow: ${report.ok ? 'OK' : 'PROBLEMS FOUND'}`);
  console.log(`  challenge:  ${report.challenge.ok ? 'OK' : 'PROBLEMS FOUND'}`);
  console.log(`  payment:    ${report.payment.ok ? 'OK' : 'PROBLEMS FOUND'}`);
  console.log(`  settlement: ${report.settlement.ok ? 'OK' : 'PROBLEMS FOUND'}`);
  if (report.findings.length > 0) {
    console.log('  cross-stage:');
    for (const f of report.findings) {
      console.log(`    [${f.severity}] ${f.code}${f.path ? ' (' + f.path + ')' : ''}: ${f.message}`);
    }
  }
  const stageFindings = [
    ...report.challenge.findings,
    ...report.payment.findings,
    ...report.settlement.findings,
  ];
  if (stageFindings.length === 0 && report.findings.length === 0) console.log('  no problems found');
  else if (stageFindings.length > 0) {
    console.log('  stage findings:');
    printFindings(stageFindings);
  }
}

function printPayment(report: AuthorizationReport): void {
  console.log(`Payment authorization: ${report.ok ? 'OK' : 'PROBLEMS FOUND'}`);
  if (report.layout) console.log(`  layout:   ${report.layout}`);
  if (report.network) console.log(`  network:  ${report.network}`);
  if (report.authorization) {
    const a = report.authorization;
    console.log(`  from:     ${a.from}`);
    console.log(`  to:       ${a.to}`);
    console.log(`  value:    ${a.value}${report.amountFormatted ? ' = ' + report.amountFormatted : ''}`);
    console.log(`  window:   ${a.validAfter} .. ${a.validBefore}`);
    console.log(`  nonce:    ${a.nonce}`);
  }
  if (report.recoveredSigner) console.log(`  signer:   ${report.recoveredSigner}`);
  printFindings(report.findings);
}


function printBatch(report: BatchReport): void {
  console.log(`Payment batch: ${report.ok ? 'OK' : 'PROBLEMS FOUND'}`);
  console.log(`  attempts: ${report.attemptCount} (${report.summary.okCount} ok, ${report.summary.failedCount} failed)`);
  for (const total of report.summary.totals) {
    console.log(
      `  total ${total.network} ${total.asset}: ${total.totalAmount} base units across ` +
      `${total.attemptCount} attempt(s) (${total.okCount} ok, ${total.failedCount} failed)`,
    );
  }
  if (report.summary.unclassifiedCount > 0) {
    console.log(`  unclassified: ${report.summary.unclassifiedCount} attempt(s) without a usable network, asset, and amount`);
  }
  for (const f of report.findings) {
    console.log(`  [${f.severity}] ${f.code}${f.path ? ' (' + f.path + ')' : ''}: ${f.message}`);
  }
  for (const attempt of report.attempts) {
    const label = attempt.id ? attempt.id : String(attempt.index);
    console.log(`  [${attempt.ok ? 'OK' : 'PROBLEMS FOUND'}] ${label}`);
    for (const f of attempt.findings) {
      console.log(`    [${f.severity}] ${f.code}${f.path ? ' (' + f.path + ')' : ''}: ${f.message}`);
    }
    if (!attempt.flow.ok) {
      const stage = [
        ...attempt.flow.findings,
        ...attempt.flow.challenge.findings,
        ...attempt.flow.payment.findings,
        ...attempt.flow.settlement.findings,
      ];
      for (const f of stage) {
        console.log(`    [${f.severity}] ${f.code}${f.path ? ' (' + f.path + ')' : ''}: ${f.message}`);
      }
    }
  }
}

export async function main(argv: string[]): Promise<number> {
  const args = parseArgs(argv);
  const json = args.flags.get('json') === true;
  if (!args.command || args.command === 'help' || args.flags.has('help') || args.command === '--help') {
    process.stdout.write(USAGE);
    return args.command ? 0 : 2;
  }

  if (args.command === 'networks') {
    const { KITE_NETWORKS } = await import('./networks.js');
    if (json) console.log(JSON.stringify(KITE_NETWORKS, null, 2));
    else for (const n of KITE_NETWORKS) {
      console.log(`${n.network} (${n.name}): ${n.asset.symbol}, ${n.asset.decimals} decimals, asset ${n.asset.address}, EIP-712 "${n.asset.eip712.name}" v${n.asset.eip712.version}`);
    }
    return 0;
  }



  if (args.command === 'batch') {
    const source = args.positional[0];
    if (source === undefined) {
      process.stderr.write('batch needs a JSON file or - for stdin\n');
      return 2;
    }
    let now: number | undefined;
    const at = args.flags.get('at');
    if (at !== undefined) {
      if (typeof at !== 'string' || !/^\d+$/.test(at)) {
        process.stderr.write('--at must be unix seconds\n');
        return 2;
      }
      now = Number(at);
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(readInput(source));
    } catch {
      process.stderr.write('batch input must be valid JSON\n');
      return 2;
    }
    const report = await inspectBatch(parsed, now !== undefined ? { now } : {});
    if (json) console.log(JSON.stringify(report, null, 2));
    else printBatch(report);
    return report.ok ? 0 : 1;
  }

  if (args.command === 'flow') {
    const challengeSource = args.flags.get('challenge');
    const paymentSource = args.flags.get('payment');
    const settlementSource = args.flags.get('settlement');
    if (typeof challengeSource !== 'string' || typeof paymentSource !== 'string' || typeof settlementSource !== 'string') {
      process.stderr.write('flow needs --challenge, --payment, and --settlement\n');
      return 2;
    }
    let acceptIndex: number | undefined;
    const accept = args.flags.get('accept');
    if (accept !== undefined) {
      if (typeof accept !== 'string' || !/^\d+$/.test(accept)) {
        process.stderr.write('--accept must be a non-negative integer\n');
        return 2;
      }
      acceptIndex = Number(accept);
    }
    let now: number | undefined;
    const at = args.flags.get('at');
    if (at !== undefined) {
      if (typeof at !== 'string' || !/^\d+$/.test(at)) {
        process.stderr.write('--at must be unix seconds\n');
        return 2;
      }
      now = Number(at);
    }
    const expiringSoonSeconds = secondsFlag(args, 'expiring-soon');
    if (expiringSoonSeconds === null) {
      process.stderr.write('--expiring-soon must be a non-negative integer (seconds; 0 disables)\n');
      return 2;
    }
    const report = await inspectFlow(
      {
        challenge: readInput(challengeSource),
        payment: readInput(paymentSource),
        settlement: readInput(settlementSource),
      },
      {
        ...(acceptIndex !== undefined ? { acceptIndex } : {}),
        ...(now !== undefined ? { now } : {}),
        ...(expiringSoonSeconds !== undefined ? { expiringSoonSeconds } : {}),
      },
    );
    if (json) console.log(JSON.stringify(report, null, 2));
    else printFlow(report);
    return report.ok ? 0 : 1;
  }

  if (args.command === 'settlement') {
    const settlementSource = args.positional[0];
    if (settlementSource === undefined) {
      process.stderr.write(USAGE);
      return 2;
    }
    let paymentRef;
    const paymentSource = args.flags.get('payment');
    if (paymentSource !== undefined) {
      if (typeof paymentSource !== 'string') {
        process.stderr.write('--payment needs a header value or file\n');
        return 2;
      }
      const pText = readInput(paymentSource);
      const pObj = asObject(pText);
      const payment = pObj !== undefined
        ? await inspectAuthorizationObject(pObj)
        : await inspectAuthorizationHeader(pText);
      if (!payment.authorization) {
        if (json) console.log(JSON.stringify({ ok: false, payment }, null, 2));
        else printPayment(payment);
        return 1;
      }
      paymentRef = settlementPaymentRef(payment);
    }
    const sText = readInput(settlementSource);
    const sObj = asObject(sText);
    const options = paymentRef ? { payment: paymentRef } : {};
    const report = sObj !== undefined ? inspectSettlementObject(sObj, options) : inspectSettlementHeader(sText, options);
    if (json) console.log(JSON.stringify(report, null, 2));
    else printSettlement(report);
    return report.ok ? 0 : 1;
  }

  const source = args.positional[0];
  if ((args.command !== 'challenge' && args.command !== 'payment') || source === undefined) {
    process.stderr.write(USAGE);
    return 2;
  }
  const text = readInput(source);

  if (args.command === 'challenge') {
    let acceptIndex: number | undefined;
    const rawIndex = args.flags.get('accept');
    if (rawIndex !== undefined) {
      acceptIndex = Number(rawIndex);
      if (typeof rawIndex !== 'string' || !/^\d+$/.test(rawIndex)) {
        process.stderr.write('--accept must be a non-negative integer\n');
        return 2;
      }
    }
    const obj = asObject(text);
    const report = obj !== undefined ? inspectChallengeObject(obj, { acceptIndex }) : inspectChallengeHeader(text, { acceptIndex });
    if (json) console.log(JSON.stringify(report, null, 2));
    else printChallenge(report);
    return report.ok ? 0 : 1;
  }

  let requirements;
  const challengeSource = args.flags.get('challenge');
  if (challengeSource !== undefined) {
    if (typeof challengeSource !== 'string') {
      process.stderr.write('--challenge needs a header value or file\n');
      return 2;
    }
    const cText = readInput(challengeSource);
    const cObj = asObject(cText);
    const challenge = cObj !== undefined ? inspectChallengeObject(cObj) : inspectChallengeHeader(cText);
    if (!challenge.requirements) {
      if (json) console.log(JSON.stringify({ ok: false, challenge }, null, 2));
      else printChallenge(challenge);
      return 1;
    }
    requirements = challenge.requirements;
  }
  let now: number | undefined;
  const at = args.flags.get('at');
  if (at !== undefined) {
    if (typeof at !== 'string' || !/^\d+$/.test(at)) {
      process.stderr.write('--at must be unix seconds\n');
      return 2;
    }
    now = Number(at);
  }
  const expiringSoonSeconds = secondsFlag(args, 'expiring-soon');
  if (expiringSoonSeconds === null) {
    process.stderr.write('--expiring-soon must be a non-negative integer (seconds; 0 disables)\n');
    return 2;
  }
  const options = {
    ...(requirements ? { requirements } : {}),
    ...(now !== undefined ? { now } : {}),
    ...(expiringSoonSeconds !== undefined ? { expiringSoonSeconds } : {}),
  };
  const obj = asObject(text);
  const report = isPlainObject(obj) || obj !== undefined
    ? await inspectAuthorizationObject(obj, options)
    : await inspectAuthorizationHeader(text, options);
  if (json) console.log(JSON.stringify(report, null, 2));
  else printPayment(report);
  return report.ok ? 0 : 1;
}

const invokedDirectly = process.argv[1] !== undefined && /cli\.(ts|js)$/.test(process.argv[1]);
if (invokedDirectly) {
  main(process.argv.slice(2)).then(
    (code) => { process.exitCode = code; },
    (error) => {
      process.stderr.write('Unexpected error: ' + (error instanceof Error ? error.message : String(error)) + '\n');
      process.exitCode = 2;
    },
  );
}
