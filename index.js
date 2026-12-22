// LogiDeal Verify — DeepSeek Harness read-only plugin.
// Verifies LogiDeal Deal Receipt v1 / Deal Proof v1 JSON offline.
// No wallet, no private keys, no filesystem access, no network, no dependencies.
import { verifyDocument } from './lib/verify.js';

export const name = 'logideal-verify';
export const inject = ['tools'];

const PARAMETERS_SCHEMA = {
  type: 'object',
  properties: {
    document: {
      description: 'A LogiDeal Deal Receipt v1 (logideal-deal-receipt@1) or Deal Proof v1 (logideal-deal-proof@1), as JSON text or an object. Verification is fully offline.',
      oneOf: [{ type: 'string' }, { type: 'object' }],
    },
  },
  required: ['document'],
  additionalProperties: false,
};

const OUTPUT_SCHEMA = {
  type: 'object',
  properties: {
    ok: { type: 'boolean' },
    kind: { type: 'string', enum: ['receipt', 'proof', 'unknown'] },
    schema: { oneOf: [{ type: 'string' }, { type: 'null' }] },
    dealId: { oneOf: [{ type: 'string' }, { type: 'null' }] },
    recordHash: { oneOf: [{ type: 'string' }, { type: 'null' }] },
    errors: { type: 'array', items: { type: 'string' } },
  },
  required: ['ok', 'kind', 'schema', 'dealId', 'recordHash', 'errors'],
  additionalProperties: true,
};

function problemDocument(message) {
  return {
    ok: false,
    kind: 'unknown',
    schema: null,
    dealId: null,
    recordHash: null,
    errors: [message],
  };
}

function renderValue(_args, value) {
  const lines = [];
  const kind = value?.kind;
  if (kind === 'proof') {
    lines.push(value.ok ? 'VALID deal proof (verified full chain)' : 'INVALID deal proof');
    const s = value.summary;
    if (s) {
      lines.push(`  deal:       ${s.dealId}`);
      lines.push(`  title:      ${s.title}`);
      lines.push(`  outcome:    ${s.outcome}${s.payAmount != null ? ` (payAmount ${s.payAmount})` : ''}`);
      if (s.date) lines.push(`  date:       ${s.date}`);
    }
    const receipt = value.receipt ?? {};
    lines.push(`  recordHash: ${receipt.recordHashMatches ? 'matches' : 'MISMATCH'}${value.recordHash ? ` (${value.recordHash})` : ''}`);
    lines.push(`  receipt:    ${receipt.ok ? 'ok' : 'FAIL'} (keys bound: ${receipt.partiesBound ? 'yes' : 'NO'}, confirm client ${receipt.signatures?.client ? `ok/${receipt.signatures.mode?.client}` : 'FAIL'}, hero ${receipt.signatures?.hero ? `ok/${receipt.signatures.mode?.hero}` : 'FAIL'}, real ${receipt.real})`);
    const c = value.contract ?? {};
    lines.push(`  contract:   clientSig ${c.clientSig ? 'ok' : 'FAIL'}, heroSig ${c.heroSig ? 'ok' : 'FAIL'}; bindings posted ${c.bindings?.posted ? 'ok' : 'FAIL'}, accepted ${c.bindings?.accepted ? 'ok' : 'FAIL'}, consistent ${c.bindings?.consistent ? 'ok' : 'FAIL'}`);
    const r = value.rail ?? {};
    const body = r.bodyBound === null ? 'none' : (r.bodyBound ? 'matches' : 'MISMATCH');
    lines.push(`  rail:       ${r.name ?? '(missing)'} · proof ${r.proofType ?? 'invalid'} · executable ${r.executable} · body binding ${body}`);
    if (value.errors?.length) {
      lines.push('  problems:');
      for (const e of value.errors) lines.push(`    - ${e}`);
    }
    lines.push('  scope: full-chain offline check of recordHash, party key fingerprints, settlement confirmations, clientSig/heroSig snapshots, snapshot consistency, and the rail release receipt/body binding; it does not prove on-chain movement, off-line delivery, or real-world identity.');
  } else if (kind === 'receipt') {
    lines.push(value.ok ? 'VALID receipt (verified real settlement)' : 'INVALID receipt');
    const s = value.summary;
    if (s) {
      lines.push(`  deal:       ${s.dealId}`);
      lines.push(`  title:      ${s.title}`);
      lines.push(`  outcome:    ${s.outcome}${s.payAmount != null ? ` (payAmount ${s.payAmount})` : ''}`);
      if (s.date) lines.push(`  date:       ${s.date}`);
    }
    lines.push(`  recordHash: ${value.recordHashMatches ? 'matches' : 'MISMATCH'}${value.recordHash ? ` (${value.recordHash})` : ''}`);
    lines.push(`  parties:    keys bound: ${value.partiesBound ? 'yes' : 'NO'}`);
    lines.push(`  confirm:    client ${value.signatures?.client ? `ok/${value.signatures.mode?.client}` : 'FAIL'}, hero ${value.signatures?.hero ? `ok/${value.signatures.mode?.hero}` : 'FAIL'}`);
    lines.push(`  real:       ${value.real} (record claims ${value.claimedReal})`);
    if (value.errors?.length) {
      lines.push('  problems:');
      for (const e of value.errors) lines.push(`    - ${e}`);
    }
    lines.push('  scope: recordHash + settlement confirmation signatures + party key fingerprints; clientSig/heroSig are covered by recordHash but need the full deal snapshot to re-verify (use a Deal Proof for that).');
  } else {
    lines.push(value.ok ? 'VALID LogiDeal document' : 'INVALID LogiDeal document (unknown or malformed schema)');
    if (value.errors?.length) {
      for (const e of value.errors) lines.push(`  problem: ${e}`);
    }
  }
  return [{ type: 'text', text: lines.join('\n') }];
}

export function apply(ctx) {
  ctx.tools.register({
    name: 'logideal_verify',
    description: 'Verify a LogiDeal Deal Receipt v1 (logideal-deal-receipt@1) or Deal Proof v1 (logideal-deal-proof@1) offline. Read-only: no wallet, no private keys, no files, no network. Reports ok plus detailed checks and errors; a valid proof does not prove on-chain movement, delivery, or real-world identity.',
    parameters: PARAMETERS_SCHEMA,
    output: {
      schema: OUTPUT_SCHEMA,
      render: renderValue,
    },
    async execute(args) {
      const document = args?.document;
      if (typeof document !== 'string' && (document === null || typeof document !== 'object' || Array.isArray(document))) {
        return problemDocument('document must be a JSON string or object');
      }
      if (typeof document === 'string' && document.trim() === '') {
        return problemDocument('document must not be empty');
      }
      return verifyDocument(document);
    },
  });
}
