import { strict as assert } from 'node:assert';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { verifyDocument, DEAL_RECEIPT_SCHEMA, DEAL_PROOF_SCHEMA } from '../lib/verify.js';
import { apply, name, inject } from '../index.js';

const fixture = (file) => JSON.parse(readFileSync(fileURLToPath(new URL(`./fixtures/${file}`, import.meta.url)), 'utf8'));
const clone = (v) => JSON.parse(JSON.stringify(v));
const hashReceipt = (receipt) => createHash('sha256')
  .update(JSON.stringify({ record: receipt.record, amlPromptSha256: receipt.amlPromptSha256 }))
  .digest('hex');

const receipt = fixture('receipt.json');
const proof = fixture('proof.json');

// ===== 1. Valid fixtures =====
{
  const r = verifyDocument(receipt);
  assert.equal(r.ok, true, `valid receipt rejected: ${r.errors.join('; ')}`);
  assert.equal(r.kind, 'receipt');
  assert.equal(r.schema, DEAL_RECEIPT_SCHEMA);
  assert.equal(r.recordHashMatches, true);
  assert.equal(r.partiesBound, true);
  assert.equal(r.signatures.client, true);
  assert.equal(r.signatures.hero, true);
  assert.equal(r.real, true);
  assert.deepEqual(r.errors, []);
  assert.equal(verifyDocument(JSON.stringify(receipt)).ok, true, 'JSON text input accepted');

  const p = verifyDocument(proof);
  assert.equal(p.ok, true, `valid proof rejected: ${p.errors.join('; ')}`);
  assert.equal(p.kind, 'proof');
  assert.equal(p.schema, DEAL_PROOF_SCHEMA);
  assert.equal(p.receipt.ok, true);
  assert.equal(p.receipt.real, true);
  assert.equal(p.contract.ok, true);
  assert.equal(p.contract.clientSig, true);
  assert.equal(p.contract.heroSig, true);
  assert.deepEqual(p.contract.bindings, { posted: true, accepted: true, consistent: true });
  assert.equal(p.rail.ok, true);
  assert.equal(p.rail.name, 'file');
  assert.deepEqual(p.errors, []);
  assert.equal(verifyDocument(JSON.stringify(proof)).ok, true, 'JSON text input accepted');
}

// ===== 2. Receipt tampering =====
{
  const renamed = clone(receipt);
  renamed.record.title = 'tampered title';
  let r = verifyDocument(renamed);
  assert.equal(r.ok, false);
  assert.equal(r.recordHashMatches, false);
  assert.ok(r.errors.some((e) => /recordHash mismatch/.test(e)));

  const forgedHash = clone(renamed);
  forgedHash.recordHash = hashReceipt(forgedHash);
  r = verifyDocument(forgedHash);
  assert.equal(r.ok, false, 'a recomputed hash does not make the record valid');
  assert.equal(r.recordHashMatches, true);
  assert.equal(r.signatures.client, false);
  assert.equal(r.signatures.hero, false);
  assert.ok(r.errors.some((e) => /client settlement confirmation signature/.test(e)));

  const forgedReal = clone(receipt);
  delete forgedReal.record.settleConfirmedSig.hero;
  forgedReal.record.real = true;
  forgedReal.recordHash = hashReceipt(forgedReal);
  r = verifyDocument(forgedReal);
  assert.equal(r.ok, false);
  assert.equal(r.real, false);
  assert.equal(r.claimedReal, true);
  assert.ok(r.errors.some((e) => /record\.real is true but signature verification says false/.test(e)));

  const badAml = clone(receipt);
  badAml.amlPromptSha256 = '0'.repeat(64);
  r = verifyDocument(badAml);
  assert.equal(r.ok, false);
  assert.ok(r.errors.some((e) => /unsupported amlPromptSha256/.test(e)));

  const swapped = clone(receipt);
  swapped.parties.hero.publicKey = swapped.parties.client.publicKey;
  r = verifyDocument(swapped);
  assert.equal(r.ok, false);
  assert.equal(r.partiesBound, false);
  assert.ok(r.errors.some((e) => /fingerprint/.test(e)));
}

// ===== 3. Proof tampering =====
{
  const tamperedSnapshot = clone(proof);
  tamperedSnapshot.contract.posted.snapshot.terms = 'tampered terms';
  let r = verifyDocument(tamperedSnapshot);
  assert.equal(r.ok, false);
  assert.equal(r.contract.ok, false);
  assert.equal(r.contract.clientSig, false);
  assert.ok(r.errors.some((e) => /clientSig does not verify/.test(e)));

  const tamperedRecord = clone(proof);
  tamperedRecord.receipt.record.title = 'tampered title';
  r = verifyDocument(tamperedRecord);
  assert.equal(r.ok, false);
  assert.equal(r.receipt.ok, false);
  assert.equal(r.contract.ok, false);

  const tamperedRail = clone(proof);
  tamperedRail.rail.receipt.amount = '999';
  r = verifyDocument(tamperedRail);
  assert.equal(r.ok, false);
  assert.equal(r.rail.ok, false);
  assert.ok(r.errors.some((e) => /receipt amount 999 does not match expected/.test(e)));

  const tamperedBody = clone(proof);
  tamperedBody.rail.receipt.bodySha256 = '0'.repeat(64);
  r = verifyDocument(tamperedBody);
  assert.equal(r.ok, false);
  assert.equal(r.rail.bodyBound, false);
  assert.ok(r.errors.some((e) => /bodySha256 differs/.test(e)));
}

// ===== 4. Malformed / unknown input =====
{
  let r = verifyDocument('{not json');
  assert.equal(r.ok, false);
  assert.equal(r.kind, 'unknown');
  assert.ok(r.errors.some((e) => /not valid JSON/.test(e)));

  r = verifyDocument({ schema: 'something-else@1' });
  assert.equal(r.ok, false);
  assert.equal(r.kind, 'unknown');
  assert.ok(r.errors.some((e) => /unsupported schema/.test(e)));

  r = verifyDocument([]);
  assert.equal(r.ok, false);
  assert.ok(r.errors.some((e) => /must be a JSON object/.test(e)));
}

// ===== 5. Plugin wiring without DSH =====
{
  assert.equal(name, 'logideal-verify');
  assert.deepEqual(inject, ['tools']);
  let registered = null;
  apply({ tools: { register(def) { registered = def; } } });
  assert.ok(registered);
  assert.equal(registered.name, 'logideal_verify');

  const okResult = await registered.execute({ document: JSON.stringify(proof) });
  assert.equal(okResult.ok, true);
  assert.equal(okResult.kind, 'proof');
  const rendered = registered.output.render({ document: '...' }, okResult);
  assert.equal(rendered[0].type, 'text');
  assert.match(rendered[0].text, /VALID deal proof/);

  const objectResult = await registered.execute({ document: receipt });
  assert.equal(objectResult.ok, true);
  assert.equal(objectResult.kind, 'receipt');

  const badResult = await registered.execute({ document: '{bad' });
  assert.equal(badResult.ok, false);
  assert.match(registered.output.render({ document: '{bad' }, badResult)[0].text, /INVALID/);

  const emptyResult = await registered.execute({ document: '   ' });
  assert.equal(emptyResult.ok, false);
  assert.match(emptyResult.errors[0], /must not be empty/);

  const wrongType = await registered.execute({ document: 42 });
  assert.equal(wrongType.ok, false);
  assert.match(wrongType.errors[0], /JSON string or object/);
}

console.log('logideal-verify-dsh: all tests passed');
