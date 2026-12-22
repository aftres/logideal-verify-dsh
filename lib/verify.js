// Entry point for the read-only offline verifier used by the dsh plugin.
import { DEAL_RECEIPT_SCHEMA, verifyDealReceipt } from './deal-receipt.js';
import { DEAL_PROOF_SCHEMA, verifyDealProof } from './deal-proof.js';

export { DEAL_RECEIPT_SCHEMA, DEAL_PROOF_SCHEMA };

function unknownSchema(doc, schema) {
  return {
    ok: false,
    kind: 'unknown',
    schema,
    dealId: doc && typeof doc === 'object' && typeof doc.dealId === 'string' ? doc.dealId : null,
    recordHash: doc && typeof doc === 'object' && typeof doc.recordHash === 'string' ? doc.recordHash : null,
    errors: [
      `unsupported schema: ${schema ?? '(missing)'} (expected ${DEAL_RECEIPT_SCHEMA} or ${DEAL_PROOF_SCHEMA})`,
    ],
  };
}

// Accepts a JSON string or an already-parsed object. Never throws.
export function verifyDocument(input) {
  let doc = input;
  if (typeof input === 'string') {
    try {
      doc = JSON.parse(input);
    } catch {
      return {
        ok: false,
        kind: 'unknown',
        schema: null,
        dealId: null,
        recordHash: null,
        errors: ['document is not valid JSON'],
      };
    }
  }
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) {
    return {
      ok: false,
      kind: 'unknown',
      schema: null,
      dealId: null,
      recordHash: null,
      errors: ['document must be a JSON object'],
    };
  }
  const schema = typeof doc.schema === 'string' ? doc.schema : null;
  if (schema === DEAL_PROOF_SCHEMA) {
    return { ...verifyDealProof(doc), kind: 'proof' };
  }
  if (schema === DEAL_RECEIPT_SCHEMA) {
    return { ...verifyDealReceipt(doc), kind: 'receipt' };
  }
  return unknownSchema(doc, schema);
}
