// LogiDeal v0.2 - Deal Receipt v1 offline verifier (vendored from LogiDeal v0.2.8, AGPL-3.0-only).
// Source: https://github.com/aftres/logideal/blob/main/logideal/src/deal-receipt.js
// Trimmed to the pure, read-only verification path: no wallet, filesystem, network, or export code.
import { createHash } from 'node:crypto';
import { canonicalize } from './canonical.js';
import {
  AML_SYSTEM_PROMPT_SHA256,
  AML_SYSTEM_PROMPT_VERSION,
  publicKeyFromB64,
  verifyCanonical,
  walletIdOfPublicKeyB64,
  verifyWithKey,
} from './crypto-verify.js';

export const DEAL_RECEIPT_SCHEMA = 'logideal-deal-receipt@1';

const sha256Hex = (s) => createHash('sha256').update(s).digest('hex');

function checkPublicKey(publicKey, expectedWalletId) {
  const pub = String(publicKey ?? '');
  if (!pub) throw new Error('missing public key');
  const key = publicKeyFromB64(pub);
  if (key.asymmetricKeyType !== 'ed25519') throw new Error('public key is not Ed25519');
  const fp = walletIdOfPublicKeyB64(pub);
  if (expectedWalletId && fp !== expectedWalletId) {
    throw new Error(`public key fingerprint ${fp} does not match walletId ${expectedWalletId}`);
  }
  return key;
}

// 导出成交收据。deal 必须是已结算（有 record + recordHash）的单；
// 双方公钥由调用方（API 从本机钱包/peers.json 或本机另一钱包）提供。
function stripSettleFields(record) {
  const rec = JSON.parse(JSON.stringify(record));
  delete rec.settleConfirmedSig;
  delete rec.real;
  delete rec.realLabel;
  return rec;
}

// 单个确认签名：先按同机快照（JSON.stringify 载荷）验，再按跨机 bodyHash 载荷验。
function verifyConfirmSig(party, sig, snapshot) {
  if (typeof sig !== 'string' || !sig) return null;
  if (verifyWithKey(party.key, snapshot, sig)) return 'record';
  const bodySha256 = sha256Hex(canonicalize(snapshot));
  if (verifyCanonical(party.publicKey, { dealId: party.dealId, bodySha256 }, sig)) return 'body';
  return null;
}

// 离线校验收据；永不抛错（格式错也返回 result.ok=false + errors）。
export function verifyDealReceipt(input) {
  const errors = [];
  const result = {
    ok: false,
    schema: null,
    dealId: null,
    recordHash: null,
    recordHashMatches: false,
    partiesBound: false,
    signatures: { client: false, hero: false, mode: { client: null, hero: null } },
    real: false,
    claimedReal: null,
    errors,
    summary: null,
  };
  let receipt;
  try {
    receipt = typeof input === 'string' ? JSON.parse(input) : input;
  } catch {
    errors.push('receipt is not valid JSON');
    return result;
  }
  if (!receipt || typeof receipt !== 'object' || Array.isArray(receipt)) {
    errors.push('receipt must be a JSON object');
    return result;
  }
  result.schema = receipt.schema ?? null;
  result.dealId = receipt.dealId ?? null;
  result.recordHash = receipt.recordHash ?? null;
  if (receipt.schema !== DEAL_RECEIPT_SCHEMA) {
    errors.push(`unsupported receipt schema: ${receipt.schema ?? '(missing)'} (expected ${DEAL_RECEIPT_SCHEMA})`);
  }
  const record = receipt.record;
  const parties = receipt.parties;
  if (!record || typeof record !== 'object' || Array.isArray(record)) {
    errors.push('receipt has no record object');
    return result;
  }
  if (!parties || typeof parties !== 'object' || !parties.client || !parties.hero) {
    errors.push('receipt has no parties public keys');
    return result;
  }
  result.claimedReal = record.real ?? null;
  if (receipt.amlPromptSha256 !== AML_SYSTEM_PROMPT_SHA256) {
    errors.push(`unsupported amlPromptSha256 (this verifier knows ${AML_SYSTEM_PROMPT_VERSION}; upgrade the verifier if the receipt is newer)`);
  }
  if (receipt.amlPromptVersion !== AML_SYSTEM_PROMPT_VERSION || record.amlPromptVersion !== AML_SYSTEM_PROMPT_VERSION) {
    errors.push(`unsupported AML prompt version (record=${record.amlPromptVersion ?? '(missing)'}, receipt=${receipt.amlPromptVersion ?? '(missing)'}, verifier=${AML_SYSTEM_PROMPT_VERSION})`);
  }

  // 1. 公钥指纹绑定 + record.parties 顺序 [client, hero]
  const bound = {};
  for (const role of ['client', 'hero']) {
    const p = parties[role];
    try {
      if (!p || typeof p !== 'object') throw new Error('missing party');
      if (typeof p.walletId !== 'string' || !p.walletId) throw new Error('missing walletId');
      const key = checkPublicKey(p.publicKey, p.walletId);
      bound[role] = { walletId: p.walletId, publicKey: p.publicKey, key, dealId: receipt.dealId };
    } catch (e) {
      errors.push(`${role} party key invalid: ${e.message}`);
    }
  }
  result.partiesBound = !!(bound.client && bound.hero);
  if (bound.client && bound.hero) {
    if (record.dealId !== receipt.dealId) errors.push('record.dealId does not match receipt.dealId');
    if (!Array.isArray(record.parties) || record.parties[0] !== bound.client.walletId || record.parties[1] !== bound.hero.walletId) {
      errors.push('record.parties does not match the receipt party walletIds');
    }
  }

  // 2. recordHash 逐字节复算
  if (typeof receipt.recordHash !== 'string' || !receipt.recordHash) {
    errors.push('receipt has no recordHash');
  } else {
    const expectedHash = sha256Hex(JSON.stringify({ record, amlPromptSha256: receipt.amlPromptSha256 }));
    result.recordHashMatches = expectedHash === receipt.recordHash;
    if (!result.recordHashMatches) {
      errors.push(`recordHash mismatch: claimed ${receipt.recordHash.slice(0, 16)}…, recomputed ${expectedHash.slice(0, 16)}…`);
    }
  }

  // 3. 结算确认签名
  const snapshot = stripSettleFields(record);
  const conf = record.settleConfirmedSig;
  if (!conf || typeof conf !== 'object') {
    errors.push('record has no settlement confirmations (settleConfirmedSig)');
  } else {
    for (const role of ['client', 'hero']) {
      const party = bound[role];
      if (!party) continue;
      const mode = verifyConfirmSig(party, conf[role], snapshot);
      result.signatures.mode[role] = mode;
      result.signatures[role] = !!mode;
      if (!mode) errors.push(`${role} settlement confirmation signature is missing or invalid`);
    }
  }

  // 4. 重算 real 并核对声明
  const recomputedReal = !record.test && result.signatures.client && result.signatures.hero;
  result.real = recomputedReal;
  if (record.test) errors.push('this is a test deal (record.test=true): nothing real was settled');
  if (record.real !== recomputedReal) {
    errors.push(`record.real is ${record.real} but signature verification says ${recomputedReal}`);
  }

  result.ok = errors.length === 0 && recomputedReal && record.real === true;
  result.summary = {
    dealId: record.dealId ?? null,
    date: record.date ?? null,
    title: record.title ?? null,
    outcome: record.outcome ?? null,
    ratio: record.ratio ?? null,
    faceValue: record.faceValue ?? null,
    payAmount: record.payAmount ?? null,
    asset: record.asset ? { name: record.asset.name ?? null, sha256: record.asset.sha256 ?? null, size: record.asset.size ?? null } : null,
    parties: {
      client: bound.client?.walletId ?? null,
      hero: bound.hero?.walletId ?? null,
    },
  };
  return result;
}
