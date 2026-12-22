// LogiDeal v0.2 - Deal Proof v1 offline verifier (vendored from LogiDeal v0.2.8, AGPL-3.0-only).
// Source: https://github.com/aftres/logideal/blob/main/logideal/src/deal-proof.js
// Trimmed to the pure, read-only verification path: no wallet, filesystem, network, or export code.
// Honest scope: proves internal consistency and signatures of the record, snapshots and rail receipt;
// it does NOT prove on-chain movement, off-line delivery, or real-world identity.
import { createHash } from 'node:crypto';
import { verifyDealReceipt } from './deal-receipt.js';
import { checkReceipt } from './receipt.js';
import { publicKeyFromB64, verifyWithKey } from './crypto-verify.js';
import { canonicalize } from './canonical.js';
import { sameValue } from './value.js';

export const DEAL_PROOF_SCHEMA = 'logideal-deal-proof@1';

const sha256Hex = (s) => createHash('sha256').update(s).digest('hex');
const clone = (v) => (v === undefined ? undefined : JSON.parse(JSON.stringify(v)));

// 与 peer.js 的 cardAsset() 保持完全相同的字段顺序与筛选规则。
// 不改 peer.js；这里是离线重建「跨机接单快照」时用的纯函数镜像。
// 只比较公开资产字段，忽略本机私有定位与缩略图原始 base64 字节。
function publicAssetOf(asset) {
  if (!asset || typeof asset !== 'object' || Array.isArray(asset)) return asset;
  const out = {};
  for (const key of ['kind', 'name', 'sha256', 'size']) {
    if (asset[key] !== undefined) out[key] = asset[key];
  }
  for (const key of ['mime', 'mimeFrom', 'image', 'preview', 'claim']) {
    if (asset[key] != null) out[key] = clone(asset[key]);
  }
  // 公开承诺字段按“存在即比较”处理：任一侧缺失都算不一致，不能靠 keyCommit 的真假掩盖差异。
  for (const key of ['crypto', 'keyCommit', 'ciphertextSha256']) {
    if (asset[key] != null) out[key] = clone(asset[key]);
  }
  if (out.preview && typeof out.preview === 'object' && !Array.isArray(out.preview)) {
    delete out.preview.dataB64;
  }
  return out;
}

function samePublicAsset(a, b) {
  if (a == null && b == null) return true;
  if (!a || !b || typeof a !== 'object' || typeof b !== 'object') return a === b;
  try {
    return canonicalize(publicAssetOf(a)) === canonicalize(publicAssetOf(b));
  } catch {
    return false;
  }
}

function stripSettleFields(record) {
  const rec = clone(record);
  delete rec.settleConfirmedSig;
  delete rec.real;
  delete rec.realLabel;
  return rec;
}

// 与 receipt.js 的 inferProof()/normalizeProof() 保持一致的只读推断：
// 新回执带 {type,value} 对象；旧回执可能只在顶层带 txid/sha256。这里只取类型，不重写校验。
function proofTypeOf(receipt) {
  const proof = receipt?.proof;
  if (proof == null) {
    if (typeof receipt?.txid === 'string' && /^[0-9a-f]{64}$/.test(receipt.txid.trim().toLowerCase())) return 'txid';
    if (typeof receipt?.sha256 === 'string' && /^[0-9a-f]{64}$/.test(receipt.sha256.trim().toLowerCase())) return 'sha256';
    return 'none';
  }
  if (typeof proof === 'string') {
    const v = proof.trim().toLowerCase();
    return /^[0-9a-f]{64}$/.test(v) ? 'sha256' : null;
  }
  if (typeof proof !== 'object' || Array.isArray(proof)) return null;
  const type = String(proof.type ?? '').trim().toLowerCase();
  if (type === 'none') return 'none';
  if (type !== 'sha256' && type !== 'txid') return null;
  const value = String(proof.value ?? '').trim().toLowerCase();
  return /^[0-9a-f]{64}$/.test(value) ? type : null;
}

function canon(v) {
  try {
    return canonicalize(v === undefined ? null : v);
  } catch {
    return null;
  }
}

function bindingErrors(snapshot, role, record, dealId) {
  const errs = [];
  if (!snapshot || typeof snapshot !== 'object' || Array.isArray(snapshot)) {
    errs.push(`${role} snapshot is missing or not an object`);
    return errs;
  }
  if (!record || typeof record !== 'object' || Array.isArray(record)) {
    errs.push(`${role} snapshot cannot bind: receipt has no record object`);
    return errs;
  }
  const parties = Array.isArray(record.parties) ? record.parties : [];
  if (snapshot.id !== dealId) errs.push(`${role} snapshot deal id does not match the proof dealId`);
  if (snapshot.client !== parties[0]) errs.push(`${role} snapshot client does not match record.parties[0]`);
  if (role === 'posted') {
    if (snapshot.hero !== null) errs.push('posted snapshot hero must be null');
    if (snapshot.state !== 'posted') errs.push(`posted snapshot state is ${JSON.stringify(snapshot.state)}, expected "posted"`);
  } else {
    if (snapshot.hero !== parties[1]) errs.push(`${role} snapshot hero does not match record.parties[1]`);
    if (snapshot.state !== 'accepted') errs.push(`accepted snapshot state is ${JSON.stringify(snapshot.state)}, expected "accepted"`);
  }
  if (snapshot.title !== record.title) errs.push(`${role} snapshot title does not match record.title`);
  if (snapshot.faceValue !== record.faceValue) errs.push(`${role} snapshot faceValue does not match record.faceValue`);
  let valueOk = false;
  try {
    valueOk = sameValue(snapshot.value ?? null, record.value ?? null);
  } catch { /* invalid value */ }
  if (!valueOk) errs.push(`${role} snapshot value does not match record.value`);
  if (canon(snapshot.deadlines ?? null) !== canon(record.deadlines ?? null)) {
    errs.push(`${role} snapshot deadlines do not match record.deadlines`);
  }
  if (!!snapshot.test !== !!record.test) errs.push(`${role} snapshot test flag does not match record.test`);
  if ((snapshot.proto ?? 0) !== (record.proto ?? 0)) errs.push(`${role} snapshot proto does not match record.proto`);
  if ((snapshot.appVersion ?? null) !== (record.appVersion ?? null)) {
    errs.push(`${role} snapshot appVersion does not match record.appVersion`);
  }
  if (!samePublicAsset(snapshot.asset, record.asset)) {
    errs.push(`${role} snapshot asset does not match the public asset fields in record.asset`);
  }
  return errs;
}

function snapshotConsistencyErrors(posted, accepted) {
  const errs = [];
  if (!posted || typeof posted !== 'object' || !accepted || typeof accepted !== 'object') {
    errs.push('both contract snapshots must be objects to compare them');
    return errs;
  }
  const scalarFields = [
    'title', 'client', 'terms', 'timeoutSec', 'faceValue',
    'designatedHero', 'connector', 'test', 'proto', 'appVersion',
  ];
  const norm = (field, v) => {
    if (field === 'test') return !!v;
    if (field === 'proto') return v ?? 0;
    return v ?? null;
  };
  for (const field of scalarFields) {
    if (canon(norm(field, posted[field])) !== canon(norm(field, accepted[field]))) {
      errs.push(`contract snapshots disagree on ${field}`);
    }
  }
  if (canon(posted.deadlines ?? null) !== canon(accepted.deadlines ?? null)) {
    errs.push('contract snapshots disagree on deadlines');
  }
  let valuesAgree = false;
  try {
    valuesAgree = sameValue(posted.value ?? null, accepted.value ?? null);
  } catch { /* invalid value */ }
  if (!valuesAgree) errs.push('contract snapshots disagree on value');
  if (!samePublicAsset(posted.asset, accepted.asset)) {
    errs.push('contract snapshots disagree on public asset fields');
  }
  return errs;
}

// 构造证明包：先重建并验签发布/接单快照，只有验签通过的候选才写进 proof。
export function verifyDealProof(input) {
  const errors = [];
  const result = {
    ok: false,
    schema: null,
    dealId: null,
    recordHash: null,
    receipt: null,
    contract: {
      ok: false,
      clientSig: false,
      heroSig: false,
      bindings: { posted: false, accepted: false, consistent: false },
      errors: [],
    },
    rail: {
      ok: false,
      name: null,
      proofType: null,
      executable: false,
      bodySha256: null,
      bodyBound: null,
      errors: [],
    },
    errors,
    summary: null,
  };

  let proof;
  try {
    proof = typeof input === 'string' ? JSON.parse(input) : input;
  } catch {
    errors.push('deal proof is not valid JSON');
    result.receipt = verifyDealReceipt(null);
    return result;
  }
  if (!proof || typeof proof !== 'object' || Array.isArray(proof)) {
    errors.push('deal proof must be a JSON object');
    result.receipt = verifyDealReceipt(proof);
    return result;
  }

  try {
  result.schema = proof.schema ?? null;
  result.dealId = proof.dealId ?? null;
  if (proof.schema !== DEAL_PROOF_SCHEMA) {
    errors.push(`unsupported deal proof schema: ${proof.schema ?? '(missing)'} (expected ${DEAL_PROOF_SCHEMA})`);
  }
  if (typeof proof.dealId !== 'string' || !proof.dealId.trim()) {
    errors.push('deal proof has no dealId');
  }
  const receiptInput = proof.receipt;
  const receiptResult = verifyDealReceipt(receiptInput);
  result.receipt = receiptResult;
  result.recordHash = receiptResult.recordHash ?? null;
  if (receiptResult.dealId !== proof.dealId) {
    errors.push('proof dealId does not match receipt.dealId');
  }
  for (const e of receiptResult.errors) errors.push(`receipt: ${e}`);

  const receiptObj = receiptInput && typeof receiptInput === 'object' && !Array.isArray(receiptInput)
    ? receiptInput
    : null;
  const record = receiptObj && receiptObj.record && typeof receiptObj.record === 'object' && !Array.isArray(receiptObj.record)
    ? receiptObj.record
    : null;
  const parties = receiptObj && receiptObj.parties && typeof receiptObj.parties === 'object'
    ? receiptObj.parties
    : null;

  let clientKey = null;
  let heroKey = null;
  try { if (parties?.client?.publicKey) clientKey = publicKeyFromB64(parties.client.publicKey); } catch { /* invalid */ }
  try { if (parties?.hero?.publicKey) heroKey = publicKeyFromB64(parties.hero.publicKey); } catch { /* invalid */ }
  const contract = result.contract;
  if (!clientKey) contract.errors.push('missing or invalid client public key for clientSig verification');
  if (!heroKey) contract.errors.push('missing or invalid hero public key for heroSig verification');
  if (!record) contract.errors.push('receipt has no record object for snapshot binding');

  // ===== 发布快照 =====
  const postedPkg = proof.contract && typeof proof.contract === 'object' && !Array.isArray(proof.contract)
    ? proof.contract.posted
    : null;
  const posted = postedPkg && typeof postedPkg === 'object' && !Array.isArray(postedPkg) ? postedPkg : null;
  const postedSnapshot = posted?.snapshot;
  const postedSig = posted?.sig;
  if (!posted) {
    contract.errors.push('posted contract snapshot package is missing');
  } else {
    if (!postedSnapshot || typeof postedSnapshot !== 'object' || Array.isArray(postedSnapshot)) {
      contract.errors.push('posted snapshot is missing or not an object');
    }
    if (typeof postedSig !== 'string' || !postedSig) {
      contract.errors.push('posted signature is missing');
    } else if (record && postedSig !== record.clientSig) {
      contract.errors.push('posted signature does not match record.clientSig');
    }
    if (postedSnapshot && typeof postedSnapshot === 'object' && !Array.isArray(postedSnapshot)
      && record && typeof record.clientSig === 'string' && typeof postedSig === 'string' && postedSig
      && clientKey) {
      if (postedSig === record.clientSig && verifyWithKey(clientKey, postedSnapshot, postedSig)) {
        contract.clientSig = true;
      } else if (postedSig === record.clientSig) {
        contract.errors.push('clientSig does not verify against the posted snapshot');
      }
    }
    if (record && postedSnapshot && typeof postedSnapshot === 'object' && !Array.isArray(postedSnapshot)) {
      const bErrs = bindingErrors(postedSnapshot, 'posted', record, proof.dealId);
      for (const e of bErrs) contract.errors.push(e);
      if (contract.clientSig && bErrs.length === 0) contract.bindings.posted = true;
    }
  }

  // ===== 接单快照 =====
  const acceptedPkg = proof.contract && typeof proof.contract === 'object' && !Array.isArray(proof.contract)
    ? proof.contract.accepted
    : null;
  const accepted = acceptedPkg && typeof acceptedPkg === 'object' && !Array.isArray(acceptedPkg) ? acceptedPkg : null;
  const acceptedSnapshot = accepted?.snapshot;
  const acceptedSig = accepted?.sig;
  if (!accepted) {
    contract.errors.push('accepted contract snapshot package is missing');
  } else {
    if (!acceptedSnapshot || typeof acceptedSnapshot !== 'object' || Array.isArray(acceptedSnapshot)) {
      contract.errors.push('accepted snapshot is missing or not an object');
    }
    if (typeof acceptedSig !== 'string' || !acceptedSig) {
      contract.errors.push('accepted signature is missing');
    } else if (record && acceptedSig !== record.heroSig) {
      contract.errors.push('accepted signature does not match record.heroSig');
    }
    if (acceptedSnapshot && typeof acceptedSnapshot === 'object' && !Array.isArray(acceptedSnapshot)
      && record && typeof record.heroSig === 'string' && typeof acceptedSig === 'string' && acceptedSig
      && heroKey) {
      if (acceptedSig === record.heroSig && verifyWithKey(heroKey, acceptedSnapshot, acceptedSig)) {
        contract.heroSig = true;
      } else if (acceptedSig === record.heroSig) {
        contract.errors.push('heroSig does not verify against the accepted snapshot');
      }
    }
    if (record && acceptedSnapshot && typeof acceptedSnapshot === 'object' && !Array.isArray(acceptedSnapshot)) {
      const bErrs = bindingErrors(acceptedSnapshot, 'accepted', record, proof.dealId);
      for (const e of bErrs) contract.errors.push(e);
      if (contract.heroSig && bErrs.length === 0) contract.bindings.accepted = true;
    }
  }

  // ===== 两份已签快照的合同一致性 =====
  if (postedSnapshot && typeof postedSnapshot === 'object' && !Array.isArray(postedSnapshot)
    && acceptedSnapshot && typeof acceptedSnapshot === 'object' && !Array.isArray(acceptedSnapshot)) {
    const cErrs = snapshotConsistencyErrors(postedSnapshot, acceptedSnapshot);
    for (const e of cErrs) contract.errors.push(e);
    if (cErrs.length === 0) contract.bindings.consistent = true;
  }
  contract.ok = contract.errors.length === 0
    && contract.clientSig === true && contract.heroSig === true
    && contract.bindings.posted === true && contract.bindings.accepted === true
    && contract.bindings.consistent === true;

  // ===== 放行回执与正文绑定 =====
  const railPkg = proof.rail && typeof proof.rail === 'object' && !Array.isArray(proof.rail) ? proof.rail : null;
  const railName = railPkg && typeof railPkg.name === 'string' && railPkg.name.trim()
    ? railPkg.name
    : null;
  const railReceipt = railPkg && railPkg.receipt && typeof railPkg.receipt === 'object' && !Array.isArray(railPkg.receipt)
    ? railPkg.receipt
    : null;
  const rail = result.rail;
  rail.name = railName;
  rail.proofType = railReceipt ? proofTypeOf(railReceipt) : null;
  rail.executable = railReceipt?.executable === true;
  rail.bodySha256 = railReceipt?.bodySha256 ?? null;
  if (!railName) rail.errors.push('rail name is missing');
  if (!railReceipt) rail.errors.push('rail receipt is missing or not an object');

  if (railName && railReceipt) {
    let expectedBodySha = null;
    if (record) {
      try {
        expectedBodySha = sha256Hex(canonicalize(stripSettleFields(record)));
      } catch { /* malformed record */ }
    }
    if (!record) {
      rail.errors.push('cannot verify rail receipt amount/body binding without a receipt record');
    }
    const receiptCheck = checkReceipt(railReceipt, {
      rail: railName,
      phase: 'release',
      dealId: typeof proof.dealId === 'string' && proof.dealId.trim() ? proof.dealId : '__missing_proof_dealId__',
      amount: record && record.payAmount != null ? String(record.payAmount) : '__missing_record_payAmount__',
    });
    for (const e of receiptCheck.errors) rail.errors.push(e);
    if (railReceipt.recordHash != null) {
      const expected = typeof result.recordHash === 'string' ? result.recordHash.trim().toLowerCase() : null;
      const claimed = String(railReceipt.recordHash).trim().toLowerCase();
      if (!expected || claimed !== expected) {
        rail.errors.push('rail receipt recordHash does not match the deal recordHash');
      }
    }
    if (railReceipt.bodySha256 != null) {
      const rawBody = String(railReceipt.bodySha256).trim().toLowerCase();
      if (/^[0-9a-f]{64}$/.test(rawBody) && expectedBodySha) {
        rail.bodyBound = rawBody === expectedBodySha;
        if (!rail.bodyBound) rail.errors.push('rail receipt is not bound to this record body (bodySha256 differs)');
      } else {
        rail.bodyBound = false;
        if (!expectedBodySha) rail.errors.push('cannot verify rail receipt body binding without a valid record');
      }
    } else {
      rail.bodyBound = null;
    }
  }
  rail.ok = rail.errors.length === 0 && !!railName && !!railReceipt;

  for (const e of contract.errors) errors.push(`contract: ${e}`);
  for (const e of rail.errors) errors.push(`rail: ${e}`);

  result.ok = result.receipt.ok === true && contract.ok === true && rail.ok === true && errors.length === 0;
  if (result.receipt.summary) {
    result.summary = {
      ...result.receipt.summary,
      contract: { clientSig: contract.clientSig, heroSig: contract.heroSig },
      rail: {
        name: rail.name,
        proofType: rail.proofType,
        executable: rail.executable,
        bodyBound: rail.bodyBound,
      },
    };
  }
  return result;
  } catch (e) {
    errors.push(`deal proof verification failed: ${e.message || e}`);
    result.ok = false;
    return result;
  }
}
