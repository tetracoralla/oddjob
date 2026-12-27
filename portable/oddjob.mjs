#!/usr/bin/env node
// Oddjob Portable Cross-Platform Runtime (macOS / Linux / Windows)
// Zero external dependencies — Node 22+ built-ins only.
// Wire Protocol v1 (OJE1 E2EE, oj1 MITM-proof pairing, Blind Relay, Worker Engine, Client CLI).

import crypto from 'node:crypto';
import http from 'node:http';
import https from 'node:https';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { spawn, spawnSync } from 'node:child_process';
import net from 'node:net';
import { fileURLToPath } from 'node:url';

const SCRIPT_PATH = fileURLToPath(import.meta.url);

// ============================================================================
// Constants & RFC 8410 DER Prefixes
// ============================================================================

const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');
const X25519_SPKI_PREFIX = Buffer.from('302a300506032b656e032100', 'hex');
const X25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b656e04220420', 'hex');

const OJE1_MAGIC = Buffer.from('OJE1', 'ascii');
const OJE1_AAD_LEN = 92;
const OJE1_SIG_INPUT_HEADER_LEN = 104;
const OJE1_HEADER_LEN = 168;
const OJE1_TAG_LEN = 16;
const OJE1_MIN_LEN = OJE1_HEADER_LEN + OJE1_TAG_LEN; // 184
const OJE1_MAX_SKEW_SEC = 300;
const REPLAY_WINDOW_SEC = 600;

const ALLOWED_ARTIFACTS = new Set([
  'changes.bundle',
  'changes.diff',
  'uncommitted.patch',
  'verify.log',
  'last_message.txt',
  'codex_stderr.log',
  'deliverables.json',
]);

const DELIVERABLE_CHUNK_BYTES = 4 * 1024 * 1024;
const MAX_DELIVERABLES_TOTAL_BYTES = 512 * 1024 * 1024;

function isAllowedArtifactName(name) {
  return typeof name === 'string' && (ALLOWED_ARTIFACTS.has(name) || /^deliverables\.part\d{4}$/.test(name));
}

export function isSafeRelativePosixPath(rel) {
  if (typeof rel !== 'string' || !rel || rel.startsWith('/') || rel.includes('\\') || rel.includes('\0')) {
    return false;
  }
  if (/^[A-Za-z]:/.test(rel)) return false;
  const parts = rel.split('/');
  for (const p of parts) {
    if (!p || p === '.' || p === '..') return false;
  }
  return true;
}

export function validateCollectPatterns(patterns = []) {
  const out = [];
  for (const raw of patterns || []) {
    const trimmed = String(raw || '').trim();
    if (!trimmed) throw new Error('Invalid --collect pattern: cannot be empty');
    if (trimmed.startsWith('/') || trimmed.startsWith('\\') || trimmed.startsWith('~')) {
      throw new Error(`Invalid --collect pattern (must be relative): ${trimmed}`);
    }
    if (/^[A-Za-z]:/.test(trimmed)) {
      throw new Error(`Invalid --collect pattern (drive prefix forbidden): ${trimmed}`);
    }
    const normalized = trimmed.replace(/\\/g, '/');
    const parts = normalized.split('/');
    if (parts.includes('..')) {
      throw new Error(`Invalid --collect pattern (.. traversal forbidden): ${trimmed}`);
    }
    const cleaned = normalized.startsWith('./') ? normalized.slice(2) : normalized;
    if (!cleaned) throw new Error(`Invalid --collect pattern: ${trimmed}`);
    out.push(cleaned);
  }
  return out;
}

function globPatternToRegex(pattern) {
  const norm = String(pattern || '').replace(/\\/g, '/').replace(/^\/+|\/+$/g, '');
  if (!norm) return null;
  let re = '^';
  for (let i = 0; i < norm.length; i++) {
    const ch = norm[i];
    if (ch === '*') {
      if (norm[i + 1] === '*') {
        if (norm[i + 2] === '/') {
          re += '(?:.*/)?';
          i += 2;
        } else {
          re += '.*';
          i += 1;
        }
      } else {
        re += '[^/]*';
      }
    } else if (ch === '?') {
      re += '[^/]';
    } else {
      re += ch.replace(/[.+^${}()|[\]\\]/g, '\\$&');
    }
  }
  re += '$';
  return new RegExp(re);
}

export function matchesCollectPattern(relPath, pattern) {
  const clean = String(pattern || '').replace(/\\/g, '/').replace(/^\/+|\/+$/g, '');
  if (!clean) return false;
  if (!clean.includes('*') && !clean.includes('?')) {
    return relPath === clean || relPath.startsWith(`${clean}/`);
  }
  const re = globPatternToRegex(clean);
  return re ? re.test(relPath) : false;
}

function collectRegularFilesNoSymlink(rootDir, filterFn = null) {
  if (!rootDir || !fs.existsSync(rootDir)) return [];
  let realRoot;
  try {
    realRoot = fs.realpathSync(rootDir);
  } catch {
    return [];
  }
  const realRootPrefix = realRoot.endsWith(path.sep) ? realRoot : realRoot + path.sep;
  const out = [];
  const walk = (curDir, relPrefix) => {
    let lst;
    try {
      lst = fs.lstatSync(curDir);
    } catch {
      return;
    }
    if (lst.isSymbolicLink() || !lst.isDirectory()) return;
    let names;
    try {
      names = fs.readdirSync(curDir).sort();
    } catch {
      return;
    }
    for (const name of names) {
      if (!relPrefix && name === '.git') continue;
      const full = path.join(curDir, name);
      let st;
      try {
        st = fs.lstatSync(full);
      } catch {
        continue;
      }
      if (st.isSymbolicLink()) continue;
      const rel = relPrefix ? `${relPrefix}/${name}` : name;
      if (st.isDirectory()) {
        walk(full, rel);
      } else if (st.isFile()) {
        let realFile;
        try {
          realFile = fs.realpathSync(full);
        } catch {
          continue;
        }
        if (!realFile.startsWith(realRootPrefix)) continue;
        if (filterFn && !filterFn(rel)) continue;
        out.push({ relPath: rel, fullPath: full });
      }
    }
  };
  walk(rootDir, '');
  return out;
}

function writeFileSafeNoSymlink(dataBuf, rootDir, relPath) {
  if (!isSafeRelativePosixPath(relPath)) {
    throw new Error(`Refusing unsafe deliverable path: ${relPath}`);
  }
  fs.mkdirSync(rootDir, { recursive: true });
  const parts = relPath.split('/');
  let cur = rootDir;
  for (const dirPart of parts.slice(0, -1)) {
    cur = path.join(cur, dirPart);
    if (fs.existsSync(cur)) {
      if (fs.lstatSync(cur).isSymbolicLink()) {
        throw new Error(`Refusing symlink directory traversal for deliverable: ${relPath}`);
      }
    } else {
      fs.mkdirSync(cur);
    }
  }
  const dest = path.join(cur, parts[parts.length - 1]);
  if (fs.existsSync(dest) && fs.lstatSync(dest).isSymbolicLink()) {
    throw new Error(`Refusing to overwrite symlink deliverable target: ${relPath}`);
  }
  writeFileAtomicSecure(dest, dataBuf);
}

function captureDirtyDraftSync(gitDir, scratchDir) {
  const stRes = runGitSync(gitDir, ['status', '--porcelain', '--untracked-files=all']);
  if (stRes.exitCode !== 0) {
    throw new Error(`git status failed in ${gitDir}: ${stRes.stderr}`);
  }
  const tmpIndex = path.join(scratchDir, `.tmp-dirty-index-${crypto.randomUUID()}`);
  const gitEnv = { ...process.env, GIT_INDEX_FILE: tmpIndex };
  try {
    const rt = runGitSync(gitDir, ['read-tree', 'HEAD'], { env: gitEnv });
    if (rt.exitCode !== 0) throw new Error(`git read-tree HEAD failed: ${rt.stderr}`);
    const add = runGitSync(gitDir, ['add', '-A'], { env: gitEnv });
    if (add.exitCode !== 0) throw new Error(`git add -A failed: ${add.stderr}`);
    const tree = runGitSync(gitDir, ['write-tree'], { env: gitEnv });
    if (tree.exitCode !== 0) throw new Error(`git write-tree failed: ${tree.stderr}`);
    const treeSha = tree.stdout.trim();
    if (!stRes.stdout.trim()) {
      return { patch: Buffer.alloc(0), treeSha };
    }
    const diff = spawnSync(findGitExecutable(), ['-C', gitDir, 'diff', '--cached', '--binary', 'HEAD'], {
      env: gitEnv,
      maxBuffer: 20 * 1024 * 1024,
      windowsHide: true,
    });
    if (diff.status !== 0) {
      throw new Error(`Failed to export --include-dirty patch: ${(diff.stderr || '').toString('utf8')}`);
    }
    const patch = Buffer.from(diff.stdout || Buffer.alloc(0));
    if (patch.length > 16 * 1024 * 1024) {
      throw new Error(`--include-dirty patch exceeds 16 MiB limit (${patch.length} bytes)`);
    }
    return { patch, treeSha };
  } finally {
    try { fs.unlinkSync(tmpIndex); } catch { /* ignore */ }
  }
}

const SUPPORTED_RUNNERS = [
  'codex',
  'claude',
  'kimi',
  'dsh',
  'agy',
  'opencode',
  'zcode',
  'mcode',
];

const RUNNER_DISPLAY_NAMES = {
  codex: 'Codex',
  claude: 'Claude Code',
  dsh: 'DeepSeek Harness',
  agy: 'Antigravity CLI',
  opencode: 'OpenCode',
  zcode: 'ZCode',
  mcode: 'MiniMax Code',
  kimi: 'Kimi Code',
};

const PARENT_SESSION_EXACT_KEYS = new Set([
  'CODEX_THREAD_ID',
  'CODEX_SESSION_ID',
  'CODEX_TOOL_CALL_ID',
  'CODEX_INTERNAL_ORIGINATOR_OVERRIDE',
  'CODEX_TASK_WORKSPACE_VERIFYING_IDENTITY',
  'CODEX_SHELL',
  'CODEX_PERMISSION_PROFILE',
  'CLAUDECODE',
  'CLAUDE_CODE_ENTRYPOINT',
  'CLAUDE_CODE_SSE_PORT',
  'CLAUDE_CODE_SESSION_ID',
  'DSH_SESSION_ID',
  'KIMI_CODE_SESSION_ID',
  'KIMI_CODE_WORKSPACE_ID',
  'GEMINI_SESSION_ID',
  'AGY_CONVERSATION_ID',
  'ZCODE_SESSION_ID',
  'MCODE_SESSION_ID',
]);

const PARENT_SESSION_PREFIXES = [
  'OPENCODE',
  'CODEX_MCP_',
  'CODEX_APP_',
  'ANTIGRAVITY_',
];

// ============================================================================
// Encoding & Crypto Primitives
// ============================================================================

export function b64uEncode(buf) {
  return Buffer.from(buf).toString('base64url');
}

export function b64uDecode(str) {
  if (typeof str !== 'string') throw new Error('Invalid base64url input');
  const trimmed = str.trim();
  if (!/^[A-Za-z0-9_-]*={0,2}$/.test(trimmed)) {
    throw new Error('Malformed base64url string');
  }
  const unpadded = trimmed.replace(/=+$/, '');
  return Buffer.from(unpadded, 'base64url');
}

export function sha256(buf) {
  return crypto.createHash('sha256').update(buf).digest();
}

export function sha256Hex(buf) {
  return sha256(buf).toString('hex');
}

export function deriveDeviceId(rawEdPub32) {
  if (!Buffer.isBuffer(rawEdPub32) || rawEdPub32.length !== 32) {
    throw new Error('Ed25519 public key must be 32 bytes');
  }
  return sha256(rawEdPub32).subarray(0, 16).toString('hex');
}

export function ed25519PubFromRaw(raw32) {
  if (!Buffer.isBuffer(raw32) || raw32.length !== 32) {
    throw new Error('Ed25519 raw public key must be 32 bytes');
  }
  return crypto.createPublicKey({
    key: Buffer.concat([ED25519_SPKI_PREFIX, raw32]),
    format: 'der',
    type: 'spki',
  });
}

export function ed25519PrivFromRaw(raw32) {
  if (!Buffer.isBuffer(raw32) || raw32.length !== 32) {
    throw new Error('Ed25519 raw private key must be 32 bytes');
  }
  return crypto.createPrivateKey({
    key: Buffer.concat([ED25519_PKCS8_PREFIX, raw32]),
    format: 'der',
    type: 'pkcs8',
  });
}

export function x25519PubFromRaw(raw32) {
  if (!Buffer.isBuffer(raw32) || raw32.length !== 32) {
    throw new Error('X25519 raw public key must be 32 bytes');
  }
  return crypto.createPublicKey({
    key: Buffer.concat([X25519_SPKI_PREFIX, raw32]),
    format: 'der',
    type: 'spki',
  });
}

export function x25519PrivFromRaw(raw32) {
  if (!Buffer.isBuffer(raw32) || raw32.length !== 32) {
    throw new Error('X25519 raw private key must be 32 bytes');
  }
  return crypto.createPrivateKey({
    key: Buffer.concat([X25519_PKCS8_PREFIX, raw32]),
    format: 'der',
    type: 'pkcs8',
  });
}

export function exportRawPublic(keyObj) {
  return keyObj.export({ type: 'spki', format: 'der' }).subarray(-32);
}

export function exportRawPrivate(keyObj) {
  return keyObj.export({ type: 'pkcs8', format: 'der' }).subarray(-32);
}

export function ed25519Sign(rawPriv32, msgBuf) {
  const privKey = ed25519PrivFromRaw(rawPriv32);
  return crypto.sign(null, msgBuf, privKey);
}

export function ed25519Verify(rawPub32, msgBuf, sigBuf) {
  if (!Buffer.isBuffer(sigBuf) || sigBuf.length !== 64) return false;
  try {
    const pubKey = ed25519PubFromRaw(rawPub32);
    return crypto.verify(null, msgBuf, pubKey, sigBuf);
  } catch {
    return false;
  }
}

export function hkdfSha256(ikm, salt, info, len = 32) {
  return Buffer.from(crypto.hkdfSync('sha256', ikm, salt, info, len));
}

export function aeadSeal(key32, plaintextBuf, aadBuf, explicitNonce12 = null) {
  const nonce = explicitNonce12 || crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('chacha20-poly1305', key32, nonce, {
    authTagLength: 16,
  });
  if (aadBuf && aadBuf.length > 0) cipher.setAAD(aadBuf);
  const ct = Buffer.concat([cipher.update(plaintextBuf), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([nonce, ct, tag]);
}

export function aeadOpen(key32, sealedBuf, aadBuf) {
  if (!Buffer.isBuffer(sealedBuf) || sealedBuf.length < 28) {
    throw new Error('AEAD payload too short');
  }
  const nonce = sealedBuf.subarray(0, 12);
  const tag = sealedBuf.subarray(sealedBuf.length - 16);
  const ct = sealedBuf.subarray(12, sealedBuf.length - 16);
  const decipher = crypto.createDecipheriv('chacha20-poly1305', key32, nonce, {
    authTagLength: 16,
  });
  if (aadBuf && aadBuf.length > 0) decipher.setAAD(aadBuf);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ct), decipher.final()]);
}

export function constantTimeEqual(a, b) {
  const bufA = Buffer.isBuffer(a) ? a : Buffer.from(String(a), 'utf8');
  const bufB = Buffer.isBuffer(b) ? b : Buffer.from(String(b), 'utf8');
  if (bufA.length !== bufB.length || bufA.length === 0) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

// ============================================================================
// MITM-Proof Pairing (`oj1:`)
// ============================================================================

export function derivePairMaterials(kPair16) {
  if (!Buffer.isBuffer(kPair16) || kPair16.length !== 16) {
    throw new Error('K_pair must be 16 bytes');
  }
  const slotId = sha256(
    Buffer.concat([Buffer.from('oddjob-pair-slot-v1:', 'utf8'), kPair16])
  )
    .subarray(0, 12)
    .toString('hex');
  const salt = Buffer.from('oddjob-pair-salt-v1', 'utf8');
  const kOffer = hkdfSha256(kPair16, salt, Buffer.from('offer', 'utf8'), 32);
  const kAccept = hkdfSha256(kPair16, salt, Buffer.from('accept', 'utf8'), 32);
  return { slotId, kOffer, kAccept };
}

export function sealPairOffer(slotId, kOffer, offerObj) {
  const pt = Buffer.from(JSON.stringify(offerObj), 'utf8');
  const aad = Buffer.from(`offer:${slotId}`, 'utf8');
  return b64uEncode(aeadSeal(kOffer, pt, aad));
}

export function openPairOffer(slotId, kOffer, sealedStr) {
  const sealed = b64uDecode(sealedStr);
  const aad = Buffer.from(`offer:${slotId}`, 'utf8');
  const pt = aeadOpen(kOffer, sealed, aad);
  return JSON.parse(pt.toString('utf8'));
}

export function sealPairAccept(slotId, kAccept, acceptObj) {
  const pt = Buffer.from(JSON.stringify(acceptObj), 'utf8');
  const aad = Buffer.from(`accept:${slotId}`, 'utf8');
  return b64uEncode(aeadSeal(kAccept, pt, aad));
}

export function openPairAccept(slotId, kAccept, sealedStr) {
  const sealed = b64uDecode(sealedStr);
  const aad = Buffer.from(`accept:${slotId}`, 'utf8');
  const pt = aeadOpen(kAccept, sealed, aad);
  return JSON.parse(pt.toString('utf8'));
}

export function pairAcceptSigMessage(slotId, workerDeviceId, clientDeviceId) {
  return Buffer.from(
    `oddjob-pair-accept-v1:${slotId}:${workerDeviceId}:${clientDeviceId}`,
    'utf8'
  );
}

export function signPairAccept(signPrivRaw32, slotId, workerDeviceId, clientDeviceId) {
  const msg = pairAcceptSigMessage(slotId, workerDeviceId, clientDeviceId);
  return b64uEncode(ed25519Sign(signPrivRaw32, msg));
}

export function verifyPairAccept(signPubRaw32, slotId, workerDeviceId, clientDeviceId, sigB64u) {
  let sigBuf;
  try {
    sigBuf = b64uDecode(sigB64u);
  } catch {
    return false;
  }
  const msg = pairAcceptSigMessage(slotId, workerDeviceId, clientDeviceId);
  return ed25519Verify(signPubRaw32, msg, sigBuf);
}

export function encodePairCode({ kPair, relayUrl = '', lanUrls = [] }) {
  const payload = {
    s: b64uEncode(kPair),
    r: relayUrl || '',
    u: Array.isArray(lanUrls) ? lanUrls : [],
  };
  return 'oj1:' + b64uEncode(Buffer.from(JSON.stringify(payload), 'utf8'));
}

export function decodePairCode(code) {
  if (typeof code !== 'string' || !code.trim().startsWith('oj1:')) {
    throw new Error('Invalid pair code: must start with oj1:');
  }
  const raw = b64uDecode(code.trim().slice(4));
  const parsed = JSON.parse(raw.toString('utf8'));
  if (!parsed || typeof parsed.s !== 'string') {
    throw new Error('Invalid pair code payload');
  }
  const kPair = b64uDecode(parsed.s);
  if (kPair.length !== 16) {
    throw new Error('Invalid K_pair length in pair code');
  }
  const relayUrl = typeof parsed.r === 'string' ? normalizeBaseUrl(parsed.r) : '';
  const lanUrls = Array.isArray(parsed.u)
    ? parsed.u.filter((u) => typeof u === 'string' && u.trim()).map(normalizeBaseUrl)
    : [];
  return { kPair, relayUrl, lanUrls };
}

// ============================================================================
// Binary E2EE Envelope (`OJE1`) & Replay Cache
// ============================================================================

export function packInnerFrame(headerObj, bodyBuf = Buffer.alloc(0)) {
  const headerBuf = Buffer.from(JSON.stringify(headerObj), 'utf8');
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(headerBuf.length, 0);
  const body = Buffer.isBuffer(bodyBuf) ? bodyBuf : Buffer.from(bodyBuf || '');
  return Buffer.concat([lenBuf, headerBuf, body]);
}

export function unpackInnerFrame(plaintextBuf) {
  if (!Buffer.isBuffer(plaintextBuf) || plaintextBuf.length < 4) {
    throw new Error('Inner frame too short');
  }
  const headerLen = plaintextBuf.readUInt32BE(0);
  if (4 + headerLen > plaintextBuf.length) {
    throw new Error('Inner frame header length out of bounds');
  }
  const header = JSON.parse(plaintextBuf.subarray(4, 4 + headerLen).toString('utf8'));
  const body = plaintextBuf.subarray(4 + headerLen);
  return { header, body };
}

export class ReplayCache {
  constructor(windowSec = REPLAY_WINDOW_SEC) {
    this.windowSec = windowSec;
    this.seen = new Map();
    this._lastSweep = 0;
  }

  _sweep(nowSec) {
    if (nowSec - this._lastSweep < 30 && this.seen.size < 4096) return;
    this._lastSweep = nowSec;
    const cutoff = nowSec - this.windowSec;
    for (const [k, ts] of this.seen) {
      if (ts < cutoff) this.seen.delete(k);
    }
  }

  has(msgIdHex, nowSec = Math.floor(Date.now() / 1000)) {
    this._sweep(nowSec);
    const ts = this.seen.get(msgIdHex);
    if (ts === undefined) return false;
    if (nowSec - ts > this.windowSec) {
      this.seen.delete(msgIdHex);
      return false;
    }
    return true;
  }

  add(msgIdHex, nowSec = Math.floor(Date.now() / 1000)) {
    this._sweep(nowSec);
    this.seen.set(msgIdHex, nowSec);
  }
}

export function sealOJE1({
  senderIdentity,
  recipientDeviceId,
  recipientEncPubRaw,
  plaintextBuf,
  timestampSec = null,
  msgId = null,
}) {
  const senderId16 = Buffer.from(senderIdentity.device_id, 'hex');
  const recipientId16 = Buffer.from(recipientDeviceId, 'hex');
  if (senderId16.length !== 16 || recipientId16.length !== 16) {
    throw new Error('Invalid sender or recipient device_id');
  }
  const ts = BigInt(
    timestampSec !== null ? timestampSec : Math.floor(Date.now() / 1000)
  );
  const msgId16 = msgId ? Buffer.from(msgId) : crypto.randomBytes(16);
  if (msgId16.length !== 16) throw new Error('msg_id must be 16 bytes');

  const { publicKey: ephPub, privateKey: ephPriv } = crypto.generateKeyPairSync('x25519');
  const ephPubRaw = exportRawPublic(ephPub);
  const aeadNonce12 = crypto.randomBytes(12);

  // Build bytes 0..104
  const header104 = Buffer.alloc(OJE1_SIG_INPUT_HEADER_LEN);
  OJE1_MAGIC.copy(header104, 0);
  senderId16.copy(header104, 4);
  recipientId16.copy(header104, 20);
  header104.writeBigInt64BE(ts, 36);
  msgId16.copy(header104, 44);
  ephPubRaw.copy(header104, 60);
  aeadNonce12.copy(header104, 92);

  const recipientEncPub = x25519PubFromRaw(recipientEncPubRaw);
  const shared = crypto.diffieHellman({
    privateKey: ephPriv,
    publicKey: recipientEncPub,
  });
  const info = Buffer.concat([
    Buffer.from('oddjob-oje1-key', 'utf8'),
    senderId16,
    recipientId16,
  ]);
  const aeadKey = hkdfSha256(shared, aeadNonce12, info, 32);

  const aad = header104.subarray(0, OJE1_AAD_LEN); // bytes 0..92
  const cipher = crypto.createCipheriv('chacha20-poly1305', aeadKey, aeadNonce12, {
    authTagLength: 16,
  });
  cipher.setAAD(aad);
  const ct = Buffer.concat([cipher.update(plaintextBuf), cipher.final()]);
  const tag = cipher.getAuthTag();
  const sealedCtAndTag = Buffer.concat([ct, tag]);

  const sigInput = Buffer.concat([header104, sha256(sealedCtAndTag)]); // 136 bytes
  const signPrivRaw = b64uDecode(senderIdentity.sign_priv);
  const sig64 = ed25519Sign(signPrivRaw, sigInput);

  return Buffer.concat([header104, sig64, sealedCtAndTag]);
}

export function openOJE1({
  packetBuf,
  localIdentity,
  lookupSender,
  replayCache,
  nowSec = null,
}) {
  const now = nowSec !== null ? nowSec : Math.floor(Date.now() / 1000);

  // 1. Length >= 184, magic == "OJE1", recipient_id == local_device_id
  if (!Buffer.isBuffer(packetBuf) || packetBuf.length < OJE1_MIN_LEN) {
    throw new Error('OJE1 packet too short');
  }
  if (!packetBuf.subarray(0, 4).equals(OJE1_MAGIC)) {
    throw new Error('Invalid OJE1 magic');
  }
  const senderId16 = packetBuf.subarray(4, 20);
  const recipientId16 = packetBuf.subarray(20, 36);
  const senderId = senderId16.toString('hex');
  const recipientId = recipientId16.toString('hex');
  if (recipientId !== localIdentity.device_id) {
    throw new Error(`OJE1 recipient mismatch (got ${recipientId})`);
  }

  // 2. Timestamp skew check <= 300s
  const ts = Number(packetBuf.readBigInt64BE(36));
  if (!Number.isFinite(ts) || Math.abs(now - ts) > OJE1_MAX_SKEW_SEC) {
    throw new Error('OJE1 timestamp outside allowed ±300s window');
  }

  // 3. Replay cache check on msg_id
  const msgIdHex = packetBuf.subarray(44, 60).toString('hex');
  if (replayCache && replayCache.has(msgIdHex, now)) {
    throw new Error('OJE1 replay detected');
  }

  // 4. Lookup sender & verify Ed25519 signature BEFORE decrypting
  const senderPeer = lookupSender(senderId);
  if (!senderPeer || !senderPeer.sign_pub) {
    throw new Error(`Unauthorized OJE1 sender: ${senderId}`);
  }
  const senderSignPubRaw = b64uDecode(senderPeer.sign_pub);
  if (deriveDeviceId(senderSignPubRaw) !== senderId) {
    throw new Error('Sender sign_pub does not match device_id');
  }

  const header104 = packetBuf.subarray(0, OJE1_SIG_INPUT_HEADER_LEN);
  const sig64 = packetBuf.subarray(OJE1_SIG_INPUT_HEADER_LEN, OJE1_HEADER_LEN);
  const sealedCtAndTag = packetBuf.subarray(OJE1_HEADER_LEN);
  const sigInput = Buffer.concat([header104, sha256(sealedCtAndTag)]);
  if (!ed25519Verify(senderSignPubRaw, sigInput, sig64)) {
    throw new Error('OJE1 Ed25519 signature verification failed');
  }

  // 5. Derive shared secret + AEAD key & decrypt with aad = bytes[0..92]
  const ephPubRaw = packetBuf.subarray(60, 92);
  const aeadNonce12 = packetBuf.subarray(92, 104);
  const localEncPriv = x25519PrivFromRaw(b64uDecode(localIdentity.enc_priv));
  const ephPub = x25519PubFromRaw(ephPubRaw);
  const shared = crypto.diffieHellman({
    privateKey: localEncPriv,
    publicKey: ephPub,
  });
  const info = Buffer.concat([
    Buffer.from('oddjob-oje1-key', 'utf8'),
    senderId16,
    recipientId16,
  ]);
  const aeadKey = hkdfSha256(shared, aeadNonce12, info, 32);

  const ct = sealedCtAndTag.subarray(0, sealedCtAndTag.length - OJE1_TAG_LEN);
  const tag = sealedCtAndTag.subarray(sealedCtAndTag.length - OJE1_TAG_LEN);
  const decipher = crypto.createDecipheriv('chacha20-poly1305', aeadKey, aeadNonce12, {
    authTagLength: 16,
  });
  decipher.setAAD(packetBuf.subarray(0, OJE1_AAD_LEN));
  decipher.setAuthTag(tag);
  let plaintext;
  try {
    plaintext = Buffer.concat([decipher.update(ct), decipher.final()]);
  } catch {
    throw new Error('OJE1 AEAD decryption failed');
  }

  // 6. Commit msg_id to replay cache and unpack inner frame
  if (replayCache) {
    replayCache.add(msgIdHex, now);
  }
  const { header, body } = unpackInnerFrame(plaintext);
  return { senderId, senderPeer, msgId: msgIdHex, timestampSec: ts, header, body };
}

export function buildPollAuthHeader(identity, nowSec = null) {
  const ts = String(nowSec !== null ? nowSec : Math.floor(Date.now() / 1000));
  const msg = Buffer.from(`oddjob-relay-poll-v1:${identity.device_id}:${ts}`, 'utf8');
  const sig = b64uEncode(ed25519Sign(b64uDecode(identity.sign_priv), msg));
  return `${identity.sign_pub}.${ts}.${sig}`;
}

export function verifyPollAuthHeader(deviceId, authHeader, nowSec = null) {
  if (typeof deviceId !== 'string' || !/^[0-9a-f]{32}$/.test(deviceId)) return false;
  if (typeof authHeader !== 'string') return false;
  const parts = authHeader.trim().split('.');
  if (parts.length !== 3) return false;
  const [signPubStr, tsStr, sigStr] = parts;
  if (!/^\d+$/.test(tsStr)) return false;
  const ts = Number(tsStr);
  const now = nowSec !== null ? nowSec : Math.floor(Date.now() / 1000);
  if (!Number.isFinite(ts) || Math.abs(now - ts) > OJE1_MAX_SKEW_SEC) return false;
  let signPubRaw;
  let sigRaw;
  try {
    signPubRaw = b64uDecode(signPubStr);
    sigRaw = b64uDecode(sigStr);
  } catch {
    return false;
  }
  if (signPubRaw.length !== 32 || sigRaw.length !== 64) return false;
  if (deriveDeviceId(signPubRaw) !== deviceId) return false;
  const msg = Buffer.from(`oddjob-relay-poll-v1:${deviceId}:${tsStr}`, 'utf8');
  return ed25519Verify(signPubRaw, msg, sigRaw);
}

// ============================================================================
// Private Network Boundary Guard
// ============================================================================

export function isAllowedIPv4(b0, b1, _b2, _b3) {
  if (b0 === 127) return true; // 127.0.0.0/8 loopback
  if (b0 === 169 && b1 === 254) return true; // 169.254.0.0/16 Thunderbolt / link-local
  if (b0 === 10) return true; // 10.0.0.0/8 RFC1918
  if (b0 === 172 && b1 >= 16 && b1 <= 31) return true; // 172.16.0.0/12 RFC1918
  if (b0 === 192 && b1 === 168) return true; // 192.168.0.0/16 RFC1918
  if (b0 === 100 && b1 >= 64 && b1 <= 127) return true; // 100.64.0.0/10 Tailscale CGNAT
  return false;
}

function parseIPv6Bytes(ip) {
  // Expand :: shorthand and optional trailing IPv4 mapped quad
  let work = ip.toLowerCase();
  const lastColon = work.lastIndexOf(':');
  if (work.includes('.')) {
    const v4Part = work.slice(lastColon + 1);
    const octets = v4Part.split('.').map(Number);
    if (octets.length !== 4 || octets.some((o) => !Number.isInteger(o) || o < 0 || o > 255)) {
      return null;
    }
    const hi = ((octets[0] << 8) | octets[1]).toString(16);
    const lo = ((octets[2] << 8) | octets[3]).toString(16);
    work = work.slice(0, lastColon + 1) + `${hi}:${lo}`;
  }
  const halves = work.split('::');
  if (halves.length > 2) return null;
  let groups = [];
  if (halves.length === 2) {
    const left = halves[0] ? halves[0].split(':') : [];
    const right = halves[1] ? halves[1].split(':') : [];
    const missing = 8 - (left.length + right.length);
    if (missing < 0) return null;
    groups = [...left, ...Array(missing).fill('0'), ...right];
  } else {
    groups = work.split(':');
    if (groups.length !== 8) return null;
  }
  const bytes = Buffer.alloc(16);
  for (let i = 0; i < 8; i++) {
    if (!/^[0-9a-f]{1,4}$/.test(groups[i])) return null;
    const val = parseInt(groups[i], 16);
    bytes[i * 2] = (val >> 8) & 0xff;
    bytes[i * 2 + 1] = val & 0xff;
  }
  return bytes;
}

export function isAllowedIP(raw) {
  if (typeof raw !== 'string') return false;
  let ip = raw.trim();
  if (ip.startsWith('[') && ip.endsWith(']')) ip = ip.slice(1, -1);
  const pct = ip.indexOf('%');
  if (pct !== -1) ip = ip.slice(0, pct);
  if (!ip || ip === '0.0.0.0' || ip === '::') return false;

  const ver = net.isIP(ip);
  if (ver === 4) {
    const parts = ip.split('.').map(Number);
    return isAllowedIPv4(parts[0], parts[1], parts[2], parts[3]);
  }
  if (ver === 6) {
    const bytes = parseIPv6Bytes(ip);
    if (!bytes) return false;
    // ::1 loopback
    let allZeroPrefix15 = true;
    for (let i = 0; i < 15; i++) if (bytes[i] !== 0) allZeroPrefix15 = false;
    if (allZeroPrefix15 && bytes[15] === 1) return true;
    // fe80::/10 link-local
    if (bytes[0] === 0xfe && (bytes[1] & 0xc0) === 0x80) return true;
    // fc00::/7 unique local (includes Tailscale fd7a:115c:a1e0::/48)
    if ((bytes[0] & 0xfe) === 0xfc) return true;
    // ::ffff:a.b.c.d IPv4-mapped IPv6
    let allZero10 = true;
    for (let i = 0; i < 10; i++) if (bytes[i] !== 0) allZero10 = false;
    if (allZero10 && bytes[10] === 0xff && bytes[11] === 0xff) {
      return isAllowedIPv4(bytes[12], bytes[13], bytes[14], bytes[15]);
    }
    return false;
  }
  return false;
}

export function parseBind(spec, { allowPublic = false } = {}) {
  const trimmed = String(spec || '').trim();
  if (trimmed.toLowerCase() === 'none') {
    return { none: true, host: null, port: 0, privateOnlyAllInterfaces: false };
  }
  const colon = trimmed.lastIndexOf(':');
  if (colon === -1) {
    throw new Error(`Invalid --bind address (expected <host>:<port> or private:<port>): ${spec}`);
  }
  const hostPart = trimmed.slice(0, colon);
  const portPart = trimmed.slice(colon + 1);
  if (!/^\d+$/.test(portPart)) {
    throw new Error(`Invalid port in --bind: ${portPart}`);
  }
  const port = Number(portPart);
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    throw new Error(`Port out of range: ${portPart}`);
  }
  if (hostPart.toLowerCase() === 'private') {
    return { none: false, host: '0.0.0.0', port, privateOnlyAllInterfaces: true };
  }
  let cleanHost = hostPart;
  if (cleanHost.startsWith('[') && cleanHost.endsWith(']')) {
    cleanHost = cleanHost.slice(1, -1);
  }
  if (!allowPublic && !isAllowedIP(cleanHost)) {
    throw new Error(
      `Refusing to bind public or wildcard address (${cleanHost}); worker-serve only permits loopback, 169.254.x.x, RFC1918 LAN, Tailscale CGNAT, or private:<port>`
    );
  }
  return { none: false, host: cleanHost, port, privateOnlyAllInterfaces: false };
}

const VIRTUAL_IFACE_RE = /vethernet|wsl|hyper-v|docker|vbox|vmware|virbr|br-|utun|tun|tap|loopback/i;

export function discoverPrivateIPv4s({ interfaces = os.networkInterfaces() } = {}) {
  const ranked = [];
  for (const [ifaceName, entries] of Object.entries(interfaces || {})) {
    if (!entries) continue;
    const isVirtual = VIRTUAL_IFACE_RE.test(ifaceName);
    for (const e of entries) {
      if (e.family === 'IPv4' && !e.internal && isAllowedIP(e.address)) {
        const octets = e.address.split('.').map(Number);
        const isRfc1918 =
          octets[0] === 192 && octets[1] === 168 ||
          octets[0] === 10 ||
          (octets[0] === 172 && octets[1] >= 16 && octets[1] <= 31);
        const tier = isVirtual ? 2 : isRfc1918 ? 0 : 1;
        const subRank = octets[0] === 192 && octets[1] === 168 ? 0 : octets[0] === 10 ? 1 : 2;
        ranked.push({ address: e.address, tier, subRank });
      }
    }
  }
  ranked.sort((a, b) => a.tier - b.tier || a.subRank - b.subRank);
  const out = [];
  for (const item of ranked) {
    if (!out.includes(item.address)) out.push(item.address);
  }
  if (out.length === 0) out.push('127.0.0.1');
  return out;
}

// ============================================================================
// State Root, Filesystem & Persistent State
// ============================================================================

export function expandTilde(p, homeDir = os.homedir()) {
  if (!p) return p;
  if (p === '~') return homeDir;
  if (p.startsWith('~/') || p.startsWith('~\\')) {
    return path.join(homeDir, p.slice(2));
  }
  return p;
}

export function getStateRoot({ env = process.env, platform = process.platform, homeDir = os.homedir() } = {}) {
  const custom = (env.ODDJOB_HOME || '').trim();
  if (custom) return path.resolve(expandTilde(custom, homeDir));
  if (platform === 'win32') {
    const localAppData = env.LOCALAPPDATA || path.win32.join(homeDir, 'AppData', 'Local');
    return path.win32.join(localAppData, 'Oddjob');
  }
  return path.join(homeDir, '.local', 'state', 'oddjob');
}

export function getTargetsFilePath(opts = {}) {
  const env = opts.env || process.env;
  const homeDir = opts.homeDir || os.homedir();
  const override = (env.ODDJOB_TARGETS_FILE || '').trim();
  if (override) return path.resolve(expandTilde(override, homeDir));
  return path.join(getStateRoot(opts), 'targets.json');
}

export function normalizePlatform(p = process.platform) {
  return p;
}

export function normalizeArch(a = process.arch) {
  if (a === 'x64') return 'x86_64';
  return a;
}

export function ensureDirSecure(dir) {
  const existed = fs.existsSync(dir);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  if (!existed && process.platform !== 'win32') {
    try {
      fs.chmodSync(dir, 0o700);
    } catch {
      // ignore if not owner
    }
  }
}

export function writeFileAtomicSecure(filePath, content) {
  const dir = path.dirname(filePath);
  ensureDirSecure(dir);
  const tmp = path.join(
    dir,
    `.tmp-${path.basename(filePath)}-${process.pid}-${crypto.randomBytes(6).toString('hex')}`
  );
  const data = Buffer.isBuffer(content) ? content : Buffer.from(String(content), 'utf8');
  fs.writeFileSync(tmp, data, { mode: 0o600 });
  if (process.platform !== 'win32') {
    try {
      fs.chmodSync(tmp, 0o600);
    } catch {
      // ignore
    }
  }
  fs.renameSync(tmp, filePath);
}

export function writeJSONSecure(filePath, obj) {
  const text = JSON.stringify(obj, null, 2) + '\n';
  writeFileAtomicSecure(filePath, text);
}

export function readJSONOrNull(filePath) {
  try {
    return JSON.parse(fs.readFileSync(filePath, 'utf8'));
  } catch {
    return null;
  }
}

export function stableStringify(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map(stableStringify).join(',') + ']';
  }
  const keys = Object.keys(value).sort();
  return (
    '{' +
    keys
      .filter((k) => value[k] !== undefined)
      .map((k) => JSON.stringify(k) + ':' + stableStringify(value[k]))
      .join(',') +
    '}'
  );
}

export function loadOrCreateIdentity(stateRoot = getStateRoot()) {
  const filePath = path.join(stateRoot, 'identity.json');
  let rawText = null;
  try {
    rawText = fs.readFileSync(filePath, 'utf8');
  } catch (err) {
    if (!err || err.code !== 'ENOENT') {
      throw new Error(`Failed to read identity.json at ${filePath}: ${err ? err.message : err}`);
    }
  }
  if (rawText !== null) {
    let existing;
    try {
      existing = JSON.parse(rawText);
    } catch (err) {
      throw new Error(`Corrupted identity.json (invalid JSON) at ${filePath}: ${err ? err.message : err}`);
    }
    if (
      !existing ||
      typeof existing !== 'object' ||
      existing.version !== 1 ||
      typeof existing.device_id !== 'string' ||
      typeof existing.sign_priv !== 'string' ||
      typeof existing.sign_pub !== 'string' ||
      typeof existing.enc_priv !== 'string' ||
      typeof existing.enc_pub !== 'string'
    ) {
      throw new Error(`Corrupted or unsupported identity.json schema at ${filePath}`);
    }
    let signPubRaw, signPrivRaw, encPubRaw, encPrivRaw;
    try {
      signPubRaw = b64uDecode(existing.sign_pub);
      signPrivRaw = b64uDecode(existing.sign_priv);
      encPubRaw = b64uDecode(existing.enc_pub);
      encPrivRaw = b64uDecode(existing.enc_priv);
    } catch (err) {
      throw new Error(`Corrupted identity.json (invalid key encoding) at ${filePath}: ${err ? err.message : err}`);
    }
    if (
      signPubRaw.length !== 32 ||
      signPrivRaw.length !== 32 ||
      encPubRaw.length !== 32 ||
      encPrivRaw.length !== 32
    ) {
      throw new Error(`Corrupted identity.json: invalid key length at ${filePath}`);
    }
    const computed = deriveDeviceId(signPubRaw);
    if (computed !== existing.device_id) {
      throw new Error(`Corrupted identity.json: device_id mismatch at ${filePath}`);
    }
    return existing;
  }

  const signPair = crypto.generateKeyPairSync('ed25519');
  const encPair = crypto.generateKeyPairSync('x25519');
  const signPubRaw = exportRawPublic(signPair.publicKey);
  const signPrivRaw = exportRawPrivate(signPair.privateKey);
  const encPubRaw = exportRawPublic(encPair.publicKey);
  const encPrivRaw = exportRawPrivate(encPair.privateKey);

  const identity = {
    version: 1,
    device_id: deriveDeviceId(signPubRaw),
    sign_priv: b64uEncode(signPrivRaw),
    sign_pub: b64uEncode(signPubRaw),
    enc_priv: b64uEncode(encPrivRaw),
    enc_pub: b64uEncode(encPubRaw),
    created_at: Math.floor(Date.now() / 1000),
  };
  writeJSONSecure(filePath, identity);
  return identity;
}

export function loadAuthorizedPeers(stateRoot = getStateRoot()) {
  const filePath = path.join(stateRoot, 'authorized_peers.json');
  const data = readJSONOrNull(filePath);
  if (!data || typeof data.peers !== 'object' || !data.peers) return {};
  return data.peers;
}

export function saveAuthorizedPeer(stateRoot, peer) {
  const filePath = path.join(stateRoot, 'authorized_peers.json');
  const peers = loadAuthorizedPeers(stateRoot);
  peers[peer.device_id] = peer;
  writeJSONSecure(filePath, { peers });
}

export function loadWorkerConfig(stateRoot = getStateRoot()) {
  const filePath = path.join(stateRoot, 'worker_config.json');
  return readJSONOrNull(filePath) || {};
}

export function saveWorkerConfig(stateRoot, cfg) {
  const filePath = path.join(stateRoot, 'worker_config.json');
  writeJSONSecure(filePath, cfg);
}

export function loadTargets(opts = {}) {
  const filePath = getTargetsFilePath(opts);
  const data = readJSONOrNull(filePath);
  if (!data || typeof data.targets !== 'object' || !data.targets) return {};
  return data.targets;
}

export function saveTarget(name, entry, opts = {}) {
  const filePath = getTargetsFilePath(opts);
  const targets = loadTargets(opts);
  targets[name] = entry;
  writeJSONSecure(filePath, { targets });
}

export function removeTarget(name, opts = {}) {
  const filePath = getTargetsFilePath(opts);
  const targets = loadTargets(opts);
  if (!(name in targets)) {
    throw new Error(`Target not found: ${name}`);
  }
  delete targets[name];
  writeJSONSecure(filePath, { targets });
}

export function setTargetRelay(name, relayUrl, opts = {}) {
  const filePath = getTargetsFilePath(opts);
  const targets = loadTargets(opts);
  if (!(name in targets)) {
    throw new Error(`Target not found: ${name}`);
  }
  const existing = targets[name];
  const raw = String(relayUrl || '').trim();
  const normalizedRelay = !raw || raw.toLowerCase() === 'none' ? '' : normalizeBaseUrl(raw);
  if (normalizedRelay && !/^https?:\/\//i.test(normalizedRelay)) {
    throw new Error(`Invalid relay URL (expected http:// or https://): ${normalizedRelay}`);
  }
  const existingLan = Array.isArray(existing.lan_urls) ? existing.lan_urls : [];
  const next = { ...existing, relay_url: normalizedRelay };
  if (existingLan.length === 0 && normalizedRelay) {
    next.url = normalizedRelay;
  }
  targets[name] = next;
  writeJSONSecure(filePath, { targets });
  return { status: 'updated', name, relay_url: normalizedRelay, lan_urls: existingLan };
}

export function normalizeBaseUrl(raw) {
  if (!raw) return '';
  let s = String(raw).trim();
  if (s.toLowerCase().startsWith('tcp://')) {
    s = 'http://' + s.slice('tcp://'.length);
  }
  return s.replace(/\/+$/, '');
}

// ============================================================================
// Cross-Platform Executable Discovery, Windows Helpers & Process Control
// ============================================================================

export function findExecutable(
  name,
  {
    platform = process.platform,
    env = process.env,
    homeDir = os.homedir(),
    existsFn = null,
    isExecFn = null,
  } = {}
) {
  const isWin = platform === 'win32';
  const pathMod = isWin ? path.win32 : path.posix;
  const delim = isWin ? ';' : ':';
  const rawPath = isWin ? env.PATH || env.Path || env.path || '' : env.PATH || '';
  const dirs = rawPath
    .split(delim)
    .map((d) => d.trim())
    .filter(Boolean);

  if (isWin) {
    const appData = env.APPDATA || pathMod.join(homeDir, 'AppData', 'Roaming');
    const localAppData = env.LOCALAPPDATA || pathMod.join(homeDir, 'AppData', 'Local');
    const progFiles = env.ProgramFiles || env.PROGRAMFILES || 'C:\\Program Files';
    const progFilesX86 = env['ProgramFiles(x86)'] || 'C:\\Program Files (x86)';
    dirs.push(
      pathMod.join(appData, 'npm'),
      pathMod.join(localAppData, 'Programs'),
      pathMod.join(localAppData, 'Microsoft', 'WinGet', 'Links'),
      pathMod.join(homeDir, 'scoop', 'shims'),
      pathMod.join(homeDir, '.local', 'bin'),
      pathMod.join(progFiles, 'Git', 'cmd'),
      pathMod.join(progFiles, 'Git', 'bin'),
      pathMod.join(progFilesX86, 'Git', 'cmd'),
      pathMod.join(localAppData, 'Programs', 'Git', 'cmd'),
      pathMod.join(localAppData, 'Programs', 'Git', 'bin')
    );
    if (name === 'claude') dirs.push(pathMod.join(homeDir, '.claude', 'local'));
    if (name === 'kimi') dirs.push(pathMod.join(homeDir, '.kimi-code', 'bin'));
  } else {
    dirs.push(
      pathMod.join(homeDir, '.local', 'bin'),
      '/opt/homebrew/bin',
      '/usr/local/bin',
      '/usr/bin',
      '/bin'
    );
    if (name === 'agy') dirs.push('/Applications/Gemini.app/Contents/Helpers');
    if (name === 'claude') dirs.push(pathMod.join(homeDir, '.claude', 'local'));
    if (name === 'kimi') dirs.push(pathMod.join(homeDir, '.kimi-code', 'bin'));
    if (name === 'mcode') {
      dirs.push(
        pathMod.join(homeDir, 'Library', 'Application Support', 'Oddjob', 'mcode', 'node_modules', '.bin'),
        pathMod.join(homeDir, 'Library', 'Application Support', 'Agent Watch', 'mcode', 'node_modules', '.bin')
      );
    }
  }

  const checkFile = (candidate) => {
    if (isExecFn) return Boolean(isExecFn(candidate));
    if (existsFn) return Boolean(existsFn(candidate));
    try {
      const st = fs.statSync(candidate);
      if (!st.isFile()) return false;
      if (!isWin) {
        fs.accessSync(candidate, fs.constants.X_OK);
      }
      return true;
    } catch {
      return false;
    }
  };

  const uniqueDirs = [...new Set(dirs)];
  if (isWin) {
    const rawPathext = env.PATHEXT || '.COM;.EXE;.BAT;.CMD';
    const exts = rawPathext
      .split(';')
      .map((e) => e.trim())
      .filter(Boolean)
      .map((e) => (e.startsWith('.') ? e.toLowerCase() : '.' + e.toLowerCase()));
    const lowerName = name.toLowerCase();
    const hasKnownExt = exts.some((e) => lowerName.endsWith(e));
    const namesToTry = hasKnownExt ? [name] : exts.map((e) => name + e);
    for (const dir of uniqueDirs) {
      for (const n of namesToTry) {
        const candidate = pathMod.join(dir, n);
        if (checkFile(candidate)) return candidate;
      }
    }
    return null;
  }

  for (const dir of uniqueDirs) {
    const candidate = pathMod.join(dir, name);
    if (checkFile(candidate)) return candidate;
  }
  return null;
}

export function quoteCmdArg(arg) {
  const s = String(arg).replace(/%/g, '%%');
  if (s.length === 0) return '""';
  // Quote for cmd.exe /s /c invocation
  if (!/[\s"&|<>^()%!]/.test(s)) return s;
  return '"' + s.replace(/(\\*)"/g, '$1$1\\"').replace(/(\\+)$/, '$1$1') + '"';
}

export function resolveWinCmdShim(
  executable,
  {
    platform = process.platform,
    env = process.env,
    homeDir = os.homedir(),
    existsFn = null,
    readFileFn = null,
  } = {}
) {
  if (platform !== 'win32' || !/\.(cmd|bat)$/i.test(executable)) return null;
  const checkFile = (p) => {
    if (existsFn) return Boolean(existsFn(p));
    try {
      return fs.statSync(p).isFile();
    } catch {
      return false;
    }
  };
  let content = '';
  try {
    if (readFileFn) {
      content = String(readFileFn(executable) || '');
    } else {
      const st = fs.statSync(executable);
      if (!st.isFile() || st.size > 16384) return null;
      content = fs.readFileSync(executable, 'utf8');
    }
  } catch {
    return null;
  }
  const m = content.match(/"(?:%~?dp0%?)[\\/]([^"\r\n]+?\.(?:c?m?js|exe))"\s+%\*/i);
  if (!m) return null;
  const relTarget = m[1].replace(/\//g, '\\');
  const shimDir = path.win32.dirname(executable);
  const resolved = path.win32.normalize(path.win32.join(shimDir, relTarget));
  if (!checkFile(resolved)) return null;
  if (/\.exe$/i.test(resolved)) {
    return { command: resolved, prefixArgs: [] };
  }
  const bundledNode = path.win32.join(shimDir, 'node.exe');
  const nodeExe = checkFile(bundledNode)
    ? bundledNode
    : findExecutable('node', { platform, env, homeDir, existsFn }) ||
      (process.platform === 'win32' ? process.execPath : 'node');
  return { command: nodeExe, prefixArgs: [resolved] };
}

export function buildSpawnSpec(
  executable,
  args = [],
  {
    platform = process.platform,
    env = process.env,
    homeDir = os.homedir(),
    existsFn = null,
    readFileFn = null,
  } = {}
) {
  const isWin = platform === 'win32';
  if (isWin && /\.(cmd|bat)$/i.test(executable)) {
    const unwrapped = resolveWinCmdShim(executable, {
      platform,
      env,
      homeDir,
      existsFn,
      readFileFn,
    });
    if (unwrapped) {
      return {
        command: unwrapped.command,
        args: [...unwrapped.prefixArgs, ...args],
        options: { windowsHide: true },
      };
    }
    const comspec = env.ComSpec || env.COMSPEC || 'cmd.exe';
    const cmdLine = '"' + [quoteCmdArg(executable), ...args.map(quoteCmdArg)].join(' ') + '"';
    return {
      command: comspec,
      args: ['/d', '/s', '/c', cmdLine],
      options: { windowsVerbatimArguments: true, windowsHide: true },
    };
  }
  return {
    command: executable,
    args: [...args],
    options: isWin ? { windowsHide: true } : { detached: true },
  };
}

export function findWinGitBash({ env = process.env, homeDir = os.homedir(), existsFn = null } = {}) {
  const checkFile = (p) => {
    if (existsFn) return Boolean(existsFn(p));
    try {
      return fs.statSync(p).isFile();
    } catch {
      return false;
    }
  };
  const progFiles = env.ProgramFiles || env.PROGRAMFILES || 'C:\\Program Files';
  const progFilesX86 = env['ProgramFiles(x86)'] || 'C:\\Program Files (x86)';
  const localAppData = env.LOCALAPPDATA || path.win32.join(homeDir, 'AppData', 'Local');
  const candidates = [
    path.win32.join(progFiles, 'Git', 'bin', 'bash.exe'),
    path.win32.join(progFiles, 'Git', 'usr', 'bin', 'bash.exe'),
    path.win32.join(progFilesX86, 'Git', 'bin', 'bash.exe'),
    path.win32.join(localAppData, 'Programs', 'Git', 'bin', 'bash.exe'),
    path.win32.join(localAppData, 'Programs', 'Git', 'usr', 'bin', 'bash.exe'),
  ];
  for (const c of candidates) {
    if (checkFile(c)) return c;
  }
  return findExecutable('bash', { platform: 'win32', env, homeDir, existsFn });
}

export function buildVerifySpawnSpec(
  command,
  { platform = process.platform, env = process.env, homeDir = os.homedir(), existsFn = null } = {}
) {
  if (platform === 'win32') {
    const trimmed = String(command || '').trim();
    if (/^(?:\.\.?\/|sh\s+|bash\s+)/i.test(trimmed)) {
      const bashExe = findWinGitBash({ env, homeDir, existsFn });
      if (bashExe) {
        return {
          command: bashExe,
          args: ['-lc', command],
          options: { windowsHide: true },
        };
      }
    }
    const comspec = env.ComSpec || env.COMSPEC || 'cmd.exe';
    return {
      command: comspec,
      args: ['/d', '/s', '/c', command],
      options: { windowsHide: true },
    };
  }
  return {
    command: '/bin/sh',
    args: ['-c', command],
    options: { detached: true },
  };
}

export function buildKillSubtreePlan(pid, { platform = process.platform } = {}) {
  const numPid = Number(pid);
  if (!Number.isInteger(numPid) || numPid <= 1) {
    return { kind: 'noop' };
  }
  if (platform === 'win32') {
    return {
      kind: 'taskkill',
      command: 'taskkill',
      args: ['/PID', String(numPid), '/T', '/F'],
    };
  }
  return {
    kind: 'posix-pgroup',
    pgid: -numPid,
    pid: numPid,
    signals: ['SIGTERM', 'SIGKILL'],
  };
}

export function isPidAlive(pid) {
  const numPid = Number(pid);
  if (!Number.isInteger(numPid) || numPid <= 1) return false;
  try {
    process.kill(numPid, 0);
    return true;
  } catch (err) {
    return err && err.code === 'EPERM';
  }
}

export async function terminateSubtree(pid, { platform = process.platform } = {}) {
  const numPid = Number(pid);
  const plan = buildKillSubtreePlan(numPid, { platform });
  if (plan.kind === 'noop') return true;
  if (plan.kind === 'taskkill') {
    let res = null;
    try {
      res = spawnSync(plan.command, plan.args, { stdio: 'ignore', windowsHide: true, timeout: 10000 });
    } catch {
      res = { error: new Error('taskkill failed'), status: -1 };
    }
    if ((res && (res.error || res.status !== 0)) && isPidAlive(numPid)) {
      try {
        process.kill(numPid, 'SIGKILL');
      } catch {
        // ignore
      }
    }
    for (let i = 0; i < 10; i++) {
      if (!isPidAlive(numPid)) return true;
      await sleep(50);
    }
    return !isPidAlive(numPid);
  }
  try {
    process.kill(plan.pgid, 'SIGTERM');
  } catch {
    try {
      process.kill(plan.pid, 'SIGTERM');
    } catch {
      return !isPidAlive(plan.pid);
    }
  }
  for (let i = 0; i < 16; i++) {
    let groupAlive = false;
    try {
      process.kill(plan.pgid, 0);
      groupAlive = true;
    } catch (err) {
      groupAlive = err && err.code === 'EPERM';
    }
    if (!groupAlive && !isPidAlive(plan.pid)) return true;
    await sleep(50);
  }
  try {
    process.kill(plan.pgid, 'SIGKILL');
  } catch {
    // ignore
  }
  try {
    process.kill(plan.pid, 'SIGKILL');
  } catch {
    // ignore
  }
  for (let i = 0; i < 6; i++) {
    if (!isPidAlive(plan.pid)) return true;
    await sleep(50);
  }
  return !isPidAlive(plan.pid);
}

export function stripParentSessionEnv(
  baseEnv = process.env,
  { platform = process.platform, homeDir = os.homedir() } = {}
) {
  const out = {};
  for (const [k, v] of Object.entries(baseEnv)) {
    if (v === undefined) continue;
    if (PARENT_SESSION_EXACT_KEYS.has(k)) continue;
    if (PARENT_SESSION_PREFIXES.some((p) => k.startsWith(p))) continue;
    out[k] = v;
  }
  if (platform !== 'win32') {
    const extraPaths = [
      '/opt/homebrew/bin',
      path.join(homeDir, '.local', 'bin'),
      '/usr/local/bin',
      '/usr/bin',
      '/bin',
      '/usr/sbin',
      '/sbin',
    ];
    const existing = (out.PATH || '').split(':').filter(Boolean);
    for (const p of extraPaths) {
      if (!existing.includes(p)) existing.push(p);
    }
    out.PATH = existing.join(':');
  } else {
    const pathKey = Object.keys(out).find((k) => k.toLowerCase() === 'path') || 'PATH';
    const existing = (out[pathKey] || '').split(';').filter(Boolean);
    const appData = out.APPDATA || path.win32.join(homeDir, 'AppData', 'Roaming');
    const localAppData = out.LOCALAPPDATA || path.win32.join(homeDir, 'AppData', 'Local');
    const progFiles = out.ProgramFiles || out.PROGRAMFILES || 'C:\\Program Files';
    const extras = [
      path.win32.join(appData, 'npm'),
      path.win32.join(localAppData, 'Microsoft', 'WinGet', 'Links'),
      path.win32.join(homeDir, 'scoop', 'shims'),
      path.win32.join(homeDir, '.local', 'bin'),
      path.win32.join(progFiles, 'Git', 'cmd'),
      path.win32.join(progFiles, 'Git', 'bin'),
      path.win32.join(localAppData, 'Programs', 'Git', 'cmd'),
    ];
    for (const p of extras) {
      if (!existing.some((e) => e.toLowerCase() === p.toLowerCase())) existing.push(p);
    }
    out[pathKey] = existing.join(';');
  }
  return out;
}

function readTopLevelTomlString(filePath, key) {
  let raw = '';
  try {
    raw = fs.readFileSync(filePath, 'utf8');
  } catch {
    return null;
  }
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    if (trimmed.startsWith('[')) break; // top-level keys only
    const eq = trimmed.indexOf('=');
    if (eq === -1) continue;
    const k = trimmed.slice(0, eq).trim();
    if (k !== key) continue;
    let v = trimmed.slice(eq + 1).trim();
    const m = v.match(/^"((?:[^"\\]|\\.)*)"|^'([^']*)'/);
    if (m) return m[1] !== undefined ? m[1] : m[2];
  }
  return null;
}

export function resolveClientDefaults(runner, { homeDir = os.homedir(), env = process.env } = {}) {
  if (runner === 'codex') {
    const codexHome = (env.CODEX_HOME || '').trim() || path.join(homeDir, '.codex');
    const cfgPath = path.join(codexHome, 'config.toml');
    return {
      model: readTopLevelTomlString(cfgPath, 'model') || '',
      effort: readTopLevelTomlString(cfgPath, 'model_reasoning_effort') || '',
    };
  }
  if (runner === 'claude') {
    const obj = readJSONOrNull(path.join(homeDir, '.claude', 'settings.json')) || {};
    return {
      model: typeof obj.model === 'string' ? obj.model.trim() : '',
      effort: typeof obj.effortLevel === 'string' ? obj.effortLevel.trim() : '',
    };
  }
  if (runner === 'kimi') {
    const cfgPath = path.join(homeDir, '.kimi-code', 'config.toml');
    return {
      model: readTopLevelTomlString(cfgPath, 'default_model') || '',
      effort: '',
    };
  }
  return { model: '', effort: '' };
}

export function normalizeRunnerModel(runner, rawModel = '') {
  const trimmed = String(rawModel || '').trim();
  if (runner === 'codex' && trimmed && /^\d+(?:\.\d+)?-[A-Za-z0-9._-]+$/.test(trimmed)) {
    return `gpt-${trimmed}`;
  }
  return trimmed;
}

export function normalizeRunnerSpeed(runner, rawSpeed = '') {
  const trimmed = String(rawSpeed || '').trim().toLowerCase();
  if (!trimmed) return '';
  if (runner !== 'codex') {
    throw new Error(`${RUNNER_DISPLAY_NAMES[runner] || runner} does not support --speed`);
  }
  if (trimmed === 'fast' || trimmed === 'priority') return 'priority';
  if (trimmed === 'standard' || trimmed === 'default') return 'default';
  throw new Error('Invalid --speed (expected fast or standard)');
}

export function validateRunner(runner, model = '', effort = '', extraDirs = [], speed = '') {
  if (!SUPPORTED_RUNNERS.includes(runner)) {
    throw new Error(`Unsupported --runner: ${runner}`);
  }
  if (runner === 'agy' && !model) {
    throw new Error('agy runner requires --model');
  }
  if ((runner === 'zcode' || runner === 'dsh') && model) {
    throw new Error(`${RUNNER_DISPLAY_NAMES[runner]} does not support --model`);
  }
  if (effort) {
    if (!['codex', 'claude', 'agy', 'mcode'].includes(runner)) {
      throw new Error(`${RUNNER_DISPLAY_NAMES[runner]} does not support --effort`);
    }
    if (!/^[A-Za-z0-9_-]+$/.test(effort)) {
      throw new Error('Invalid --effort');
    }
  }
  if (speed) {
    normalizeRunnerSpeed(runner, speed);
  }
  if (extraDirs.length > 0 && !['codex', 'claude', 'dsh', 'agy', 'kimi'].includes(runner)) {
    throw new Error(`${RUNNER_DISPLAY_NAMES[runner]} does not support --extra-dir`);
  }
}

export function buildRunnerArgs(
  runner,
  meta,
  {
    jobDir,
    promptText,
    promptFile,
    outputPath,
    isRepair = false,
    codexThreadId = null,
    kimiSessionId = null,
    nodePath = process.execPath,
    scriptPath = SCRIPT_PATH,
  }
) {
  const args = [];
  let stdinPath = null;
  const extra = (meta.extra_dirs || []).flatMap((d) => ['--add-dir', d]);
  const model = meta.model ? ['--model', meta.model] : [];

  switch (runner) {
    case 'codex': {
      const notifyJson = JSON.stringify([nodePath, scriptPath, 'codex-notify', jobDir]);
      const codexModel = meta.model ? ['-m', normalizeRunnerModel('codex', meta.model)] : [];
      const codexEffort = meta.effort
        ? ['-c', `model_reasoning_effort="${meta.effort}"`]
        : [];
      const resolvedSpeed = meta.speed ? normalizeRunnerSpeed('codex', meta.speed) : '';
      const codexSpeed = resolvedSpeed ? ['-c', `service_tier="${resolvedSpeed}"`] : [];
      if (isRepair && codexThreadId) {
        args.push(
          'exec',
          'resume',
          ...codexModel,
          ...codexEffort,
          ...codexSpeed,
          '-c',
          `notify=${notifyJson}`,
          '--dangerously-bypass-approvals-and-sandbox'
        );
        if (meta.skip_git_repo_check) args.push('--skip-git-repo-check');
        args.push('-o', outputPath, codexThreadId, '-');
      } else {
        args.push(
          'exec',
          '-C',
          meta.worktree,
          ...codexModel,
          ...codexEffort,
          ...codexSpeed,
          '-c',
          `notify=${notifyJson}`,
          '--dangerously-bypass-approvals-and-sandbox',
          '-o',
          outputPath
        );
        if (meta.skip_git_repo_check) args.push('--skip-git-repo-check');
        args.push(...extra, '-');
      }
      stdinPath = promptFile;
      break;
    }
    case 'claude': {
      if (isRepair) args.push('--continue');
      args.push(...model);
      if (meta.effort) args.push('--effort', meta.effort);
      args.push('--dangerously-skip-permissions', '--output-format', 'text', ...extra, '-p');
      stdinPath = promptFile;
      break;
    }
    case 'dsh': {
      const dshDirs = [...(meta.extra_dirs || [])];
      if (!meta.skip_git_repo_check && meta.repo && meta.repo !== meta.worktree) {
        const sharedGit = path.join(meta.repo, '.git');
        if (fs.existsSync(sharedGit) && !dshDirs.includes(sharedGit) && !dshDirs.includes(meta.repo)) {
          dshDirs.unshift(sharedGit);
        }
      }
      args.push(
        '--profile',
        'headless',
        '--permission-mode',
        'workspace-write',
        '--approval-policy',
        'never',
        ...dshDirs.flatMap((d) => ['--add-dir', d]),
        '-'
      );
      stdinPath = promptFile;
      break;
    }
    case 'agy': {
      if (isRepair) args.push('--continue');
      args.push('--model', meta.model);
      const suffixes = ['-low', '-medium', '-high', '-xhigh', '-none', '-max'];
      if (meta.effort && !suffixes.some((s) => meta.model.endsWith(s))) {
        args.push('--effort', meta.effort);
      }
      args.push(
        '--dangerously-skip-permissions',
        '--output-format',
        'text',
        '--log-file',
        path.join(jobDir, 'agy_cli.log'),
        ...extra,
        '-p',
        promptText
      );
      break;
    }
    case 'opencode': {
      args.push('run');
      if (isRepair) args.push('--continue');
      args.push(...model, '--', promptText);
      break;
    }
    case 'kimi': {
      if (isRepair) {
        if (kimiSessionId) args.push('-S', kimiSessionId);
        else args.push('--continue');
      }
      args.push(...model, ...extra, '--output-format', 'text', '-p', promptText);
      break;
    }
    case 'zcode': {
      args.push('--cwd', meta.worktree);
      if (isRepair) args.push('--continue');
      args.push('--mode', 'build', '--no-color', '--prompt', promptText);
      break;
    }
    case 'mcode': {
      args.push('exec');
      if (isRepair) args.push('--continue');
      args.push('--cwd', meta.worktree, '--input', '-', '--output-last-message', outputPath, ...model);
      if (meta.effort) args.push('--effort', meta.effort);
      stdinPath = promptFile;
      break;
    }
    default:
      throw new Error(`Unsupported runner: ${runner}`);
  }
  return { args, stdinPath };
}

export function generateServiceSpec(
  platform,
  {
    role = 'worker',
    bind = '',
    tunnel = '',
    nodePath = process.execPath,
    scriptPath = SCRIPT_PATH,
    stateRoot = getStateRoot({ platform }),
    homeDir = os.homedir(),
  } = {}
) {
  const isRelay = role === 'relay';
  const label = isRelay ? 'dev.openadam.oddjob.relay' : 'dev.openadam.oddjob.worker';
  const unitName = isRelay ? 'oddjob-relay.service' : 'oddjob-worker.service';
  const taskName = isRelay ? 'OddjobRelay' : 'OddjobWorker';
  const serveArgs = isRelay
    ? [
        'relay-serve',
        '--bind',
        bind || '127.0.0.1:47622',
        ...(tunnel && tunnel !== 'none' ? ['--tunnel', tunnel] : []),
      ]
    : ['worker-serve'];

  if (platform === 'darwin') {
    const plistPath = path.posix.join(homeDir, 'Library', 'LaunchAgents', `${label}.plist`);
    const logPath = path.posix.join(stateRoot, isRelay ? 'relay.log' : 'worker.log');
    const xmlEscape = (s) =>
      String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
    const argLines = [nodePath, scriptPath, ...serveArgs]
      .map((a) => `    <string>${xmlEscape(a)}</string>`)
      .join('\n');
    const content = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>${label}</string>
  <key>ProgramArguments</key>
  <array>
${argLines}
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>ODDJOB_HOME</key>
    <string>${xmlEscape(stateRoot)}</string>
    <key>PATH</key>
    <string>/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin</string>
  </dict>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>${xmlEscape(logPath)}</string>
  <key>StandardErrorPath</key>
  <string>${xmlEscape(logPath)}</string>
</dict>
</plist>
`;
    return { kind: 'launchd', servicePath: plistPath, content, label };
  }
  if (platform === 'linux') {
    const unitPath = path.posix.join(homeDir, '.config', 'systemd', 'user', unitName);
    const execArgs = serveArgs.map((a) => `"${a}"`).join(' ');
    const content = `[Unit]
Description=${isRelay ? 'Oddjob Portable Blind E2EE Relay' : 'Oddjob Portable E2EE Worker'}
After=network-online.target

[Service]
Type=simple
Environment="ODDJOB_HOME=${stateRoot}"
ExecStart="${nodePath}" "${scriptPath}" ${execArgs}
Restart=on-failure
RestartSec=3

[Install]
WantedBy=default.target
`;
    return { kind: 'systemd', servicePath: unitPath, content, unitName };
  }
  if (platform === 'win32') {
    const vbsPath = path.win32.join(stateRoot, isRelay ? 'run-relay.vbs' : 'run-worker.vbs');
    const logPath = path.win32.join(stateRoot, isRelay ? 'relay.log' : 'worker.log');
    const vbsEscape = (s) => String(s).replace(/"/g, '""');
    const extraServe = serveArgs.map((a) => (a.includes(' ') ? `"${a}"` : a)).join(' ');
    const rawCmd = `"${nodePath}" "${scriptPath}" ${extraServe} --state-root "${stateRoot}" --log-file "${logPath}"`;
    const vbsContent = `Set WshShell = CreateObject("WScript.Shell")\r\nWshShell.Run "${vbsEscape(rawCmd)}", 0, False\r\n`;
    const tr = `wscript.exe //B //Nologo "${vbsPath}"`;
    return {
      kind: 'schtasks',
      taskName,
      vbsPath,
      vbsContent,
      logPath,
      serveArgs,
      installArgs: ['/Create', '/F', '/TN', taskName, '/SC', 'ONLOGON', '/TR', tr],
      queryArgs: ['/Query', '/TN', taskName],
      uninstallArgs: ['/Delete', '/F', '/TN', taskName],
    };
  }
  throw new Error(`Unsupported platform for service install: ${platform}`);
}

// ============================================================================
// HTTP / HTTPS Helpers
// ============================================================================

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export function httpRequest(
  urlStr,
  { method = 'GET', headers = {}, body = null, timeoutMs = 30000, signal = null } = {}
) {
  return new Promise((resolve, reject) => {
    if (signal && signal.aborted) {
      reject(new Error('HTTP request aborted'));
      return;
    }
    let parsed;
    try {
      parsed = new URL(urlStr);
    } catch (err) {
      reject(new Error(`Invalid URL: ${urlStr}`));
      return;
    }
    const mod = parsed.protocol === 'https:' ? https : http;
    const bodyBuf =
      body === null || body === undefined
        ? null
        : Buffer.isBuffer(body)
        ? body
        : Buffer.from(String(body), 'utf8');
    const reqHeaders = { ...headers };
    if (bodyBuf !== null && !Object.keys(reqHeaders).some((k) => k.toLowerCase() === 'content-length')) {
      reqHeaders['Content-Length'] = String(bodyBuf.length);
    }

    let settled = false;
    let timer = null;
    let onAbort = null;
    const finish = (err, val) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      if (signal && onAbort) signal.removeEventListener('abort', onAbort);
      if (err) reject(err);
      else resolve(val);
    };

    const req = mod.request(
      {
        protocol: parsed.protocol,
        hostname: parsed.hostname.replace(/^\[|\]$/g, ''),
        port: parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
        path: parsed.pathname + parsed.search,
        method,
        headers: reqHeaders,
        agent: false, // Never keep idle sockets alive so CLI exits promptly
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const outHeaders = {};
          for (const [k, v] of Object.entries(res.headers)) {
            outHeaders[k.toLowerCase()] = Array.isArray(v) ? v.join(', ') : String(v);
          }
          finish(null, {
            status: res.statusCode || 0,
            headers: outHeaders,
            body: Buffer.concat(chunks),
          });
        });
        res.on('error', (err) => finish(err));
      }
    );

    req.on('error', (err) => finish(err));

    timer = setTimeout(() => {
      req.destroy(new Error(`HTTP timeout (${timeoutMs}ms): ${method} ${urlStr}`));
    }, timeoutMs);

    onAbort = () => {
      req.destroy(new Error('HTTP request aborted'));
    };
    if (signal) {
      if (signal.aborted) {
        onAbort();
        return;
      }
      signal.addEventListener('abort', onAbort, { once: true });
    }

    if (bodyBuf !== null && bodyBuf.length > 0) {
      req.write(bodyBuf);
    }
    req.end();
  });
}

function readRequestBody(req, maxBytes) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let tooLarge = false;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        tooLarge = true;
        req.destroy();
        const err = new Error('Payload too large');
        err.statusCode = 413;
        reject(err);
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (!tooLarge) resolve(Buffer.concat(chunks));
    });
    req.on('error', (err) => {
      if (!tooLarge) reject(err);
    });
  });
}

function sendJSON(res, status, obj, extraHeaders = {}) {
  if (res.writableEnded) return;
  const data = Buffer.from(JSON.stringify(obj), 'utf8');
  res.writeHead(status, {
    'Content-Type': 'application/json',
    'Content-Length': String(data.length),
    ...extraHeaders,
  });
  res.end(data);
}

function sendBinary(res, status, contentType, buf, extraHeaders = {}) {
  if (res.writableEnded) return;
  res.writeHead(status, {
    'Content-Type': contentType,
    'Content-Length': String(buf.length),
    ...extraHeaders,
  });
  res.end(buf);
}

function parseQueryObj(urlObj) {
  const q = {};
  for (const [k, v] of urlObj.searchParams.entries()) {
    q[k] = v;
  }
  return q;
}

// ============================================================================
// Validation Helpers
// ============================================================================

export function validRepoKey(key) {
  return typeof key === 'string' && /^[A-Za-z0-9._-]{1,120}$/.test(key) && key !== '.' && key !== '..';
}

export function validJobId(id) {
  return (
    typeof id === 'string' &&
    id !== '.' &&
    id !== '..' &&
    /^[\p{L}\p{N}_-][\p{L}\p{N}_.-]*$/u.test(id) &&
    Buffer.byteLength(id, 'utf8') <= 220
  );
}

export function validSha(sha) {
  return typeof sha === 'string' && /^[0-9a-fA-F]{40}$/.test(sha);
}

export function validHexId(id, len) {
  return typeof id === 'string' && id.length === len && /^[0-9a-f]+$/.test(id);
}

export function sanitizeRepoKey(repoPath) {
  const base = path.basename(repoPath).replace(/[^A-Za-z0-9._-]/g, '-');
  const prefix = base.length === 0 ? 'repo' : base.slice(0, 60);
  const digest = sha256Hex(Buffer.from(repoPath, 'utf8')).slice(0, 8);
  return `${prefix}-${digest}`;
}

// ============================================================================
// Blind Relay Server (`relay-serve`) & Cloudflare Tunnel Supervision
// ============================================================================

export function findCloudflaredExecutable({
  platform = process.platform,
  env = process.env,
  homeDir = os.homedir(),
  existsFn = (p) => fs.existsSync(p),
} = {}) {
  const found = findExecutable('cloudflared', { platform, env, homeDir, existsFn });
  if (found) return found;
  if (platform === 'win32') {
    const prog = env.ProgramFiles || 'C:\\Program Files';
    const prog86 = env['ProgramFiles(x86)'] || 'C:\\Program Files (x86)';
    const localApp = env.LOCALAPPDATA || path.win32.join(homeDir, 'AppData', 'Local');
    const candidates = [
      path.win32.join(prog, 'cloudflared', 'cloudflared.exe'),
      path.win32.join(prog86, 'cloudflared', 'cloudflared.exe'),
      path.win32.join(homeDir, 'scoop', 'shims', 'cloudflared.exe'),
      path.win32.join(localApp, 'Microsoft', 'WinGet', 'Links', 'cloudflared.exe'),
    ];
    for (const c of candidates) {
      if (existsFn(c)) return c;
    }
    return null;
  }
  for (const c of ['/opt/homebrew/bin/cloudflared', '/usr/local/bin/cloudflared', '/usr/bin/cloudflared']) {
    if (existsFn(c)) return c;
  }
  return null;
}

export async function startBlindRelay({
  bind = '127.0.0.1:47622',
  maxBodyMb = 256,
  tunnel = '',
  stateRoot = getStateRoot(),
  logFile = null,
} = {}) {
  if (logFile) {
    try {
      ensureDirSecure(path.dirname(logFile));
      const logStream = fs.createWriteStream(logFile, { flags: 'a' });
      const origErr = process.stderr.write.bind(process.stderr);
      process.stderr.write = (chunk, encoding, cb) => {
        try { logStream.write(chunk); } catch { /* ignore */ }
        return origErr(chunk, encoding, cb);
      };
    } catch {
      // ignore log file setup errors
    }
  }
  const normalizedTunnel = String(tunnel || '').trim().toLowerCase();
  const effectiveTunnel = normalizedTunnel && normalizedTunnel !== 'none' ? normalizedTunnel : '';
  let cloudflaredBin = null;
  if (effectiveTunnel) {
    if (effectiveTunnel !== 'cloudflared') {
      throw new Error(`Unsupported --tunnel provider: ${effectiveTunnel} (supported: cloudflared)`);
    }
    cloudflaredBin = findCloudflaredExecutable();
    if (!cloudflaredBin) {
      const hint =
        process.platform === 'darwin'
          ? 'brew install cloudflared'
          : process.platform === 'win32'
            ? 'winget install Cloudflare.cloudflared'
            : 'install cloudflared from https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/';
      throw new Error(`cloudflared not found in PATH (${hint})`);
    }
  }

  const parsedBind = parseBind(bind, { allowPublic: true });
  if (parsedBind.none) throw new Error('relay-serve requires a valid --bind HOST:PORT');
  const maxBodyBytes = Math.max(1, Number(maxBodyMb) || 256) * 1024 * 1024;
  const maxPairBytes = 16 * 1024;
  const maxPairSlots = 1024;

  // In-memory state
  const pairSlots = new Map(); // slotId -> { sealed_offer, sealed_accept, expiresAt, acceptWaiters: Set<fn> }
  const deviceQueues = new Map(); // deviceId -> [{ reqId, payload, expiresAt }]
  const pollWaiters = new Map(); // deviceId -> [{ resolve, timer, cleanup }]
  const results = new Map(); // reqId -> { reply: Buffer|null, expiresAt, waiters: Set<fn> }

  const sweepExpired = () => {
    const now = Date.now();
    for (const [slotId, slot] of pairSlots) {
      if (slot.expiresAt <= now) {
        for (const w of slot.acceptWaiters) w(null);
        slot.acceptWaiters.clear();
        pairSlots.delete(slotId);
      }
    }
    for (const [dev, q] of deviceQueues) {
      const fresh = q.filter((item) => item.expiresAt > now);
      if (fresh.length === 0) deviceQueues.delete(dev);
      else deviceQueues.set(dev, fresh);
    }
    for (const [reqId, entry] of results) {
      if (entry.expiresAt <= now) {
        for (const w of entry.waiters) w(null);
        entry.waiters.clear();
        results.delete(reqId);
      }
    }
  };

  const sweepTimer = setInterval(sweepExpired, 30000);
  sweepTimer.unref();

  const server = http.createServer(async (req, res) => {
    try {
      const urlObj = new URL(req.url || '/', 'http://localhost');
      const method = (req.method || 'GET').toUpperCase();
      const pathname = urlObj.pathname;

      // 1. GET /v1/relay/health
      if (method === 'GET' && pathname === '/v1/relay/health') {
        sendJSON(res, 200, { ok: true, protocol: 1, service: 'oddjob-blind-relay' });
        return;
      }

      // 2-5. Pairing slots: /v1/pair/slots/:slotId/(offer|accept)
      const pairMatch = pathname.match(/^\/v1\/pair\/slots\/([0-9a-f]{24})\/(offer|accept)$/);
      if (pairMatch) {
        const slotId = pairMatch[1];
        const kind = pairMatch[2];
        const now = Date.now();

        if (kind === 'offer' && method === 'POST') {
          const body = await readRequestBody(req, maxPairBytes);
          let payload;
          try {
            payload = JSON.parse(body.toString('utf8'));
          } catch {
            sendJSON(res, 400, { ok: false, error: 'invalid JSON' });
            return;
          }
          if (!payload || typeof payload.sealed_offer !== 'string' || !payload.sealed_offer) {
            sendJSON(res, 400, { ok: false, error: 'missing sealed_offer' });
            return;
          }
          sweepExpired();
          if (!pairSlots.has(slotId) && pairSlots.size >= maxPairSlots) {
            sendJSON(res, 429, { ok: false, error: 'pairing slot capacity reached' });
            return;
          }
          const ttlSec = Math.max(10, Math.min(900, Number(payload.ttl_sec) || 300));
          pairSlots.set(slotId, {
            sealed_offer: payload.sealed_offer,
            sealed_accept: null,
            expiresAt: now + ttlSec * 1000,
            acceptWaiters: new Set(),
          });
          sendJSON(res, 200, { ok: true, slot_id: slotId, expires_in: ttlSec });
          return;
        }

        if (kind === 'offer' && method === 'GET') {
          const slot = pairSlots.get(slotId);
          if (!slot || slot.expiresAt <= now) {
            pairSlots.delete(slotId);
            sendJSON(res, 404, { ok: false, error: 'slot not found' });
            return;
          }
          sendJSON(res, 200, { ok: true, slot_id: slotId, sealed_offer: slot.sealed_offer });
          return;
        }

        if (kind === 'accept' && method === 'POST') {
          const body = await readRequestBody(req, maxPairBytes);
          let payload;
          try {
            payload = JSON.parse(body.toString('utf8'));
          } catch {
            sendJSON(res, 400, { ok: false, error: 'invalid JSON' });
            return;
          }
          if (!payload || typeof payload.sealed_accept !== 'string' || !payload.sealed_accept) {
            sendJSON(res, 400, { ok: false, error: 'missing sealed_accept' });
            return;
          }
          const slot = pairSlots.get(slotId);
          if (!slot || slot.expiresAt <= now) {
            pairSlots.delete(slotId);
            sendJSON(res, 404, { ok: false, error: 'slot not found' });
            return;
          }
          if (slot.sealed_accept) {
            sendJSON(res, 409, { ok: false, error: 'slot already accepted' });
            return;
          }
          slot.sealed_accept = payload.sealed_accept;
          for (const wake of slot.acceptWaiters) wake(slot.sealed_accept);
          slot.acceptWaiters.clear();
          sendJSON(res, 200, { ok: true, slot_id: slotId });
          return;
        }

        if (kind === 'accept' && method === 'GET') {
          const slot = pairSlots.get(slotId);
          if (!slot || slot.expiresAt <= now) {
            pairSlots.delete(slotId);
            sendJSON(res, 404, { ok: false, error: 'slot not found' });
            return;
          }
          if (slot.sealed_accept) {
            sendJSON(res, 200, { ok: true, slot_id: slotId, sealed_accept: slot.sealed_accept });
            return;
          }
          const waitSec = Math.max(0, Math.min(30, Number(urlObj.searchParams.get('wait')) || 0));
          if (waitSec <= 0) {
            sendJSON(res, 202, { ok: true, pending: true });
            return;
          }
          await new Promise((resolve) => {
            let done = false;
            const finish = (accepted) => {
              if (done) return;
              done = true;
              clearTimeout(timer);
              slot.acceptWaiters.delete(finish);
              if (!res.writableEnded) {
                if (accepted) {
                  sendJSON(res, 200, { ok: true, slot_id: slotId, sealed_accept: accepted });
                } else {
                  sendJSON(res, 202, { ok: true, pending: true });
                }
              }
              resolve();
            };
            const timer = setTimeout(() => finish(null), waitSec * 1000);
            slot.acceptWaiters.add(finish);
            req.on('close', () => finish(null));
          });
          return;
        }
      }

      // 6. POST /v1/relay/call?to=<32hex>&req=<32hex>&wait=N
      if (method === 'POST' && pathname === '/v1/relay/call') {
        const to = urlObj.searchParams.get('to') || '';
        const reqId = urlObj.searchParams.get('req') || '';
        const waitSec = Math.max(0, Math.min(30, Number(urlObj.searchParams.get('wait')) || 0));
        if (!validHexId(to, 32) || !validHexId(reqId, 32)) {
          sendJSON(res, 400, { ok: false, error: 'invalid to or req parameter' });
          return;
        }
        const body = await readRequestBody(req, maxBodyBytes);
        if (
          body.length < OJE1_MIN_LEN ||
          !body.subarray(0, 4).equals(OJE1_MAGIC) ||
          body.subarray(20, 36).toString('hex') !== to
        ) {
          sendJSON(res, 400, { ok: false, error: 'invalid OJE1 envelope or recipient mismatch' });
          return;
        }

        const now = Date.now();
        const resultEntry = {
          reply: null,
          expiresAt: now + 240_000,
          waiters: new Set(),
        };
        results.set(reqId, resultEntry);

        // Deliver immediately to a waiting poller if one exists, else enqueue
        const waiters = pollWaiters.get(to);
        let deliveredToPoller = false;
        if (waiters && waiters.length > 0) {
          while (waiters.length > 0) {
            const w = waiters.shift();
            if (w.deliver({ reqId, payload: body })) {
              deliveredToPoller = true;
              break;
            }
          }
          if (waiters.length === 0) pollWaiters.delete(to);
        }
        if (!deliveredToPoller) {
          const q = deviceQueues.get(to) || [];
          q.push({ reqId, payload: body, expiresAt: now + 240_000 });
          deviceQueues.set(to, q);
        }

        if (resultEntry.reply) {
          const replyBuf = resultEntry.reply;
          results.delete(reqId);
          sendBinary(res, 200, 'application/x-oddjob-e2ee', replyBuf);
          return;
        }
        if (waitSec <= 0) {
          sendJSON(res, 202, { ok: true, pending: true, req: reqId });
          return;
        }

        await new Promise((resolve) => {
          let done = false;
          const finish = (replyBuf) => {
            if (done) return;
            done = true;
            clearTimeout(timer);
            resultEntry.waiters.delete(finish);
            if (!res.writableEnded) {
              if (replyBuf) {
                results.delete(reqId);
                sendBinary(res, 200, 'application/x-oddjob-e2ee', replyBuf);
              } else {
                sendJSON(res, 202, { ok: true, pending: true, req: reqId });
              }
            }
            resolve();
          };
          const timer = setTimeout(() => finish(null), waitSec * 1000);
          resultEntry.waiters.add(finish);
          req.on('close', () => {
            if (!done) {
              done = true;
              clearTimeout(timer);
              resultEntry.waiters.delete(finish);
              resolve();
            }
          });
        });
        return;
      }

      // 7. GET /v1/relay/result?req=<32hex>&wait=N
      if (method === 'GET' && pathname === '/v1/relay/result') {
        const reqId = urlObj.searchParams.get('req') || '';
        const waitSec = Math.max(0, Math.min(30, Number(urlObj.searchParams.get('wait')) || 0));
        if (!validHexId(reqId, 32)) {
          sendJSON(res, 400, { ok: false, error: 'invalid req parameter' });
          return;
        }
        const now = Date.now();
        const entry = results.get(reqId);
        if (!entry || entry.expiresAt <= now) {
          results.delete(reqId);
          sendJSON(res, 404, { ok: false, error: 'request not found' });
          return;
        }
        if (entry.reply) {
          const replyBuf = entry.reply;
          results.delete(reqId);
          sendBinary(res, 200, 'application/x-oddjob-e2ee', replyBuf);
          return;
        }
        if (waitSec <= 0) {
          sendJSON(res, 202, { ok: true, pending: true });
          return;
        }
        await new Promise((resolve) => {
          let done = false;
          const finish = (replyBuf) => {
            if (done) return;
            done = true;
            clearTimeout(timer);
            entry.waiters.delete(finish);
            if (!res.writableEnded) {
              if (replyBuf) {
                results.delete(reqId);
                sendBinary(res, 200, 'application/x-oddjob-e2ee', replyBuf);
              } else {
                sendJSON(res, 202, { ok: true, pending: true });
              }
            }
            resolve();
          };
          const timer = setTimeout(() => finish(null), waitSec * 1000);
          entry.waiters.add(finish);
          req.on('close', () => {
            if (!done) {
              done = true;
              clearTimeout(timer);
              entry.waiters.delete(finish);
              resolve();
            }
          });
        });
        return;
      }

      // 8. GET /v1/relay/poll?device=<32hex>&wait=N
      if (method === 'GET' && pathname === '/v1/relay/poll') {
        const device = urlObj.searchParams.get('device') || '';
        const waitSec = Math.max(0, Math.min(30, Number(urlObj.searchParams.get('wait')) || 0));
        const authHeader = req.headers['x-oddjob-poll-auth'] || '';
        if (!verifyPollAuthHeader(device, String(authHeader))) {
          sendJSON(res, 401, { ok: false, error: 'invalid poll auth' });
          return;
        }

        const now = Date.now();
        const q = deviceQueues.get(device);
        if (q && q.length > 0) {
          while (q.length > 0) {
            const item = q.shift();
            if (item.expiresAt > now) {
              if (q.length === 0) deviceQueues.delete(device);
              sendBinary(res, 200, 'application/x-oddjob-e2ee', item.payload, {
                'X-Oddjob-Req-Id': item.reqId,
              });
              return;
            }
          }
          deviceQueues.delete(device);
        }

        if (waitSec <= 0) {
          res.writeHead(204);
          res.end();
          return;
        }

        await new Promise((resolve) => {
          let done = false;
          const waiter = {
            deliver: (item) => {
              if (done || res.writableEnded || res.destroyed) return false;
              done = true;
              clearTimeout(timer);
              removeWaiter();
              sendBinary(res, 200, 'application/x-oddjob-e2ee', item.payload, {
                'X-Oddjob-Req-Id': item.reqId,
              });
              resolve();
              return true;
            },
          };
          const removeWaiter = () => {
            const list = pollWaiters.get(device);
            if (!list) return;
            const idx = list.indexOf(waiter);
            if (idx !== -1) list.splice(idx, 1);
            if (list.length === 0) pollWaiters.delete(device);
          };
          const onTimeoutOrClose = () => {
            if (done) return;
            done = true;
            clearTimeout(timer);
            removeWaiter();
            if (!res.writableEnded) {
              res.writeHead(204);
              res.end();
            }
            resolve();
          };
          const timer = setTimeout(onTimeoutOrClose, waitSec * 1000);
          const list = pollWaiters.get(device) || [];
          list.push(waiter);
          pollWaiters.set(device, list);
          req.on('close', onTimeoutOrClose);
        });
        return;
      }

      // 9. POST /v1/relay/reply?req=<32hex>
      if (method === 'POST' && pathname === '/v1/relay/reply') {
        const reqId = urlObj.searchParams.get('req') || '';
        if (!validHexId(reqId, 32)) {
          sendJSON(res, 400, { ok: false, error: 'invalid req parameter' });
          return;
        }
        const body = await readRequestBody(req, maxBodyBytes);
        if (body.length < OJE1_MIN_LEN || !body.subarray(0, 4).equals(OJE1_MAGIC)) {
          sendJSON(res, 400, { ok: false, error: 'invalid OJE1 reply envelope' });
          return;
        }
        const now = Date.now();
        let entry = results.get(reqId);
        if (!entry) {
          entry = { reply: body, expiresAt: now + 240_000, waiters: new Set() };
          results.set(reqId, entry);
        } else {
          entry.reply = body;
          entry.expiresAt = now + 240_000;
          if (entry.waiters.size > 0) {
            const firstWaiter = entry.waiters.values().next().value;
            firstWaiter(body);
          }
        }
        sendJSON(res, 200, { ok: true, req: reqId });
        return;
      }

      sendJSON(res, 404, { ok: false, error: 'not found' });
    } catch (err) {
      const status = err && err.statusCode ? err.statusCode : 500;
      sendJSON(res, status, { ok: false, error: err ? err.message : 'internal error' });
    }
  });

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(parsedBind.port, parsedBind.host, () => {
      server.removeListener('error', reject);
      resolve();
    });
  });

  const addr = server.address();
  const actualPort = typeof addr === 'object' && addr ? addr.port : parsedBind.port;
  const actualBind = `${parsedBind.host}:${actualPort}`;
  ensureDirSecure(stateRoot);
  const relayStatePath = path.join(stateRoot, 'relay-state.json');
  const relayPidPath = path.join(stateRoot, 'relay-daemon.pid');
  const writeState = (publicUrl = '') => {
    writeJSONSecure(relayStatePath, {
      pid: process.pid,
      bind: actualBind,
      port: actualPort,
      tunnel: effectiveTunnel,
      public_url: publicUrl,
      updated_at: Math.floor(Date.now() / 1000),
    });
  };
  writeFileAtomicSecure(relayPidPath, `${process.pid}\n`);
  writeState('');

  let tunnelChild = null;
  let tunnelStopped = false;
  let tunnelRespawnTimer = null;
  const startTunnel = () => {
    if (!cloudflaredBin || tunnelStopped) return;
    const child = spawn(
      cloudflaredBin,
      [
        'tunnel',
        '--no-autoupdate',
        '--protocol',
        'http2',
        '--url',
        `http://127.0.0.1:${actualPort}`,
      ],
      { stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true }
    );
    tunnelChild = child;
    let buf = '';
    let announced = '';
    const onChunk = (chunk) => {
      buf += chunk.toString('utf8');
      if (buf.length > 16384) buf = buf.slice(-8192);
      const m = buf.match(/https:\/\/[a-zA-Z0-9-]+\.trycloudflare\.com/);
      if (m && m[0] !== announced) {
        announced = m[0];
        writeState(announced);
        process.stdout.write(JSON.stringify({ status: 'tunnel_ready', public_url: announced }) + '\n');
      }
    };
    child.stdout?.on('data', onChunk);
    child.stderr?.on('data', onChunk);
    child.on('exit', () => {
      if (tunnelChild === child) tunnelChild = null;
      if (!tunnelStopped) {
        tunnelRespawnTimer = setTimeout(startTunnel, 2000);
        tunnelRespawnTimer.unref?.();
      }
    });
  };
  if (cloudflaredBin) startTunnel();

  const ready = {
    status: 'listening',
    bind: actualBind,
    port: actualPort,
    service: 'oddjob-blind-relay',
    protocol: 1,
    ...(effectiveTunnel ? { tunnel: effectiveTunnel } : {}),
  };
  process.stdout.write(JSON.stringify(ready) + '\n');

  const close = async () => {
    tunnelStopped = true;
    if (tunnelRespawnTimer) clearTimeout(tunnelRespawnTimer);
    if (tunnelChild && tunnelChild.pid) {
      await terminateSubtree(tunnelChild.pid);
      tunnelChild = null;
    }
    clearInterval(sweepTimer);
    try { fs.unlinkSync(relayStatePath); } catch { /* ignore */ }
    try { fs.unlinkSync(relayPidPath); } catch { /* ignore */ }
    await new Promise((resolve) => {
      server.closeAllConnections?.();
      server.close(() => resolve());
    });
  };

  return { server, port: actualPort, bind: actualBind, close };
}

// ============================================================================
// Git & Async Process Execution Helpers
// ============================================================================

function findGitExecutable() {
  if (process.platform !== 'win32') {
    for (const p of ['/opt/homebrew/bin/git', '/usr/local/bin/git', '/usr/bin/git']) {
      if (fs.existsSync(p)) return p;
    }
  }
  return findExecutable('git') || 'git';
}

function runGitAsync(cwd, args, timeoutMs = 120000, { env = null, rawStdout = false } = {}) {
  return new Promise((resolve, reject) => {
    const gitExe = findGitExecutable();
    const fullArgs = cwd ? ['-C', cwd, ...args] : args;
    const child = spawn(gitExe, fullArgs, {
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true,
      ...(env ? { env } : {}),
    });
    const outChunks = [];
    const errChunks = [];
    let killed = false;
    const timer = setTimeout(() => {
      killed = true;
      child.kill('SIGKILL');
    }, timeoutMs);
    child.stdout.on('data', (c) => outChunks.push(c));
    child.stderr.on('data', (c) => errChunks.push(c));
    child.on('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
    child.on('close', (code) => {
      clearTimeout(timer);
      const outBuf = Buffer.concat(outChunks);
      const stdout = rawStdout ? outBuf : outBuf.toString('utf8');
      const stderr = Buffer.concat(errChunks).toString('utf8');
      if (killed) {
        reject(new Error(`git ${args[0] || ''} timed out after ${timeoutMs}ms`));
        return;
      }
      resolve({ exitCode: code ?? -1, stdout, stderr });
    });
  });
}

async function runGitOrThrow(cwd, args, timeoutMs = 120000) {
  const res = await runGitAsync(cwd, args, timeoutMs);
  if (res.exitCode !== 0) {
    throw new Error(`git ${args[0] || ''} failed (${res.exitCode}): ${res.stderr.trim()}`);
  }
  return res.stdout.trim();
}

function runGitSync(cwd, args, { env = process.env, timeoutMs = 60000 } = {}) {
  const gitExe = findGitExecutable();
  const fullArgs = cwd ? ['-C', cwd, ...args] : args;
  const res = spawnSync(gitExe, fullArgs, {
    env,
    encoding: 'utf8',
    timeout: timeoutMs,
    windowsHide: true,
  });
  if (res.error) throw res.error;
  return { exitCode: res.status ?? -1, stdout: res.stdout || '', stderr: res.stderr || '' };
}

function runGitSyncOrThrow(cwd, args, timeoutMs = 60000) {
  const res = runGitSync(cwd, args, { timeoutMs });
  if (res.exitCode !== 0) {
    throw new Error(`git ${args[0] || ''} failed (${res.exitCode}): ${res.stderr.trim()}`);
  }
  return res.stdout.trim();
}

// ============================================================================
// Worker Engine (Shared by E2EE LAN, E2EE Relay, and Legacy Bearer HTTP)
// ============================================================================

class KeyedLock {
  constructor() {
    this.chains = new Map();
  }
  async withLock(key, fn) {
    const prev = this.chains.get(key) || Promise.resolve();
    let release;
    const next = new Promise((r) => {
      release = r;
    });
    const chained = prev.then(() => next);
    this.chains.set(key, chained);
    await prev;
    try {
      return await fn();
    } finally {
      release();
      if (this.chains.get(key) === chained) this.chains.delete(key);
    }
  }
}

export class WorkerEngine {
  constructor({ root, slots = 2, stateRoot = getStateRoot(), identity = null }) {
    this.root = path.resolve(expandTilde(root));
    this.slots = Math.max(1, Number(slots) || 2);
    this.stateRoot = stateRoot;
    this.identity = identity || loadOrCreateIdentity(stateRoot);
    this.reposDir = path.join(this.root, 'repos');
    this.worktreesDir = path.join(this.root, 'worktrees');
    this.runsDir = path.join(this.root, 'runs');
    this.specsDir = path.join(this.root, 'specs');
    for (const d of [this.root, this.reposDir, this.worktreesDir, this.runsDir, this.specsDir]) {
      ensureDirSecure(d);
    }
    this.lock = new KeyedLock();
  }

  localHostname() {
    return os.hostname();
  }

  detectedRunners() {
    return SUPPORTED_RUNNERS.filter((r) => Boolean(findExecutable(r)));
  }

  isSupervisorAlive(runDir) {
    if (fs.existsSync(path.join(runDir, 'result.json'))) return false;
    try {
      const raw = fs.readFileSync(path.join(runDir, 'supervisor.pid'), 'utf8').trim();
      const pid = Number(raw);
      return isPidAlive(pid);
    } catch {
      return false;
    }
  }

  activeJobCount() {
    let count = 0;
    try {
      for (const name of fs.readdirSync(this.runsDir)) {
        const d = path.join(this.runsDir, name);
        if (this.isSupervisorAlive(d)) count++;
      }
    } catch {
      // ignore
    }
    return count;
  }

  handlePing() {
    return {
      ok: true,
      protocol: 1,
      device_id: this.identity.device_id,
      hostname: this.localHostname(),
      platform: normalizePlatform(),
      arch: normalizeArch(),
      slots: this.slots,
      active_jobs: this.activeJobCount(),
      runners: this.detectedRunners(),
    };
  }

  async handleHasCommit(repoKey, sha) {
    if (!validRepoKey(repoKey) || !validSha(sha)) {
      return { status: 400, body: { ok: false, error: 'invalid repo_key or sha' } };
    }
    const bare = path.join(this.reposDir, `${repoKey}.git`);
    if (!fs.existsSync(bare)) {
      return { status: 200, body: { ok: true, has: false } };
    }
    const res = await runGitAsync(bare, ['cat-file', '-e', `${sha}^{commit}`], 10000);
    return { status: 200, body: { ok: true, has: res.exitCode === 0 } };
  }

  async handleUploadBundle(repoKey, bundleData) {
    if (!validRepoKey(repoKey)) {
      return { status: 400, body: { ok: false, error: 'invalid repo_key' } };
    }
    if (!bundleData || bundleData.length === 0) {
      return { status: 400, body: { ok: false, error: 'empty bundle' } };
    }
    const bare = path.join(this.reposDir, `${repoKey}.git`);
    const tmp = path.join(this.root, `in-${crypto.randomUUID()}.bundle`);
    writeFileAtomicSecure(tmp, bundleData);
    try {
      return await this.lock.withLock(`repo:${repoKey}`, async () => {
        if (!fs.existsSync(bare)) {
          const initRes = await runGitAsync(null, ['init', '--bare', '-q', bare], 30000);
          if (initRes.exitCode !== 0) {
            throw new Error(`git init --bare failed: ${initRes.stderr}`);
          }
        }
        // Prevent Windows global core.autocrlf=true from mutating LF sources in worker worktrees.
        await runGitAsync(bare, ['config', 'core.autocrlf', 'false'], 10000);
        const unbundleRes = await runGitAsync(bare, ['bundle', 'unbundle', tmp], 120000);
        if (unbundleRes.exitCode !== 0) {
          throw new Error(`git bundle unbundle failed: ${unbundleRes.stderr}`);
        }
        for (const line of unbundleRes.stdout.split(/\r?\n/)) {
          const sha = line.trim().split(/\s+/)[0];
          if (sha && validSha(sha)) {
            await runGitAsync(bare, ['update-ref', `refs/bundles/${sha}`, sha], 15000);
          }
        }
        return { status: 200, body: { ok: true } };
      });
    } finally {
      try {
        fs.unlinkSync(tmp);
      } catch {
        // ignore
      }
    }
  }

  async handleSubmit(spec) {
    const jobId = spec && spec.job_id;
    const repoKey = spec && spec.repo_key;
    const prompt = spec && spec.prompt;
    if (!validJobId(jobId)) {
      return { status: 400, body: { ok: false, error: 'invalid job_id' } };
    }
    if (!validRepoKey(repoKey)) {
      return { status: 400, body: { ok: false, error: 'invalid repo_key' } };
    }
    if (typeof prompt !== 'string' || !prompt.trim()) {
      return { status: 400, body: { ok: false, error: 'empty prompt' } };
    }

    const runner = spec.runner || 'codex';
    let validatedCollect = [];
    let normalizedSpeed = '';
    try {
      const normalizedModel = normalizeRunnerModel(runner, spec.model || '');
      normalizedSpeed = normalizeRunnerSpeed(runner, spec.speed || '');
      validateRunner(runner, normalizedModel, spec.effort || '', [], normalizedSpeed);
      validatedCollect = validateCollectPatterns(Array.isArray(spec.collect) ? spec.collect : []);
    } catch (err) {
      return { status: 400, body: { ok: false, error: err.message } };
    }
    if (!findExecutable(runner)) {
      return { status: 400, body: { ok: false, error: `Runner executable not found: ${runner}` } };
    }

    const specDigest = typeof spec.spec_digest === 'string' ? spec.spec_digest : '';
    const specFile = path.join(this.specsDir, `${jobId}.json`);
    const baseSha = typeof spec.base_sha === 'string' ? spec.base_sha : '';
    const skipGit = Boolean(spec.skip_git_repo_check);
    const bare = path.join(this.reposDir, `${repoKey}.git`);
    const wt = path.join(this.worktreesDir, jobId);

    return await this.lock.withLock(`job:${jobId}`, async () => {
      const existing = readJSONOrNull(specFile);
      if (existing) {
        const existingDigest = existing.spec_digest || '';
        if (specDigest && existingDigest === specDigest) {
          return { status: 200, body: { ok: true, job_id: jobId, state: 'running', idempotent: true } };
        }
        return {
          status: 409,
          body: { ok: false, error: 'job_id already exists with different specification' },
        };
      }

      let createdGitWorktree = false;
      let createdWorktreeDir = false;
      try {
        if (!skipGit && baseSha) {
          if (!fs.existsSync(bare)) {
            return { status: 400, body: { ok: false, error: `missing repository bundle for ${repoKey}` } };
          }
          await this.lock.withLock(`repo:${repoKey}`, async () => {
            const addRes = await runGitAsync(
              bare,
              ['worktree', 'add', '-f', wt, '-B', `exp/${jobId}`, baseSha],
              60000
            );
            if (addRes.exitCode !== 0) {
              throw new Error(`worktree add failed: ${addRes.stderr}`);
            }
          });
          createdGitWorktree = true;
          if (typeof spec.input_patch_b64 === 'string' && spec.input_patch_b64.length > 0) {
            const patchBuf = Buffer.from(spec.input_patch_b64, 'base64');
            if (patchBuf.length > 16 * 1024 * 1024) {
              throw new Error('input_patch_b64 exceeds 16 MiB limit');
            }
            const tmpPatch = path.join(this.root, `input-${jobId}.patch`);
            writeFileAtomicSecure(tmpPatch, patchBuf);
            try {
              const appRes = await runGitAsync(wt, ['apply', '--binary', '--whitespace=nowarn', tmpPatch], 30000);
              if (appRes.exitCode !== 0) {
                throw new Error(`input_patch apply failed: ${appRes.stderr}`);
              }
            } finally {
              try { fs.unlinkSync(tmpPatch); } catch { /* ignore */ }
            }
          }
        } else {
          const existed = fs.existsSync(wt);
          ensureDirSecure(wt);
          createdWorktreeDir = !existed;
        }

        const promptFile = path.join(this.root, `prompt-${jobId}.txt`);
        writeFileAtomicSecure(promptFile, prompt);
        try {
          writeJSONSecure(specFile, {
            job_id: jobId,
            spec_digest: specDigest,
            repo_key: repoKey,
            base_sha: baseSha,
            worktree: wt,
            skip_git_repo_check: skipGit,
            collect: validatedCollect,
          });

          const launchOpts = {
            jobId,
            repo: !skipGit && baseSha ? bare : wt,
            worktree: wt,
            promptFile,
            runner,
            model: normalizeRunnerModel(runner, spec.model || ''),
            effort: spec.effort || '',
            speed: normalizedSpeed,
            collect: validatedCollect,
            timeout: spec.timeout_sec !== undefined ? Number(spec.timeout_sec) : null,
            verify: spec.verify_command || null,
            verifyRetries:
              spec.verify_retries !== undefined ? Number(spec.verify_retries) : spec.verify_command ? 1 : 0,
            verifyTimeout: spec.verify_timeout_sec !== undefined ? Number(spec.verify_timeout_sec) : 600,
            returnTo: 'wait',
            jobsDir: this.runsDir,
            skipGit,
          };
          launchJob(launchOpts, { stateRoot: this.stateRoot });
          return { status: 200, body: { ok: true, job_id: jobId, state: 'running' } };
        } finally {
          try {
            fs.unlinkSync(promptFile);
          } catch {
            // ignore
          }
        }
      } catch (err) {
        if (createdGitWorktree && fs.existsSync(bare)) {
          try {
            await this.lock.withLock(`repo:${repoKey}`, async () => {
              await runGitAsync(bare, ['worktree', 'remove', '--force', wt], 30000);
              await runGitAsync(bare, ['branch', '-D', `exp/${jobId}`], 15000);
            });
          } catch {
            // ignore rollback error
          }
        }
        if (createdWorktreeDir || createdGitWorktree) {
          try {
            fs.rmSync(wt, { recursive: true, force: true });
          } catch {
            // ignore
          }
        }
        try {
          fs.unlinkSync(specFile);
        } catch {
          // ignore
        }
        return { status: 500, body: { ok: false, error: err.message } };
      }
    });
  }

  async freezeDeliverablesIfNeeded(jobId, runDir) {
    const artifactsMetaPath = path.join(runDir, 'artifacts.json');
    const cached = readJSONOrNull(artifactsMetaPath);
    if (Array.isArray(cached)) return cached;

    return await this.lock.withLock(`freeze:${jobId}`, async () => {
      const again = readJSONOrNull(artifactsMetaPath);
      if (Array.isArray(again)) return again;

      const spec = readJSONOrNull(path.join(this.specsDir, `${jobId}.json`)) || {};
      const baseSha = spec.base_sha || '';
      const wt = spec.worktree || '';
      const skipGit = Boolean(spec.skip_git_repo_check);

      if (!skipGit && baseSha && wt && fs.existsSync(wt)) {
        const headRes = await runGitAsync(wt, ['rev-parse', 'HEAD'], 15000);
        if (headRes.exitCode !== 0) {
          throw new Error(`git rev-parse HEAD failed: ${headRes.stderr}`);
        }
        const headSha = headRes.stdout.trim();
        if (headSha && headSha !== baseSha) {
          const bundlePath = path.join(runDir, 'changes.bundle');
          const bundleRes = await runGitAsync(wt, ['bundle', 'create', bundlePath, `${baseSha}..HEAD`], 60000);
          if (bundleRes.exitCode !== 0 || !fs.existsSync(bundlePath) || fs.statSync(bundlePath).size === 0) {
            try { fs.unlinkSync(bundlePath); } catch { /* ignore */ }
            throw new Error(`git bundle create failed: ${bundleRes.stderr}`);
          }
          const verifyRes = await runGitAsync(wt, ['bundle', 'verify', bundlePath], 30000);
          if (verifyRes.exitCode !== 0) {
            try { fs.unlinkSync(bundlePath); } catch { /* ignore */ }
            throw new Error(`git bundle verify failed: ${verifyRes.stderr}`);
          }
          const diffRes = await runGitAsync(wt, ['diff', '--binary', `${baseSha}..HEAD`], 60000, { rawStdout: true });
          if (diffRes.exitCode === 0 && diffRes.stdout.length > 0) {
            writeFileAtomicSecure(path.join(runDir, 'changes.diff'), diffRes.stdout);
          }
        }
        const stRes = await runGitAsync(wt, ['status', '--porcelain', '--untracked-files=all'], 15000);
        if (stRes.exitCode !== 0) {
          throw new Error(`git status failed: ${stRes.stderr}`);
        }
        if (stRes.stdout.trim()) {
          const tmpIndex = path.join(runDir, `.tmp-index-${crypto.randomUUID()}`);
          const gitEnv = { ...process.env, GIT_INDEX_FILE: tmpIndex };
          try {
            const rtRes = await runGitAsync(wt, ['read-tree', 'HEAD'], 30000, { env: gitEnv });
            if (rtRes.exitCode !== 0) {
              throw new Error(`git read-tree HEAD failed: ${rtRes.stderr}`);
            }
            const addRes = await runGitAsync(wt, ['add', '-A'], 30000, { env: gitEnv });
            if (addRes.exitCode !== 0) {
              throw new Error(`git add -A failed: ${addRes.stderr}`);
            }
            const dirtyDiff = await runGitAsync(wt, ['diff', '--cached', '--binary', 'HEAD'], 30000, {
              env: gitEnv,
              rawStdout: true,
            });
            if (dirtyDiff.exitCode !== 0) {
              throw new Error(`Failed to export uncommitted changes (including untracked files): ${dirtyDiff.stderr}`);
            }
            if (dirtyDiff.stdout.length > 0) {
              writeFileAtomicSecure(path.join(runDir, 'uncommitted.patch'), dirtyDiff.stdout);
            }
          } finally {
            try { fs.unlinkSync(tmpIndex); } catch { /* ignore */ }
          }
        }
      }

      // Pack --collect matches and ODDJOB_OUT_DIR files into 8 MiB chunked deliverables
      const collectPatterns = Array.isArray(spec.collect) ? spec.collect : [];
      const entries = [];
      for (const item of collectRegularFilesNoSymlink(path.join(runDir, 'out'))) {
        entries.push({ scope: 'out', relPath: item.relPath, fullPath: item.fullPath });
      }
      if (collectPatterns.length > 0 && wt && fs.existsSync(wt)) {
        const wtFiles = collectRegularFilesNoSymlink(wt, (rel) =>
          collectPatterns.some((pat) => matchesCollectPattern(rel, pat))
        );
        for (const item of wtFiles) {
          entries.push({ scope: 'worktree', relPath: item.relPath, fullPath: item.fullPath });
        }
      }
      entries.sort((a, b) =>
        a.scope !== b.scope ? a.scope.localeCompare(b.scope) : a.relPath.localeCompare(b.relPath)
      );

      const extraArtifactNames = [];
      if (entries.length > 0) {
        const buffers = [];
        const fileMetas = [];
        let totalBytes = 0;
        for (const e of entries) {
          const data = fs.readFileSync(e.fullPath);
          if (totalBytes + data.length > MAX_DELIVERABLES_TOTAL_BYTES) {
            throw new Error('Collected deliverables exceed 512 MiB limit');
          }
          fileMetas.push({
            scope: e.scope,
            path: e.relPath,
            size: data.length,
            sha256: sha256Hex(data),
            offset: totalBytes,
          });
          buffers.push(data);
          totalBytes += data.length;
        }
        const blob = Buffer.concat(buffers, totalBytes);
        const chunkMetas = [];
        let idx = 0;
        let pos = 0;
        while (pos < blob.length || (blob.length === 0 && idx === 0)) {
          const end = Math.min(pos + DELIVERABLE_CHUNK_BYTES, blob.length);
          const chunkBuf = blob.subarray(pos, end);
          const cname = `deliverables.part${String(idx).padStart(4, '0')}`;
          writeFileAtomicSecure(path.join(runDir, cname), chunkBuf);
          extraArtifactNames.push(cname);
          chunkMetas.push({
            name: cname,
            index: idx,
            size: chunkBuf.length,
            sha256: sha256Hex(chunkBuf),
          });
          pos = end;
          idx += 1;
          if (blob.length === 0) break;
        }
        writeJSONSecure(path.join(runDir, 'deliverables.json'), {
          version: 1,
          total_bytes: totalBytes,
          chunk_size: DELIVERABLE_CHUNK_BYTES,
          chunk_count: chunkMetas.length,
          chunks: chunkMetas,
          files: fileMetas,
        });
      }

      const list = [];
      for (const name of [...[...ALLOWED_ARTIFACTS].sort(), ...extraArtifactNames]) {
        const p = path.join(runDir, name);
        if (!fs.existsSync(p)) continue;
        const data = fs.readFileSync(p);
        list.push({
          name,
          sha256: sha256Hex(data),
          size: data.length,
        });
      }
      writeJSONSecure(artifactsMetaPath, list);
      return list;
    });
  }

  async handleStatus(jobId, waitSec = 0) {
    if (!validJobId(jobId)) {
      return { status: 400, body: { ok: false, error: 'invalid job_id' } };
    }
    const runDir = path.join(this.runsDir, jobId);
    if (!fs.existsSync(path.join(runDir, 'meta.json'))) {
      return { status: 404, body: { ok: false, error: 'job not found' } };
    }
    const resultPath = path.join(runDir, 'result.json');
    const clampedWait = Math.max(0, Math.min(25, Number(waitSec) || 0));
    const deadline = Date.now() + clampedWait * 1000;

    while (!fs.existsSync(resultPath)) {
      if (!this.isSupervisorAlive(runDir) || Date.now() >= deadline) break;
      await sleep(100);
    }

    if (fs.existsSync(resultPath)) {
      const resDict = readJSONOrNull(resultPath) || {};
      const metaDict = readJSONOrNull(path.join(runDir, 'meta.json')) || {};
      if (metaDict.model) resDict.model = metaDict.model;
      if (metaDict.effort) resDict.effort = metaDict.effort;
      const artifacts = await this.freezeDeliverablesIfNeeded(jobId, runDir);
      const cancelled = resDict.cancelled === true;
      const code = typeof resDict.exit_code === 'number' ? resDict.exit_code : 1;
      const state = cancelled ? 'cancelled' : code === 0 ? 'done' : 'failed';
      return {
        status: 200,
        body: {
          ok: true,
          job_id: jobId,
          hostname: this.localHostname(),
          state,
          result: resDict,
          artifacts,
        },
      };
    }

    if (this.isSupervisorAlive(runDir)) {
      const phaseObj = readJSONOrNull(path.join(runDir, 'phase.json'));
      const phase = (phaseObj && phaseObj.phase) || 'running';
      return {
        status: 200,
        body: {
          ok: true,
          job_id: jobId,
          hostname: this.localHostname(),
          state: 'running',
          phase,
        },
      };
    }

    return {
      status: 200,
      body: {
        ok: true,
        job_id: jobId,
        hostname: this.localHostname(),
        state: 'failed',
        retain_remote: true,
        result: {
          job_id: jobId,
          exit_code: 1,
          error: 'worker supervisor exited without result.json',
        },
        artifacts: [],
      },
    };
  }

  handleArtifact(jobId, name) {
    if (!validJobId(jobId) || !isAllowedArtifactName(name)) {
      return { status: 400, data: null, sha256: null };
    }
    const p = path.join(this.runsDir, jobId, name);
    if (!fs.existsSync(p)) {
      return { status: 404, data: null, sha256: null };
    }
    const data = fs.readFileSync(p);
    return { status: 200, data, sha256: sha256Hex(data) };
  }

  async handleCancel(jobId) {
    if (!validJobId(jobId)) {
      return { status: 400, body: { ok: false, error: 'invalid job_id' } };
    }
    const runDir = path.join(this.runsDir, jobId);
    if (!fs.existsSync(runDir)) {
      return { status: 404, body: { ok: false, error: 'job not found' } };
    }
    if (fs.existsSync(path.join(runDir, 'result.json'))) {
      return { status: 200, body: { ok: true, job_id: jobId, cancelled: false, already_finished: true } };
    }
    try {
      await cancelJob(runDir, { stateRoot: this.stateRoot });
      return { status: 200, body: { ok: true, job_id: jobId, cancelled: true } };
    } catch (err) {
      return { status: 500, body: { ok: false, error: err ? err.message : 'cancel failed' } };
    }
  }

  async handleDelete(jobId) {
    if (!validJobId(jobId)) {
      return { status: 400, body: { ok: false, error: 'invalid job_id' } };
    }
    const runDir = path.join(this.runsDir, jobId);
    const specFile = path.join(this.specsDir, `${jobId}.json`);
    const wt = path.join(this.worktreesDir, jobId);
    try {
      await cancelJob(runDir, { stateRoot: this.stateRoot });
    } catch {
      // ignore
    }
    const spec = readJSONOrNull(specFile);
    if (spec && validRepoKey(spec.repo_key)) {
      const bare = path.join(this.reposDir, `${spec.repo_key}.git`);
      if (fs.existsSync(bare)) {
        await this.lock.withLock(`repo:${spec.repo_key}`, async () => {
          await runGitAsync(bare, ['worktree', 'remove', '--force', wt], 30000);
          await runGitAsync(bare, ['branch', '-D', `exp/${jobId}`], 15000);
        });
      }
    }
    for (const p of [wt, specFile, runDir]) {
      try {
        fs.rmSync(p, { recursive: true, force: true });
      } catch {
        // ignore
      }
    }
    return { status: 200, body: { ok: true, job_id: jobId, deleted: true } };
  }

  async dispatch(method, reqPath, queryObj = {}, bodyBuf = Buffer.alloc(0)) {
    const m = String(method || 'GET').toUpperCase();
    const cleanPath = String(reqPath || '/');
    const jsonResp = (status, obj) => ({
      status,
      headers: { 'content-type': 'application/json' },
      body: Buffer.from(JSON.stringify(obj), 'utf8'),
    });

    try {
      if (m === 'GET' && cleanPath === '/v1/ping') {
        return jsonResp(200, this.handlePing());
      }

      const rawSegs = cleanPath.split('/').filter(Boolean);
      const segs = [];
      for (const s of rawSegs) {
        try {
          segs.push(decodeURIComponent(s));
        } catch {
          return jsonResp(400, { ok: false, error: 'invalid percent encoding in path' });
        }
      }
      if (segs.length === 4 && segs[0] === 'v1' && segs[1] === 'repos') {
        const repoKey = segs[2];
        if (m === 'POST' && segs[3] === 'has-commit') {
          let obj = {};
          try {
            obj = JSON.parse(bodyBuf.toString('utf8') || '{}');
          } catch {
            return jsonResp(400, { ok: false, error: 'invalid JSON' });
          }
          const r = await this.handleHasCommit(repoKey, obj.sha || '');
          return jsonResp(r.status, r.body);
        }
        if (m === 'POST' && segs[3] === 'bundle') {
          const r = await this.handleUploadBundle(repoKey, bodyBuf);
          return jsonResp(r.status, r.body);
        }
      }

      if (segs.length === 2 && segs[0] === 'v1' && segs[1] === 'jobs' && m === 'POST') {
        let spec;
        try {
          spec = JSON.parse(bodyBuf.toString('utf8'));
        } catch {
          return jsonResp(400, { ok: false, error: 'expected JSON object' });
        }
        const r = await this.handleSubmit(spec);
        return jsonResp(r.status, r.body);
      }

      if (segs.length === 3 && segs[0] === 'v1' && segs[1] === 'jobs') {
        const jobId = segs[2];
        if (m === 'GET') {
          const waitSec = Number(queryObj.wait) || 0;
          const r = await this.handleStatus(jobId, waitSec);
          return jsonResp(r.status, r.body);
        }
        if (m === 'DELETE') {
          const r = await this.handleDelete(jobId);
          return jsonResp(r.status, r.body);
        }
      }

      if (segs.length === 4 && segs[0] === 'v1' && segs[1] === 'jobs' && segs[3] === 'cancel' && m === 'POST') {
        const jobId = segs[2];
        const r = await this.handleCancel(jobId);
        return jsonResp(r.status, r.body);
      }

      if (segs.length === 5 && segs[0] === 'v1' && segs[1] === 'jobs' && segs[3] === 'artifacts' && m === 'GET') {
        const jobId = segs[2];
        const name = segs[4];
        const r = this.handleArtifact(jobId, name);
        if (r.status === 200 && r.data) {
          return {
            status: 200,
            headers: {
              'content-type': 'application/octet-stream',
              'x-content-sha256': r.sha256 || '',
            },
            body: r.data,
          };
        }
        return jsonResp(r.status, { ok: false, error: 'artifact not found' });
      }

      return jsonResp(404, { ok: false, error: 'not found' });
    } catch (err) {
      return jsonResp(500, { ok: false, error: err ? err.message : 'internal error' });
    }
  }
}

// ============================================================================
// Worker Server (`worker-serve`) + Local Pair Slot HTTP Handler
// ============================================================================

function handleLocalPairSlotHTTP(req, res, pathname, stateRoot) {
  const match = pathname.match(/^\/v1\/pair\/slots\/([0-9a-f]{24})\/(offer|accept)$/);
  if (!match) return false;
  const slotId = match[1];
  const kind = match[2];
  const slotsDir = path.join(stateRoot, 'pair_slots');
  const offerFile = path.join(slotsDir, `${slotId}.offer.json`);
  const acceptFile = path.join(slotsDir, `${slotId}.accept.json`);
  const method = (req.method || 'GET').toUpperCase();

  (async () => {
    try {
      const nowSec = Date.now() / 1000;
      const offer = readJSONOrNull(offerFile);
      const expSec = offer && typeof offer.expires_at === 'number'
        ? (offer.expires_at > 1e11 ? offer.expires_at / 1000 : offer.expires_at)
        : 0;
      if (!offer || (expSec && expSec <= nowSec)) {
        sendJSON(res, 404, { ok: false, error: 'slot not found' });
        return;
      }
      if (kind === 'offer' && method === 'GET') {
        sendJSON(res, 200, { ok: true, slot_id: slotId, sealed_offer: offer.sealed_offer });
        return;
      }
      if (kind === 'accept' && method === 'POST') {
        const body = await readRequestBody(req, 16 * 1024);
        let parsed;
        try {
          parsed = JSON.parse(body.toString('utf8'));
        } catch {
          sendJSON(res, 400, { ok: false, error: 'invalid JSON' });
          return;
        }
        if (!parsed || typeof parsed.sealed_accept !== 'string' || !parsed.sealed_accept) {
          sendJSON(res, 400, { ok: false, error: 'missing sealed_accept' });
          return;
        }
        if (fs.existsSync(acceptFile)) {
          sendJSON(res, 409, { ok: false, error: 'slot already accepted' });
          return;
        }
        writeJSONSecure(acceptFile, {
          sealed_accept: parsed.sealed_accept,
          received_at: nowSec,
        });
        sendJSON(res, 200, { ok: true, slot_id: slotId });
        return;
      }
      if (kind === 'accept' && method === 'GET') {
        const acc = readJSONOrNull(acceptFile);
        if (acc && acc.sealed_accept) {
          sendJSON(res, 200, { ok: true, slot_id: slotId, sealed_accept: acc.sealed_accept });
        } else {
          sendJSON(res, 202, { ok: true, pending: true });
        }
        return;
      }
      sendJSON(res, 405, { ok: false, error: 'method not allowed' });
    } catch (err) {
      sendJSON(res, err && err.statusCode ? err.statusCode : 500, {
        ok: false,
        error: err ? err.message : 'error',
      });
    }
  })();
  return true;
}

export async function startWorkerServer({
  bind = null,
  relay = null,
  tokenFile = null,
  root = null,
  slots = null,
  logFile = null,
  stateRoot = getStateRoot(),
} = {}) {
  const cfg = loadWorkerConfig(stateRoot);
  const effectiveBind = bind !== null ? bind : cfg.bind || 'private:47621';
  const effectiveRelay = normalizeBaseUrl(relay !== null ? relay : cfg.relay_url || '');
  const effectiveSlots = Math.max(1, Number(slots !== null ? slots : cfg.slots) || 2);
  const workerRoot = root
    ? path.resolve(expandTilde(root))
    : path.join(stateRoot, 'worker');
  const logFilePath = logFile ? path.resolve(expandTilde(logFile)) : null;
  const appendDaemonLog = (line) => {
    if (!logFilePath) return;
    try {
      fs.mkdirSync(path.dirname(logFilePath), { recursive: true });
      fs.appendFileSync(logFilePath, line.endsWith('\n') ? line : line + '\n', { mode: 0o600 });
    } catch {
      // ignore log error
    }
  };
  const pidFilePath = path.join(stateRoot, 'worker-daemon.pid');
  writeFileAtomicSecure(pidFilePath, `${process.pid}\n`);

  const identity = loadOrCreateIdentity(stateRoot);
  const engine = new WorkerEngine({
    root: workerRoot,
    slots: effectiveSlots,
    stateRoot,
    identity,
  });
  const replayCache = new ReplayCache();

  let legacyTokenBuf = null;
  if (tokenFile) {
    const tfPath = path.resolve(expandTilde(tokenFile));
    const rawTok = fs.readFileSync(tfPath, 'utf8').trim();
    if (Buffer.byteLength(rawTok, 'utf8') < 16) {
      throw new Error(`Legacy token file too short (<16 bytes): ${tfPath}`);
    }
    legacyTokenBuf = Buffer.from(rawTok, 'utf8');
  }

  const processE2EEPacket = async (packetBuf) => {
    const peers = loadAuthorizedPeers(stateRoot);
    const opened = openOJE1({
      packetBuf,
      localIdentity: identity,
      lookupSender: (senderId) => peers[senderId] || null,
      replayCache,
    });
    const reqHdr = opened.header || {};
    if (reqHdr.v !== 1 || reqHdr.kind !== 'req') {
      throw new Error('Invalid inner E2EE request header');
    }
    const resp = await engine.dispatch(
      reqHdr.method || 'GET',
      reqHdr.path || '/',
      reqHdr.query || {},
      opened.body || Buffer.alloc(0)
    );
    const resFrame = packInnerFrame(
      {
        v: 1,
        kind: 'res',
        status: resp.status,
        headers: resp.headers || {},
      },
      resp.body || Buffer.alloc(0)
    );
    return sealOJE1({
      senderIdentity: identity,
      recipientDeviceId: opened.senderId,
      recipientEncPubRaw: b64uDecode(opened.senderPeer.enc_pub),
      plaintextBuf: resFrame,
    });
  };

  let server = null;
  let actualPort = 0;
  let actualBind = 'none';
  const parsedBind = parseBind(effectiveBind, { allowPublic: false });

  if (!parsedBind.none) {
    server = http.createServer(async (req, res) => {
      try {
        const peerIP = req.socket && req.socket.remoteAddress ? req.socket.remoteAddress : '';
        if (!isAllowedIP(peerIP)) {
          req.socket.destroy();
          return;
        }
        const urlObj = new URL(req.url || '/', 'http://localhost');
        const pathname = urlObj.pathname;
        const method = (req.method || 'GET').toUpperCase();

        // Local pairing slots
        if (handleLocalPairSlotHTTP(req, res, pathname, stateRoot)) {
          return;
        }

        // E2EE binary endpoint
        if (method === 'POST' && pathname === '/v1/e2ee') {
          const body = await readRequestBody(req, 256 * 1024 * 1024);
          let replyPacket;
          try {
            replyPacket = await processE2EEPacket(body);
          } catch (err) {
            sendJSON(res, 401, { ok: false, error: err ? err.message : 'unauthorized' });
            return;
          }
          sendBinary(res, 200, 'application/x-oddjob-e2ee', replyPacket);
          return;
        }

        // Legacy Bearer HTTP routes (only if --token-file was given)
        if (legacyTokenBuf) {
          const auth = String(req.headers.authorization || '');
          if (!auth.startsWith('Bearer ') || !constantTimeEqual(auth.slice(7), legacyTokenBuf)) {
            sendJSON(res, 401, { ok: false, error: 'unauthorized' });
            return;
          }
          const body = await readRequestBody(req, 256 * 1024 * 1024);
          const resp = await engine.dispatch(method, pathname, parseQueryObj(urlObj), body);
          const ct = (resp.headers && resp.headers['content-type']) || 'application/octet-stream';
          const extra = { ...(resp.headers || {}) };
          delete extra['content-type'];
          sendBinary(res, resp.status, ct, resp.body, extra);
          return;
        }

        sendJSON(res, 404, { ok: false, error: 'not found' });
      } catch (err) {
        sendJSON(res, err && err.statusCode ? err.statusCode : 500, {
          ok: false,
          error: err ? err.message : 'internal error',
        });
      }
    });

    server.on('connection', (socket) => {
      if (socket.remoteAddress && !isAllowedIP(socket.remoteAddress)) {
        socket.destroy();
      }
    });

    await new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(parsedBind.port, parsedBind.host, () => {
        server.removeListener('error', reject);
        resolve();
      });
    });
    const addr = server.address();
    actualPort = typeof addr === 'object' && addr ? addr.port : parsedBind.port;
    actualBind = parsedBind.privateOnlyAllInterfaces
      ? `private:${actualPort}`
      : `${parsedBind.host}:${actualPort}`;
  }

  // Outbound relay poll loops (2 concurrent pollers + async non-blocking dispatch)
  const stopController = new AbortController();
  const pollerTasks = [];
  if (effectiveRelay) {
    const pollConcurrency = 2;
    for (let i = 0; i < pollConcurrency; i++) {
      const task = (async () => {
        let backoffMs = 500;
        while (!stopController.signal.aborted) {
          try {
            const authHeader = buildPollAuthHeader(identity);
            const resp = await httpRequest(
              `${effectiveRelay}/v1/relay/poll?device=${identity.device_id}&wait=25`,
              {
                method: 'GET',
                headers: { 'X-Oddjob-Poll-Auth': authHeader },
                timeoutMs: 32000,
                signal: stopController.signal,
              }
            );
            if (resp.status === 204) {
              backoffMs = 500;
              continue;
            }
            if (resp.status === 200) {
              backoffMs = 500;
              const reqId = resp.headers['x-oddjob-req-id'] || '';
              const reqPacket = resp.body;
              if (validHexId(reqId, 32) && reqPacket.length >= OJE1_MIN_LEN) {
                // Dispatch asynchronously so this poller immediately resumes polling!
                (async () => {
                  try {
                    const replyPacket = await processE2EEPacket(reqPacket);
                    await httpRequest(`${effectiveRelay}/v1/relay/reply?req=${reqId}`, {
                      method: 'POST',
                      headers: { 'Content-Type': 'application/x-oddjob-e2ee' },
                      body: replyPacket,
                      timeoutMs: 180000,
                      signal: stopController.signal,
                    });
                  } catch (err) {
                    if (!stopController.signal.aborted) {
                      process.stderr.write(
                        `[worker-serve relay] req=${reqId} failed: ${err ? err.message : err}\n`
                      );
                    }
                  }
                })();
              }
              continue;
            }
            // Unexpected status -> backoff
            await sleep(backoffMs);
            backoffMs = Math.min(backoffMs * 2, 10000);
          } catch (err) {
            if (stopController.signal.aborted) break;
            await sleep(backoffMs);
            backoffMs = Math.min(backoffMs * 2, 10000);
          }
        }
      })();
      pollerTasks.push(task);
    }
  }

  const readyInfo = {
    status: 'listening',
    bind: actualBind,
    port: actualPort,
    relay: effectiveRelay,
    device_id: identity.device_id,
    root: workerRoot,
    slots: engine.slots,
    hostname: engine.localHostname(),
    platform: normalizePlatform(),
    arch: normalizeArch(),
    runners: engine.detectedRunners(),
  };
  const readyLine = JSON.stringify(readyInfo) + '\n';
  process.stdout.write(readyLine);
  appendDaemonLog(readyLine);

  const close = async () => {
    stopController.abort();
    if (server) {
      await new Promise((resolve) => {
        server.closeAllConnections?.();
        server.close(() => resolve());
      });
    }
    await Promise.allSettled(pollerTasks);
    try {
      const cur = Number(fs.readFileSync(pidFilePath, 'utf8').trim());
      if (cur === process.pid) fs.unlinkSync(pidFilePath);
    } catch {
      // ignore
    }
  };

  return { server, port: actualPort, bind: actualBind, close, readyInfo };
}

// ============================================================================
// Worker Pair & Client Pair Commands
// ============================================================================

async function runWorkerPair({
  relay = null,
  bind = null,
  bindExplicit = false,
  lanUrls = [],
  slots = null,
  tags = null,
  ttl = 300,
  stateRoot = getStateRoot(),
}) {
  const cfg = loadWorkerConfig(stateRoot);
  const identity = loadOrCreateIdentity(stateRoot);
  const effectiveRelay = normalizeBaseUrl(relay !== null ? relay : cfg.relay_url || '');
  const effectiveBind = bind !== null ? bind : cfg.bind || 'private:47621';
  const effectiveSlots = Math.max(1, Number(slots !== null ? slots : cfg.slots) || 2);
  const effectiveTags =
    tags !== null
      ? tags
      : Array.isArray(cfg.tags)
      ? cfg.tags
      : [];
  const ttlSec = Math.max(10, Math.min(900, Number(ttl) || 300));

  const kPair = crypto.randomBytes(16);
  const { slotId, kOffer, kAccept } = derivePairMaterials(kPair);

  // Start temporary private HTTP listener if needed (no relay, or explicit --bind != none)
  let tempServer = null;
  const shouldOmitLan = lanUrls.length === 1 && String(lanUrls[0]).trim().toLowerCase() === 'none';
  let resolvedLanUrls = shouldOmitLan ? [] : lanUrls.map(normalizeBaseUrl).filter(Boolean);
  const parsedBind = parseBind(effectiveBind, { allowPublic: false });
  const deriveLanUrls = (port) => {
    if (parsedBind.privateOnlyAllInterfaces) {
      return discoverPrivateIPv4s().map((ip) => `http://${ip}:${port}`);
    }
    const h = parsedBind.host.includes(':') ? `[${parsedBind.host}]` : parsedBind.host;
    return [`http://${h}:${port}`];
  };

  if (!parsedBind.none && !shouldOmitLan && (!effectiveRelay || bindExplicit)) {
    const srv = http.createServer((req, res) => {
      const peerIP = req.socket && req.socket.remoteAddress ? req.socket.remoteAddress : '';
      if (!isAllowedIP(peerIP)) {
        req.socket.destroy();
        return;
      }
      const urlObj = new URL(req.url || '/', 'http://localhost');
      if (!handleLocalPairSlotHTTP(req, res, urlObj.pathname, stateRoot)) {
        sendJSON(res, 404, { ok: false, error: 'not found' });
      }
    });
    srv.on('connection', (socket) => {
      if (socket.remoteAddress && !isAllowedIP(socket.remoteAddress)) {
        socket.destroy();
      }
    });
    try {
      await new Promise((resolve, reject) => {
        srv.once('error', reject);
        srv.listen(parsedBind.port, parsedBind.host, () => {
          srv.removeListener('error', reject);
          resolve();
        });
      });
      tempServer = srv;
      const addr = srv.address();
      const actualPort = typeof addr === 'object' && addr ? addr.port : parsedBind.port;
      if (resolvedLanUrls.length === 0) {
        resolvedLanUrls = deriveLanUrls(actualPort);
      }
    } catch (err) {
      if (err && err.code === 'EADDRINUSE') {
        // Assume worker-serve is already listening on this port and serving pair_slots/
        if (resolvedLanUrls.length === 0 && parsedBind.port > 0) {
          resolvedLanUrls = deriveLanUrls(parsedBind.port);
        }
      } else {
        throw err;
      }
    }
  } else if (!parsedBind.none && !shouldOmitLan && resolvedLanUrls.length === 0 && parsedBind.port > 0) {
    resolvedLanUrls = deriveLanUrls(parsedBind.port);
  }

  if (!effectiveRelay && resolvedLanUrls.length === 0) {
    if (tempServer) {
      tempServer.closeAllConnections?.();
      tempServer.close();
      tempServer = null;
    }
    throw new Error('Cannot create pairing code with zero endpoints: configure --relay or omit --bind none / --lan-url none');
  }

  const offerObj = {
    v: 1,
    device_id: identity.device_id,
    hostname: os.hostname(),
    platform: normalizePlatform(),
    arch: normalizeArch(),
    sign_pub: identity.sign_pub,
    enc_pub: identity.enc_pub,
    lan_urls: resolvedLanUrls,
    relay_url: effectiveRelay,
    slots: effectiveSlots,
    tags: effectiveTags,
  };
  const sealedOffer = sealPairOffer(slotId, kOffer, offerObj);
  const expiresAt = Date.now() + ttlSec * 1000;

  const slotsDir = path.join(stateRoot, 'pair_slots');
  const offerFile = path.join(slotsDir, `${slotId}.offer.json`);
  const acceptFile = path.join(slotsDir, `${slotId}.accept.json`);
  writeJSONSecure(offerFile, {
    sealed_offer: sealedOffer,
    expires_at: Math.floor(expiresAt / 1000),
  });

  if (effectiveRelay) {
    const pubRes = await httpRequest(`${effectiveRelay}/v1/pair/slots/${slotId}/offer`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ sealed_offer: sealedOffer, ttl_sec: ttlSec }),
      timeoutMs: 15000,
    });
    if (pubRes.status !== 200) {
      throw new Error(
        `Failed to publish pairing offer to relay (HTTP ${pubRes.status}): ${pubRes.body.toString('utf8')}`
      );
    }
  }

  const pairCode = encodePairCode({
    kPair,
    relayUrl: effectiveRelay,
    lanUrls: resolvedLanUrls,
  });
  process.stdout.write(
    JSON.stringify({
      status: 'waiting',
      pair_code: pairCode,
      slot_id: slotId,
      expires_in: ttlSec,
    }) + '\n'
  );

  const pollAbort = new AbortController();
  const cleanup = () => {
    pollAbort.abort();
    if (tempServer) {
      tempServer.closeAllConnections?.();
      tempServer.close();
      tempServer = null;
    }
    try {
      fs.unlinkSync(offerFile);
    } catch {
      // ignore
    }
    try {
      fs.unlinkSync(acceptFile);
    } catch {
      // ignore
    }
  };

  try {
    const localPoller = (async () => {
      while (!pollAbort.signal.aborted && Date.now() < expiresAt) {
        const acc = readJSONOrNull(acceptFile);
        if (acc && acc.sealed_accept) {
          return acc.sealed_accept;
        }
        await sleep(150);
      }
      return null;
    })();

    const relayPoller = effectiveRelay
      ? (async () => {
          while (!pollAbort.signal.aborted && Date.now() < expiresAt) {
            const remSec = Math.max(1, Math.min(10, Math.ceil((expiresAt - Date.now()) / 1000)));
            try {
              const res = await httpRequest(
                `${effectiveRelay}/v1/pair/slots/${slotId}/accept?wait=${remSec}`,
                {
                  method: 'GET',
                  timeoutMs: (remSec + 5) * 1000,
                  signal: pollAbort.signal,
                }
              );
              if (res.status === 200) {
                const parsed = JSON.parse(res.body.toString('utf8'));
                if (parsed && parsed.sealed_accept) return parsed.sealed_accept;
              } else if (res.status === 404) {
                return null;
              }
            } catch {
              if (pollAbort.signal.aborted) return null;
              await sleep(500);
            }
          }
          return null;
        })()
      : null;

    const sealedAccept = await new Promise((resolve) => {
      let resolved = false;
      let pending = relayPoller ? 2 : 1;
      const onResult = (val) => {
        if (resolved) return;
        if (val) {
          resolved = true;
          pollAbort.abort();
          resolve(val);
        } else {
          pending -= 1;
          if (pending <= 0) {
            resolved = true;
            resolve(null);
          }
        }
      };
      localPoller.then(onResult, () => onResult(null));
      if (relayPoller) relayPoller.then(onResult, () => onResult(null));
    });

    if (!sealedAccept) {
      throw new Error('Pairing timed out before client acceptance');
    }

    const accept = openPairAccept(slotId, kAccept, sealedAccept);
    if (!accept || accept.v !== 1 || !accept.sign_pub || !accept.enc_pub || !accept.sig) {
      throw new Error('Invalid pairing accept payload');
    }
    const clientSignPubRaw = b64uDecode(accept.sign_pub);
    const computedClientId = deriveDeviceId(clientSignPubRaw);
    if (computedClientId !== accept.device_id) {
      throw new Error('Client device_id does not match sign_pub');
    }
    if (
      !verifyPairAccept(
        clientSignPubRaw,
        slotId,
        identity.device_id,
        accept.device_id,
        accept.sig
      )
    ) {
      throw new Error('Client Ed25519 pairing signature verification failed');
    }

    const peerRecord = {
      device_id: accept.device_id,
      name: accept.hostname || accept.device_id.slice(0, 8),
      platform: accept.platform || '',
      arch: accept.arch || '',
      sign_pub: accept.sign_pub,
      enc_pub: accept.enc_pub,
      paired_at: Math.floor(Date.now() / 1000),
    };
    saveAuthorizedPeer(stateRoot, peerRecord);

    process.stdout.write(
      JSON.stringify({
        status: 'paired',
        peer_device_id: peerRecord.device_id,
        peer_name: peerRecord.name,
        platform: peerRecord.platform,
        arch: peerRecord.arch,
      }) + '\n'
    );
  } finally {
    cleanup();
  }
}

async function runTargetPair(pairCode, { name, slots = null, tags = null, stateRoot = getStateRoot() }) {
  if (!name || !/^[A-Za-z0-9._-]+$/.test(name)) {
    throw new Error('target pair requires a valid --name <ALIAS>');
  }
  const { kPair, relayUrl, lanUrls } = decodePairCode(pairCode);
  const { slotId, kOffer, kAccept } = derivePairMaterials(kPair);

  const candidates = [
    ...lanUrls.map((u) => ({ url: u, timeoutMs: 2000 })),
    ...(relayUrl ? [{ url: relayUrl, timeoutMs: 10000 }] : []),
  ];
  if (candidates.length === 0) {
    throw new Error('Pair code contains neither lan_urls nor relay_url');
  }

  let answeringEndpoint = null;
  let sealedOffer = null;
  let lastErr = null;

  for (const cand of candidates) {
    try {
      const res = await httpRequest(`${cand.url}/v1/pair/slots/${slotId}/offer`, {
        method: 'GET',
        timeoutMs: cand.timeoutMs,
      });
      if (res.status === 200) {
        const parsed = JSON.parse(res.body.toString('utf8'));
        if (parsed && parsed.sealed_offer) {
          sealedOffer = parsed.sealed_offer;
          answeringEndpoint = cand.url;
          break;
        }
      } else {
        lastErr = new Error(`HTTP ${res.status} from ${cand.url}`);
      }
    } catch (err) {
      lastErr = err;
    }
  }

  if (!sealedOffer || !answeringEndpoint) {
    throw new Error(`Could not fetch pairing offer: ${lastErr ? lastErr.message : 'no endpoint answered'}`);
  }

  const offer = openPairOffer(slotId, kOffer, sealedOffer);
  if (!offer || offer.v !== 1 || !offer.sign_pub || !offer.enc_pub || !offer.device_id) {
    throw new Error('Invalid pairing offer payload');
  }
  const workerSignPubRaw = b64uDecode(offer.sign_pub);
  if (deriveDeviceId(workerSignPubRaw) !== offer.device_id) {
    throw new Error('Worker device_id does not match sign_pub');
  }

  const clientIdentity = loadOrCreateIdentity(stateRoot);
  const sig = signPairAccept(
    b64uDecode(clientIdentity.sign_priv),
    slotId,
    offer.device_id,
    clientIdentity.device_id
  );
  const acceptObj = {
    v: 1,
    device_id: clientIdentity.device_id,
    hostname: os.hostname(),
    platform: normalizePlatform(),
    arch: normalizeArch(),
    sign_pub: clientIdentity.sign_pub,
    enc_pub: clientIdentity.enc_pub,
    sig,
  };
  const sealedAccept = sealPairAccept(slotId, kAccept, acceptObj);

  const postRes = await httpRequest(`${answeringEndpoint}/v1/pair/slots/${slotId}/accept`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ sealed_accept: sealedAccept }),
    timeoutMs: 10000,
  });
  if (postRes.status !== 200) {
    throw new Error(
      `Failed to submit pairing accept (HTTP ${postRes.status}): ${postRes.body.toString('utf8')}`
    );
  }

  const effectiveLanUrls = Array.isArray(offer.lan_urls)
    ? offer.lan_urls.map(normalizeBaseUrl).filter(Boolean)
    : lanUrls;
  const effectiveRelayUrl = normalizeBaseUrl(offer.relay_url || relayUrl || '');
  const primaryUrl = effectiveLanUrls[0] || effectiveRelayUrl || answeringEndpoint;
  const targetEntry = {
    url: primaryUrl,
    lan_urls: effectiveLanUrls,
    relay_url: effectiveRelayUrl,
    device_id: offer.device_id,
    sign_pub: offer.sign_pub,
    enc_pub: offer.enc_pub,
    slots: Math.max(1, Number(slots !== null ? slots : offer.slots) || 2),
    tags: tags !== null ? tags : Array.isArray(offer.tags) ? offer.tags : [],
  };
  saveTarget(name, targetEntry);

  const receipt = {
    status: 'paired',
    name,
    device_id: offer.device_id,
    hostname: offer.hostname || '',
    platform: offer.platform || '',
    arch: offer.arch || '',
    lan_urls: effectiveLanUrls,
    relay_url: effectiveRelayUrl,
    slots: targetEntry.slots,
    tags: targetEntry.tags,
  };
  process.stdout.write(JSON.stringify(receipt) + '\n');
}

// ============================================================================
// Client Transport (E2EE LAN -> Relay, Legacy Bearer HTTP, SSH)
// ============================================================================

const clientReplayCache = new ReplayCache();

function isE2EETarget(target) {
  return Boolean(target && target.device_id && target.sign_pub && target.enc_pub);
}

async function e2eeCallOverRelay({
  relayUrl,
  target,
  packetBuf,
  localIdentity,
  timeoutSec,
}) {
  const reqId = crypto.randomBytes(16).toString('hex');
  const deadline = Date.now() + timeoutSec * 1000;
  const firstWait = Math.max(1, Math.min(25, Math.ceil(timeoutSec)));

  let res = await httpRequest(
    `${relayUrl}/v1/relay/call?to=${target.device_id}&req=${reqId}&wait=${firstWait}`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-oddjob-e2ee' },
      body: packetBuf,
      timeoutMs: Math.max((firstWait + 60) * 1000, 90000),
    }
  );

  while (res.status === 202 && Date.now() < deadline) {
    const remSec = Math.max(1, Math.min(25, Math.ceil((deadline - Date.now()) / 1000)));
    res = await httpRequest(`${relayUrl}/v1/relay/result?req=${reqId}&wait=${remSec}`, {
      method: 'GET',
      timeoutMs: Math.max((remSec + 60) * 1000, 90000),
    });
  }

  if (res.status !== 200) {
    throw new Error(
      `Relay call failed (HTTP ${res.status}): ${res.body.toString('utf8').slice(0, 200)}`
    );
  }

  const opened = openOJE1({
    packetBuf: res.body,
    localIdentity,
    lookupSender: (id) => (id === target.device_id ? target : null),
    replayCache: clientReplayCache,
  });
  if (!opened.header || opened.header.v !== 1 || opened.header.kind !== 'res') {
    throw new Error('Invalid E2EE response frame over relay');
  }
  return {
    status: Number(opened.header.status) || 200,
    headers: opened.header.headers || {},
    body: opened.body,
    transport: 'relay',
    usedUrl: relayUrl,
  };
}

async function targetRequest({
  target,
  method = 'GET',
  reqPath = '/',
  query = {},
  body = null,
  contentType = null,
  timeoutSec = 30,
  preferTransport = null,
  stateRoot = getStateRoot(),
}) {
  const bodyBuf =
    body === null || body === undefined
      ? Buffer.alloc(0)
      : Buffer.isBuffer(body)
      ? body
      : Buffer.from(String(body), 'utf8');

  // 1. E2EE Paired Target (LAN-first -> Relay fallback)
  if (isE2EETarget(target)) {
    const localIdentity = loadOrCreateIdentity(stateRoot);
    const frameBuf = packInnerFrame(
      { v: 1, kind: 'req', method: method.toUpperCase(), path: reqPath, query },
      bodyBuf
    );
    const lanUrls = Array.isArray(target.lan_urls)
      ? target.lan_urls.map(normalizeBaseUrl).filter(Boolean)
      : [];
    const relayUrl = normalizeBaseUrl(target.relay_url || '');

    const makePacket = () =>
      sealOJE1({
        senderIdentity: localIdentity,
        recipientDeviceId: target.device_id,
        recipientEncPubRaw: b64uDecode(target.enc_pub),
        plaintextBuf: frameBuf,
      });

    const tryLan = async () => {
      let lastErr = null;
      for (const lanUrl of lanUrls) {
        try {
          const lanTimeoutMs = reqPath === '/v1/ping' ? Math.min(2000, timeoutSec * 1000) : timeoutSec * 1000;
          const res = await httpRequest(`${lanUrl}/v1/e2ee`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/x-oddjob-e2ee' },
            body: makePacket(),
            timeoutMs: lanTimeoutMs,
          });
          if (res.status === 200) {
            const opened = openOJE1({
              packetBuf: res.body,
              localIdentity,
              lookupSender: (id) => (id === target.device_id ? target : null),
              replayCache: clientReplayCache,
            });
            if (!opened.header || opened.header.v !== 1 || opened.header.kind !== 'res') {
              throw new Error('Invalid E2EE response frame over LAN');
            }
            return {
              status: Number(opened.header.status) || 200,
              headers: opened.header.headers || {},
              body: opened.body,
              transport: 'lan',
              usedUrl: lanUrl,
            };
          }
          if (res.status === 401 || res.status === 403) {
            const authErr = new Error(
              `Worker rejected E2EE identity (HTTP ${res.status}): ${res.body.toString('utf8').slice(0, 200)}`
            );
            authErr.fatal = true;
            throw authErr;
          }
          lastErr = new Error(`LAN HTTP ${res.status}: ${res.body.toString('utf8').slice(0, 200)}`);
        } catch (err) {
          if (err && err.fatal) throw err;
          lastErr = err;
        }
      }
      throw lastErr || new Error('No LAN URLs available');
    };

    if (preferTransport === 'relay' && relayUrl) {
      return await e2eeCallOverRelay({
        relayUrl,
        target,
        packetBuf: makePacket(),
        localIdentity,
        timeoutSec,
      });
    }

    let lanErr = null;
    if (lanUrls.length > 0) {
      try {
        return await tryLan();
      } catch (err) {
        if (err && err.fatal) throw err;
        lanErr = err;
      }
    }

    if (relayUrl) {
      try {
        return await e2eeCallOverRelay({
          relayUrl,
          target,
          packetBuf: makePacket(),
          localIdentity,
          timeoutSec,
        });
      } catch (relayErr) {
        if (lanErr) {
          throw new Error(`${relayErr.message} (LAN fallback also failed: ${lanErr.message})`);
        }
        throw relayErr;
      }
    }

    throw lanErr || new Error(`Cannot reach E2EE target ${target.name || target.device_id}`);
  }

  // 2. SSH Target (remote-rpc over ssh)
  if (typeof target.url === 'string' && target.url.toLowerCase().startsWith('ssh://')) {
    const parsed = new URL(target.url);
    const dest = parsed.username ? `${parsed.username}@${parsed.hostname}` : parsed.hostname;
    const sshArgs = ['-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10', '-o', 'StrictHostKeyChecking=accept-new'];
    if (parsed.port) sshArgs.push('-p', String(parsed.port));
    const remoteCli = process.env.ODDJOB_REMOTE_CLI || '~/.local/bin/oddjob';
    let sshOp = 'ping';
    const sshPayload = {};
    if (reqPath === '/v1/ping') {
      sshOp = 'ping';
    } else {
      throw new Error(`Unsupported SSH RPC path in portable client: ${reqPath}`);
    }
    sshArgs.push(dest, `${remoteCli} remote-rpc ${sshOp}`);
    const sshExe = findExecutable('ssh') || 'ssh';
    const res = spawnSync(sshExe, sshArgs, {
      input: JSON.stringify(sshPayload),
      timeout: timeoutSec * 1000,
      windowsHide: true,
    });
    if (res.status !== 0) {
      throw new Error(`SSH remote-rpc failed (${res.status}): ${(res.stderr || '').toString('utf8').trim()}`);
    }
    return {
      status: 200,
      headers: { 'content-type': 'application/json' },
      body: res.stdout || Buffer.alloc(0),
      transport: 'ssh',
      usedUrl: target.url,
    };
  }

  // 3. Legacy Bearer HTTP Target
  const tokenPath = path.resolve(
    expandTilde(target.token_file || path.join(stateRoot, 'worker.key'))
  );
  if (!fs.existsSync(tokenPath)) {
    throw new Error(`Missing legacy worker token file: ${tokenPath}`);
  }
  const token = fs.readFileSync(tokenPath, 'utf8').trim();
  const urls = [normalizeBaseUrl(target.url)];
  if (target.fallback_url) urls.push(normalizeBaseUrl(target.fallback_url));

  const qs = new URLSearchParams(query).toString();
  const fullPath = qs ? `${reqPath}?${qs}` : reqPath;
  const headers = { Authorization: `Bearer ${token}` };
  if (contentType) headers['Content-Type'] = contentType;

  let lastErr = null;
  for (const base of urls.filter(Boolean)) {
    try {
      const res = await httpRequest(base + fullPath, {
        method,
        headers,
        body: bodyBuf.length > 0 ? bodyBuf : null,
        timeoutMs: timeoutSec * 1000,
      });
      return {
        status: res.status,
        headers: res.headers,
        body: res.body,
        transport: 'lan',
        usedUrl: base,
      };
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr || new Error(`Cannot connect to target ${target.name || target.url}`);
}

async function pingTarget(target, { timeoutSec = 5, stateRoot = getStateRoot() } = {}) {
  const res = await targetRequest({
    target,
    method: 'GET',
    reqPath: '/v1/ping',
    timeoutSec,
    stateRoot,
  });
  if (res.status !== 200) {
    throw new Error(`Ping failed (HTTP ${res.status}): ${res.body.toString('utf8').slice(0, 200)}`);
  }
  const obj = JSON.parse(res.body.toString('utf8'));
  if (!obj || obj.ok !== true) {
    throw new Error('Ping returned ok != true');
  }
  return { ...obj, _transport: res.transport, _usedUrl: res.usedUrl };
}

async function resolveTarget(rawSpec, { tokenFileOverride = null, stateRoot = getStateRoot() } = {}) {
  const trimmed = String(rawSpec || '').trim();
  if (!trimmed) throw new Error('Invalid --target');
  const lower = trimmed.toLowerCase();
  if (lower.startsWith('http://') || lower.startsWith('tcp://') || lower.startsWith('ssh://')) {
    return {
      name: trimmed,
      url: normalizeBaseUrl(trimmed),
      fallback_url: null,
      token_file: tokenFileOverride || (lower.startsWith('ssh://') ? null : path.join(stateRoot, 'worker.key')),
      slots: 2,
      tags: [],
    };
  }

  const all = loadTargets({ stateRoot });
  if (lower.startsWith('tag:')) {
    const wanted = trimmed.slice(4).trim();
    if (!wanted) throw new Error('Missing tag name after tag:');
    let best = null;
    for (const name of Object.keys(all).sort()) {
      const entry = all[name];
      const tags = Array.isArray(entry.tags) ? entry.tags : [];
      if (!tags.includes(wanted)) continue;
      const cand = {
        name,
        ...entry,
        token_file: tokenFileOverride || entry.token_file || null,
        slots: Math.max(1, Number(entry.slots) || 2),
        tags,
      };
      try {
        const info = await pingTarget(cand, { timeoutSec: 4, stateRoot });
        const active = Number(info.active_jobs) || 0;
        const slots = Math.max(1, Number(info.slots) || cand.slots);
        const ratio = active / slots;
        if (!best || ratio < best.load) {
          best = { target: cand, load: ratio };
        }
      } catch {
        // offline candidate
      }
    }
    if (!best) throw new Error(`No online target matches tag:${wanted}`);
    return best.target;
  }

  const entry = all[trimmed];
  if (!entry) {
    throw new Error(`Target not found in ${getTargetsFilePath({ stateRoot })}: ${trimmed}`);
  }
  return {
    name: trimmed,
    ...entry,
    token_file: tokenFileOverride || entry.token_file || null,
    slots: Math.max(1, Number(entry.slots) || 2),
    tags: Array.isArray(entry.tags) ? entry.tags : [],
  };
}

// ============================================================================
// Job Launch, Local Supervisor, Remote Supervisor, Wait, Status, Cancel
// ============================================================================

function getDefaultRunsDir(stateRoot = getStateRoot()) {
  return path.join(stateRoot, 'runs');
}

function getRegistryDir(stateRoot = getStateRoot()) {
  return path.join(stateRoot, 'jobs');
}

function resolveJobDir(target, stateRoot = getStateRoot()) {
  const expanded = path.resolve(expandTilde(target));
  if (fs.existsSync(path.join(expanded, 'meta.json'))) {
    return expanded;
  }
  if (!validJobId(target)) {
    throw new Error(`Job not found: ${target}`);
  }
  const matches = [];
  const seen = new Set();
  const candidate = path.resolve(path.join(getDefaultRunsDir(stateRoot), target));
  if (fs.existsSync(path.join(candidate, 'meta.json'))) {
    seen.add(candidate);
    matches.push(candidate);
  }
  const regDir = getRegistryDir(stateRoot);
  if (fs.existsSync(regDir)) {
    for (const file of fs.readdirSync(regDir)) {
      if (!file.endsWith('.json')) continue;
      const rec = readJSONOrNull(path.join(regDir, file));
      if (!rec || rec.job_id !== target || typeof rec.job_dir !== 'string' || !rec.job_dir) continue;
      const resolvedDir = path.resolve(rec.job_dir);
      if (!fs.existsSync(path.join(resolvedDir, 'meta.json'))) continue;
      if (!seen.has(resolvedDir)) {
        seen.add(resolvedDir);
        matches.push(resolvedDir);
      }
    }
  }
  if (matches.length === 1) return matches[0];
  if (matches.length > 1) {
    throw new Error(`Ambiguous job ID ${target} matches multiple job directories; pass the full JOB_DIR`);
  }
  throw new Error(`Job not found: ${target}`);
}

function launchJob(opts, { stateRoot = getStateRoot() } = {}) {
  const {
    jobId,
    repo,
    worktree: rawWorktree,
    gitWorktree = null,
    promptFile,
    runner = 'codex',
    model = '',
    effort = '',
    speed = '',
    collect = [],
    includeDirty = false,
    timeout = null,
    verify = null,
    verifyRetries = null,
    verifyTimeout = 600,
    target = null,
    tokenFile = null,
    extraDirs = [],
    returnTo = 'wait',
    jobsDir = null,
    skipGit = false,
  } = opts;

  if (!validJobId(jobId)) throw new Error(`Invalid --job-id: ${jobId}`);
  const defaults = target ? { model: '', effort: '' } : resolveClientDefaults(runner);
  const effectiveModel = normalizeRunnerModel(runner, model || defaults.model || '');
  const effectiveEffort = effort || defaults.effort || '';
  const effectiveSpeed = normalizeRunnerSpeed(runner, speed || '');
  const validatedCollect = validateCollectPatterns(collect);
  validateRunner(runner, effectiveModel, effectiveEffort, extraDirs, effectiveSpeed);
  if (returnTo !== 'wait') {
    throw new Error('Portable oddjob currently supports --return-to wait');
  }
  const repoAbs = path.resolve(expandTilde(repo));
  if (!fs.existsSync(repoAbs) || !fs.statSync(repoAbs).isDirectory()) {
    throw new Error(`--repo must be an existing directory: ${repo}`);
  }
  const autoWorktree = rawWorktree === 'auto';
  if (autoWorktree && skipGit) {
    throw new Error('--worktree auto cannot be used with --skip-git-repo-check');
  }
  const promptAbs = path.resolve(expandTilde(promptFile));
  const promptText = fs.readFileSync(promptAbs, 'utf8');
  if (!promptText.trim()) throw new Error('Prompt file is empty');

  const resolvedExtraDirs = extraDirs.map((d) => path.resolve(expandTilde(d)));
  if (!target) {
    const exe = findExecutable(runner);
    if (!exe) throw new Error(`Runner executable not found: ${runner}`);
  }

  let autoWtPath = null;
  if (autoWorktree) {
    runGitSyncOrThrow(repoAbs, ['rev-parse', 'HEAD']);
    const parent = path.join(path.dirname(repoAbs), `${path.basename(repoAbs)}-worktrees`);
    autoWtPath = path.join(parent, jobId);
    if (fs.existsSync(autoWtPath)) {
      throw new Error(`Worktree directory already exists: ${autoWtPath}`);
    }
  }

  const runsRoot = jobsDir ? path.resolve(expandTilde(jobsDir)) : getDefaultRunsDir(stateRoot);
  const regRoot = getRegistryDir(stateRoot);
  if (jobsDir) {
    fs.mkdirSync(runsRoot, { recursive: true });
  } else {
    ensureDirSecure(runsRoot);
  }
  ensureDirSecure(regRoot);

  const jobDir = path.join(runsRoot, jobId);
  // Exclusive mkdir
  try {
    fs.mkdirSync(jobDir, { mode: 0o700 });
  } catch (err) {
    throw new Error(`Cannot create job directory ${jobDir}: ${err.message}`);
  }

  let worktreeAbs;
  let createdAutoWorktree = false;
  let regPath = null;
  try {
    if (autoWtPath) {
      fs.mkdirSync(path.dirname(autoWtPath), { recursive: true });
      runGitSyncOrThrow(repoAbs, ['worktree', 'add', autoWtPath, '-b', `exp/${jobId}`]);
      createdAutoWorktree = true;
      worktreeAbs = fs.realpathSync(autoWtPath);
    } else {
      worktreeAbs = path.resolve(expandTilde(rawWorktree));
      if (!fs.existsSync(worktreeAbs) || !fs.statSync(worktreeAbs).isDirectory()) {
        throw new Error(`--worktree must be an existing directory: ${rawWorktree}`);
      }
    }

    const primaryGitWt = gitWorktree ? path.resolve(expandTilde(gitWorktree)) : worktreeAbs;
    let baseSha = '';
    let branch = '';
    if (!skipGit || gitWorktree || fs.existsSync(path.join(primaryGitWt, '.git'))) {
      try {
        baseSha = runGitSyncOrThrow(primaryGitWt, ['rev-parse', 'HEAD']);
        branch = runGitSyncOrThrow(primaryGitWt, ['rev-parse', '--abbrev-ref', 'HEAD']);
      } catch (err) {
        if (!skipGit) throw err;
      }
    }

    const effectiveVerifyRetries =
      verifyRetries !== null && verifyRetries !== undefined ? Number(verifyRetries) : verify ? 1 : 0;

    let inputTreeSha = null;
    let hasInputPatch = false;
    if (includeDirty && !skipGit && baseSha) {
      const draftSource = autoWorktree ? repoAbs : primaryGitWt;
      const captured = captureDirtyDraftSync(draftSource, jobDir);
      if (captured.patch.length > 0) {
        writeFileAtomicSecure(path.join(jobDir, 'input.patch'), captured.patch);
        hasInputPatch = true;
        if (!autoWorktree) {
          inputTreeSha = captured.treeSha;
        } else if (!target) {
          const applyRes = runGitSync(worktreeAbs, [
            'apply',
            '--binary',
            '--whitespace=nowarn',
            path.join(jobDir, 'input.patch'),
          ]);
          if (applyRes.exitCode !== 0) {
            throw new Error(`Failed to apply --include-dirty patch to auto worktree: ${applyRes.stderr}`);
          }
        }
      }
    }

    const meta = {
      job_id: jobId,
      repo: repoAbs,
      worktree: worktreeAbs,
      primary_git_worktree: primaryGitWt,
      branch,
      base_sha: baseSha,
      session_id: '',
      return_to: 'wait',
      runner,
      model: effectiveModel,
      effort: effectiveEffort,
      speed: effectiveSpeed,
      extra_dirs: resolvedExtraDirs,
      collect: validatedCollect,
      include_dirty: hasInputPatch,
      input_tree_sha: inputTreeSha,
      skip_git_repo_check: Boolean(skipGit),
      started_at: Date.now() / 1000,
      timeout_sec: timeout !== null && timeout !== undefined ? Number(timeout) : null,
      verify_command: verify || null,
      verify_retries: effectiveVerifyRetries,
      verify_timeout_sec: Number(verifyTimeout) || 600,
      target: target || null,
      token_file: tokenFile || null,
    };

    writeFileAtomicSecure(path.join(jobDir, 'prompt.txt'), promptText);
    writeJSONSecure(path.join(jobDir, 'meta.json'), meta);
    const digest = sha256Hex(Buffer.from(jobDir, 'utf8')).slice(0, 12);
    regPath = path.join(regRoot, `${jobId}-${digest}.json`);
    writeJSONSecure(regPath, {
      job_id: jobId,
      job_dir: jobDir,
      started_at: meta.started_at,
    });

    // Spawn detached supervisor
    const logPath = path.join(jobDir, 'supervisor.log');
    const logFd = fs.openSync(logPath, 'a', 0o600);
    let child;
    try {
      child = spawn(process.execPath, [SCRIPT_PATH, 'supervisor', jobDir], {
        detached: true,
        windowsHide: true,
        stdio: ['ignore', logFd, logFd],
        env: { ...process.env, ODDJOB_HOME: stateRoot },
      });
    } finally {
      fs.closeSync(logFd);
    }
    writeFileAtomicSecure(path.join(jobDir, 'supervisor.pid'), `${child.pid}\n`);
    child.unref();

    const receipt = {
      status: 'dispatched',
      job_id: jobId,
      runner,
      executor: RUNNER_DISPLAY_NAMES[runner] || runner,
      supervisor_pid: child.pid,
      model: effectiveModel,
      effort: effectiveEffort,
      worktree: worktreeAbs,
      branch,
      base_sha: baseSha,
      job_dir: jobDir,
      return_to: 'wait',
    };
    if (target) receipt.target = target;
    if (autoWorktree) receipt.created_worktree = true;
    return receipt;
  } catch (err) {
    if (regPath) {
      try { fs.unlinkSync(regPath); } catch { /* ignore */ }
    }
    try { fs.rmSync(jobDir, { recursive: true, force: true }); } catch { /* ignore */ }
    if (createdAutoWorktree && autoWtPath) {
      try { runGitSyncOrThrow(repoAbs, ['worktree', 'remove', '--force', autoWtPath]); } catch { /* ignore */ }
      try { runGitSyncOrThrow(repoAbs, ['branch', '-D', `exp/${jobId}`]); } catch { /* ignore */ }
      try { fs.rmSync(autoWtPath, { recursive: true, force: true }); } catch { /* ignore */ }
    }
    throw err;
  }
}

function spawnMonitored({
  command,
  args,
  cwd,
  env,
  stdinPath = null,
  stdoutPath,
  stderrPath,
  appendOutput = false,
  pidFile = null,
  deadlineMs = null,
  cancelFile = null,
  spawnOptions = {},
}) {
  return new Promise((resolve, reject) => {
    const outFlags = appendOutput ? 'a' : 'w';
    const stdinFd = stdinPath ? fs.openSync(stdinPath, 'r') : 'ignore';
    const stdoutFd = fs.openSync(stdoutPath, outFlags, 0o600);
    const stderrFd = stderrPath === stdoutPath ? stdoutFd : fs.openSync(stderrPath, outFlags, 0o600);

    const closeFds = () => {
      if (typeof stdinFd === 'number') {
        try { fs.closeSync(stdinFd); } catch { /* ignore */ }
      }
      try { fs.closeSync(stdoutFd); } catch { /* ignore */ }
      if (stderrFd !== stdoutFd) {
        try { fs.closeSync(stderrFd); } catch { /* ignore */ }
      }
    };

    const child = spawn(command, args, {
      cwd,
      env,
      stdio: [stdinFd, stdoutFd, stderrFd],
      ...spawnOptions,
    });
    if (pidFile && child.pid) {
      writeFileAtomicSecure(pidFile, `${child.pid}\n`);
    }

    let timedOut = false;
    let cancelling = false;
    let finished = false;

    const watcher = setInterval(async () => {
      if (finished || cancelling) return;
      if (cancelFile && fs.existsSync(cancelFile)) {
        cancelling = true;
        const dead = await terminateSubtree(child.pid);
        if (!dead && !finished) cancelling = false;
        return;
      }
      if (deadlineMs !== null && Date.now() >= deadlineMs) {
        timedOut = true;
        cancelling = true;
        const dead = await terminateSubtree(child.pid);
        if (!dead && !finished) cancelling = false;
      }
    }, 50);

    child.on('error', (err) => {
      finished = true;
      clearInterval(watcher);
      closeFds();
      reject(err);
    });

    child.on('close', (code, signal) => {
      finished = true;
      clearInterval(watcher);
      closeFds();
      if (timedOut) {
        resolve({ exitCode: 124, timedOut: true });
      } else if (code !== null) {
        resolve({ exitCode: code, timedOut: false });
      } else {
        resolve({ exitCode: signal ? -15 : -1, timedOut: false });
      }
    });
  });
}

function extractCodexThreadId(jobDir) {
  const notify = readJSONOrNull(path.join(jobDir, 'codex_notify.json'));
  const tid = notify && notify.payload && notify.payload['thread-id'];
  if (typeof tid === 'string' && /^[0-9a-f-]{36}$/i.test(tid)) return tid;
  return null;
}

function extractKimiSessionId(jobDir) {
  try {
    const stderr = fs.readFileSync(path.join(jobDir, 'codex_stderr.log'), 'utf8');
    const matches = [...stderr.matchAll(/kimi\s+-r\s+(session_[A-Za-z0-9_-]+)/g)];
    if (matches.length > 0) return matches[matches.length - 1][1];
  } catch {
    // ignore
  }
  return null;
}

async function runLocalWorkerStep({
  jobDir,
  meta,
  deadlineMs,
  promptFile,
  stdoutFile,
  repairAttempt = 0,
}) {
  const runner = meta.runner || 'codex';
  const exe = findExecutable(runner);
  if (!exe) throw new Error(`Runner executable not found: ${runner}`);
  const outputPath = path.join(jobDir, 'last_message.txt');
  const actualPromptFile = promptFile || path.join(jobDir, 'prompt.txt');
  const promptText = fs.readFileSync(actualPromptFile, 'utf8');
  const isRepair = repairAttempt > 0;

  const { args, stdinPath } = buildRunnerArgs(runner, meta, {
    jobDir,
    promptText,
    promptFile: actualPromptFile,
    outputPath,
    isRepair,
    codexThreadId: isRepair ? extractCodexThreadId(jobDir) : null,
    kimiSessionId: isRepair ? extractKimiSessionId(jobDir) : null,
  });

  const outDir = path.join(jobDir, 'out');
  ensureDirSecure(outDir);
  const env = stripParentSessionEnv(process.env);
  env.ODDJOB_OUT_DIR = outDir;
  const spec = buildSpawnSpec(exe, args, { env });
  const stdoutPath = stdoutFile || path.join(jobDir, 'codex_stdout.log');
  const stderrPath = path.join(jobDir, 'codex_stderr.log');

  const outcome = await spawnMonitored({
    command: spec.command,
    args: spec.args,
    cwd: meta.worktree,
    env,
    stdinPath,
    stdoutPath,
    stderrPath,
    appendOutput: isRepair && stderrPath !== stdoutPath,
    pidFile: path.join(jobDir, 'codex.pid'),
    deadlineMs,
    cancelFile: path.join(jobDir, 'cancelled.json'),
    spawnOptions: spec.options,
  });

  if (runner !== 'codex' && runner !== 'mcode' && fs.existsSync(stdoutPath)) {
    writeFileAtomicSecure(outputPath, fs.readFileSync(stdoutPath));
  }
  return outcome;
}

async function runVerifyStep({ jobDir, meta, command, deadlineMs }) {
  const outDir = path.join(jobDir, 'out');
  ensureDirSecure(outDir);
  const env = stripParentSessionEnv(process.env);
  env.ODDJOB_OUT_DIR = outDir;
  const spec = buildVerifySpawnSpec(command, { env });
  const verifyLog = path.join(jobDir, 'verify.log');
  return await spawnMonitored({
    command: spec.command,
    args: spec.args,
    cwd: meta.worktree,
    env,
    stdinPath: null,
    stdoutPath: verifyLog,
    stderrPath: verifyLog,
    appendOutput: false,
    pidFile: path.join(jobDir, 'codex.pid'),
    deadlineMs,
    cancelFile: path.join(jobDir, 'cancelled.json'),
    spawnOptions: spec.options,
  });
}

async function superviseLocal(jobDir, meta) {
  const startedMs = Date.now();
  const globalDeadlineMs = meta.timeout_sec ? startedMs + meta.timeout_sec * 1000 : null;
  const cancelFile = path.join(jobDir, 'cancelled.json');
  const phaseFile = path.join(jobDir, 'phase.json');

  const result = {
    job_id: meta.job_id,
    base_sha: meta.base_sha || '',
    branch: meta.branch || '',
    worktree: meta.worktree || '',
  };

  let timedOut = false;
  let workerExit = -1;
  try {
    const outcome = await runLocalWorkerStep({
      jobDir,
      meta,
      deadlineMs: globalDeadlineMs,
    });
    workerExit = outcome.exitCode;
    result.exit_code = workerExit;
    timedOut = outcome.timedOut;
  } catch (err) {
    result.exit_code = -1;
    result.error = err ? err.message : String(err);
    process.stderr.write(`Worker failed: ${result.error}\n`);
  }

  // 0-token verification gate + bounded warm auto-repair
  if (meta.verify_command && workerExit === 0 && !timedOut && !fs.existsSync(cancelFile)) {
    let repairAttempts = 0;
    const maxRetries = Math.max(0, Math.min(2, Number(meta.verify_retries) || 0));
    const verifyTimeoutSec = Number(meta.verify_timeout_sec) || 600;

    while (true) {
      writeJSONSecure(phaseFile, {
        phase: 'verifying',
        attempt: repairAttempts,
        updated_at: Date.now() / 1000,
      });
      const stepDeadline = Date.now() + verifyTimeoutSec * 1000;
      const effectiveDeadline =
        globalDeadlineMs !== null ? Math.min(globalDeadlineMs, stepDeadline) : stepDeadline;
      let verifyOutcome;
      try {
        verifyOutcome = await runVerifyStep({
          jobDir,
          meta,
          command: meta.verify_command,
          deadlineMs: effectiveDeadline,
        });
      } catch (err) {
        verifyOutcome = { exitCode: 1, timedOut: false };
        writeFileAtomicSecure(
          path.join(jobDir, 'verify.log'),
          `Verification failed to start: ${err ? err.message : err}\n`
        );
      }

      if (fs.existsSync(cancelFile)) break;
      if (verifyOutcome.timedOut && globalDeadlineMs !== null && Date.now() >= globalDeadlineMs) {
        timedOut = true;
        break;
      }
      if (verifyOutcome.exitCode === 0) {
        result.verify_status = 'passed';
        result.verify_attempts = repairAttempts;
        result.verify_command = meta.verify_command;
        break;
      }

      let rawLog = '';
      try {
        rawLog = fs.readFileSync(path.join(jobDir, 'verify.log'), 'utf8');
      } catch {
        // ignore
      }
      if (verifyOutcome.timedOut) {
        rawLog += `\n[verify command timed out after ${verifyTimeoutSec}s]\n`;
      }
      const diagnostic = rawLog.slice(-3500);
      const isCancelledNow = fs.existsSync(cancelFile);
      const isGlobalTimeoutNow = globalDeadlineMs !== null && Date.now() >= globalDeadlineMs;

      if (repairAttempts >= maxRetries || isCancelledNow || isGlobalTimeoutNow) {
        if (isGlobalTimeoutNow) {
          timedOut = true;
          break;
        }
        result.verify_status = 'failed';
        result.verify_attempts = repairAttempts;
        result.verify_command = meta.verify_command;
        result.verify_exit_code = verifyOutcome.exitCode;
        result.verify_error = diagnostic.slice(-1200);
        result.exit_code = verifyOutcome.exitCode !== 0 ? verifyOutcome.exitCode : 1;
        let prevMsg = '';
        try {
          prevMsg = fs.readFileSync(path.join(jobDir, 'last_message.txt'), 'utf8');
        } catch {
          // ignore
        }
        const appended =
          prevMsg +
          `\n\n--- Verification failed (${meta.verify_command}, exit ${verifyOutcome.exitCode}) ---\n${diagnostic}`;
        writeFileAtomicSecure(path.join(jobDir, 'last_message.txt'), appended);
        break;
      }

      repairAttempts += 1;
      writeJSONSecure(phaseFile, {
        phase: 'repairing',
        attempt: repairAttempts,
        updated_at: Date.now() / 1000,
      });
      const repairPrompt = [
        `Auto-verification failed (repair attempt ${repairAttempts}):`,
        `Command: ${meta.verify_command}`,
        `Exit code: ${verifyOutcome.exitCode}`,
        '',
        'Verification output tail:',
        diagnostic,
        '',
        'Please locate and fix the root cause (do not weaken or bypass verification) so the command exits 0.',
      ].join('\n');
      const repairPromptPath = path.join(jobDir, 'repair_prompt.txt');
      writeFileAtomicSecure(repairPromptPath, repairPrompt);
      const repairStdout = path.join(jobDir, `codex_stdout_repair_${repairAttempts}.log`);

      let repairOutcome;
      try {
        repairOutcome = await runLocalWorkerStep({
          jobDir,
          meta,
          deadlineMs: globalDeadlineMs,
          promptFile: repairPromptPath,
          stdoutFile: repairStdout,
          repairAttempt: repairAttempts,
        });
      } catch (err) {
        repairOutcome = { exitCode: -1, timedOut: false };
        result.error = err ? err.message : String(err);
      }
      if (fs.existsSync(cancelFile)) break;
      if (repairOutcome.timedOut) {
        timedOut = true;
        break;
      }
      if (repairOutcome.exitCode !== 0) {
        result.verify_status = 'failed';
        result.verify_attempts = repairAttempts;
        result.verify_command = meta.verify_command;
        result.verify_exit_code = verifyOutcome.exitCode;
        result.verify_error = diagnostic.slice(-1200);
        result.exit_code = repairOutcome.exitCode;
        break;
      }
    }
    try {
      fs.unlinkSync(phaseFile);
    } catch {
      // ignore
    }
  }

  const cancelled = fs.existsSync(cancelFile);
  if (cancelled) {
    result.exit_code = 130;
    result.cancelled = true;
    delete result.error;
    const msgPath = path.join(jobDir, 'last_message.txt');
    if (!fs.existsSync(msgPath) || !fs.readFileSync(msgPath, 'utf8').trim()) {
      writeFileAtomicSecure(msgPath, 'Job cancelled.\n');
    }
  } else if (timedOut) {
    const limit = meta.timeout_sec || 0;
    writeJSONSecure(path.join(jobDir, 'timed_out.json'), {
      timed_out_at: Date.now() / 1000,
      timeout_sec: limit,
    });
    result.exit_code = 124;
    result.timed_out = true;
    delete result.error;
    const msgPath = path.join(jobDir, 'last_message.txt');
    if (!fs.existsSync(msgPath) || !fs.readFileSync(msgPath, 'utf8').trim()) {
      writeFileAtomicSecure(msgPath, `Job timed out after ${limit}s.\n`);
    }
  }

  result.elapsed_sec = Math.round(((Date.now() - startedMs) / 1000) * 10) / 10;
  result.finished_at = Date.now() / 1000;
  result.codex_notify_fired = fs.existsSync(path.join(jobDir, 'codex_notify.json'));

  const gitDir = meta.primary_git_worktree || meta.worktree;
  if (meta.base_sha && gitDir && fs.existsSync(gitDir)) {
    try {
      result.head_sha = await runGitOrThrow(gitDir, ['rev-parse', 'HEAD'], 15000);
      result.git_status = await runGitOrThrow(gitDir, ['status', '--short', '--branch'], 15000);
      result.commits = await runGitOrThrow(gitDir, ['log', '--oneline', `${meta.base_sha}..HEAD`], 15000);
    } catch (err) {
      result.git_error = err ? err.message : String(err);
    }
  }

  try {
    fs.unlinkSync(phaseFile);
  } catch {
    // ignore
  }
  writeJSONSecure(path.join(jobDir, 'result.json'), result);
}

async function pollAndFinalizeRemote({
  jobDir,
  meta,
  target,
  jobId,
  startedMs,
  globalDeadlineMs,
  preferTransport = null,
  stateRoot = getStateRoot(),
}) {
  const cancelFile = path.join(jobDir, 'cancelled.json');
  const phaseFile = path.join(jobDir, 'phase.json');
  let backoffMs = 1000;
  let finalPayload = null;
  let currentTransport = preferTransport;
  let remoteCancelConfirmed = false;
  let lastCancelAttemptMs = 0;
  let timedOutRecorded = false;

  const attemptRemoteCancel = async () => {
    const now = Date.now();
    if (now - lastCancelAttemptMs < 5000) return;
    lastCancelAttemptMs = now;
    try {
      const cRes = await targetRequest({
        target,
        method: 'POST',
        reqPath: `/v1/jobs/${encodeURIComponent(jobId)}/cancel`,
        timeoutSec: 15,
        preferTransport: currentTransport,
        stateRoot,
      });
      if (cRes.status === 200) remoteCancelConfirmed = true;
    } catch {
      // ignore
    }
  };

  while (true) {
    if (fs.existsSync(cancelFile)) {
      await attemptRemoteCancel();
    }
    if (globalDeadlineMs !== null) {
      const now = Date.now();
      if (now >= globalDeadlineMs) {
        if (!timedOutRecorded) {
          timedOutRecorded = true;
          writeJSONSecure(path.join(jobDir, 'timed_out.json'), {
            timed_out_at: now / 1000,
          });
        }
        await attemptRemoteCancel();
        if (now >= globalDeadlineMs + 30000) {
          throw new Error(
            `Remote job timed out and did not settle within grace period (cancel_confirmed=${remoteCancelConfirmed})`
          );
        }
      }
    }

    let pollWait = 20;
    let reqTimeout = 35;
    if (globalDeadlineMs !== null) {
      const graceRemSec = (globalDeadlineMs + 30000 - Date.now()) / 1000;
      if (graceRemSec <= 0) {
        throw new Error(
          `Remote job timed out and did not settle within grace period (cancel_confirmed=${remoteCancelConfirmed})`
        );
      }
      if (Date.now() >= globalDeadlineMs) {
        pollWait = Math.max(1, Math.min(20, Math.floor(graceRemSec)));
        reqTimeout = Math.max(3, Math.min(35, graceRemSec + 2));
      }
    }

    try {
      const res = await targetRequest({
        target,
        method: 'GET',
        reqPath: `/v1/jobs/${encodeURIComponent(jobId)}`,
        query: { wait: String(pollWait) },
        timeoutSec: reqTimeout,
        preferTransport: currentTransport,
        stateRoot,
      });
      currentTransport = res.transport;
      if (res.status === 200) {
        backoffMs = 1000;
        const obj = JSON.parse(res.body.toString('utf8'));
        const state = obj.state || 'running';
        if (state === 'running' && obj.phase) {
          writeJSONSecure(phaseFile, { phase: obj.phase, updated_at: Date.now() / 1000 });
        }
        if (state !== 'running') {
          if (globalDeadlineMs !== null && Date.now() >= globalDeadlineMs + 30000) {
            const err = new Error(
              `Remote job returned late after timeout grace period; refusing integration (cancel_confirmed=${remoteCancelConfirmed})`
            );
            err.terminal = true;
            throw err;
          }
          finalPayload = obj;
          break;
        }
      } else if (res.status === 404) {
        try { fs.unlinkSync(phaseFile); } catch { /* ignore */ }
        const err = new Error(`Remote job not found: ${jobId}`);
        err.terminal = true;
        throw err;
      } else {
        if (globalDeadlineMs !== null && Date.now() >= globalDeadlineMs + 30000) {
          const err = new Error(
            `Remote job timed out with HTTP ${res.status} (cancel_confirmed=${remoteCancelConfirmed})`
          );
          err.terminal = true;
          throw err;
        }
        await sleep(backoffMs);
        backoffMs = Math.min(backoffMs * 2, 10000);
      }
    } catch (err) {
      if (err && err.terminal) throw err;
      if (globalDeadlineMs !== null && Date.now() >= globalDeadlineMs + 30000) {
        throw new Error(
          `Remote job timed out (cancel_confirmed=${remoteCancelConfirmed}): ${err ? err.message : err}`
        );
      }
      // Reset preferred transport on failure so next iteration can failover LAN <-> relay
      currentTransport = null;
      await sleep(backoffMs);
      backoffMs = Math.min(backoffMs * 2, 10000);
    }
  }

  try {
    fs.unlinkSync(phaseFile);
  } catch {
    // ignore
  }
  if (!finalPayload) throw new Error('No final payload from remote worker');

  // Download & SHA-256 verify all artifacts (including deliverables.json and deliverables.partNNNN)
  const artifacts = Array.isArray(finalPayload.artifacts) ? finalPayload.artifacts : [];
  for (const art of artifacts) {
    if (!art || !isAllowedArtifactName(art.name)) continue;
    let downloadedBody = null;
    let lastDlErr = null;
    for (let attempt = 1; attempt <= 2; attempt++) {
      try {
        const dl = await targetRequest({
          target,
          method: 'GET',
          reqPath: `/v1/jobs/${encodeURIComponent(jobId)}/artifacts/${encodeURIComponent(art.name)}`,
          timeoutSec: 180,
          preferTransport: currentTransport,
          stateRoot,
        });
        if (dl.status !== 200) {
          throw new Error(`Failed to download remote artifact ${art.name} (HTTP ${dl.status})`);
        }
        if (art.sha256) {
          const actualSha = sha256Hex(dl.body);
          if (actualSha !== art.sha256) {
            throw new Error(`SHA-256 mismatch for artifact ${art.name}`);
          }
        }
        downloadedBody = dl.body;
        break;
      } catch (err) {
        lastDlErr = err;
        if (attempt === 1) await sleep(1000);
      }
    }
    if (!downloadedBody) throw lastDlErr || new Error(`Failed to download remote artifact ${art.name}`);
    writeFileAtomicSecure(path.join(jobDir, art.name), downloadedBody);
  }

  const worktree = meta.primary_git_worktree || meta.worktree || '';
  const baseSha = meta.base_sha || '';
  const expectedBranch = meta.branch || '';
  const inputTreeSha = meta.input_tree_sha || '';
  const skipGit = Boolean(meta.skip_git_repo_check);
  let locallyCancelled = fs.existsSync(cancelFile);
  const remoteResult = (finalPayload.result && typeof finalPayload.result === 'object')
    ? { ...finalPayload.result }
    : {};
  const remoteHead = remoteResult.head_sha || '';
  const bundlePath = path.join(jobDir, 'changes.bundle');
  const uncommittedPath = path.join(jobDir, 'uncommitted.patch');
  const hasUncommittedPatch = fs.existsSync(uncommittedPath) && fs.statSync(uncommittedPath).size > 0;

  let integrationError = null;
  let uncommittedApplied = null;
  let uncommittedApplyError = null;
  const needsWorktreeIntegration =
    !skipGit && !locallyCancelled && worktree && baseSha && ((remoteHead && remoteHead !== baseSha) || hasUncommittedPatch);

  if (needsWorktreeIntegration) {
    const localHead = await runGitOrThrow(worktree, ['rev-parse', 'HEAD'], 15000);
    const localBranch = await runGitOrThrow(worktree, ['rev-parse', '--abbrev-ref', 'HEAD'], 15000);
    const localDirty = await runGitOrThrow(worktree, ['status', '--porcelain', '--untracked-files=all'], 15000);
    let baselineResetAllowed = false;
    if (localDirty && inputTreeSha) {
      try {
        const cur = captureDirtyDraftSync(worktree, jobDir);
        if (cur.treeSha === inputTreeSha) baselineResetAllowed = true;
      } catch {
        // treat as conflict
      }
    }

    if (remoteHead && remoteHead !== baseSha) {
      if (!fs.existsSync(bundlePath)) {
        throw new Error(
          `Remote job advanced HEAD to ${remoteHead.slice(0, 8)} but changes.bundle is missing; remote worktree retained`
        );
      }
      const remoteRef = `refs/oddjob-remote/${jobId}`;
      await runGitOrThrow(worktree, ['fetch', '-f', bundlePath, `HEAD:${remoteRef}`], 60000);
      const fetchedSha = await runGitOrThrow(worktree, ['rev-parse', remoteRef], 15000);
      if (fetchedSha !== remoteHead) {
        throw new Error(`Remote bundle HEAD mismatch: expected ${remoteHead.slice(0, 8)}, got ${fetchedSha.slice(0, 8)}`);
      }
      locallyCancelled = fs.existsSync(cancelFile);
      if (locallyCancelled) {
        // Skip merge if cancellation arrived during fetch/checks.
      } else if (expectedBranch && localBranch !== expectedBranch) {
        integrationError = `Local worktree branch changed (expected ${expectedBranch}, found ${localBranch}); preserved changes.bundle and ${remoteRef}`;
      } else if (localHead !== baseSha) {
        integrationError = `Local worktree HEAD diverged (expected ${baseSha.slice(0, 8)}, found ${localHead.slice(0, 8)}); preserved changes.bundle and ${remoteRef}`;
      } else if (localDirty && !baselineResetAllowed) {
        integrationError = `Local worktree has uncommitted changes; preserved changes.bundle and ${remoteRef} without overwriting local edits`;
      } else {
        if (baselineResetAllowed) {
          await runGitOrThrow(worktree, ['reset', '--hard', baseSha], 30000);
          await runGitOrThrow(worktree, ['clean', '-fd'], 30000);
        }
        try {
          await runGitOrThrow(worktree, ['merge', '--ff-only', '--no-overwrite-ignore', remoteHead], 30000);
        } catch (err) {
          integrationError = `Cannot fast-forward merge ${remoteHead.slice(0, 8)}: ${err ? err.message : err} (preserved changes.bundle and ${remoteRef})`;
        }
      }
    } else if (hasUncommittedPatch) {
      if (expectedBranch && localBranch !== expectedBranch) {
        integrationError = `Local worktree branch changed (expected ${expectedBranch}, found ${localBranch}); preserved uncommitted.patch`;
      } else if (localHead !== baseSha) {
        integrationError = `Local worktree HEAD diverged (expected ${baseSha.slice(0, 8)}, found ${localHead.slice(0, 8)}); preserved uncommitted.patch`;
      } else if (localDirty && !baselineResetAllowed) {
        integrationError = `Local worktree has uncommitted changes; preserved uncommitted.patch without overwriting local edits`;
      } else if (baselineResetAllowed) {
        await runGitOrThrow(worktree, ['reset', '--hard', baseSha], 30000);
        await runGitOrThrow(worktree, ['clean', '-fd'], 30000);
      }
    }

    if (!integrationError && !locallyCancelled && hasUncommittedPatch) {
      const appRes = await runGitAsync(worktree, ['apply', '--binary', '--whitespace=nowarn', uncommittedPath], 30000);
      if (appRes.exitCode === 0) {
        uncommittedApplied = true;
      } else {
        uncommittedApplied = false;
        uncommittedApplyError = (appRes.stderr || '').trim();
      }
    }
  }
  locallyCancelled = locallyCancelled || fs.existsSync(cancelFile);

  // Unpack verified chunked binary deliverables
  const collectedFiles = [];
  let collectedBytes = 0;
  let collectedFallbackDir = null;
  let hasOutFiles = false;
  const delivManifestPath = path.join(jobDir, 'deliverables.json');
  if (fs.existsSync(delivManifestPath)) {
    const manifest = readJSONOrNull(delivManifestPath);
    if (manifest && Array.isArray(manifest.chunks) && Array.isArray(manifest.files)) {
      const partBufs = [];
      const partNames = [];
      for (const ch of manifest.chunks) {
        if (!ch || !isAllowedArtifactName(ch.name)) {
          throw new Error('deliverables.json contains invalid chunk name');
        }
        partNames.push(ch.name);
        const buf = fs.readFileSync(path.join(jobDir, ch.name));
        if (ch.sha256 && sha256Hex(buf) !== ch.sha256) {
          throw new Error(`SHA-256 mismatch for deliverable chunk ${ch.name}`);
        }
        partBufs.push(buf);
      }
      const combined = Buffer.concat(partBufs);
      const outRoot = path.join(jobDir, 'out');
      let safeWorktreeDest;
      if (!integrationError && !locallyCancelled && worktree) {
        safeWorktreeDest = worktree;
      } else {
        safeWorktreeDest = path.join(jobDir, 'collected_worktree');
        collectedFallbackDir = safeWorktreeDest;
      }
      for (const f of manifest.files) {
        if (
          !f ||
          (f.scope !== 'out' && f.scope !== 'worktree') ||
          !isSafeRelativePosixPath(f.path) ||
          typeof f.offset !== 'number' ||
          typeof f.size !== 'number' ||
          f.offset < 0 ||
          f.size < 0 ||
          f.offset + f.size > combined.length
        ) {
          throw new Error('Invalid or out-of-bounds entry in deliverables.json');
        }
        const slice = combined.subarray(f.offset, f.offset + f.size);
        if (f.sha256 && sha256Hex(slice) !== f.sha256) {
          throw new Error(`SHA-256 mismatch for deliverable file ${f.path}`);
        }
        const destRoot = f.scope === 'out' ? outRoot : safeWorktreeDest;
        if (f.scope === 'out') hasOutFiles = true;
        writeFileSafeNoSymlink(slice, destRoot, f.path);
        collectedBytes += f.size;
        collectedFiles.push({
          scope: f.scope,
          path: f.path,
          size: f.size,
          sha256: f.sha256,
          local_path: path.join(destRoot, ...f.path.split('/')),
        });
      }
      for (const cname of partNames) {
        try { fs.unlinkSync(path.join(jobDir, cname)); } catch { /* ignore */ }
      }
    }
  }

  const localResult = {
    ...remoteResult,
    job_id: jobId,
    base_sha: baseSha,
    branch: expectedBranch,
    worktree: meta.worktree || '',
    target: target.name || target.url || target.device_id || '',
  };
  if (finalPayload.hostname) localResult.remote_hostname = finalPayload.hostname;
  if (localResult.exit_code === undefined || localResult.exit_code === null) {
    const st = finalPayload.state || 'failed';
    localResult.exit_code = st === 'cancelled' ? 130 : st === 'done' ? 0 : 1;
  }
  localResult.elapsed_sec = Math.round(((Date.now() - startedMs) / 1000) * 10) / 10;
  localResult.finished_at = Date.now() / 1000;
  if (fs.existsSync(uncommittedPath)) {
    localResult.uncommitted_patch = uncommittedPath;
  }
  if (uncommittedApplied !== null) {
    localResult.uncommitted_applied = uncommittedApplied;
  }
  if (uncommittedApplyError) {
    localResult.uncommitted_apply_error = uncommittedApplyError;
  }
  if (collectedFiles.length > 0) {
    localResult.collected_files = collectedFiles;
    localResult.collected_bytes = collectedBytes;
  }
  if (hasOutFiles) {
    localResult.out_dir = path.join(jobDir, 'out');
  }
  if (collectedFallbackDir) {
    localResult.collected_fallback_dir = collectedFallbackDir;
  }
  if (integrationError) {
    localResult.integration_conflict = true;
    localResult.error = integrationError;
    localResult.exit_code = 1;
  }
  if (locallyCancelled) {
    localResult.cancelled = true;
    localResult.exit_code = 130;
  }

  // Persist durable local result BEFORE requesting remote cleanup.
  writeJSONSecure(path.join(jobDir, 'result.json'), localResult);

  // Clean up remote worktree after local result & verified artifacts are persisted on disk,
  // unless the worker requested retention (e.g. crashed supervisor without frozen artifacts).
  if (!finalPayload.retain_remote) {
    try {
      await targetRequest({
        target,
        method: 'DELETE',
        reqPath: `/v1/jobs/${encodeURIComponent(jobId)}`,
        timeoutSec: 20,
        preferTransport: currentTransport,
        stateRoot,
      });
    } catch {
      // ignore cleanup failure
    }
  }
}

async function superviseRemote(jobDir, meta, stateRoot = getStateRoot()) {
  const startedMs = Date.now();
  const jobId = meta.job_id;
  const baseSha = meta.base_sha || '';
  const worktree = meta.worktree || '';
  const skipGit = Boolean(meta.skip_git_repo_check);
  const prompt = fs.readFileSync(path.join(jobDir, 'prompt.txt'), 'utf8');
  const globalDeadlineMs = meta.timeout_sec ? startedMs + meta.timeout_sec * 1000 : null;

  const target = await resolveTarget(meta.target, {
    tokenFileOverride: meta.token_file || null,
    stateRoot,
  });

  let preferTransport = null;
  try {
    const pingInfo = await pingTarget(target, { timeoutSec: 6, stateRoot });
    preferTransport = pingInfo._transport || null;
  } catch {
    // will try full transport chain on actual calls
  }

  const repoKey = sanitizeRepoKey(meta.repo || worktree);
  if (!skipGit && baseSha) {
    const hasRes = await targetRequest({
      target,
      method: 'POST',
      reqPath: `/v1/repos/${encodeURIComponent(repoKey)}/has-commit`,
      body: JSON.stringify({ sha: baseSha }),
      contentType: 'application/json',
      timeoutSec: 20,
      preferTransport,
      stateRoot,
    });
    const hasObj = JSON.parse(hasRes.body.toString('utf8') || '{}');
    if (!hasObj.has) {
      const tmpBundle = path.join(os.tmpdir(), `oddjob-in-${crypto.randomUUID()}.bundle`);
      try {
        await runGitOrThrow(worktree, ['bundle', 'create', tmpBundle, 'HEAD'], 120000);
        const bundleData = fs.readFileSync(tmpBundle);
        const upRes = await targetRequest({
          target,
          method: 'POST',
          reqPath: `/v1/repos/${encodeURIComponent(repoKey)}/bundle`,
          body: bundleData,
          contentType: 'application/octet-stream',
          timeoutSec: 180,
          preferTransport: hasRes.transport,
          stateRoot,
        });
        if (upRes.status !== 200) {
          throw new Error(
            `Bundle upload failed (HTTP ${upRes.status}): ${upRes.body.toString('utf8').slice(0, 300)}`
          );
        }
      } finally {
        try {
          fs.unlinkSync(tmpBundle);
        } catch {
          // ignore
        }
      }
    }
  }

  const submitSpec = {
    job_id: jobId,
    repo_key: repoKey,
    branch: meta.branch || '',
    base_sha: baseSha,
    runner: meta.runner || 'codex',
    model: meta.model || '',
    effort: meta.effort || '',
    speed: meta.speed || '',
    prompt,
    skip_git_repo_check: skipGit,
    verify_retries: Number(meta.verify_retries) || 0,
    verify_timeout_sec: Number(meta.verify_timeout_sec) || 600,
  };
  if (meta.timeout_sec) submitSpec.timeout_sec = meta.timeout_sec;
  if (meta.verify_command) submitSpec.verify_command = meta.verify_command;
  if (Array.isArray(meta.collect) && meta.collect.length > 0) submitSpec.collect = meta.collect;
  const inputPatchPath = path.join(jobDir, 'input.patch');
  if (fs.existsSync(inputPatchPath)) {
    const pBuf = fs.readFileSync(inputPatchPath);
    if (pBuf.length > 0) submitSpec.input_patch_b64 = pBuf.toString('base64');
  }

  const specDigest = sha256Hex(Buffer.from(stableStringify(submitSpec), 'utf8'));
  submitSpec.spec_digest = specDigest;

  const subRes = await targetRequest({
    target,
    method: 'POST',
    reqPath: '/v1/jobs',
    body: JSON.stringify(submitSpec),
    contentType: 'application/json',
    timeoutSec: 45,
    preferTransport,
    stateRoot,
  });
  if (subRes.status !== 200) {
    throw new Error(
      `Remote submit failed (HTTP ${subRes.status}): ${subRes.body.toString('utf8').slice(0, 300)}`
    );
  }

  writeJSONSecure(path.join(jobDir, 'remote_state.json'), {
    target: target.name,
    url: subRes.usedUrl || target.url || '',
    fallback_url: target.fallback_url || '',
    lan_urls: target.lan_urls || [],
    relay_url: target.relay_url || '',
    device_id: target.device_id || '',
    sign_pub: target.sign_pub || '',
    enc_pub: target.enc_pub || '',
    token_file: target.token_file || '',
    remote_job_id: jobId,
    repo_key: repoKey,
    spec_digest: specDigest,
    base_sha: baseSha,
    submitted_at: Date.now() / 1000,
  });

  await pollAndFinalizeRemote({
    jobDir,
    meta,
    target,
    jobId,
    startedMs,
    globalDeadlineMs,
    preferTransport: subRes.transport,
    stateRoot,
  });
}

async function runSupervisor(jobDir, stateRoot = getStateRoot()) {
  const dir = path.resolve(expandTilde(jobDir));
  const meta = readJSONOrNull(path.join(dir, 'meta.json'));
  if (!meta) throw new Error(`Missing meta.json in ${dir}`);
  if (fs.existsSync(path.join(dir, 'result.json'))) {
    throw new Error('Job already finished');
  }
  writeFileAtomicSecure(path.join(dir, 'supervisor.pid'), `${process.pid}\n`);

  const onSig = async (sig) => {
    const cf = path.join(dir, 'cancelled.json');
    if (!fs.existsSync(cf)) {
      writeJSONSecure(cf, { cancelled_at: Date.now() / 1000, signal: sig });
    }
    try {
      const pidRaw = fs.readFileSync(path.join(dir, 'codex.pid'), 'utf8').trim();
      await terminateSubtree(Number(pidRaw));
    } catch {
      // ignore
    }
  };
  process.on('SIGTERM', () => onSig('SIGTERM'));
  process.on('SIGINT', () => onSig('SIGINT'));

  if (meta.target) {
    const startedMs = Date.now();
    try {
      await superviseRemote(dir, meta, stateRoot);
    } catch (err) {
      const msg = err ? err.message : String(err);
      writeFileAtomicSecure(path.join(dir, 'last_message.txt'), `Remote job failed: ${msg}\n`);
      writeJSONSecure(path.join(dir, 'result.json'), {
        job_id: meta.job_id,
        base_sha: meta.base_sha || '',
        branch: meta.branch || '',
        worktree: meta.worktree || '',
        target: meta.target,
        exit_code: -1,
        error: msg,
        elapsed_sec: Math.round(((Date.now() - startedMs) / 1000) * 10) / 10,
        finished_at: Date.now() / 1000,
      });
    }
    return;
  }

  await superviseLocal(dir, meta);
}

async function reconcileIfNeeded(jobDir, stateRoot = getStateRoot()) {
  if (fs.existsSync(path.join(jobDir, 'result.json'))) return;
  const rs = readJSONOrNull(path.join(jobDir, 'remote_state.json'));
  if (!rs) return;
  try {
    const pid = Number(fs.readFileSync(path.join(jobDir, 'supervisor.pid'), 'utf8').trim());
    if (isPidAlive(pid)) return;
  } catch {
    // supervisor not running
  }
  const meta = readJSONOrNull(path.join(jobDir, 'meta.json'));
  if (!meta) return;
  const target = {
    name: rs.target || rs.url || rs.device_id || '',
    url: rs.url || '',
    fallback_url: rs.fallback_url || null,
    lan_urls: rs.lan_urls || [],
    relay_url: rs.relay_url || '',
    device_id: rs.device_id || '',
    sign_pub: rs.sign_pub || '',
    enc_pub: rs.enc_pub || '',
    token_file: rs.token_file || null,
    slots: 2,
    tags: [],
  };
  const startedMs = (meta.started_at ? meta.started_at * 1000 : Date.now());
  await pollAndFinalizeRemote({
    jobDir,
    meta,
    target,
    jobId: rs.remote_job_id || meta.job_id,
    startedMs,
    globalDeadlineMs: null,
    stateRoot,
  });
}

async function cancelJob(targetRef, { stateRoot = getStateRoot() } = {}) {
  const jobDir = resolveJobDir(targetRef, stateRoot);
  const meta = readJSONOrNull(path.join(jobDir, 'meta.json')) || {};
  const id = meta.job_id || path.basename(jobDir);
  if (fs.existsSync(path.join(jobDir, 'result.json'))) {
    return { state: 'already_finished', job_id: id, job_dir: jobDir };
  }
  writeJSONSecure(path.join(jobDir, 'cancelled.json'), { cancelled_at: Date.now() / 1000 });

  const rs = readJSONOrNull(path.join(jobDir, 'remote_state.json'));
  if (rs && (rs.device_id || rs.url)) {
    const target = {
      name: rs.target || rs.url || rs.device_id,
      url: rs.url || '',
      fallback_url: rs.fallback_url || null,
      lan_urls: rs.lan_urls || [],
      relay_url: rs.relay_url || '',
      device_id: rs.device_id || '',
      sign_pub: rs.sign_pub || '',
      enc_pub: rs.enc_pub || '',
      token_file: rs.token_file || null,
      slots: 2,
      tags: [],
    };
    try {
      await targetRequest({
        target,
        method: 'POST',
        reqPath: `/v1/jobs/${encodeURIComponent(rs.remote_job_id || id)}/cancel`,
        timeoutSec: 10,
        stateRoot,
      });
    } catch {
      // ignore
    }
  }

  let childPid = 0;
  for (let i = 0; i < 10; i++) {
    try {
      const pid = Number(fs.readFileSync(path.join(jobDir, 'codex.pid'), 'utf8').trim());
      if (pid > 1) {
        childPid = pid;
        await terminateSubtree(pid);
        break;
      }
    } catch {
      if (fs.existsSync(path.join(jobDir, 'result.json'))) break;
      await sleep(30);
    }
  }

  // Wait briefly for supervisor to write result.json
  const supPidRaw = (() => {
    try { return Number(fs.readFileSync(path.join(jobDir, 'supervisor.pid'), 'utf8').trim()); } catch { return 0; }
  })();
  const deadline = Date.now() + 15000;
  while (!fs.existsSync(path.join(jobDir, 'result.json')) && Date.now() < deadline) {
    if (childPid > 1 && isPidAlive(childPid)) {
      await terminateSubtree(childPid);
    }
    if (!isPidAlive(supPidRaw) && !(childPid > 1 && isPidAlive(childPid))) break;
    await sleep(100);
  }
  if (!fs.existsSync(path.join(jobDir, 'result.json')) && (isPidAlive(supPidRaw) || (childPid > 1 && isPidAlive(childPid)))) {
    throw new Error(`Failed to confirm termination of job ${id}`);
  }
  return { state: 'cancelled', job_id: id, job_dir: jobDir };
}

async function waitJobs(jobRefs, { brief = false, stateRoot = getStateRoot() } = {}) {
  if (!jobRefs.length) throw new Error('wait requires at least one JOB_DIR');
  const resolved = jobRefs.map((ref) => {
    const dir = resolveJobDir(ref, stateRoot);
    const meta = readJSONOrNull(path.join(dir, 'meta.json'));
    if (!meta || !meta.job_id) throw new Error(`Invalid meta.json in ${dir}`);
    return { dir, meta, id: meta.job_id };
  });

  const payloads = [];
  for (const entry of resolved) {
    const { dir, meta, id } = entry;
    const resultPath = path.join(dir, 'result.json');
    while (!fs.existsSync(resultPath)) {
      let alive = false;
      try {
        const pid = Number(fs.readFileSync(path.join(dir, 'supervisor.pid'), 'utf8').trim());
        alive = isPidAlive(pid);
      } catch {
        alive = false;
      }
      if (!alive) break;
      await sleep(100);
    }

    if (!fs.existsSync(resultPath)) {
      try {
        await reconcileIfNeeded(dir, stateRoot);
      } catch {
        // handled below
      }
    }
    if (!fs.existsSync(resultPath)) {
      throw new Error(`Supervisor exited without writing result.json in ${dir}`);
    }

    const result = readJSONOrNull(resultPath);
    if (!result || result.job_id !== id || typeof result.exit_code !== 'number') {
      throw new Error(`Corrupted result.json for ${id}`);
    }
    const code = result.exit_code;
    const cancelled = result.cancelled === true;

    if (brief) {
      let commitsCount = 0;
      if (Array.isArray(result.commits)) {
        commitsCount = result.commits.filter((c) => String(c).trim()).length;
      } else if (typeof result.commits === 'string') {
        commitsCount = result.commits
          .split(/\r?\n/)
          .filter((l) => l.trim()).length;
      }
      const dirty =
        typeof result.git_status === 'string' &&
        result.git_status
          .split(/\r?\n/)
          .some((l) => {
            const t = l.trim();
            return t && !t.startsWith('## ') && t !== '##';
          });
      const briefPayload = {
        job_id: id,
        job_dir: dir,
        exit_code: code,
        verify_status: result.verify_status || 'skipped',
        commits: commitsCount,
        dirty,
        elapsed_sec: typeof result.elapsed_sec === 'number' ? result.elapsed_sec : 0,
      };
      if (result.head_sha) {
        briefPayload.head = String(result.head_sha).slice(0, 8);
        briefPayload.head_sha = String(result.head_sha);
      }
      if (result.target) briefPayload.target = result.target;
      if (result.verify_attempts > 0) briefPayload.verify_attempts = result.verify_attempts;
      if (result.review_file) briefPayload.review_file = result.review_file;
      if (Array.isArray(result.collected_files) && result.collected_files.length > 0) {
        briefPayload.collected_count = result.collected_files.length;
      }
      if (result.out_dir) briefPayload.out_dir = result.out_dir;
      if (typeof result.uncommitted_applied === 'boolean') {
        briefPayload.uncommitted_applied = result.uncommitted_applied;
      }
      if (code !== 0 || cancelled) {
        let rawErr =
          (result.verify_error && String(result.verify_error).trim()) ||
          (result.error && String(result.error).trim()) ||
          '';
        if (!rawErr && fs.existsSync(path.join(dir, 'last_message.txt'))) {
          rawErr = fs.readFileSync(path.join(dir, 'last_message.txt'), 'utf8').trim();
        }
        if (!rawErr && fs.existsSync(path.join(dir, 'codex_stderr.log'))) {
          rawErr = fs.readFileSync(path.join(dir, 'codex_stderr.log'), 'utf8').slice(-600).trim();
        }
        briefPayload.error = (rawErr || `exit_code ${code}`).slice(0, 600);
      }
      payloads.push(briefPayload);
    } else {
      let text = '';
      if (cancelled && fs.existsSync(path.join(dir, 'last_message.txt'))) {
        text = fs.readFileSync(path.join(dir, 'last_message.txt'), 'utf8');
      } else {
        const lines = [
          '[AGENT-HOOK-WAKEUP]',
          `runner: ${meta.runner || 'codex'}`,
          `job_id: ${id}`,
          `exit_code: ${code}`,
          `elapsed_sec: ${result.elapsed_sec || 0}`,
          `job_dir: ${dir}`,
        ];
        if (result.head_sha) lines.push(`head_sha: ${result.head_sha}`);
        if (result.commits) lines.push(`commits:\n${result.commits}`);
        if (fs.existsSync(path.join(dir, 'last_message.txt'))) {
          lines.push(
            `--- Final Message ---\n${fs.readFileSync(path.join(dir, 'last_message.txt'), 'utf8').slice(0, 3500)}`
          );
        }
        text = lines.join('\n');
      }
      payloads.push({ job_id: id, job_dir: dir, exit_code: code, text });
    }
  }

  const out = payloads.length === 1 ? payloads[0] : payloads;
  process.stdout.write(JSON.stringify(out) + '\n');

  for (const entry of resolved) {
    const cbLog = path.join(entry.dir, 'callback.log');
    const existing = fs.existsSync(cbLog) ? fs.readFileSync(cbLog, 'utf8') : '';
    if (!existing.includes('[wait] collected')) {
      fs.appendFileSync(cbLog, '[wait] collected\n', { mode: 0o600 });
    }
  }
}

async function getJobStatus(jobRef, stateRoot = getStateRoot()) {
  const dir = resolveJobDir(jobRef, stateRoot);
  try {
    await reconcileIfNeeded(dir, stateRoot);
  } catch {
    // ignore
  }
  const meta = readJSONOrNull(path.join(dir, 'meta.json')) || {};
  const result = readJSONOrNull(path.join(dir, 'result.json'));
  const phase = readJSONOrNull(path.join(dir, 'phase.json'));
  const supPid = (() => {
    try { return Number(fs.readFileSync(path.join(dir, 'supervisor.pid'), 'utf8').trim()); } catch { return null; }
  })();
  const alive = !result && isPidAlive(supPid);
  let status = 'running';
  if (result) {
    if (result.cancelled) status = 'cancelled';
    else if (result.exit_code === 0) status = 'done';
    else status = 'failed';
  } else if (!alive) {
    status = 'failed';
  }
  const out = {
    job_id: meta.job_id || path.basename(dir),
    job_dir: dir,
    runner: meta.runner || 'codex',
    executor: RUNNER_DISPLAY_NAMES[meta.runner] || meta.runner || 'Codex',
    status,
    worktree: meta.worktree || '',
    model: meta.model || '',
    pid: alive ? supPid : null,
    exit_code: result ? result.exit_code : null,
    elapsed_sec: result
      ? result.elapsed_sec
      : meta.started_at
      ? Math.round((Date.now() / 1000 - meta.started_at) * 10) / 10
      : 0,
  };
  if (meta.target) out.target = meta.target;
  if (phase && phase.phase && status === 'running') out.phase = phase.phase;
  if (result && result.verify_status) out.verify_status = result.verify_status;
  if (result && result.head_sha) out.head_sha = result.head_sha;
  return out;
}

// ============================================================================
// Worker Service Install / Status / Uninstall
// ============================================================================

async function runWorkerInstall({
  bind = 'private:47621',
  relay = '',
  slots = 2,
  tags = [],
  dryRun = false,
  stateRoot = getStateRoot(),
}) {
  const parsedBind = parseBind(bind, { allowPublic: false });
  const identity = loadOrCreateIdentity(stateRoot);
  const cfg = {
    bind,
    relay_url: normalizeBaseUrl(relay),
    slots: Math.max(1, Number(slots) || 2),
    tags,
  };
  saveWorkerConfig(stateRoot, cfg);

  const spec = generateServiceSpec(process.platform, { stateRoot });
  const effectiveDryRun = dryRun || process.env.ODDJOB_SERVICE_DRY_RUN === '1';
  const pidFilePath = path.join(stateRoot, 'worker-daemon.pid');
  let startedPid = null;

  if (!effectiveDryRun) {
    if (spec.kind === 'launchd') {
      fs.mkdirSync(path.dirname(spec.servicePath), { recursive: true });
      fs.writeFileSync(spec.servicePath, spec.content, { mode: 0o644 });
      spawnSync('launchctl', ['unload', spec.servicePath], { stdio: 'ignore' });
      const res = spawnSync('launchctl', ['load', '-w', spec.servicePath], { encoding: 'utf8' });
      if (res.status !== 0) {
        throw new Error(`launchctl load failed: ${(res.stderr || '').trim()}`);
      }
    } else if (spec.kind === 'systemd') {
      fs.mkdirSync(path.dirname(spec.servicePath), { recursive: true });
      fs.writeFileSync(spec.servicePath, spec.content, { mode: 0o644 });
      spawnSync('systemctl', ['--user', 'daemon-reload'], { stdio: 'ignore' });
      const res = spawnSync('systemctl', ['--user', 'enable', '--now', spec.unitName], {
        encoding: 'utf8',
      });
      if (res.status !== 0) {
        throw new Error(`systemctl enable failed: ${(res.stderr || '').trim()}`);
      }
    } else if (spec.kind === 'schtasks') {
      try {
        const oldPid = Number(fs.readFileSync(pidFilePath, 'utf8').trim());
        if (oldPid > 1 && isPidAlive(oldPid)) {
          await terminateSubtree(oldPid);
        }
      } catch {
        // no prior daemon
      }
      writeFileAtomicSecure(spec.vbsPath, spec.vbsContent);
      const res = spawnSync('schtasks', spec.installArgs, { encoding: 'utf8', windowsHide: true });
      if (res.status !== 0) {
        throw new Error(`schtasks /Create failed: ${(res.stderr || '').trim()}`);
      }
      const child = spawn(
        process.execPath,
        [SCRIPT_PATH, 'worker-serve', '--state-root', stateRoot, '--log-file', spec.logPath],
        {
          detached: true,
          windowsHide: true,
          stdio: 'ignore',
          env: { ...process.env, ODDJOB_HOME: stateRoot },
        }
      );
      startedPid = child.pid || null;
      child.unref();
    }
  }

  const receipt = {
    status: effectiveDryRun ? 'configured_dry_run' : 'installed',
    device_id: identity.device_id,
    config: cfg,
    service: spec.kind,
    service_path: spec.servicePath || spec.taskName,
  };
  if (spec.vbsPath) receipt.launcher_script = spec.vbsPath;
  if (startedPid) receipt.pid = startedPid;
  if (process.platform === 'win32' && !parsedBind.none) {
    const port = parsedBind.port || 47621;
    receipt.firewall_hint = `If LAN peers cannot reach port ${port}, allow it in an elevated PowerShell: New-NetFirewallRule -DisplayName "Oddjob Worker" -Direction Inbound -Protocol TCP -LocalPort ${port} -Profile Private -Action Allow`;
  }
  return receipt;
}

function runWorkerStatus({ stateRoot = getStateRoot() } = {}) {
  const identity = loadOrCreateIdentity(stateRoot);
  const cfg = loadWorkerConfig(stateRoot);
  const peers = loadAuthorizedPeers(stateRoot);
  const spec = generateServiceSpec(process.platform, { stateRoot });
  let installed = false;
  if (spec.servicePath) {
    installed = fs.existsSync(spec.servicePath);
  } else if (spec.kind === 'schtasks') {
    const res = spawnSync('schtasks', spec.queryArgs, { stdio: 'ignore', windowsHide: true });
    installed = res.status === 0;
  }
  let daemonPid = null;
  let running = false;
  try {
    const p = Number(fs.readFileSync(path.join(stateRoot, 'worker-daemon.pid'), 'utf8').trim());
    if (p > 1 && isPidAlive(p)) {
      daemonPid = p;
      running = true;
    }
  } catch {
    // not running
  }
  return {
    device_id: identity.device_id,
    hostname: os.hostname(),
    platform: normalizePlatform(),
    arch: normalizeArch(),
    state_root: stateRoot,
    config: cfg,
    authorized_peers: Object.keys(peers).length,
    service: spec.kind,
    service_path: spec.servicePath || spec.taskName,
    installed,
    running,
    pid: daemonPid,
  };
}

async function runWorkerUninstall({ dryRun = false, stateRoot = getStateRoot() } = {}) {
  const spec = generateServiceSpec(process.platform, { stateRoot });
  const effectiveDryRun = dryRun || process.env.ODDJOB_SERVICE_DRY_RUN === '1';
  const pidFilePath = path.join(stateRoot, 'worker-daemon.pid');
  if (!effectiveDryRun) {
    if (spec.kind === 'launchd') {
      spawnSync('launchctl', ['unload', spec.servicePath], { stdio: 'ignore' });
      try { fs.unlinkSync(spec.servicePath); } catch { /* ignore */ }
    } else if (spec.kind === 'systemd') {
      spawnSync('systemctl', ['--user', 'disable', '--now', spec.unitName], { stdio: 'ignore' });
      try { fs.unlinkSync(spec.servicePath); } catch { /* ignore */ }
      spawnSync('systemctl', ['--user', 'daemon-reload'], { stdio: 'ignore' });
    } else if (spec.kind === 'schtasks') {
      try {
        const oldPid = Number(fs.readFileSync(pidFilePath, 'utf8').trim());
        if (oldPid > 1 && isPidAlive(oldPid)) {
          await terminateSubtree(oldPid);
        }
      } catch {
        // ignore
      }
      try { fs.unlinkSync(pidFilePath); } catch { /* ignore */ }
      spawnSync('schtasks', spec.uninstallArgs, { stdio: 'ignore', windowsHide: true });
      if (spec.vbsPath) {
        try { fs.unlinkSync(spec.vbsPath); } catch { /* ignore */ }
      }
    }
  }
  return {
    status: effectiveDryRun ? 'uninstalled_dry_run' : 'uninstalled',
    service: spec.kind,
    service_path: spec.servicePath || spec.taskName,
  };
}

// ============================================================================
// Blind Relay Service Lifecycle & Cloudflare Workers Export
// ============================================================================

async function runRelayInstall({
  bind = '127.0.0.1:47622',
  tunnel = '',
  dryRun = false,
  stateRoot = getStateRoot(),
} = {}) {
  const parsedBind = parseBind(bind, { allowPublic: true });
  if (parsedBind.none) throw new Error('relay install requires a valid --bind HOST:PORT');
  const normalizedTunnel = String(tunnel || '').trim().toLowerCase();
  const effectiveTunnel = normalizedTunnel && normalizedTunnel !== 'none' ? normalizedTunnel : '';
  const effectiveDryRun = dryRun || process.env.ODDJOB_SERVICE_DRY_RUN === '1';

  if (effectiveTunnel) {
    if (effectiveTunnel !== 'cloudflared') {
      throw new Error(`Unsupported --tunnel provider: ${effectiveTunnel} (supported: cloudflared)`);
    }
    if (!effectiveDryRun && !findCloudflaredExecutable()) {
      const hint =
        process.platform === 'darwin'
          ? 'brew install cloudflared'
          : process.platform === 'win32'
            ? 'winget install Cloudflare.cloudflared'
            : 'install cloudflared';
      throw new Error(`cloudflared not found in PATH (${hint})`);
    }
  }

  ensureDirSecure(stateRoot);
  const spec = generateServiceSpec(process.platform, {
    role: 'relay',
    bind,
    tunnel: effectiveTunnel,
    stateRoot,
  });
  const statePath = path.join(stateRoot, 'relay-state.json');
  const pidPath = path.join(stateRoot, 'relay-daemon.pid');
  let startedPid = null;

  if (!effectiveDryRun) {
    try { fs.unlinkSync(statePath); } catch { /* ignore */ }
    if (spec.kind === 'launchd') {
      fs.mkdirSync(path.dirname(spec.servicePath), { recursive: true });
      fs.writeFileSync(spec.servicePath, spec.content, { mode: 0o644 });
      spawnSync('launchctl', ['unload', spec.servicePath], { stdio: 'ignore' });
      const res = spawnSync('launchctl', ['load', '-w', spec.servicePath], { encoding: 'utf8' });
      if (res.status !== 0) {
        throw new Error(`launchctl load failed: ${(res.stderr || '').trim()}`);
      }
    } else if (spec.kind === 'systemd') {
      fs.mkdirSync(path.dirname(spec.servicePath), { recursive: true });
      fs.writeFileSync(spec.servicePath, spec.content, { mode: 0o644 });
      spawnSync('systemctl', ['--user', 'daemon-reload'], { stdio: 'ignore' });
      const res = spawnSync('systemctl', ['--user', 'enable', '--now', spec.unitName], { encoding: 'utf8' });
      if (res.status !== 0) {
        throw new Error(`systemctl enable failed: ${(res.stderr || '').trim()}`);
      }
    } else if (spec.kind === 'schtasks') {
      try {
        const oldPid = Number(fs.readFileSync(pidPath, 'utf8').trim());
        if (oldPid > 1 && isPidAlive(oldPid)) await terminateSubtree(oldPid);
      } catch { /* ignore */ }
      writeFileAtomicSecure(spec.vbsPath, spec.vbsContent);
      const res = spawnSync('schtasks', spec.installArgs, { encoding: 'utf8', windowsHide: true });
      if (res.status !== 0) {
        throw new Error(`schtasks /Create failed: ${(res.stderr || '').trim()}`);
      }
      const child = spawn(
        process.execPath,
        [SCRIPT_PATH, ...spec.serveArgs, '--state-root', stateRoot, '--log-file', spec.logPath],
        {
          detached: true,
          windowsHide: true,
          stdio: 'ignore',
          env: { ...process.env, ODDJOB_HOME: stateRoot },
        }
      );
      startedPid = child.pid || null;
      child.unref();
    }
  }

  let publicUrl = '';
  let healthOk = false;
  if (!effectiveDryRun && effectiveTunnel === 'cloudflared') {
    const deadline = Date.now() + 30_000;
    while (Date.now() < deadline) {
      try {
        const st = JSON.parse(fs.readFileSync(statePath, 'utf8'));
        if (st && typeof st.public_url === 'string' && st.public_url.startsWith('https://')) {
          publicUrl = st.public_url;
          const h = await httpRequest(`${publicUrl}/v1/relay/health`, { timeoutMs: 4000 });
          if (h.status === 200) {
            healthOk = true;
            break;
          }
        }
      } catch {
        // wait for tunnel / DNS propagation
      }
      await sleep(1000);
    }
  }

  const out = {
    status: effectiveDryRun ? 'configured_dry_run' : 'installed',
    bind,
    tunnel: effectiveTunnel,
    public_url: publicUrl,
    service: spec.kind,
    service_path: spec.servicePath || spec.taskName,
  };
  if (effectiveTunnel) out.health_ok = healthOk;
  if (startedPid) out.pid = startedPid;
  return out;
}

function runRelayStatus({ stateRoot = getStateRoot() } = {}) {
  const spec = generateServiceSpec(process.platform, { role: 'relay', stateRoot });
  let installed = false;
  if (spec.servicePath) {
    installed = fs.existsSync(spec.servicePath);
  } else if (spec.kind === 'schtasks') {
    const res = spawnSync('schtasks', spec.queryArgs, { stdio: 'ignore', windowsHide: true });
    installed = res.status === 0;
  }
  let state = null;
  try {
    state = JSON.parse(fs.readFileSync(path.join(stateRoot, 'relay-state.json'), 'utf8'));
  } catch { /* ignore */ }
  let pid = null;
  let running = false;
  if (state && Number(state.pid) > 1 && isPidAlive(Number(state.pid))) {
    pid = Number(state.pid);
    running = true;
  } else {
    try {
      const p = Number(fs.readFileSync(path.join(stateRoot, 'relay-daemon.pid'), 'utf8').trim());
      if (p > 1 && isPidAlive(p)) {
        pid = p;
        running = true;
      }
    } catch { /* ignore */ }
  }
  return {
    installed,
    running,
    pid,
    bind: running && state ? state.bind || '' : '',
    tunnel: running && state ? state.tunnel || '' : '',
    public_url: running && state ? state.public_url || '' : '',
    service: spec.kind,
    service_path: spec.servicePath || spec.taskName,
  };
}

async function runRelayUninstall({ dryRun = false, stateRoot = getStateRoot() } = {}) {
  const spec = generateServiceSpec(process.platform, { role: 'relay', stateRoot });
  const effectiveDryRun = dryRun || process.env.ODDJOB_SERVICE_DRY_RUN === '1';
  const statePath = path.join(stateRoot, 'relay-state.json');
  const pidPath = path.join(stateRoot, 'relay-daemon.pid');
  if (!effectiveDryRun) {
    if (spec.kind === 'launchd') {
      spawnSync('launchctl', ['unload', spec.servicePath], { stdio: 'ignore' });
      try { fs.unlinkSync(spec.servicePath); } catch { /* ignore */ }
    } else if (spec.kind === 'systemd') {
      spawnSync('systemctl', ['--user', 'disable', '--now', spec.unitName], { stdio: 'ignore' });
      try { fs.unlinkSync(spec.servicePath); } catch { /* ignore */ }
      spawnSync('systemctl', ['--user', 'daemon-reload'], { stdio: 'ignore' });
    } else if (spec.kind === 'schtasks') {
      try {
        const oldPid = Number(fs.readFileSync(pidPath, 'utf8').trim());
        if (oldPid > 1 && isPidAlive(oldPid)) await terminateSubtree(oldPid);
      } catch { /* ignore */ }
      spawnSync('schtasks', spec.uninstallArgs, { stdio: 'ignore', windowsHide: true });
      if (spec.vbsPath) {
        try { fs.unlinkSync(spec.vbsPath); } catch { /* ignore */ }
      }
    }
    try { fs.unlinkSync(statePath); } catch { /* ignore */ }
    try { fs.unlinkSync(pidPath); } catch { /* ignore */ }
  }
  return {
    status: effectiveDryRun ? 'uninstalled_dry_run' : 'uninstalled',
    service: spec.kind,
    service_path: spec.servicePath || spec.taskName,
  };
}

export function exportCloudflareRelay({ dir, name = 'oddjob-relay' } = {}) {
  if (!dir) throw new Error('relay export-cloudflare requires --dir <DIR>');
  const safeName = String(name || 'oddjob-relay').trim() || 'oddjob-relay';
  const outDir = path.resolve(expandTilde(dir));
  const srcDir = path.join(outDir, 'src');
  fs.mkdirSync(srcDir, { recursive: true });

  const pkgJson = JSON.stringify(
    {
      name: safeName,
      version: '1.0.0',
      private: true,
      type: 'module',
      scripts: { deploy: 'wrangler deploy' },
    },
    null,
    2
  ) + '\n';

  const wranglerToml = `name = "${safeName}"
main = "src/index.mjs"
compatibility_date = "2026-01-01"

[[durable_objects.bindings]]
name = "RELAY"
class_name = "OddjobRelayDO"

[[migrations]]
tag = "v1"
new_sqlite_classes = ["OddjobRelayDO"]
`;

  const workerJs = `// Oddjob Blind E2EE Relay (Cloudflare Workers Free Tier + SQLite Durable Object)
// Sees only OJE1 authenticated ciphertext and Ed25519 self-certifying poll headers.
const MAX_BODY_BYTES = 32 * 1024 * 1024;
const MAX_PAIR_BYTES = 16 * 1024;
const MAX_PAIR_SLOTS = 1024;
const OJE1_MIN_LEN = 4 + 16 + 16 + 32 + 12 + 16;

function jsonResp(status, obj) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8' },
  });
}

function validHex(s, len) {
  return typeof s === 'string' && s.length === len && /^[0-9a-f]+$/.test(s);
}

function toHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) out += bytes[i].toString(16).padStart(2, '0');
  return out;
}

function fromB64Url(str) {
  const pad = (4 - (str.length % 4)) % 4;
  const b64 = str.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat(pad);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function verifyPollAuth(device, headerVal) {
  if (!validHex(device, 32) || typeof headerVal !== 'string') return false;
  const parts = headerVal.trim().split('.');
  if (parts.length !== 3) return false;
  const [signPubStr, tsStr, sigStr] = parts;
  if (!/^\\d+$/.test(tsStr)) return false;
  const ts = Number(tsStr);
  const nowSec = Math.floor(Date.now() / 1000);
  if (!Number.isFinite(ts) || Math.abs(nowSec - ts) > 300) return false;
  let pubBytes, sigBytes;
  try {
    pubBytes = fromB64Url(signPubStr);
    sigBytes = fromB64Url(sigStr);
  } catch {
    return false;
  }
  if (pubBytes.length !== 32 || sigBytes.length !== 64) return false;
  const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', pubBytes));
  if (toHex(hash.subarray(0, 16)) !== device) return false;
  try {
    const key = await crypto.subtle.importKey('raw', pubBytes, { name: 'Ed25519' }, false, ['verify']);
    const msg = new TextEncoder().encode(\`oddjob-relay-poll-v1:\${device}:\${tsStr}\`);
    return await crypto.subtle.verify({ name: 'Ed25519' }, key, sigBytes, msg);
  } catch {
    return false;
  }
}

export class OddjobRelayDO {
  constructor(state, env) {
    this.state = state;
    this.env = env;
    this.pairSlots = new Map();
    this.deviceQueues = new Map();
    this.pollWaiters = new Map();
    this.results = new Map();
  }

  sweep() {
    const now = Date.now();
    for (const [id, slot] of this.pairSlots) {
      if (slot.expiresAt <= now) {
        for (const w of slot.waiters) w(null);
        slot.waiters.clear();
        this.pairSlots.delete(id);
      }
    }
    for (const [dev, q] of this.deviceQueues) {
      const fresh = q.filter((x) => x.expiresAt > now);
      if (fresh.length === 0) this.deviceQueues.delete(dev);
      else this.deviceQueues.set(dev, fresh);
    }
    for (const [reqId, entry] of this.results) {
      if (entry.expiresAt <= now) {
        for (const w of entry.waiters) w(null);
        entry.waiters.clear();
        this.results.delete(reqId);
      }
    }
  }

  async fetch(request) {
    const url = new URL(request.url);
    const method = request.method.toUpperCase();
    const pathname = url.pathname;
    this.sweep();

    if (method === 'GET' && (pathname === '/v1/relay/health' || pathname === '/health')) {
      return jsonResp(200, { ok: true, protocol: 1, service: 'oddjob-blind-relay' });
    }

    const pairMatch = pathname.match(/^\\/v1\\/pair\\/slots\\/([0-9a-f]{24})\\/(offer|accept)$/);
    if (pairMatch) {
      const slotId = pairMatch[1];
      const kind = pairMatch[2];
      const now = Date.now();
      if (kind === 'offer' && method === 'POST') {
        const buf = new Uint8Array(await request.arrayBuffer());
        if (buf.byteLength > MAX_PAIR_BYTES) return jsonResp(413, { ok: false, error: 'payload too large' });
        let payload;
        try { payload = JSON.parse(new TextDecoder().decode(buf)); } catch { return jsonResp(400, { ok: false, error: 'invalid JSON' }); }
        if (!payload || typeof payload.sealed_offer !== 'string' || !payload.sealed_offer) {
          return jsonResp(400, { ok: false, error: 'missing sealed_offer' });
        }
        if (!this.pairSlots.has(slotId) && this.pairSlots.size >= MAX_PAIR_SLOTS) {
          return jsonResp(429, { ok: false, error: 'pairing slot capacity reached' });
        }
        const ttlSec = Math.max(10, Math.min(900, Number(payload.ttl_sec) || 300));
        this.pairSlots.set(slotId, { sealed_offer: payload.sealed_offer, sealed_accept: null, expiresAt: now + ttlSec * 1000, waiters: new Set() });
        return jsonResp(200, { ok: true, slot_id: slotId, expires_in: ttlSec });
      }
      if (kind === 'offer' && method === 'GET') {
        const slot = this.pairSlots.get(slotId);
        if (!slot || slot.expiresAt <= now) return jsonResp(404, { ok: false, error: 'slot not found' });
        return jsonResp(200, { ok: true, slot_id: slotId, sealed_offer: slot.sealed_offer });
      }
      if (kind === 'accept' && method === 'POST') {
        const buf = new Uint8Array(await request.arrayBuffer());
        if (buf.byteLength > MAX_PAIR_BYTES) return jsonResp(413, { ok: false, error: 'payload too large' });
        let payload;
        try { payload = JSON.parse(new TextDecoder().decode(buf)); } catch { return jsonResp(400, { ok: false, error: 'invalid JSON' }); }
        if (!payload || typeof payload.sealed_accept !== 'string' || !payload.sealed_accept) {
          return jsonResp(400, { ok: false, error: 'missing sealed_accept' });
        }
        const slot = this.pairSlots.get(slotId);
        if (!slot || slot.expiresAt <= now) return jsonResp(404, { ok: false, error: 'slot not found' });
        if (slot.sealed_accept) return jsonResp(409, { ok: false, error: 'slot already accepted' });
        slot.sealed_accept = payload.sealed_accept;
        for (const w of slot.waiters) w(slot.sealed_accept);
        slot.waiters.clear();
        return jsonResp(200, { ok: true, slot_id: slotId });
      }
      if (kind === 'accept' && method === 'GET') {
        const slot = this.pairSlots.get(slotId);
        if (!slot || slot.expiresAt <= now) return jsonResp(404, { ok: false, error: 'slot not found' });
        if (slot.sealed_accept) return jsonResp(200, { ok: true, slot_id: slotId, sealed_accept: slot.sealed_accept });
        const waitSec = Math.max(0, Math.min(25, Number(url.searchParams.get('wait')) || 0));
        if (waitSec <= 0) return jsonResp(202, { ok: true, pending: true });
        const accepted = await new Promise((resolve) => {
          const finish = (val) => { clearTimeout(t); slot.waiters.delete(finish); resolve(val); };
          const t = setTimeout(() => finish(null), waitSec * 1000);
          slot.waiters.add(finish);
        });
        if (accepted) return jsonResp(200, { ok: true, slot_id: slotId, sealed_accept: accepted });
        return jsonResp(202, { ok: true, pending: true });
      }
    }

    if (method === 'POST' && pathname === '/v1/relay/call') {
      const to = url.searchParams.get('to') || '';
      const reqId = url.searchParams.get('req') || '';
      const waitSec = Math.max(0, Math.min(25, Number(url.searchParams.get('wait')) || 0));
      if (!validHex(to, 32) || !validHex(reqId, 32)) return jsonResp(400, { ok: false, error: 'invalid to or req' });
      const body = new Uint8Array(await request.arrayBuffer());
      if (body.byteLength > MAX_BODY_BYTES) return jsonResp(413, { ok: false, error: 'payload too large' });
      if (
        body.byteLength < OJE1_MIN_LEN ||
        body[0] !== 0x4f || body[1] !== 0x4a || body[2] !== 0x45 || body[3] !== 0x31 ||
        toHex(body.subarray(20, 36)) !== to
      ) {
        return jsonResp(400, { ok: false, error: 'invalid OJE1 envelope' });
      }
      const now = Date.now();
      const entry = { reply: null, expiresAt: now + 240_000, waiters: new Set() };
      this.results.set(reqId, entry);
      const pollers = this.pollWaiters.get(to);
      let delivered = false;
      if (pollers && pollers.length > 0) {
        while (pollers.length > 0) {
          const p = pollers.shift();
          if (p.deliver({ reqId, payload: body })) { delivered = true; break; }
        }
        if (pollers.length === 0) this.pollWaiters.delete(to);
      }
      if (!delivered) {
        const q = this.deviceQueues.get(to) || [];
        q.push({ reqId, payload: body, expiresAt: now + 240_000 });
        this.deviceQueues.set(to, q);
      }
      if (entry.reply) {
        const r = entry.reply;
        this.results.delete(reqId);
        return new Response(r, { status: 200, headers: { 'content-type': 'application/x-oddjob-e2ee' } });
      }
      if (waitSec <= 0) return jsonResp(202, { ok: true, pending: true, req: reqId });
      const replyBuf = await new Promise((resolve) => {
        const finish = (val) => { clearTimeout(t); entry.waiters.delete(finish); resolve(val); };
        const t = setTimeout(() => finish(null), waitSec * 1000);
        entry.waiters.add(finish);
      });
      if (replyBuf) {
        this.results.delete(reqId);
        return new Response(replyBuf, { status: 200, headers: { 'content-type': 'application/x-oddjob-e2ee' } });
      }
      return jsonResp(202, { ok: true, pending: true, req: reqId });
    }

    if (method === 'GET' && pathname === '/v1/relay/result') {
      const reqId = url.searchParams.get('req') || '';
      const waitSec = Math.max(0, Math.min(25, Number(url.searchParams.get('wait')) || 0));
      if (!validHex(reqId, 32)) return jsonResp(400, { ok: false, error: 'invalid req' });
      const entry = this.results.get(reqId);
      if (!entry || entry.expiresAt <= Date.now()) {
        this.results.delete(reqId);
        return jsonResp(404, { ok: false, error: 'request not found' });
      }
      if (entry.reply) {
        const r = entry.reply;
        this.results.delete(reqId);
        return new Response(r, { status: 200, headers: { 'content-type': 'application/x-oddjob-e2ee' } });
      }
      if (waitSec <= 0) return jsonResp(202, { ok: true, pending: true });
      const replyBuf = await new Promise((resolve) => {
        const finish = (val) => { clearTimeout(t); entry.waiters.delete(finish); resolve(val); };
        const t = setTimeout(() => finish(null), waitSec * 1000);
        entry.waiters.add(finish);
      });
      if (replyBuf) {
        this.results.delete(reqId);
        return new Response(replyBuf, { status: 200, headers: { 'content-type': 'application/x-oddjob-e2ee' } });
      }
      return jsonResp(202, { ok: true, pending: true });
    }

    if (method === 'GET' && pathname === '/v1/relay/poll') {
      const device = url.searchParams.get('device') || '';
      const waitSec = Math.max(0, Math.min(25, Number(url.searchParams.get('wait')) || 0));
      const ok = await verifyPollAuth(device, request.headers.get('x-oddjob-poll-auth') || '');
      if (!ok) return jsonResp(401, { ok: false, error: 'invalid poll auth' });
      const q = this.deviceQueues.get(device);
      const now = Date.now();
      if (q && q.length > 0) {
        while (q.length > 0) {
          const item = q.shift();
          if (item.expiresAt > now) {
            if (q.length === 0) this.deviceQueues.delete(device);
            return new Response(item.payload, {
              status: 200,
              headers: { 'content-type': 'application/x-oddjob-e2ee', 'x-oddjob-req-id': item.reqId },
            });
          }
        }
        this.deviceQueues.delete(device);
      }
      if (waitSec <= 0) return new Response(null, { status: 204 });
      const item = await new Promise((resolve) => {
        let done = false;
        const waiter = {
          deliver(val) {
            if (done) return false;
            done = true;
            clearTimeout(t);
            remove();
            resolve(val);
            return true;
          },
        };
        const remove = () => {
          const list = this.pollWaiters.get(device);
          if (!list) return;
          const idx = list.indexOf(waiter);
          if (idx !== -1) list.splice(idx, 1);
          if (list.length === 0) this.pollWaiters.delete(device);
        };
        const t = setTimeout(() => {
          if (done) return;
          done = true;
          remove();
          resolve(null);
        }, waitSec * 1000);
        const list = this.pollWaiters.get(device) || [];
        list.push(waiter);
        this.pollWaiters.set(device, list);
      });
      if (item) {
        return new Response(item.payload, {
          status: 200,
          headers: { 'content-type': 'application/x-oddjob-e2ee', 'x-oddjob-req-id': item.reqId },
        });
      }
      return new Response(null, { status: 204 });
    }

    if (method === 'POST' && pathname === '/v1/relay/reply') {
      const reqId = url.searchParams.get('req') || '';
      if (!validHex(reqId, 32)) return jsonResp(400, { ok: false, error: 'invalid req' });
      const body = new Uint8Array(await request.arrayBuffer());
      if (body.byteLength > MAX_BODY_BYTES) return jsonResp(413, { ok: false, error: 'payload too large' });
      if (body.byteLength < OJE1_MIN_LEN || body[0] !== 0x4f || body[1] !== 0x4a || body[2] !== 0x45 || body[3] !== 0x31) {
        return jsonResp(400, { ok: false, error: 'invalid OJE1 reply' });
      }
      const now = Date.now();
      let entry = this.results.get(reqId);
      if (!entry) {
        entry = { reply: body, expiresAt: now + 240_000, waiters: new Set() };
        this.results.set(reqId, entry);
      } else {
        entry.reply = body;
        entry.expiresAt = now + 240_000;
        if (entry.waiters.size > 0) {
          const first = entry.waiters.values().next().value;
          first(body);
        }
      }
      return jsonResp(200, { ok: true, req: reqId });
    }

    return jsonResp(404, { ok: false, error: 'not found' });
  }
}

export default {
  async fetch(request, env) {
    const id = env.RELAY.idFromName('global');
    return env.RELAY.get(id).fetch(request);
  },
};
`;

  fs.writeFileSync(path.join(outDir, 'package.json'), pkgJson, 'utf8');
  fs.writeFileSync(path.join(outDir, 'wrangler.toml'), wranglerToml, 'utf8');
  fs.writeFileSync(path.join(srcDir, 'index.mjs'), workerJs, 'utf8');
  return {
    status: 'exported',
    dir: outDir,
    worker_name: safeName,
    files: ['package.json', 'wrangler.toml', 'src/index.mjs'],
    deploy_hint: `cd "${outDir}" && npx --yes wrangler deploy`,
  };
}

// ============================================================================
// Self-Test Helper for Cross-Platform (Windows) Path / PATHEXT / Taskkill Logic
// ============================================================================

export function runSelfTestWinHelpers() {
  const fakeWinFiles = new Set([
    'C:\\Users\\alice\\AppData\\Roaming\\npm\\codex.cmd',
    'C:\\Program Files\\Git\\cmd\\git.exe',
    'C:\\Users\\alice\\.local\\bin\\claude.bat',
  ]);
  const winEnv = {
    PATH: 'C:\\Program Files\\Git\\cmd;C:\\Windows\\System32',
    PATHEXT: '.COM;.EXE;.BAT;.CMD',
    APPDATA: 'C:\\Users\\alice\\AppData\\Roaming',
    LOCALAPPDATA: 'C:\\Users\\alice\\AppData\\Local',
    ComSpec: 'C:\\Windows\\System32\\cmd.exe',
    CODEX_THREAD_ID: 'secret-thread',
    CLAUDECODE: '1',
    OPENCODE_SESSION_ID: 'oc-123',
    ANTIGRAVITY_CONVERSATION_ID: 'ag-456',
    NORMAL_VAR: 'keep-me',
  };
  const existsWin = (p) => fakeWinFiles.has(p);

  const foundCodex = findExecutable('codex', {
    platform: 'win32',
    env: winEnv,
    homeDir: 'C:\\Users\\alice',
    existsFn: existsWin,
  });
  const foundGit = findExecutable('git', {
    platform: 'win32',
    env: winEnv,
    homeDir: 'C:\\Users\\alice',
    existsFn: existsWin,
  });
  const foundClaude = findExecutable('claude', {
    platform: 'win32',
    env: winEnv,
    homeDir: 'C:\\Users\\alice',
    existsFn: existsWin,
  });

  const cmdSpawn = buildSpawnSpec(foundCodex, ['exec', '-C', 'C:\\My Repo\\app', '-o', 'out.txt'], {
    platform: 'win32',
    env: winEnv,
  });
  const exeSpawn = buildSpawnSpec(foundGit, ['status', '--short'], {
    platform: 'win32',
    env: winEnv,
  });
  const killWin = buildKillSubtreePlan(4321, { platform: 'win32' });
  const killPosix = buildKillSubtreePlan(4321, { platform: 'linux' });
  const verifyWin = buildVerifySpawnSpec('npm test && echo ok', { platform: 'win32', env: winEnv });
  const verifyPosix = buildVerifySpawnSpec('npm test && echo ok', { platform: 'darwin', env: winEnv });
  const strippedWinEnv = stripParentSessionEnv(winEnv, {
    platform: 'win32',
    homeDir: 'C:\\Users\\alice',
  });
  const winStateRoot = getStateRoot({
    platform: 'win32',
    env: { LOCALAPPDATA: 'C:\\Users\\alice\\AppData\\Local' },
    homeDir: 'C:\\Users\\alice',
  });
  const winSvc = generateServiceSpec('win32', {
    nodePath: 'C:\\Program Files\\nodejs\\node.exe',
    scriptPath: 'C:\\Users\\alice\\oddjob.mjs',
    stateRoot: winStateRoot,
    homeDir: 'C:\\Users\\alice',
  });

  return {
    ok: true,
    foundCodex,
    foundGit,
    foundClaude,
    cmdSpawn,
    exeSpawn,
    killWin,
    killPosix,
    verifyWin,
    verifyPosix,
    strippedWinEnv,
    winStateRoot,
    winSvc,
  };
}

// ============================================================================
// CLI Parser & Entrypoint
// ============================================================================

const HELP_TEXT = `Oddjob Portable Cross-Platform CLI (Protocol v1, E2EE OJE1)

Usage:
  oddjob identity
  oddjob relay install [--bind 127.0.0.1:47622] [--tunnel cloudflared] [--dry-run]
  oddjob relay status
  oddjob relay uninstall [--dry-run]
  oddjob relay export-cloudflare --dir DIR [--name oddjob-relay]
  oddjob relay-serve [--bind HOST:PORT] [--max-body-mb N] [--tunnel cloudflared]
  oddjob worker-serve [--bind private:47621|IP:PORT|none] [--relay URL] [--token-file FILE] [--root DIR] [--slots N]
  oddjob worker pair [--relay URL] [--bind private:47621|none] [--lan-url URL] [--slots N] [--tags a,b] [--ttl 300]
  oddjob worker install [--bind private:47621] [--relay URL] [--slots N] [--tags a,b] [--dry-run]
  oddjob worker status
  oddjob worker uninstall [--dry-run]
  oddjob worker peers
  oddjob target pair <PAIR_CODE> --name <ALIAS> [--slots N] [--tags a,b]
  oddjob pair <PAIR_CODE> --name <ALIAS> [--slots N] [--tags a,b]
  oddjob target set-relay <NAME> <RELAY_URL|none>
  oddjob target remove <NAME>
  oddjob targets
  oddjob launch --job-id ID --repo DIR (--new-worktree|--worktree DIR|auto) --prompt-file FILE
         [--target NAME|tag:TAG|http://...|tcp://...] [--token-file FILE]
         [--runner codex|claude|dsh|agy|opencode|zcode|mcode|kimi]
         [--model NAME] [--effort LEVEL] [--speed fast|standard] [--timeout SEC]
         [--verify CMD] [--verify-retries 0|1|2] [--verify-timeout SEC]
         [--include-dirty] [--collect REL_PATH_OR_GLOB ...]
         [--return-to wait] [--jobs-dir DIR] [--git-worktree DIR] [--extra-dir DIR ...] [--skip-git-repo-check]
  oddjob wait [--brief] JOB_DIR [JOB_DIR ...]
  oddjob status JOB_DIR|JOB_ID
  oddjob cancel JOB_DIR|JOB_ID
`;

function parseFlags(argv, { valueFlags = [], boolFlags = [], multiFlags = [] } = {}) {
  const valueSet = new Set(valueFlags);
  const boolSet = new Set(boolFlags);
  const multiSet = new Set(multiFlags);
  const opts = {};
  const multi = {};
  for (const m of multiFlags) multi[m] = [];
  const positional = [];

  for (let i = 0; i < argv.length; i++) {
    const tok = argv[i];
    if (tok === '--') {
      positional.push(...argv.slice(i + 1));
      break;
    }
    if (!tok.startsWith('--')) {
      positional.push(tok);
      continue;
    }
    const eq = tok.indexOf('=');
    const key = eq === -1 ? tok : tok.slice(0, eq);
    if (boolSet.has(key)) {
      opts[key] = true;
      continue;
    }
    if (valueSet.has(key) || multiSet.has(key)) {
      const val = eq !== -1 ? tok.slice(eq + 1) : argv[++i];
      if (val === undefined) throw new Error(`Missing value for ${key}`);
      if (multiSet.has(key)) multi[key].push(val);
      else opts[key] = val;
      continue;
    }
    throw new Error(`Unknown option: ${key}`);
  }
  return { opts, multi, positional };
}

function parseTags(raw) {
  if (!raw) return [];
  return String(raw)
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

async function main() {
  const args = process.argv.slice(2);
  const cmd = args[0];

  if (!cmd || cmd === '-h' || cmd === '--help') {
    process.stdout.write(HELP_TEXT);
    return;
  }

  if (cmd === '--selftest-win-helpers') {
    process.stdout.write(JSON.stringify(runSelfTestWinHelpers()) + '\n');
    return;
  }

  if (cmd === 'identity') {
    const stateRoot = getStateRoot();
    const id = loadOrCreateIdentity(stateRoot);
    process.stdout.write(
      JSON.stringify({
        version: id.version,
        device_id: id.device_id,
        sign_pub: id.sign_pub,
        enc_pub: id.enc_pub,
        created_at: id.created_at,
        state_root: stateRoot,
        platform: normalizePlatform(),
        arch: normalizeArch(),
      }) + '\n'
    );
    return;
  }

  if (cmd === 'relay-serve') {
    const { opts } = parseFlags(args.slice(1), {
      valueFlags: ['--bind', '--max-body-mb', '--tunnel', '--state-root', '--log-file'],
    });
    const resolvedStateRoot = opts['--state-root']
      ? path.resolve(expandTilde(opts['--state-root']))
      : getStateRoot();
    if (opts['--state-root']) {
      process.env.ODDJOB_HOME = resolvedStateRoot;
    }
    const relay = await startBlindRelay({
      bind: opts['--bind'] || '127.0.0.1:47622',
      maxBodyMb: opts['--max-body-mb'] ? Number(opts['--max-body-mb']) : 256,
      tunnel: opts['--tunnel'] || '',
      stateRoot: resolvedStateRoot,
      logFile: opts['--log-file'] || null,
    });
    const shutdown = async () => {
      await relay.close();
      process.exit(0);
    };
    process.on('SIGINT', shutdown);
    process.on('SIGTERM', shutdown);
    return;
  }

  if (cmd === 'relay') {
    const sub = args[1];
    if (sub === 'install') {
      const { opts } = parseFlags(args.slice(2), {
        valueFlags: ['--bind', '--tunnel'],
        boolFlags: ['--dry-run'],
      });
      const out = await runRelayInstall({
        bind: opts['--bind'] || '127.0.0.1:47622',
        tunnel: opts['--tunnel'] || '',
        dryRun: Boolean(opts['--dry-run']),
      });
      process.stdout.write(JSON.stringify(out) + '\n');
      return;
    }
    if (sub === 'status') {
      process.stdout.write(JSON.stringify(runRelayStatus()) + '\n');
      return;
    }
    if (sub === 'uninstall') {
      const { opts } = parseFlags(args.slice(2), { boolFlags: ['--dry-run'] });
      process.stdout.write(JSON.stringify(await runRelayUninstall({ dryRun: Boolean(opts['--dry-run']) })) + '\n');
      return;
    }
    if (sub === 'export-cloudflare') {
      const { opts } = parseFlags(args.slice(2), { valueFlags: ['--dir', '--name'] });
      process.stdout.write(
        JSON.stringify(exportCloudflareRelay({ dir: opts['--dir'], name: opts['--name'] || 'oddjob-relay' })) + '\n'
      );
      return;
    }
    throw new Error(`Unknown relay subcommand: ${sub || ''}`);
  }

  if (cmd === 'worker-serve') {
    const { opts } = parseFlags(args.slice(1), {
      valueFlags: ['--bind', '--relay', '--token-file', '--root', '--slots', '--state-root', '--log-file'],
    });
    const resolvedStateRoot = opts['--state-root']
      ? path.resolve(expandTilde(opts['--state-root']))
      : getStateRoot();
    if (opts['--state-root']) {
      process.env.ODDJOB_HOME = resolvedStateRoot;
    }
    const ws = await startWorkerServer({
      bind: opts['--bind'] !== undefined ? opts['--bind'] : null,
      relay: opts['--relay'] !== undefined ? opts['--relay'] : null,
      tokenFile: opts['--token-file'] || null,
      root: opts['--root'] || null,
      slots: opts['--slots'] !== undefined ? Number(opts['--slots']) : null,
      logFile: opts['--log-file'] || null,
      stateRoot: resolvedStateRoot,
    });
    const shutdown = async () => {
      await ws.close();
      process.exit(0);
    };
    process.on('SIGINT', shutdown);
    process.on('SIGTERM', shutdown);
    return;
  }

  if (cmd === 'worker') {
    const sub = args[1];
    if (sub === 'pair') {
      const { opts, multi } = parseFlags(args.slice(2), {
        valueFlags: ['--relay', '--bind', '--slots', '--tags', '--ttl'],
        multiFlags: ['--lan-url'],
      });
      const lanUrls = multi['--lan-url'].flatMap((u) => u.split(',')).filter(Boolean);
      await runWorkerPair({
        relay: opts['--relay'] !== undefined ? opts['--relay'] : null,
        bind: opts['--bind'] !== undefined ? opts['--bind'] : null,
        bindExplicit: opts['--bind'] !== undefined,
        lanUrls,
        slots: opts['--slots'] !== undefined ? Number(opts['--slots']) : null,
        tags: opts['--tags'] !== undefined ? parseTags(opts['--tags']) : null,
        ttl: opts['--ttl'] !== undefined ? Number(opts['--ttl']) : 300,
      });
      return;
    }
    if (sub === 'install') {
      const { opts } = parseFlags(args.slice(2), {
        valueFlags: ['--bind', '--relay', '--slots', '--tags'],
        boolFlags: ['--dry-run'],
      });
      const out = await runWorkerInstall({
        bind: opts['--bind'] || 'private:47621',
        relay: opts['--relay'] || '',
        slots: opts['--slots'] ? Number(opts['--slots']) : 2,
        tags: parseTags(opts['--tags']),
        dryRun: Boolean(opts['--dry-run']),
      });
      process.stdout.write(JSON.stringify(out) + '\n');
      return;
    }
    if (sub === 'status') {
      process.stdout.write(JSON.stringify(runWorkerStatus()) + '\n');
      return;
    }
    if (sub === 'uninstall') {
      const { opts } = parseFlags(args.slice(2), { boolFlags: ['--dry-run'] });
      process.stdout.write(JSON.stringify(await runWorkerUninstall({ dryRun: Boolean(opts['--dry-run']) })) + '\n');
      return;
    }
    if (sub === 'peers') {
      process.stdout.write(JSON.stringify({ peers: loadAuthorizedPeers() }) + '\n');
      return;
    }
    throw new Error(`Unknown worker subcommand: ${sub || ''}`);
  }

  if (cmd === 'pair' || (cmd === 'target' && args[1] === 'pair')) {
    const rest = cmd === 'pair' ? args.slice(1) : args.slice(2);
    const { opts, positional } = parseFlags(rest, {
      valueFlags: ['--name', '--slots', '--tags'],
    });
    const pairCode = positional[0];
    if (!pairCode) throw new Error('Missing <PAIR_CODE>');
    await runTargetPair(pairCode, {
      name: opts['--name'],
      slots: opts['--slots'] !== undefined ? Number(opts['--slots']) : null,
      tags: opts['--tags'] !== undefined ? parseTags(opts['--tags']) : null,
    });
    return;
  }

  if (cmd === 'target' && args[1] === 'set-relay') {
    const name = args[2];
    const relayUrl = args[3];
    if (!name || !relayUrl) throw new Error('target set-relay requires <NAME> <RELAY_URL|none>');
    process.stdout.write(JSON.stringify(setTargetRelay(name, relayUrl)) + '\n');
    return;
  }

  if (cmd === 'target' && args[1] === 'remove') {
    const name = args[2];
    if (!name) throw new Error('target remove requires <NAME>');
    removeTarget(name);
    process.stdout.write(JSON.stringify({ status: 'removed', name }) + '\n');
    return;
  }

  if (cmd === 'targets') {
    const entries = loadTargets();
    const out = [];
    for (const name of Object.keys(entries).sort()) {
      const entry = entries[name];
      const target = {
        name,
        ...entry,
        slots: Math.max(1, Number(entry.slots) || 2),
        tags: Array.isArray(entry.tags) ? entry.tags : [],
      };
      const row = {
        name,
        url: target.url || '',
        slots: target.slots,
        tags: target.tags,
      };
      if (target.device_id) row.device_id = target.device_id;
      if (Array.isArray(target.lan_urls)) row.lan_urls = target.lan_urls;
      if (target.relay_url) row.relay_url = target.relay_url;
      if (target.fallback_url) row.fallback_url = target.fallback_url;
      try {
        const info = await pingTarget(target, { timeoutSec: 4 });
        row.online = true;
        row.transport = info._transport || (String(target.url || '').startsWith('ssh://') ? 'ssh' : 'lan');
        row.hostname = info.hostname || '';
        row.platform = info.platform || '';
        row.arch = info.arch || '';
        row.active_jobs = info.active_jobs ?? 0;
        row.slots = info.slots ?? target.slots;
        row.runners = info.runners || [];
        if (info._usedUrl) row.resolved_url = info._usedUrl;
      } catch (err) {
        row.online = false;
        row.error = err ? err.message : 'unreachable';
      }
      out.push(row);
    }
    process.stdout.write(JSON.stringify(out) + '\n');
    return;
  }

  if (cmd === 'launch') {
    const { opts, multi } = parseFlags(args.slice(1), {
      valueFlags: [
        '--job-id',
        '--repo',
        '--worktree',
        '--prompt-file',
        '--session-id',
        '--return-to',
        '--runner',
        '--model',
        '--effort',
        '--speed',
        '--timeout',
        '--verify',
        '--verify-retries',
        '--verify-timeout',
        '--target',
        '--token-file',
        '--jobs-dir',
        '--git-worktree',
      ],
      boolFlags: ['--new-worktree', '--include-dirty', '--skip-git-repo-check'],
      multiFlags: ['--extra-dir', '--collect'],
    });
    if (opts['--new-worktree']) {
      if (opts['--worktree']) throw new Error('--new-worktree cannot be combined with --worktree');
      opts['--worktree'] = 'auto';
    }
    if (!opts['--job-id']) throw new Error('Missing --job-id');
    if (!opts['--repo']) throw new Error('Missing --repo');
    if (!opts['--worktree']) throw new Error('Missing --worktree (or --new-worktree)');
    if (!opts['--prompt-file']) throw new Error('Missing --prompt-file');

    let resolvedTargetName = null;
    if (opts['--target']) {
      const resolved = await resolveTarget(opts['--target'], {
        tokenFileOverride: opts['--token-file'] || null,
      });
      resolvedTargetName = resolved.name;
    }

    const receipt = launchJob({
      jobId: opts['--job-id'],
      repo: opts['--repo'],
      worktree: opts['--worktree'],
      gitWorktree: opts['--git-worktree'] || null,
      promptFile: opts['--prompt-file'],
      runner: opts['--runner'] || 'codex',
      model: opts['--model'] || '',
      effort: opts['--effort'] || '',
      speed: opts['--speed'] || '',
      collect: multi['--collect'],
      includeDirty: Boolean(opts['--include-dirty']),
      timeout: opts['--timeout'] !== undefined ? Number(opts['--timeout']) : null,
      verify: opts['--verify'] || null,
      verifyRetries: opts['--verify-retries'] !== undefined ? Number(opts['--verify-retries']) : null,
      verifyTimeout: opts['--verify-timeout'] !== undefined ? Number(opts['--verify-timeout']) : 600,
      target: resolvedTargetName,
      tokenFile: opts['--token-file'] || null,
      extraDirs: multi['--extra-dir'],
      returnTo: opts['--return-to'] || 'wait',
      jobsDir: opts['--jobs-dir'] || null,
      skipGit: Boolean(opts['--skip-git-repo-check']),
    });
    process.stdout.write(JSON.stringify(receipt) + '\n');
    return;
  }

  if (cmd === 'wait') {
    const { opts, positional } = parseFlags(args.slice(1), { boolFlags: ['--brief'] });
    await waitJobs(positional, { brief: Boolean(opts['--brief']) });
    return;
  }

  if (cmd === 'status') {
    if (!args[1]) throw new Error('status requires JOB_DIR or JOB_ID');
    const out = await getJobStatus(args[1]);
    process.stdout.write(JSON.stringify(out) + '\n');
    return;
  }

  if (cmd === 'cancel') {
    if (!args[1]) throw new Error('cancel requires JOB_DIR or JOB_ID');
    const out = await cancelJob(args[1]);
    process.stdout.write(JSON.stringify(out) + '\n');
    return;
  }

  if (cmd === 'supervisor') {
    if (!args[1]) throw new Error('supervisor requires JOB_DIR');
    await runSupervisor(args[1]);
    return;
  }

  if (cmd === 'codex-notify') {
    if (!args[1] || !args[2]) throw new Error('codex-notify requires JOB_DIR PAYLOAD');
    const dir = path.resolve(expandTilde(args[1]));
    const parsed = JSON.parse(args[2]);
    writeJSONSecure(path.join(dir, 'codex_notify.json'), {
      payload: parsed,
      payload_raw: args[2],
      fired_at: Date.now() / 1000,
    });
    return;
  }

  throw new Error(`Unknown command: ${cmd}`);
}

const isMain = (() => {
  if (!process.argv[1]) return false;
  try {
    return fs.realpathSync(process.argv[1]) === fs.realpathSync(SCRIPT_PATH);
  } catch {
    return path.resolve(process.argv[1]) === path.resolve(SCRIPT_PATH);
  }
})();

if (isMain) {
  main().catch((err) => {
    process.stderr.write(`oddjob: ${err ? err.message : String(err)}\n`);
    process.exit(1);
  });
}
