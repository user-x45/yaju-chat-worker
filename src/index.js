import { DurableObject } from 'cloudflare:workers';

const DEFAULT_ROOM_NAME = 'global';
const DEFAULT_NICKNAME = '名無し野獣';
const MAX_NAME_LENGTH = 20;
const MAX_TEXT_LENGTH = 200;
const MAX_BODY_BYTES = 4096;
const DEFAULT_MAX_MESSAGES = 200;
const DEFAULT_FETCH_LIMIT = 80;
const MAX_FETCH_LIMIT = 100;
const DEFAULT_RATE_LIMIT_WINDOW_MS = 10_000;
const DEFAULT_RATE_LIMIT_MAX_POSTS = 5;
const DEFAULT_MIN_POST_INTERVAL_MS = 1_500;
const DEFAULT_DUPLICATE_WINDOW_MS = 10_000;
const DEFAULT_MAX_WS_CLIENTS = 200;
const DEFAULT_DELETE_RATE_LIMIT_MAX = 15;
const DEFAULT_DELETE_RATE_LIMIT_WINDOW_MS = 10_000;
const DEFAULT_FALLBACK_DELETED_WINDOW_MS = 10 * 60 * 1000;
const INTERNAL_CLIENT_KEY_HEADER = 'X-Yaju-Client-Key';
const DELETE_TOKEN_HEADER = 'X-Yaju-Delete-Token';
const DELETE_TOKEN_RE = /^[A-Za-z0-9_-]{32,128}$/;
const MESSAGE_ITEM_ROUTE_RE = /^\/api\/messages\/(\d+)$/;

const textEncoder = new TextEncoder();

const DEFAULT_ALLOWED_ORIGINS = [
  'https://yaju-2027.pages.dev',
  'https://*.yaju-2027.pages.dev',
  'http://localhost:8787',
  'http://127.0.0.1:8787',
  'http://localhost:8080',
  'http://127.0.0.1:8080',
];

function parsePositiveInt(value, fallback, min = 1, max = 100_000) {
  const num = Number.parseInt(String(value ?? ''), 10);
  if (!Number.isFinite(num) || num < min) return fallback;
  return Math.min(num, max);
}

function getAllowedOrigins(env) {
  const raw = env && typeof env.ALLOWED_ORIGINS === 'string' ? env.ALLOWED_ORIGINS : '';
  const list = raw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  return list.length > 0 ? list : DEFAULT_ALLOWED_ORIGINS;
}

function isOriginMatch(origin, pattern) {
  if (!origin || !pattern) return false;
  if (pattern === '*') return true;
  if (origin === pattern) return true;

  // サブドメインワイルドカード (例: https://*.yaju-2027.pages.dev)
  const wildcardPrefix = /^([a-z]+):\/\/\*\.([a-z0-9.-]+)$/i.exec(pattern);
  if (!wildcardPrefix) return false;

  let parsed;
  try {
    parsed = new URL(origin);
  } catch {
    return false;
  }
  const expectedScheme = `${wildcardPrefix[1].toLowerCase()}:`;
  const baseDomain = wildcardPrefix[2].toLowerCase();
  if (parsed.protocol !== expectedScheme) return false;
  if (parsed.port) return false;

  const host = parsed.hostname.toLowerCase();
  if (!host.endsWith(`.${baseDomain}`)) return false;
  const sub = host.slice(0, -(baseDomain.length + 1));
  return sub.length > 0 && /^[a-z0-9-]+(?:\.[a-z0-9-]+)*$/.test(sub);
}

export function isOriginAllowed(origin, env) {
  if (!origin) return true;
  const patterns = getAllowedOrigins(env);
  return patterns.some((pattern) => isOriginMatch(origin, pattern));
}

function buildCorsHeaders(origin, env) {
  const headers = new Headers();
  headers.set('Vary', 'Origin');
  if (origin && isOriginAllowed(origin, env)) {
    const patterns = getAllowedOrigins(env);
    headers.set('Access-Control-Allow-Origin', patterns.includes('*') ? '*' : origin);
    headers.set('Access-Control-Allow-Methods', 'GET, POST, DELETE, OPTIONS');
    headers.set('Access-Control-Allow-Headers', 'Content-Type, X-Yaju-Delete-Token');
    headers.set('Access-Control-Expose-Headers', 'Retry-After');
    headers.set('Access-Control-Max-Age', '86400');
  }
  return headers;
}

function applySecurityHeaders(headers) {
  headers.set('X-Content-Type-Options', 'nosniff');
  headers.set('Cache-Control', 'no-store');
  headers.set('Referrer-Policy', 'no-referrer');
  headers.set('X-Frame-Options', 'DENY');
  return headers;
}

function jsonResponse(body, status, origin, env, extraHeaders = {}) {
  const headers = buildCorsHeaders(origin, env);
  applySecurityHeaders(headers);
  headers.set('Content-Type', 'application/json; charset=utf-8');
  for (const [k, v] of Object.entries(extraHeaders)) {
    headers.set(k, String(v));
  }
  return new Response(JSON.stringify(body), { status, headers });
}

export function sanitizeText(value, maxLength) {
  if (typeof value !== 'string') return '';
  // 制御文字・双方向制御文字・BOMを除去し、改行・タブをスペースに正規化
  const cleaned = value
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\u202A-\u202E\u2066-\u2069\uFEFF]/g, '')
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/ {3,}/g, '  ')
    .trim();

  const chars = Array.from(cleaned);
  if (chars.length > maxLength) {
    return null;
  }
  return cleaned;
}

async function sha256Hex(input) {
  const digest = await crypto.subtle.digest('SHA-256', textEncoder.encode(input));
  const bytes = new Uint8Array(digest);
  let hex = '';
  for (let i = 0; i < bytes.length; i += 1) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

async function computeClientKey(request, env) {
  const ip = request.headers.get('CF-Connecting-IP') || 'local';
  const salt = env && typeof env.IP_HASH_SALT === 'string' && env.IP_HASH_SALT
    ? env.IP_HASH_SALT
    : 'yaju-chat-rate-limit-v1';
  const hex = await sha256Hex(`${salt}|${ip}`);
  return hex.slice(0, 24);
}

async function computeSenderTag(clientKey, clientId) {
  const seed = typeof clientId === 'string' && /^[a-zA-Z0-9_-]{8,64}$/.test(clientId)
    ? `cid:${clientId}`
    : `ck:${clientKey}`;
  const hex = await sha256Hex(`tag|${seed}`);
  return hex.slice(0, 6);
}

async function hashDeleteToken(token) {
  return sha256Hex(`yaju-del-v1|${token}`);
}

function timingSafeEqualStr(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const ab = textEncoder.encode(a);
  const bb = textEncoder.encode(b);
  if (ab.length !== bb.length) return false;
  let diff = 0;
  for (let i = 0; i < ab.length; i += 1) {
    diff |= ab[i] ^ bb[i];
  }
  return diff === 0;
}

function parseMessageId(raw) {
  if (!/^\d+$/.test(String(raw ?? ''))) return null;
  const id = Number(raw);
  if (!Number.isSafeInteger(id) || id < 1) return null;
  return id;
}

async function readJsonBodyWithLimit(request, maxBytes = MAX_BODY_BYTES) {
  const contentLengthHeader = request.headers.get('Content-Length');
  if (contentLengthHeader) {
    const declared = Number.parseInt(contentLengthHeader, 10);
    if (Number.isFinite(declared) && declared > maxBytes) {
      return { ok: false, status: 413, code: 'PAYLOAD_TOO_LARGE', error: '送信データが大きすぎます。' };
    }
  }

  let rawBytes;
  if (request.body && typeof request.body.getReader === 'function') {
    const reader = request.body.getReader();
    const chunks = [];
    let total = 0;
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        try {
          await reader.cancel();
        } catch {
          // ignore
        }
        return { ok: false, status: 413, code: 'PAYLOAD_TOO_LARGE', error: '送信データが大きすぎます。' };
      }
      chunks.push(value);
    }
    rawBytes = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      rawBytes.set(chunk, offset);
      offset += chunk.byteLength;
    }
  } else {
    const ab = await request.arrayBuffer();
    if (ab.byteLength > maxBytes) {
      return { ok: false, status: 413, code: 'PAYLOAD_TOO_LARGE', error: '送信データが大きすぎます。' };
    }
    rawBytes = new Uint8Array(ab);
  }

  const text = new TextDecoder('utf-8', { fatal: false }).decode(rawBytes);
  try {
    const data = JSON.parse(text);
    if (!data || typeof data !== 'object' || Array.isArray(data)) {
      return { ok: false, status: 400, code: 'INVALID_JSON', error: 'JSONオブジェクトを送信してください。' };
    }
    return { ok: true, data };
  } catch {
    return { ok: false, status: 400, code: 'INVALID_JSON', error: 'JSON形式が正しくありません。' };
  }
}

export class YajuChatRoom extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.env = env || {};
    this.sql = ctx.storage.sql;
    this.lastRateCleanup = 0;
    this.sessions = new Map();

    ctx.blockConcurrencyWhile(async () => {
      this.sql.exec(`
        CREATE TABLE IF NOT EXISTS messages (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          name TEXT NOT NULL,
          text TEXT NOT NULL,
          sender_tag TEXT NOT NULL,
          created_at INTEGER NOT NULL,
          delete_token_hash TEXT
        )
      `);
      // 既存SQLiteデータベース向けの安全なカラム追加
      const columns = this.sql.exec('PRAGMA table_info(messages)').toArray();
      if (!columns.some((col) => col && col.name === 'delete_token_hash')) {
        this.sql.exec('ALTER TABLE messages ADD COLUMN delete_token_hash TEXT');
      }
      this.sql.exec(`
        CREATE INDEX IF NOT EXISTS idx_messages_created_at ON messages (created_at DESC)
      `);
      this.sql.exec(`
        CREATE TABLE IF NOT EXISTS deleted_messages (
          seq INTEGER PRIMARY KEY AUTOINCREMENT,
          message_id INTEGER NOT NULL,
          deleted_at INTEGER NOT NULL
        )
      `);
      this.sql.exec(`
        CREATE INDEX IF NOT EXISTS idx_deleted_messages_deleted_at ON deleted_messages (deleted_at DESC)
      `);
      this.sql.exec(`
        CREATE TABLE IF NOT EXISTS rate_limits (
          client_key TEXT PRIMARY KEY,
          state TEXT NOT NULL,
          updated_at INTEGER NOT NULL
        )
      `);
    });

    if (typeof this.ctx.getWebSockets === 'function') {
      for (const ws of this.ctx.getWebSockets()) {
        const attachment = typeof ws.deserializeAttachment === 'function'
          ? ws.deserializeAttachment()
          : null;
        if (attachment && typeof attachment === 'object') {
          this.sessions.set(ws, attachment);
        }
      }
    }

    if (
      typeof this.ctx.setWebSocketAutoResponse === 'function' &&
      typeof WebSocketRequestResponsePair === 'function'
    ) {
      this.ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair('ping', 'pong'));
    }
  }

  getLimits() {
    return {
      maxMessages: parsePositiveInt(this.env.MAX_MESSAGES, DEFAULT_MAX_MESSAGES, 10, 2000),
      rateWindowMs: parsePositiveInt(this.env.RATE_LIMIT_WINDOW_MS, DEFAULT_RATE_LIMIT_WINDOW_MS, 1000, 300_000),
      rateMaxPosts: parsePositiveInt(this.env.RATE_LIMIT_MAX_POSTS, DEFAULT_RATE_LIMIT_MAX_POSTS, 1, 60),
      minPostIntervalMs: parsePositiveInt(this.env.MIN_POST_INTERVAL_MS, DEFAULT_MIN_POST_INTERVAL_MS, 0, 60_000),
      maxWsClients: parsePositiveInt(this.env.MAX_WS_CLIENTS, DEFAULT_MAX_WS_CLIENTS, 1, 2000),
      deleteRateMax: parsePositiveInt(this.env.DELETE_RATE_LIMIT_MAX, DEFAULT_DELETE_RATE_LIMIT_MAX, 1, 120),
      deleteRateWindowMs: parsePositiveInt(this.env.DELETE_RATE_LIMIT_WINDOW_MS, DEFAULT_DELETE_RATE_LIMIT_WINDOW_MS, 1000, 300_000),
    };
  }

  getOnlineCount(excludeWs = null) {
    if (typeof this.ctx.getWebSockets === 'function') {
      return this.ctx
        .getWebSockets()
        .filter(
          (ws) =>
            ws !== excludeWs &&
            (typeof ws.readyState !== 'number' || ws.readyState === 1) &&
            this.isSocketActive(ws)
        )
        .length;
    }
    let count = 0;
    for (const ws of this.sessions.keys()) {
      if (ws !== excludeWs && this.isSocketActive(ws)) count += 1;
    }
    return count;
  }

  isSocketActive(ws) {
    const session = this.sessions.get(ws) || (typeof ws.deserializeAttachment === 'function' ? ws.deserializeAttachment() : null);
    if (session && session.active === false) return false;
    return true;
  }

  markSocketInactive(ws, reason = 'inactive') {
    const session = this.sessions.get(ws) || (typeof ws.deserializeAttachment === 'function' ? ws.deserializeAttachment() : null);
    const wasActive = !(session && session.active === false);
    const next = { ...(session || {}), active: false };
    if (typeof ws.serializeAttachment === 'function') {
      try {
        ws.serializeAttachment(next);
      } catch {
        // ignore
      }
    }
    this.sessions.delete(ws);
    if (wasActive) {
      this.broadcast({ type: 'presence', online: this.getOnlineCount(ws) }, ws);
    }
    try {
      ws.close(1000, reason);
    } catch {
      // ignore
    }
  }

  getMessages({ after = 0, limit = DEFAULT_FETCH_LIMIT } = {}) {
    const safeLimit = Math.max(1, Math.min(MAX_FETCH_LIMIT, Number.parseInt(String(limit), 10) || DEFAULT_FETCH_LIMIT));
    const safeAfter = Math.max(0, Number.parseInt(String(after), 10) || 0);

    let rows;
    if (safeAfter > 0) {
      rows = this.sql
        .exec(
          `SELECT id, name, text, sender_tag, created_at
           FROM messages
           WHERE id > ?
           ORDER BY id ASC
           LIMIT ?`,
          safeAfter,
          safeLimit
        )
        .toArray();
    } else {
      rows = this.sql
        .exec(
          `SELECT id, name, text, sender_tag, created_at
           FROM (
             SELECT id, name, text, sender_tag, created_at
             FROM messages
             ORDER BY id DESC
             LIMIT ?
           )
           ORDER BY id ASC`,
          safeLimit
        )
        .toArray();
    }

    return rows.map((row) => ({
      id: Number(row.id),
      name: String(row.name),
      text: String(row.text),
      senderTag: String(row.sender_tag),
      createdAt: Number(row.created_at),
    }));
  }

  getLatestDeletedSeq() {
    const row = this.sql.exec('SELECT MAX(seq) AS max_seq FROM deleted_messages').toArray()[0];
    return row && row.max_seq !== null && row.max_seq !== undefined ? Number(row.max_seq) : 0;
  }

  getDeletedIds({ afterDeleted = null, hasAfter = false } = {}) {
    const latestSeq = this.getLatestDeletedSeq();
    const maxItems = Math.max(DEFAULT_MAX_MESSAGES, this.getLimits().maxMessages);

    if (afterDeleted !== null) {
      const safeSeq = Math.max(0, Number.parseInt(String(afterDeleted), 10) || 0);
      const rows = this.sql
        .exec(
          `SELECT seq, message_id
           FROM deleted_messages
           WHERE seq > ?
           ORDER BY seq ASC
           LIMIT ?`,
          safeSeq,
          maxItems
        )
        .toArray();
      const seen = new Set();
      const deletedIds = [];
      for (const row of rows) {
        const id = Number(row.message_id);
        if (Number.isFinite(id) && !seen.has(id)) {
          seen.add(id);
          deletedIds.push(id);
        }
      }
      const nextSeq = rows.length > 0 ? Number(rows[rows.length - 1].seq) : Math.max(safeSeq, latestSeq);
      return { deletedIds, deletedSeq: nextSeq };
    }

    if (hasAfter) {
      const since = Date.now() - DEFAULT_FALLBACK_DELETED_WINDOW_MS;
      const rows = this.sql
        .exec(
          `SELECT message_id
           FROM deleted_messages
           WHERE deleted_at >= ?
           ORDER BY seq DESC
           LIMIT ?`,
          since,
          maxItems
        )
        .toArray();
      const seen = new Set();
      const deletedIds = [];
      for (const row of rows) {
        const id = Number(row.message_id);
        if (Number.isFinite(id) && !seen.has(id)) {
          seen.add(id);
          deletedIds.push(id);
        }
      }
      return { deletedIds, deletedSeq: latestSeq };
    }

    return { deletedIds: [], deletedSeq: latestSeq };
  }

  cleanupRateState(now, windowMs) {
    const limits = this.getLimits();
    const maxAge = Math.max(
      windowMs,
      limits.deleteRateWindowMs,
      DEFAULT_DUPLICATE_WINDOW_MS,
      limits.minPostIntervalMs
    ) * 2;
    if (now - this.lastRateCleanup < 30_000) return;
    this.lastRateCleanup = now;
    this.sql.exec('DELETE FROM rate_limits WHERE updated_at < ?', now - maxAge);
  }

  checkRateLimit(clientKey, text, now) {
    const { rateWindowMs, rateMaxPosts, minPostIntervalMs } = this.getLimits();
    this.cleanupRateState(now, rateWindowMs);

    const row = this.sql.exec('SELECT state FROM rate_limits WHERE client_key = ?', clientKey).toArray()[0];
    const entry = row ? JSON.parse(row.state) : {
      timestamps: [],
      lastAt: 0,
      lastText: '',
      lastTextAt: 0,
    };

    entry.timestamps = entry.timestamps.filter((ts) => now - ts < rateWindowMs);

    if (minPostIntervalMs > 0 && entry.lastAt > 0) {
      const waitMs = minPostIntervalMs - (now - entry.lastAt);
      if (waitMs > 0) {
        const retryAfterSec = Math.max(1, Math.ceil(waitMs / 1000));
        return {
          ok: false,
          status: 429,
          code: 'RATE_LIMIT_INTERVAL',
          retryAfterSec,
          error: `連続投稿は ${retryAfterSec} 秒待ってください。`,
        };
      }
    }

    if (entry.timestamps.length >= rateMaxPosts) {
      const oldest = entry.timestamps[0];
      const waitMs = Math.max(1000, rateWindowMs - (now - oldest));
      const retryAfterSec = Math.max(1, Math.ceil(waitMs / 1000));
      return {
        ok: false,
        status: 429,
        code: 'RATE_LIMIT_WINDOW',
        retryAfterSec,
        error: `投稿回数が多すぎます。${retryAfterSec} 秒ほど待ってから再送信してください。`,
      };
    }

    if (entry.lastText === text && now - entry.lastTextAt < DEFAULT_DUPLICATE_WINDOW_MS) {
      const retryAfterSec = Math.max(1, Math.ceil((DEFAULT_DUPLICATE_WINDOW_MS - (now - entry.lastTextAt)) / 1000));
      return {
        ok: false,
        status: 429,
        code: 'DUPLICATE_MESSAGE',
        retryAfterSec,
        error: '同じ内容の連続投稿はできません。',
      };
    }

    entry.timestamps.push(now);
    entry.lastAt = now;
    entry.lastText = text;
    entry.lastTextAt = now;
    this.sql.exec(
      `INSERT INTO rate_limits (client_key, state, updated_at) VALUES (?, ?, ?)
       ON CONFLICT(client_key) DO UPDATE SET state = excluded.state, updated_at = excluded.updated_at`,
      clientKey, JSON.stringify(entry), now
    );

    return { ok: true };
  }

  checkDeleteRateLimit(clientKey, now) {
    const { deleteRateMax, deleteRateWindowMs } = this.getLimits();
    this.cleanupRateState(now, deleteRateWindowMs);
    const storageKey = `del:${clientKey}`;
    const row = this.sql.exec('SELECT state FROM rate_limits WHERE client_key = ?', storageKey).toArray()[0];
    const entry = row ? JSON.parse(row.state) : { timestamps: [] };
    const timestamps = Array.isArray(entry.timestamps)
      ? entry.timestamps.filter((ts) => now - ts < deleteRateWindowMs)
      : [];

    if (timestamps.length >= deleteRateMax) {
      const oldest = timestamps[0];
      const waitMs = Math.max(1000, deleteRateWindowMs - (now - oldest));
      const retryAfterSec = Math.max(1, Math.ceil(waitMs / 1000));
      return {
        ok: false,
        status: 429,
        code: 'DELETE_RATE_LIMIT',
        retryAfterSec,
        error: `削除操作が多すぎます。${retryAfterSec} 秒ほど待ってください。`,
      };
    }

    timestamps.push(now);
    this.sql.exec(
      `INSERT INTO rate_limits (client_key, state, updated_at) VALUES (?, ?, ?)
       ON CONFLICT(client_key) DO UPDATE SET state = excluded.state, updated_at = excluded.updated_at`,
      storageKey,
      JSON.stringify({ timestamps }),
      now
    );
    return { ok: true };
  }

  async submitMessage(payload, clientKey) {
    const rawName = payload.name ?? '';
    if (typeof rawName !== 'string') {
      return { ok: false, status: 400, code: 'INVALID_NAME', error: '名前は文字列で指定してください。' };
    }
    const cleanName = sanitizeText(rawName, MAX_NAME_LENGTH);
    if (cleanName === null) {
      return {
        ok: false,
        status: 400,
        code: 'NAME_TOO_LONG',
        error: `名前は ${MAX_NAME_LENGTH} 文字以内にしてください。`,
      };
    }
    const name = cleanName || DEFAULT_NICKNAME;

    if (typeof payload.text !== 'string') {
      return { ok: false, status: 400, code: 'INVALID_TEXT', error: 'メッセージを入力してください。' };
    }
    const cleanText = sanitizeText(payload.text, MAX_TEXT_LENGTH);
    if (cleanText === null) {
      return {
        ok: false,
        status: 400,
        code: 'TEXT_TOO_LONG',
        error: `メッセージは ${MAX_TEXT_LENGTH} 文字以内にしてください。`,
      };
    }
    if (!cleanText) {
      return { ok: false, status: 400, code: 'EMPTY_TEXT', error: 'メッセージを入力してください。' };
    }

    let deleteTokenHash = null;
    if (payload.deleteToken !== undefined && payload.deleteToken !== null && payload.deleteToken !== '') {
      if (typeof payload.deleteToken !== 'string' || !DELETE_TOKEN_RE.test(payload.deleteToken)) {
        return {
          ok: false,
          status: 400,
          code: 'INVALID_DELETE_TOKEN',
          error: '削除トークンの形式が正しくありません。',
        };
      }
      deleteTokenHash = await hashDeleteToken(payload.deleteToken);
    }

    const senderTag = await computeSenderTag(clientKey || 'local', payload.clientId);
    const messageHash = await sha256Hex(cleanText);
    const now = Date.now();
    const rate = this.checkRateLimit(clientKey || 'local', messageHash, now);
    if (!rate.ok) {
      return rate;
    }

    const { maxMessages } = this.getLimits();

    this.sql.exec(
      `INSERT INTO messages (name, text, sender_tag, created_at, delete_token_hash) VALUES (?, ?, ?, ?, ?)`,
      name,
      cleanText,
      senderTag,
      now,
      deleteTokenHash
    );
    const inserted = this.sql.exec(`SELECT last_insert_rowid() AS id`).one();
    const id = Number(inserted.id);

    this.sql.exec(
      `DELETE FROM messages
       WHERE id NOT IN (
         SELECT id FROM messages ORDER BY id DESC LIMIT ?
       )`,
      maxMessages
    );

    const message = { id, name, text: cleanText, senderTag, createdAt: now };
    const online = this.getOnlineCount();
    this.broadcast({ type: 'message', message, online });

    return { ok: true, message, online };
  }

  async deleteMessage(messageId, rawDeleteToken, clientKey) {
    const now = Date.now();
    const rate = this.checkDeleteRateLimit(clientKey || 'local', now);
    if (!rate.ok) {
      return rate;
    }

    if (typeof rawDeleteToken !== 'string' || rawDeleteToken.length === 0) {
      return {
        ok: false,
        status: 401,
        code: 'MISSING_DELETE_TOKEN',
        error: '削除に必要な認証情報がありません。',
      };
    }
    if (!DELETE_TOKEN_RE.test(rawDeleteToken)) {
      return {
        ok: false,
        status: 403,
        code: 'DELETE_FORBIDDEN',
        error: 'このメッセージを削除する権限がありません。',
      };
    }

    const row = this.sql
      .exec('SELECT id, delete_token_hash FROM messages WHERE id = ?', messageId)
      .toArray()[0];
    if (!row) {
      return {
        ok: false,
        status: 404,
        code: 'MESSAGE_NOT_FOUND',
        error: '指定されたメッセージが見つかりません。',
      };
    }

    const storedHash = row.delete_token_hash;
    if (typeof storedHash !== 'string' || storedHash.length === 0) {
      return {
        ok: false,
        status: 403,
        code: 'DELETE_FORBIDDEN',
        error: 'このメッセージは削除できません。',
      };
    }

    const providedHash = await hashDeleteToken(rawDeleteToken);
    if (!timingSafeEqualStr(storedHash, providedHash)) {
      return {
        ok: false,
        status: 403,
        code: 'DELETE_FORBIDDEN',
        error: '本人が投稿したメッセージのみ削除できます。',
      };
    }

    this.sql.exec('DELETE FROM messages WHERE id = ?', messageId);
    this.sql.exec(
      'INSERT INTO deleted_messages (message_id, deleted_at) VALUES (?, ?)',
      messageId,
      now
    );
    const inserted = this.sql.exec('SELECT last_insert_rowid() AS seq').one();
    const deletedSeq = Number(inserted.seq);

    const maxTombstones = Math.max(DEFAULT_MAX_MESSAGES * 2, this.getLimits().maxMessages * 2);
    this.sql.exec(
      `DELETE FROM deleted_messages
       WHERE seq NOT IN (
         SELECT seq FROM deleted_messages ORDER BY seq DESC LIMIT ?
       )`,
      maxTombstones
    );

    const online = this.getOnlineCount();
    this.broadcast({ type: 'delete', id: messageId, deletedSeq, online });

    return { ok: true, id: messageId, deletedSeq, online };
  }

  broadcast(payload, excludeWs = null) {
    const encoded = JSON.stringify(payload);
    const sockets = typeof this.ctx.getWebSockets === 'function'
      ? this.ctx.getWebSockets()
      : Array.from(this.sessions.keys());

    for (const ws of sockets) {
      if ((excludeWs && ws === excludeWs) || !this.isSocketActive(ws)) continue;
      try {
        ws.send(encoded);
      } catch {
        this.sessions.delete(ws);
        try {
          ws.close(1011, 'send failed');
        } catch {
          // ignore
        }
      }
    }
  }

  async fetch(request) {
    const url = new URL(request.url);
    const origin = request.headers.get('Origin') || '';
    const clientKey = request.headers.get(INTERNAL_CLIENT_KEY_HEADER) || 'local';

    if (url.pathname === '/ws') {
      if ((request.headers.get('Upgrade') || '').toLowerCase() !== 'websocket') {
        return jsonResponse(
          { ok: false, error: 'WebSocketアップグレードが必要です。' },
          426,
          origin,
          this.env
        );
      }

      const { maxWsClients } = this.getLimits();
      if (this.getOnlineCount() >= maxWsClients) {
        return jsonResponse(
          { ok: false, code: 'ROOM_FULL', error: '現在チャットルームが満員です。しばらく待ってからお試しください。' },
          503,
          origin,
          this.env
        );
      }

      const pair = new WebSocketPair();
      const [client, server] = Object.values(pair);

      this.ctx.acceptWebSocket(server);
      const attachment = {
        sid: crypto.randomUUID(),
        clientKey,
        connectedAt: Date.now(),
        active: true,
      };
      if (typeof server.serializeAttachment === 'function') {
        server.serializeAttachment(attachment);
      }
      this.sessions.set(server, attachment);

      const messages = this.getMessages({ limit: DEFAULT_FETCH_LIMIT });
      const deletedSeq = this.getLatestDeletedSeq();
      const online = this.getOnlineCount();
      try {
        server.send(
          JSON.stringify({
            type: 'init',
            messages,
            online,
            latestId: messages.length > 0 ? messages[messages.length - 1].id : 0,
            deletedSeq,
            serverTime: Date.now(),
          })
        );
      } catch {
        this.sessions.delete(server);
      }
      this.broadcast({ type: 'presence', online }, server);

      return new Response(null, { status: 101, webSocket: client });
    }

    if (url.pathname === '/api/health' || url.pathname === '/') {
      const online = this.getOnlineCount();
      return jsonResponse(
        {
          ok: true,
          service: 'yaju-chat-worker',
          protocol: ['websocket', 'http'],
          online,
          limits: {
            maxNameLength: MAX_NAME_LENGTH,
            maxTextLength: MAX_TEXT_LENGTH,
            maxMessages: this.getLimits().maxMessages,
          },
          serverTime: Date.now(),
        },
        200,
        origin,
        this.env
      );
    }

    if (url.pathname === '/api/messages' && request.method === 'GET') {
      const hasAfter = url.searchParams.has('after') && (Number.parseInt(url.searchParams.get('after') || '0', 10) || 0) > 0;
      const after = url.searchParams.get('after') || '0';
      const afterDeleted = url.searchParams.has('afterDeleted')
        ? url.searchParams.get('afterDeleted')
        : null;
      const limit = url.searchParams.get('limit') || String(DEFAULT_FETCH_LIMIT);
      const messages = this.getMessages({ after, limit });
      const { deletedIds, deletedSeq } = this.getDeletedIds({ afterDeleted, hasAfter });
      const latestId = messages.length > 0
        ? messages[messages.length - 1].id
        : Math.max(0, Number.parseInt(after, 10) || 0);
      return jsonResponse(
        {
          ok: true,
          messages,
          deletedIds,
          deletedSeq,
          latestId,
          online: this.getOnlineCount(),
          serverTime: Date.now(),
        },
        200,
        origin,
        this.env
      );
    }

    if (url.pathname === '/api/messages' && request.method === 'POST') {
      const contentType = (request.headers.get('Content-Type') || '').toLowerCase();
      if (!contentType.includes('application/json')) {
        return jsonResponse(
          { ok: false, code: 'UNSUPPORTED_MEDIA_TYPE', error: 'Content-Type は application/json にしてください。' },
          415,
          origin,
          this.env
        );
      }

      const parsed = await readJsonBodyWithLimit(request, MAX_BODY_BYTES);
      if (!parsed.ok) {
        return jsonResponse(
          { ok: false, code: parsed.code, error: parsed.error },
          parsed.status,
          origin,
          this.env
        );
      }

      const result = await this.submitMessage(parsed.data, clientKey);
      if (!result.ok) {
        const extraHeaders = result.retryAfterSec ? { 'Retry-After': result.retryAfterSec } : {};
        return jsonResponse(
          { ok: false, code: result.code, error: result.error },
          result.status,
          origin,
          this.env,
          extraHeaders
        );
      }

      return jsonResponse(
        { ok: true, message: result.message, online: result.online },
        201,
        origin,
        this.env
      );
    }

    const deleteMatch = MESSAGE_ITEM_ROUTE_RE.exec(url.pathname);
    if (deleteMatch && request.method === 'DELETE') {
      const messageId = parseMessageId(deleteMatch[1]);
      if (messageId === null) {
        return jsonResponse(
          { ok: false, code: 'INVALID_MESSAGE_ID', error: 'メッセージIDが正しくありません。' },
          400,
          origin,
          this.env
        );
      }

      const rawToken = (request.headers.get(DELETE_TOKEN_HEADER) || '').trim();
      const result = await this.deleteMessage(messageId, rawToken, clientKey);
      if (!result.ok) {
        const extraHeaders = result.retryAfterSec ? { 'Retry-After': result.retryAfterSec } : {};
        return jsonResponse(
          { ok: false, code: result.code, error: result.error },
          result.status,
          origin,
          this.env,
          extraHeaders
        );
      }

      return jsonResponse(
        { ok: true, id: result.id, deletedSeq: result.deletedSeq, online: result.online },
        200,
        origin,
        this.env
      );
    }

    return jsonResponse({ ok: false, error: 'Not Found' }, 404, origin, this.env);
  }

  async webSocketMessage(ws, rawMessage) {
    let text;
    if (typeof rawMessage === 'string') {
      text = rawMessage;
    } else if (rawMessage instanceof ArrayBuffer) {
      if (rawMessage.byteLength > MAX_BODY_BYTES) {
        ws.send(JSON.stringify({ type: 'error', code: 'PAYLOAD_TOO_LARGE', message: '送信データが大きすぎます。' }));
        return;
      }
      text = new TextDecoder('utf-8', { fatal: false }).decode(new Uint8Array(rawMessage));
    } else {
      return;
    }

    if (textEncoder.encode(text).byteLength > MAX_BODY_BYTES) {
      ws.send(JSON.stringify({ type: 'error', code: 'PAYLOAD_TOO_LARGE', message: '送信データが大きすぎます。' }));
      return;
    }

    if (text === 'ping') {
      ws.send('pong');
      return;
    }

    let payload;
    try {
      payload = JSON.parse(text);
    } catch {
      ws.send(JSON.stringify({ type: 'error', code: 'INVALID_JSON', message: 'JSON形式が正しくありません。' }));
      return;
    }

    if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
      ws.send(JSON.stringify({ type: 'error', code: 'INVALID_JSON', message: '不正なリクエストです。' }));
      return;
    }

    if (payload.type === 'ping') {
      ws.send(JSON.stringify({ type: 'pong', serverTime: Date.now() }));
      return;
    }

    if (payload.type === 'inactive') {
      this.markSocketInactive(ws, 'inactive');
      return;
    }

    if (payload.type !== 'message') {
      ws.send(JSON.stringify({ type: 'error', code: 'UNKNOWN_TYPE', message: '未対応のメッセージ種別です。' }));
      return;
    }

    const session = this.sessions.get(ws) || (typeof ws.deserializeAttachment === 'function' ? ws.deserializeAttachment() : null);
    const clientKey = session && session.clientKey ? session.clientKey : 'local';

    const result = await this.submitMessage(payload, clientKey);
    if (!result.ok) {
      try {
        ws.send(
          JSON.stringify({
            type: 'error',
            code: result.code,
            message: result.error,
            retryAfterSec: result.retryAfterSec || 0,
          })
        );
      } catch {
        // ignore
      }
    }
  }

  async webSocketClose(ws, code, reason) {
    const wasActive = this.isSocketActive(ws);
    this.sessions.delete(ws);
    try {
      ws.close(code, reason);
    } catch {
      // ignore
    }
    if (wasActive) {
      this.broadcast({ type: 'presence', online: this.getOnlineCount(ws) }, ws);
    }
  }

  async webSocketError(ws) {
    const wasActive = this.isSocketActive(ws);
    this.sessions.delete(ws);
    try {
      ws.close(1011, 'socket error');
    } catch {
      // ignore
    }
    if (wasActive) {
      this.broadcast({ type: 'presence', online: this.getOnlineCount(ws) }, ws);
    }
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const origin = request.headers.get('Origin') || '';

    if (request.method === 'OPTIONS') {
      if (origin && !isOriginAllowed(origin, env)) {
        return jsonResponse(
          { ok: false, code: 'CORS_FORBIDDEN', error: 'このオリジンからのアクセスは許可されていません。' },
          403,
          '',
          env
        );
      }
      const headers = buildCorsHeaders(origin, env);
      applySecurityHeaders(headers);
      return new Response(null, { status: 204, headers });
    }

    if (origin && !isOriginAllowed(origin, env)) {
      return jsonResponse(
        { ok: false, code: 'CORS_FORBIDDEN', error: 'このオリジンからのアクセスは許可されていません。' },
        403,
        '',
        env
      );
    }

    const allowedRoutes = new Set(['/', '/api/health', '/api/messages', '/ws']);
    const isMessageItemRoute = MESSAGE_ITEM_ROUTE_RE.test(url.pathname) && request.method === 'DELETE';
    if (!allowedRoutes.has(url.pathname) && !isMessageItemRoute) {
      return jsonResponse({ ok: false, error: 'Not Found' }, 404, origin, env);
    }

    if (!env || !env.YAJU_CHAT) {
      return jsonResponse(
        { ok: false, code: 'MISSING_BINDING', error: 'Durable Object バインディング YAJU_CHAT が未設定です。' },
        500,
        origin,
        env
      );
    }

    const clientKey = await computeClientKey(request, env);
    const forwardedHeaders = new Headers(request.headers);
    // 外部からの偽装ヘッダを必ず上書き
    forwardedHeaders.set(INTERNAL_CLIENT_KEY_HEADER, clientKey);

    const requestInit = {
      method: request.method,
      headers: forwardedHeaders,
    };
    if (request.method !== 'GET' && request.method !== 'HEAD' && request.body) {
      requestInit.body = request.body;
      requestInit.duplex = 'half';
    }
    const forwardedRequest = new Request(request.url, requestInit);

    const roomId = env.YAJU_CHAT.idFromName(DEFAULT_ROOM_NAME);
    const stub = env.YAJU_CHAT.get(roomId);
    return stub.fetch(forwardedRequest);
  },
};
