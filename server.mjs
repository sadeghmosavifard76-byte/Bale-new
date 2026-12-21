/**
 * سرور اختصاصی و سبک «امپراطور چرم» (Docker-Ready · Zero External Dependencies)
 *
 * امکانات:
 * 1. سرو مستقیم وب‌سایت کامل امپراطور چرم از پوشه web/ با هدرهای امنیتی استاندارد
 * 2. ارائه API همگام‌سازی REST v1 برای اتصال همزمان وب‌سایت و اپلیکیشن اندروید:
 *    - GET  /api/v1/health
 *    - POST /api/v1/auth/login
 *    - GET  /api/v1/sync/snapshot
 *    - PUT  /api/v1/sync/snapshot   (قفل نسخه خوش‌بینانه rev + حفظ بایگانی + لاگ ممیزی append-only)
 *    - POST /api/v1/link-orders     (عمومی با Rate-Limit و اعتبارسنجی عکس Base64، بدون افشای سفارش دیگران)
 *    - GET  /api/v1/link-orders     (نیازمند ورود)
 *    - GET  /api/v1/backups         (فقط مدیر)
 *    - POST /api/v1/backups         (فقط مدیر — بکاپ روزانه اتمیک روی دیسک)
 * 3. ذخیره‌سازی ایمن و اتمیک داده‌ها روی Docker Volume (/data/db.json)
 */

import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { createAccountsStore } from './accounts.mjs';
import { createAuditLogger } from './auditLog.mjs';
import {
  canSuperviseChats,
  canViewStaffReport,
  checkDmThreadAccess,
  filterPrivateDmsForUser,
  getDmMessagesForThread,
  getChatCacheScopeToken,
} from './chatSecurity.mjs';
import { createChatAttachmentStore } from './chatAttachments.mjs';
import { computeStaffManagementReport } from './staffAnalytics.mjs';
import { createSupervisor } from './aiSupervisor.mjs';
import { createProductPhotoStore, canProductPhoto } from './productPhotos.mjs';
import zlib from 'node:zlib';
import { fileURLToPath } from 'node:url';
import {
  getSupabaseConfig,
  checkSupabaseHealth,
  extractSupabaseCustomers,
  normalizeIranPhone,
} from './supabaseCustomers.mjs';
import {
  canRole,
  deriveCustomRules,
  normalizeRoleName,
  sanitizeLinkOrderForRole,
  filterPublicSnapshotForRole,
  filterPrivateSnapshotForRole,
  filterPublicProductCatalog,
  isSectionAllowedInGetSnapshot,
  mergeChatObjectAppendOnly,
  getAllowedRouteRoles,
  filterRowsByOperator,
  filterLiveCallsStrict,
  normalizePersonName,
  operatorMatches,
} from './permissions.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || '0.0.0.0';
const RAW_WEB_ROOT = String(process.env.WEB_ROOT || path.join(__dirname, '..', 'web'));
if (RAW_WEB_ROOT.includes('\0')) {
  throw new Error('Invalid WEB_ROOT path: null byte is not allowed.');
}
const WEB_ROOT = path.resolve(RAW_WEB_ROOT);
const RAW_DATA_DIR = String(process.env.DATA_DIR || path.join(__dirname, 'data'));
if (RAW_DATA_DIR.includes('\0')) {
  throw new Error('Invalid DATA_DIR path: null byte is not allowed.');
}
const DATA_DIR = path.resolve(RAW_DATA_DIR);
const BACKUPS_DIR = path.resolve(DATA_DIR, 'backups');
if (!BACKUPS_DIR.startsWith(DATA_DIR + path.sep)) {
  throw new Error('Invalid BACKUPS_DIR confinement.');
}
const DB_FILE = path.resolve(DATA_DIR, 'db.json');
const SECRET_FILE = path.resolve(DATA_DIR, '.jwt_secret');
const MAX_BODY_BYTES = 15 * 1024 * 1024; // 15MB for authenticated sync snapshots
const MAX_LINK_BODY_BYTES = 4 * 1024 * 1024; // 4MB for public link-orders
const MAX_LINK_IMAGE_BYTES = 1.5 * 1024 * 1024; // 1.5MB per data:image
const TOKEN_TTL_SECONDS = Math.max(300, Math.min(86400 * 30, Number(process.env.TOKEN_TTL_SECONDS || 86400 * 7))); // 7 روز پیش‌فرض
const LINK_RATE_WINDOW_MS = Number(process.env.LINK_RATE_WINDOW_MS || 60_000);
const LINK_RATE_MAX = Number(process.env.LINK_RATE_MAX || 10);
const API_RATE_WINDOW_MS = Number(process.env.API_RATE_WINDOW_MS || 60_000);
const API_RATE_MAX = Number(process.env.API_RATE_MAX || 240);
const BACKUP_RETENTION_DAYS = Math.max(1, Number(process.env.BACKUP_RETENTION_DAYS || 30));
const BACKUP_MAX_FILES = Math.max(2, Number(process.env.BACKUP_MAX_FILES || 60));
const BACKUP_CLEANUP_INTERVAL_MS = Math.max(60_000, Number(process.env.BACKUP_CLEANUP_INTERVAL_MS || 6 * 3600_000));
const STALE_TMP_MAX_AGE_MS = Math.max(60_000, Number(process.env.STALE_TMP_MAX_AGE_MS || 3600_000));
const BACKUP_ENCRYPTION_KEY = (process.env.BACKUP_ENCRYPTION_KEY || '').trim();
const STRICT_PASSWORD_EXIT = process.env.STRICT_PASSWORD_EXIT === '1';
const SAFE_BACKUP_FILENAME_RE = /^(backup|auto)_[A-Za-z0-9_-]{4,80}\.json(?:\.enc)?$/;
const SCRYPT_PARAMS = Object.freeze({ N: 16384, r: 8, p: 1 });
const DANGEROUS_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const WEAK_PASSWORDS = new Set([
  '123456',
  '12345678',
  '123456789',
  '1234567890',
  'password',
  'password123',
  'admin',
  'admin123',
  'admin1234',
  'root',
  'qwerty',
  'qwerty123',
  '11111111',
  '00000000',
  'changeme',
  'secret',
  'default',
  'emperor',
  'emperor123',
  'test1234',
]);

function isPrehashedScrypt(val) {
  return /^scrypt\$[0-9a-f]{32,64}\$[0-9a-f]{128}$/i.test(String(val || '').trim());
}

function isPasswordStrong(pw) {
  const s = String(pw || '').trim();
  if (!s) return false;
  if (isPrehashedScrypt(s)) return true;
  if (s.length < 8) return false;
  if (WEAK_PASSWORDS.has(s.toLowerCase())) return false;
  if (/^(.)\1+$/.test(s)) return false;
  const classes = [/[a-z]/.test(s), /[A-Z]/.test(s), /\d/.test(s), /[^A-Za-z0-9]/.test(s)].filter(Boolean).length;
  return classes >= 2;
}

function buildRoleCredential(rawSecret) {
  const s = String(rawSecret || '').trim();
  if (!s || !isPasswordStrong(s)) return null;
  if (isPrehashedScrypt(s)) {
    const [, saltHex, hashHex] = s.split('$');
    return {
      salt: Buffer.from(saltHex, 'hex'),
      hash: Buffer.from(hashHex, 'hex'),
      fingerprintSource: `${saltHex}:${hashHex}`,
    };
  }
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(s, salt, 64, SCRYPT_PARAMS);
  // پایدارسازی نسخه رمز بدون وابستگی به نمک تصادفی هر بار راه‌اندازی
  const deterministicDigest = crypto.createHash('sha256').update(s).digest('hex');
  return {
    salt,
    hash,
    fingerprintSource: deterministicDigest,
  };
}

function verifyScryptCredential(inputPassword, cred) {
  if (!cred || typeof inputPassword !== 'string' || !inputPassword) return false;
  try {
    const derived = crypto.scryptSync(inputPassword, cred.salt, cred.hash.length, SCRYPT_PARAMS);
    return derived.length === cred.hash.length && crypto.timingSafeEqual(derived, cred.hash);
  } catch {
    return false;
  }
}

function resolveSafePath(baseDir, fileName) {
  const cleanName = String(fileName || '');
  if (!cleanName || cleanName.includes('\0') || cleanName.includes('/') || cleanName.includes('\\') || cleanName.includes('..')) {
    return null;
  }
  const baseResolved = path.resolve(baseDir);
  const resolved = path.resolve(baseResolved, cleanName);
  if (!resolved.startsWith(baseResolved + path.sep)) return null;
  try {
    if (fs.existsSync(baseResolved) && fs.existsSync(resolved)) {
      const realBase = fs.realpathSync(baseResolved);
      const realTarget = fs.realpathSync(resolved);
      if (!realTarget.startsWith(realBase + path.sep)) return null;
    }
  } catch {
    return null;
  }
  return resolved;
}

function resolveSafeBackupPath(fileName) {
  const cleanName = String(fileName || '');
  if (!SAFE_BACKUP_FILENAME_RE.test(cleanName)) return null;
  const resolved = resolveSafePath(BACKUPS_DIR, cleanName);
  if (!resolved) return null;
  try {
    if (fs.existsSync(resolved)) {
      const realBase = fs.realpathSync(BACKUPS_DIR);
      const realTarget = fs.realpathSync(resolved);
      if (!realTarget.startsWith(realBase + path.sep)) return null;
    }
  } catch {
    return null;
  }
  return resolved;
}

function safeJsonParse(raw) {
  if (
    typeof raw === 'string' &&
    !raw.includes('__proto__') &&
    !raw.includes('constructor') &&
    !raw.includes('prototype') &&
    !raw.includes('\\u')
  ) {
    return JSON.parse(raw);
  }
  return JSON.parse(raw, (key, val) => (DANGEROUS_KEYS.has(key) ? undefined : val));
}

function stripDangerousKeys(value) {
  if (Array.isArray(value)) {
    return value.map(stripDangerousKeys);
  }
  if (value && typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (DANGEROUS_KEYS.has(k)) continue;
      out[k] = stripDangerousKeys(v);
    }
    return out;
  }
  return value;
}

fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });
fs.mkdirSync(BACKUPS_DIR, { recursive: true, mode: 0o700 });

const RAW_JWT_SECRET_ENV = String(process.env.JWT_SECRET || '').trim();
const JWT_SECRET_WEAK_ENV = Boolean(RAW_JWT_SECRET_ENV && RAW_JWT_SECRET_ENV.length < 32);

function loadOrCreateJwtSecret() {
  if (RAW_JWT_SECRET_ENV.length >= 16) {
    return RAW_JWT_SECRET_ENV;
  }
  try {
    if (fs.existsSync(SECRET_FILE)) {
      const saved = fs.readFileSync(SECRET_FILE, 'utf8').trim();
      if (saved.length >= 32) return saved;
    }
  } catch {
    // fallback to fresh secret
  }
  const generated = crypto.randomBytes(32).toString('hex');
  try {
    fs.writeFileSync(SECRET_FILE, generated, { mode: 0o600 });
  } catch {
    // ignore if read-only
  }
  return generated;
}

const JWT_SECRET = loadOrCreateJwtSecret();

const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || 'admin@emperor.local').trim().toLowerCase();
const ADMIN_PASSWORD_RAW = (process.env.ADMIN_PASSWORD || '').trim();
const ACCOUNTANT_EMAIL = (process.env.ACCOUNTANT_EMAIL || 'accountant@emperor.local').trim().toLowerCase();
const ACCOUNTANT_PASSWORD_RAW = (process.env.ACCOUNTANT_PASSWORD || '').trim();
const STAFF_EMAIL = (process.env.STAFF_EMAIL || 'staff@emperor.local').trim().toLowerCase();
const STAFF_PASSWORD_RAW = (process.env.STAFF_PASSWORD || '').trim();
const VIEWER_EMAIL = (process.env.VIEWER_EMAIL || 'viewer@emperor.local').trim().toLowerCase();
const VIEWER_PASSWORD_RAW = (process.env.VIEWER_PASSWORD || '').trim();

// نام نمایشی ثابت حساب‌های محیطی (برای چت تیمی و ...) تا اسم از تنظیمات محلی دستگاه گرفته نشود
const ENV_ROLE_NAMES = Object.freeze({
  admin: String(process.env.ADMIN_NAME || 'مدیر کل').trim().slice(0, 60),
  accountant: String(process.env.ACCOUNTANT_NAME || 'حسابدار').trim().slice(0, 60),
  staff: String(process.env.STAFF_NAME || 'کارمند').trim().slice(0, 60),
  viewer: String(process.env.VIEWER_NAME || 'مشاهده‌گر').trim().slice(0, 60),
});

const ROLE_CREDENTIALS = Object.freeze({
  admin: buildRoleCredential(ADMIN_PASSWORD_RAW),
  accountant: buildRoleCredential(ACCOUNTANT_PASSWORD_RAW),
  staff: buildRoleCredential(STAFF_PASSWORD_RAW),
  viewer: buildRoleCredential(VIEWER_PASSWORD_RAW),
});

// Precomputed dummy credential for constant-time login rejection when email is unknown

const ADMIN_AUTH_READY = Boolean(ROLE_CREDENTIALS.admin);
const ADMIN_PASSWORD_WEAK = Boolean(ADMIN_PASSWORD_RAW) && !ADMIN_AUTH_READY;

if (STRICT_PASSWORD_EXIT && !ADMIN_AUTH_READY) {
  console.error(
    'FATAL SECURITY ERROR: ADMIN_PASSWORD is missing or weak (min 8 chars, mixed character classes, no defaults). Refusing to start.'
  );
  process.exit(1);
}

// مرحله‌ی A: حساب‌های کاربری مستقل (علاوه بر چهار حساب محیطی). فایل‌ها در DATA_DIR/accounts
const INVITE_TTL_SECONDS = Math.max(300, Number(process.env.INVITE_TTL_SECONDS || 86400));
const accounts = createAccountsStore({
  dataDir: DATA_DIR,
  reservedEmails: [ADMIN_EMAIL, ACCOUNTANT_EMAIL, STAFF_EMAIL, VIEWER_EMAIL],
  sessionTtlMs: TOKEN_TTL_SECONDS * 1000,
  inviteTtlMs: INVITE_TTL_SECONDS * 1000,
});
const auditLog = createAuditLogger({ dataDir: DATA_DIR });
// ناظر هوشمند: پیش‌فرض فقط‌خواندنی؛ نوشتن فقط با تأیید موردی مالک (aiSupervisor.mjs)
const supervisor = createSupervisor({
  dataDir: DATA_DIR,
  readDb: () => readDb(),
  writeDbAtomic: (next) => writeDbAtomic(next),
  auditLog,
  getUsers: () => {
    try { return accounts.listUsers(); } catch { return []; }
  },
  computeStaffReport: computeStaffManagementReport,
});
const chatAttachments = createChatAttachmentStore({ dataDir: DATA_DIR });
const productPhotos = createProductPhotoStore({ dataDir: DATA_DIR });
const chatTypingMap = new Map(); // key: scopeId -> Map<userName, expiresAt>

const SAFE_ACCOUNT_FILENAME_RE = /^[A-Za-z0-9_.-]{1,64}$/;
const ACCOUNTS_DIR = path.resolve(DATA_DIR, 'accounts');
if (!ACCOUNTS_DIR.startsWith(DATA_DIR + path.sep)) {
  throw new Error('Invalid ACCOUNTS_DIR confinement.');
}

const ROUTE_ROLES = getAllowedRouteRoles();

const DELEGATION_ALLOWED_ACTIONS_SRV = new Set([
  'view_contact',
  'record_followup',
  'record_payment_receipt',
  'view_order_summary',
  'confirm_supplier_dispatch',
]);

const DELEGATION_HIGH_PRIV_BLACKLIST_SRV = new Set([
  '*',
  'priv.view',
  'acc.bank',
  'acc.ledger',
  'acc.audit',
  'acc.close',
  'acc.unlock',
  'acc.set',
  'acc.edit',
  'acc.del',
  'acc.settle',
  'acc.supplier',
  'acc.cheque',
  'acc.backup',
  'accounting.edit',
  'accounting.view',
  'admin.roles',
  'view_buy_price',
  'view_profit',
  'view_bank_balance',
  'direct_ledger_write',
]);

function normalizeDelegationToken(v) {
  return String(v ?? '')
    .trim()
    .toLowerCase()
    .replace(/[\u064A\u0649]/g, 'ی')
    .replace(/\u0643/g, 'ک')
    .replace(/\u200c/g, ' ')
    .replace(/\s+/g, ' ');
}

function userMatchesDelegation(user, d) {
  if (!user || !d) return false;
  const userTokens = new Set(
    [user.id, user.email, user.name, user.role].map(normalizeDelegationToken).filter(Boolean)
  );
  const assignTokens = [d.assigneeId, d.assigneeName, d.assigneeEmail]
    .map(normalizeDelegationToken)
    .filter(Boolean);
  return assignTokens.some((tok) => userTokens.has(tok));
}

function isDelegationActiveForUser(d, user, requiredAction = '', ref = null, now = Date.now()) {
  if (!d || typeof d !== 'object' || d.deletedAt) return false;
  if (d.status !== 'active') return false;
  const exp = Number(d.expiresAt || 0);
  if (exp > 0 && exp <= now) return false;
  if (!userMatchesDelegation(user, d)) return false;
  const scope = d.scope;
  if (!scope || !scope.refType || !scope.refId || !Array.isArray(scope.actions)) return false;
  const actions = scope.actions.filter((a) => !DELEGATION_HIGH_PRIV_BLACKLIST_SRV.has(a) && DELEGATION_ALLOWED_ACTIONS_SRV.has(a));
  if (!actions.length) return false;
  if (requiredAction) {
    if (DELEGATION_HIGH_PRIV_BLACKLIST_SRV.has(requiredAction) || !actions.includes(requiredAction)) return false;
  }
  if (ref && (String(scope.refType) !== String(ref.refType || '') || String(scope.refId) !== String(ref.refId || ''))) {
    return false;
  }
  return true;
}

function sanitizeDelegatedRecordServer(record, refType = '') {
  if (!record || typeof record !== 'object') return null;
  const type = String(refType || '').trim();
  if (type === 'installment' || type === 'order_installment') {
    const amount = Math.max(0, Math.round(Number(record.amount || 0)));
    const paidAmount = Math.max(0, Math.round(Number(record.paidAmount || 0)));
    return {
      id: String(record.id || record.installmentId || ''),
      refType: type,
      refId: String(record.refId || record.id || ''),
      orderId: String(record.orderId || ''),
      orderCode: String(record.orderCode || record.code || ''),
      installmentId: String(record.installmentId || record.id || ''),
      title: String(record.title || ''),
      customerName: String(record.customerName || ''),
      customerPhone: String(record.customerPhone || record.phone || ''),
      dueDate: String(record.dueDate || record.dueAt || ''),
      amount,
      paidAmount,
      remaining: Math.max(0, amount - paidAmount),
      status: String(record.status || 'pending'),
      note: String(record.note || ''),
    };
  }
  if (type === 'reminder') {
    return {
      id: String(record.id || ''),
      type: String(record.type || 'follow_up'),
      title: String(record.title || ''),
      dueAt: String(record.dueAt || ''),
      orderId: String(record.orderId || ''),
      orderCode: String(record.orderCode || ''),
      customerName: String(record.customerName || ''),
      customerPhone: String(record.customerPhone || ''),
      amount: Math.max(0, Math.round(Number(record.amount || 0))),
      remaining: Math.max(0, Math.round(Number(record.remaining || 0))),
      status: String(record.status || 'open'),
      note: String(record.note || ''),
      followUps: Array.isArray(record.followUps) ? record.followUps.slice(0, 10) : [],
    };
  }
  if (type === 'order') {
    const amount = Math.max(0, Math.round(Number(record.amount ?? record.amountToman ?? 0)));
    const deposit = Math.max(0, Math.round(Number(record.deposit ?? 0)));
    return {
      id: String(record.id || ''),
      code: record.oc || record.code || '',
      date: String(record.date || ''),
      customerName: String(record.customerName || ''),
      phone: String(record.displayPhone || record.phone || ''),
      city: String(record.city || ''),
      product: String(record.product || ''),
      color: String(record.color || ''),
      size: String(record.size || ''),
      amount,
      deposit,
      remaining: Math.max(0, amount - deposit),
      status: String(record.status || ''),
      carrierId: String(record.carrierId || record.parcel?.carrierId || 'post'),
      barcode: String(record.parcel?.barcode || record.barcode || ''),
      notes: String(record.notes || ''),
    };
  }
  if (type === 'supplier_dispatch') {
    return {
      id: String(record.id || ''),
      supplierId: String(record.supplierId || ''),
      supplierName: String(record.supplierName || ''),
      sentAt: String(record.sentAt || ''),
      deliveryMode: String(record.deliveryMode || ''),
      status: String(record.status || ''),
      itemCount: Array.isArray(record.lineIds) ? record.lineIds.length : Number(record.itemCount || 0),
      note: String(record.note || ''),
    };
  }
  return { id: String(record.id || ''), note: String(record.note || '') };
}

function findScopedRecordForServer(db, d) {
  const refType = String(d?.scope?.refType || '');
  const refId = String(d?.scope?.refId || '');
  const acc = db?.privatePart?.accData || {};
  const orders = Array.isArray(db?.publicPart?.orders) ? db.publicPart.orders : [];
  if (refType === 'installment' || refType === 'order_installment') {
    const parts = refId.includes(':') ? refId.split(':') : [d.orderId || '', refId];
    const orderId = String(d.orderId || parts[0] || '');
    const instId = String(d.installmentId || parts[1] || refId);
    const fin = acc.orderFin?.[orderId];
    const orderObj = orders.find((o) => String(o?.id) === orderId) || null;
    const finInstList = Array.isArray(fin?.installments)
      ? fin.installments
      : Array.isArray(fin?.paymentPlan?.installments)
        ? fin.paymentPlan.installments
        : [];
    const inst = finInstList.find((x) => x.id === instId) || null;
    if (inst) {
      return sanitizeDelegatedRecordServer(
        {
          ...inst,
          refType,
          refId,
          orderId,
          orderCode: orderObj?.oc || orderObj?.code || '',
          installmentId: inst.id,
          customerName: orderObj?.customerName || d.title || '',
          customerPhone: orderObj?.displayPhone || orderObj?.phone || '',
          title: d.title || '',
        },
        refType
      );
    }
    if (orderObj) {
      return sanitizeDelegatedRecordServer(
        {
          id: instId,
          refType,
          refId,
          orderId,
          orderCode: orderObj.oc || orderObj.code || '',
          installmentId: instId,
          customerName: orderObj.customerName || '',
          customerPhone: orderObj.displayPhone || orderObj.phone || '',
          title: d.title || '',
          amount: Number(orderObj.amount ?? 0),
          paidAmount: Number(orderObj.deposit ?? 0),
          dueDate: d.dueDate || orderObj.date || '',
        },
        refType
      );
    }
    return null;
  }
  if (refType === 'reminder') {
    const rem = (acc.reminders || []).find((r) => r && !r.deletedAt && (r.id === refId || r.sourceAutoId === refId));
    return rem ? sanitizeDelegatedRecordServer(rem, 'reminder') : null;
  }
  if (refType === 'order') {
    const ord = orders.find((o) => o && (String(o.id) === refId || String(o.oc || o.code) === refId));
    return ord ? sanitizeDelegatedRecordServer(ord, 'order') : null;
  }
  if (refType === 'supplier_dispatch') {
    const disp = (acc.supplierDispatches || []).find((s) => s && !s.deletedAt && s.id === refId);
    return disp ? sanitizeDelegatedRecordServer(disp, 'supplier_dispatch') : null;
  }
  return null;
}

function buildScopedPrivatePartForUser(db, user, now = Date.now()) {
  if (!user || user.role !== 'staff') return {};
  const acc = db?.privatePart?.accData;
  if (!acc || !Array.isArray(acc.delegations)) return {};
  const activeDels = acc.delegations.filter((d) => isDelegationActiveForUser(d, user, '', null, now));
  if (!activeDels.length) return {};

  const scopedOrderFin = {};
  const scopedReminders = [];
  const seenRemIds = new Set();

  for (const d of activeDels) {
    const rType = String(d.scope?.refType || '');
    const rId = String(d.scope?.refId || '');
    if (rType === 'installment' || rType === 'order_installment') {
      const parts = rId.includes(':') ? rId.split(':') : [d.orderId || '', rId];
      const orderId = String(d.orderId || parts[0] || '');
      const instId = String(d.installmentId || parts[1] || rId);
      const fin = acc.orderFin?.[orderId];
      const finInstList = Array.isArray(fin?.installments)
        ? fin.installments
        : Array.isArray(fin?.paymentPlan?.installments)
          ? fin.paymentPlan.installments
          : null;
      if (fin && Array.isArray(finInstList)) {
        const inst = finInstList.find((x) => x.id === instId);
        if (inst) {
          const prevEntry = scopedOrderFin[orderId] || { orderId, installments: [] };
          if (!prevEntry.installments.some((x) => x.id === inst.id)) {
            prevEntry.installments.push(sanitizeDelegatedRecordServer({ ...inst, orderId, installmentId: inst.id }, rType));
          }
          scopedOrderFin[orderId] = prevEntry;
        }
      }
    } else if (rType === 'reminder') {
      const rem = (acc.reminders || []).find((r) => r && !r.deletedAt && (r.id === rId || r.sourceAutoId === rId));
      if (rem && !seenRemIds.has(rem.id)) {
        seenRemIds.add(rem.id);
        scopedReminders.push(sanitizeDelegatedRecordServer(rem, 'reminder'));
      }
    }
  }

  return {
    accData: {
      delegations: activeDels,
      orderFin: scopedOrderFin,
      reminders: scopedReminders,
    },
  };
}

function canAccessPrivate(user) {
  return Boolean(user && (user.role === 'admin' || user.role === 'accountant'));
}

function hasRouteRole(user, routeKey) {
  const allowed = ROUTE_ROLES[routeKey];
  return Boolean(user && Array.isArray(allowed) && allowed.includes(user.role));
}

function isValidLinkImageDataUrl(val) {
  if (!val) return true;
  if (typeof val !== 'string') return false;
  if (val.length > Math.ceil(MAX_LINK_IMAGE_BYTES * 1.4)) return false;
  return /^data:image\/(jpeg|jpg|png|webp);base64,[A-Za-z0-9+/=\s]+$/i.test(val.trim());
}

// آدرس واقعی کاربر: فقط آخرین مقدار X-Forwarded-For (افزوده‌شده توسط پروکسی) و فقط وقتی اتصال از شبکه داخلی است
function clientIp(req) {
  const peer = String(req.socket?.remoteAddress || 'unknown').replace(/^::ffff:/, '');
  const fromProxy = /^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|::1$|f[cd])/i.test(peer);
  const last = String(req.headers['x-forwarded-for'] || '').split(',').pop().trim();
  return fromProxy && last ? last : peer;
}

// محدودیت تلاش ناموفق ورود (بر اساس IP + ایمیل + سقف کلی با قفل موقت ۱۵ دقیقه‌ای)
const LOGIN_WINDOW_MS = Number(process.env.LOGIN_WINDOW_MS || 15 * 60_000);
const LOGIN_MAX_PER_IP = Math.max(3, Number(process.env.LOGIN_MAX_PER_IP || 8));
const LOGIN_MAX_PER_EMAIL = Math.max(3, Number(process.env.LOGIN_MAX_PER_EMAIL || 8));
const LOGIN_MAX_TOTAL = Math.max(20, Number(process.env.LOGIN_MAX_TOTAL || 200));
const loginFails = new Map();
function recentFails(key) {
  const list = (loginFails.get(key) || []).filter((ts) => Date.now() - ts < LOGIN_WINDOW_MS);
  if (list.length) loginFails.set(key, list);
  else loginFails.delete(key);
  return list;
}
function loginBlocked(ip, email = '') {
  if (recentFails(`ip:${ip}`).length >= LOGIN_MAX_PER_IP) return true;
  if (email && recentFails(`email:${email}`).length >= LOGIN_MAX_PER_EMAIL) return true;
  return recentFails('all').length >= LOGIN_MAX_TOTAL;
}
function loginRetryAfterSeconds(ip, email = '') {
  const lists = [recentFails(`ip:${ip}`), recentFails('all')];
  if (email) lists.push(recentFails(`email:${email}`));
  let oldest = Date.now();
  for (const list of lists) {
    if (list.length && list[0] < oldest) oldest = list[0];
  }
  return Math.max(1, Math.ceil((LOGIN_WINDOW_MS - (Date.now() - oldest)) / 1000));
}
function recordLoginFail(ip, email = '') {
  const now = Date.now();
  const keys = [`ip:${ip}`, 'all'];
  if (email) keys.push(`email:${email}`);
  for (const key of keys) loginFails.set(key, [...recentFails(key), now]);
  if (loginFails.size > 5000) {
    for (const [k, v] of loginFails.entries()) {
      if (k !== 'all' && (!v.length || now - v[v.length - 1] >= LOGIN_WINDOW_MS)) loginFails.delete(k);
    }
    while (loginFails.size > 5000) {
      const oldestKey = loginFails.keys().next().value;
      if (!oldestKey || oldestKey === 'all') break;
      loginFails.delete(oldestKey);
    }
  }
}
function clearLoginFails(ip, email = '') {
  loginFails.delete(`ip:${ip}`);
  if (email) loginFails.delete(`email:${email}`);
}

// سقف کلی فرم عمومی سفارش (حتی اگر آدرس‌ها عوض شوند)
const LINK_GLOBAL_PER_HOUR = Number(process.env.LINK_GLOBAL_PER_HOUR || 60);
const LINK_MAX_PENDING = 500;
const LINK_MAX_TOTAL_BYTES = 60 * 1024 * 1024;
let linkGlobal = [];

// Per-IP in-memory rate limiter for public link-order submissions
const linkRateMap = new Map();
function checkLinkRateLimit(req) {
  const ip = clientIp(req);
  const now = Date.now();
  linkGlobal = linkGlobal.filter((ts) => now - ts < 3_600_000);
  if (linkGlobal.length >= LINK_GLOBAL_PER_HOUR) return false;
  const bucket = (linkRateMap.get(ip) || []).filter((ts) => now - ts < LINK_RATE_WINDOW_MS);
  if (bucket.length >= LINK_RATE_MAX) {
    linkRateMap.set(ip, bucket);
    return false;
  }
  bucket.push(now);
  linkGlobal.push(now);
  linkRateMap.set(ip, bucket);
  if (linkRateMap.size > 5000) {
    for (const [k, v] of linkRateMap.entries()) {
      if (!v.length || now - v[v.length - 1] > LINK_RATE_WINDOW_MS) linkRateMap.delete(k);
    }
  }
  return true;
}

// Per-IP general API rate limiter
const apiRateMap = new Map();
function checkApiRateLimit(req) {
  const ip = clientIp(req);
  const now = Date.now();
  const bucket = (apiRateMap.get(ip) || []).filter((ts) => now - ts < API_RATE_WINDOW_MS);
  if (bucket.length >= API_RATE_MAX) {
    apiRateMap.set(ip, bucket);
    return false;
  }
  bucket.push(now);
  apiRateMap.set(ip, bucket);
  if (apiRateMap.size > 5000) {
    for (const [k, v] of apiRateMap.entries()) {
      if (!v.length || now - v[v.length - 1] > API_RATE_WINDOW_MS) apiRateMap.delete(k);
    }
  }
  return true;
}

/**
 * ادغام ایمن بخش عمومی:
 * - جلوگیری از حذف دائمی سفارش‌های موجود روی سرور
 * - حفظ archived: true و om[id].del: true مگر آنکه بازگردانی صریح با restoredAt جدیدتر ارسال شود
 */
const isPlainObject = (v) => Boolean(v) && typeof v === 'object' && !Array.isArray(v);

/** مقدار هم‌نوع نباشد (مثلاً null به جای فهرست)، مقدار قبلی سرور حفظ می‌شود */
function keepShape(prev = {}, incoming = {}) {
  const out = stripDangerousKeys(isPlainObject(incoming) ? incoming : {});
  for (const [key, val] of Object.entries(prev)) {
    if (DANGEROUS_KEYS.has(key)) continue;
    if (!(key in out)) out[key] = val;
    else if (Array.isArray(val) && !Array.isArray(out[key])) out[key] = val;
    else if (isPlainObject(val) && !isPlainObject(out[key])) out[key] = val;
  }
  return out;
}

/** هیچ ردیفی حذف نمی‌شود: ردیف‌های غایب در درخواست از سرور برگردانده می‌شوند */
function keepMissingRows(prevList, nextList) {
  if (!Array.isArray(prevList)) return nextList;
  if (!Array.isArray(nextList)) return prevList;
  const keyOf = (r) => (r && typeof r === 'object' ? r.id ?? JSON.stringify(r) : r);
  const seen = new Set(nextList.map(keyOf));
  return [...nextList, ...prevList.filter((r) => !seen.has(keyOf(r)))];
}

const PUBLIC_SYNC_SECTIONS = new Set([
  'schemaVersion',
  'orders',
  'parcels',
  'linkOrders',
  'lists',
  'templates',
  'ordersMeta',
]);

const PRIVATE_SYNC_SECTIONS = new Set([
  'customers',
  'calls',
  'expenses',
  'accountingSettings',
  'teamChat',
  'supportChat',
  'auditLog',
  'legacyArchive',
  'crmData',
  'accData',
]);

const DELTA_ARRAY_SECTIONS = new Set(['orders', 'parcels', 'linkOrders', 'customers', 'calls', 'expenses']);

function mergeRowsByIdDelta(prevList, nextList) {
  if (!Array.isArray(prevList)) return Array.isArray(nextList) ? nextList : [];
  if (!Array.isArray(nextList)) return prevList;
  const byId = new Map();
  const extras = [];
  for (const row of prevList) {
    if (row && typeof row === 'object' && row.id) byId.set(row.id, { ...row });
    else extras.push(row);
  }
  for (const row of nextList) {
    if (!row || typeof row !== 'object') continue;
    if (!row.id) {
      extras.push(row);
      continue;
    }
    const prev = byId.get(row.id);
    if (!prev) {
      byId.set(row.id, { ...row });
      continue;
    }
    const mergedRow = { ...prev, ...row };
    if (prev.archived && !row.archived) {
      const restored = Number(row.restoredAt || 0) > Number(prev.updatedAt || 0);
      if (!restored) mergedRow.archived = true;
    }
    if (prev.deletedAt && !row.deletedAt) mergedRow.deletedAt = prev.deletedAt;
    byId.set(row.id, mergedRow);
  }
  return [...byId.values(), ...extras];
}

function mergePublicPartSecurely(prevPublic = {}, rawIncoming = {}, user = {}, { delta = false } = {}) {
  // حسابدار و مشاهده‌گر حق ایجاد یا ویرایش سفارش و ارسال ندارند؛ بخش عمومی سرور دست‌نخورده می‌ماند
  if (user.role !== 'admin' && !canRole(user, 'orders', 'edit')) {
    return prevPublic;
  }

  const incomingPublic = keepShape(prevPublic, rawIncoming);
  const merged = { ...prevPublic, ...incomingPublic };

  if (Array.isArray(prevPublic.orders) && Array.isArray(incomingPublic.orders)) {
    const prevById = new Map(prevPublic.orders.filter((o) => o && o.id).map((o) => [o.id, o]));
    const nextById = new Map(incomingPublic.orders.filter((o) => o && o.id).map((o) => [o.id, { ...o }]));
    const hideFin = !canRole(user, 'accounting', 'edit');

    for (const [id, nextOrd] of nextById.entries()) {
      const prevOrd = prevById.get(id);
      if (hideFin && nextOrd && typeof nextOrd === 'object') {
        delete nextOrd.accounting;
        delete nextOrd.buyCost;
        delete nextOrd.buy;
        delete nextOrd.profit;
        delete nextOrd.netProfit;
        if (prevOrd && 'accounting' in prevOrd) nextOrd.accounting = prevOrd.accounting;
      }
    }

    for (const [id, prevOrd] of prevById.entries()) {
      const nextOrd = nextById.get(id);
      if (!nextOrd) {
        if (delta) {
          // در ارسال دلتا، رکوردهای نیامده بدون تغییر باقی می‌مانند (بایگانی نمی‌شوند)
          nextById.set(id, { ...prevOrd });
        } else {
          // در ارسال کامل، هیچ سفارشی دائماً پاک نمی‌شود؛ در صورت نبودن در payload، بایگانی حفظ می‌شود
          nextById.set(id, { ...prevOrd, archived: true });
        }
      } else if (prevOrd.archived && !nextOrd.archived) {
        const explicitlyRestored = Number(nextOrd.restoredAt || 0) > Number(prevOrd.updatedAt || 0);
        if (!explicitlyRestored) {
          nextOrd.archived = true;
        }
      }
    }
    merged.orders = Array.from(nextById.values());
  }

  // حفظ om[id].del: true در متادیتای سفارش
  const prevOm = prevPublic?.ordersMeta?.om;
  const nextOm = incomingPublic?.ordersMeta?.om;
  if (prevOm && typeof prevOm === 'object' && nextOm && typeof nextOm === 'object') {
    const safeOm = delta ? { ...prevOm, ...nextOm } : { ...nextOm };
    for (const [id, meta] of Object.entries(prevOm)) {
      if (meta && meta.del && !safeOm[id]?.del && !safeOm[id]?.restoredAt) {
        safeOm[id] = { ...(safeOm[id] || {}), del: true, dby: meta.dby || '' };
      }
    }
    merged.ordersMeta = { ...(delta ? prevPublic.ordersMeta : {}), ...incomingPublic.ordersMeta, om: safeOm };
  }

  // سفارش‌های لینکی و مرسوله‌ها فقط حذف نرم دارند
  for (const key of ['linkOrders', 'parcels']) {
    if (prevPublic[key]) {
      merged[key] = delta
        ? mergeRowsByIdDelta(prevPublic[key], incomingPublic[key])
        : keepMissingRows(prevPublic[key], incomingPublic[key]);
    }
  }
  if (user.role !== 'admin') {
    for (const restricted of ['users', 'roles', 'settings']) {
      if (restricted in prevPublic) merged[restricted] = prevPublic[restricted];
      else delete merged[restricted];
    }
    if (prevPublic.templates) merged.templates = keepMissingRows(prevPublic.templates, incomingPublic.templates);
    if (isPlainObject(prevPublic.lists)) {
      const lists = { ...incomingPublic.lists };
      for (const [k, v] of Object.entries(prevPublic.lists)) lists[k] = keepMissingRows(v, lists[k]);
      merged.lists = lists;
    }
  }

  return merged;
}

function mergePrivatePartSecurely(prevPrivate = {}, rawIncoming = {}, user, { delta = false } = {}) {
  const roleName = normalizeRoleName(user);
  if (roleName === 'viewer' || roleName === 'guest') {
    return prevPrivate;
  }

  // کارمند فقط مجاز به ارسال پیام در چت تیمی/پشتیبانی است و سایر بخش‌های خصوصی سرور دست‌نخورده می‌مانند
  if (roleName === 'staff') {
    const cleanChat = stripDangerousKeys(isPlainObject(rawIncoming) ? rawIncoming : {});
    const mergedStaffPriv = { ...prevPrivate };
    if (canRole(user, 'teamChat', 'create')) {
      if (isPlainObject(cleanChat.teamChat)) {
        mergedStaffPriv.teamChat = mergeChatObjectAppendOnly(prevPrivate.teamChat, cleanChat.teamChat, { forceSender: user.name, forceSenderId: user.uid || '' });
      }
      if (isPlainObject(cleanChat.supportChat)) {
        mergedStaffPriv.supportChat = mergeChatObjectAppendOnly(prevPrivate.supportChat, cleanChat.supportChat);
      }
    }
    // کاربر با مجوز «ثبت تماس» (crm.create): گزارش تماس‌ها فقط افزوده می‌شود (حذف/بازنویسی ممکن نیست)
    // و crmData بدون تماس‌های خطی (pbxCalls که فقط وبهوک سرور می‌نویسد) پذیرفته می‌شود.
    if (user && user.customRules && canRole(user, 'calls', 'create')) {
      if (Array.isArray(cleanChat.calls)) {
        const prevCalls = Array.isArray(prevPrivate.calls) ? prevPrivate.calls : [];
        const seen = new Set(prevCalls.map((c) => c && c.id));
        const added = cleanChat.calls.filter((c) => c && typeof c === 'object' && c.id && !seen.has(c.id));
        mergedStaffPriv.calls = [...added, ...prevCalls];
      }
      if (isPlainObject(cleanChat.crmData)) {
        const prevCrm = isPlainObject(prevPrivate.crmData) ? prevPrivate.crmData : {};
        const nextCrm = { ...cleanChat.crmData };
        if ('pbxCalls' in prevCrm) nextCrm.pbxCalls = prevCrm.pbxCalls;
        else delete nextCrm.pbxCalls;
        mergedStaffPriv.crmData = nextCrm;
      }
    }
    return mergedStaffPriv;
  }

  const incomingPrivate = keepShape(prevPrivate, rawIncoming);

  // حسابدار اجازه‌ی ویرایش مشتری‌ها، تماس‌ها و crmData را ندارد؛ داده‌های موجود سرور حفظ می‌شوند
  if (roleName === 'accountant') {
    for (const readOnlyKey of ['customers', 'calls', 'crmData']) {
      if (readOnlyKey in prevPrivate) incomingPrivate[readOnlyKey] = prevPrivate[readOnlyKey];
      else delete incomingPrivate[readOnlyKey];
    }
  } else if (delta) {
    for (const key of ['customers', 'calls']) {
      if (Array.isArray(prevPrivate[key]) && Array.isArray(incomingPrivate[key])) {
        incomingPrivate[key] = mergeRowsByIdDelta(prevPrivate[key], incomingPrivate[key]);
      }
    }
  }

  if (delta && Array.isArray(prevPrivate.expenses) && Array.isArray(incomingPrivate.expenses)) {
    incomingPrivate.expenses = mergeRowsByIdDelta(prevPrivate.expenses, incomingPrivate.expenses);
  } else if (!delta && user.role !== 'admin' && prevPrivate.expenses) {
    incomingPrivate.expenses = keepMissingRows(prevPrivate.expenses, incomingPrivate.expenses);
  }

  const prevAcc = prevPrivate?.accData;
  const nextAcc = incomingPrivate?.accData;
  const merged = { ...incomingPrivate };

  if (roleName === 'accountant') {
    if (isPlainObject(incomingPrivate.teamChat)) {
      merged.teamChat = mergeChatObjectAppendOnly(prevPrivate.teamChat, incomingPrivate.teamChat, { forceSender: user.name, forceSenderId: user.uid || '' });
    }
    if (isPlainObject(incomingPrivate.supportChat)) {
      merged.supportChat = mergeChatObjectAppendOnly(prevPrivate.supportChat, incomingPrivate.supportChat);
    }
  } else if (roleName === 'admin' && isPlainObject(incomingPrivate.teamChat)) {
    merged.teamChat = mergeChatObjectAppendOnly(prevPrivate.teamChat, incomingPrivate.teamChat, { forceSender: user.name, forceSenderId: user.uid || '' });
  } else if (isPlainObject(prevPrivate?.crmData) && isPlainObject(merged?.crmData)) {
    const prevPromises = Array.isArray(prevPrivate.crmData.promises) ? prevPrivate.crmData.promises : null;
    const nextPromises = Array.isArray(merged.crmData.promises) ? merged.crmData.promises : null;
    if (prevPromises && nextPromises) {
      merged.crmData = {
        ...merged.crmData,
        promises: delta ? mergeRowsByIdDelta(prevPromises, nextPromises) : keepMissingRows(prevPromises, nextPromises),
      };
    } else if (prevPromises && merged.crmData.promises === undefined) {
      merged.crmData = { ...merged.crmData, promises: prevPromises };
    }
  }

  // Append-only activity log enforcement
  const prevLog = Array.isArray(prevPrivate?.auditLog) ? prevPrivate.auditLog : [];
  const nextLog = Array.isArray(incomingPrivate?.auditLog) ? incomingPrivate.auditLog : [];
  if (prevLog.length || nextLog.length) {
    const seenLogIds = new Set(prevLog.map((e) => e?.id).filter(Boolean));
    const newLogs = nextLog.filter((e) => e && e.id && !seenLogIds.has(e.id));
    merged.auditLog = [...newLogs, ...prevLog].slice(0, 1000);
  }

  if (nextAcc && typeof nextAcc === 'object') {
    const safeAcc = { ...nextAcc };

    const accV6ArrayKeys = [
      'platformConfigs',
      'platformSales',
      'settlements',
      'cashTxns',
      'supplierDeliveries',
      'supplierPurchases',
      'supplierDispatches',
      'supplierCharges',
      'discountBatches',
      'reminders',
      'delegations',
      'productCatalog',
    ];
    if (prevAcc && typeof prevAcc === 'object') {
      for (const k of accV6ArrayKeys) {
        if (delta && Array.isArray(prevAcc[k]) && Array.isArray(safeAcc[k])) {
          safeAcc[k] = mergeRowsByIdDelta(prevAcc[k], safeAcc[k]);
        } else if (safeAcc[k] === undefined && Array.isArray(prevAcc[k])) {
          safeAcc[k] = prevAcc[k];
        } else if (user.role !== 'admin' && Array.isArray(prevAcc[k]) && Array.isArray(safeAcc[k])) {
          safeAcc[k] = keepMissingRows(prevAcc[k], safeAcc[k]);
        }
      }
      if (safeAcc.schemaVersion === undefined && prevAcc.schemaVersion !== undefined) {
        safeAcc.schemaVersion = prevAcc.schemaVersion;
      }
      // فقط مدیر کل مجاز به تغییر آستانه‌ها و فعال/غیرفعال‌سازی قوانین نظارت حسابداری است
      if (user.role !== 'admin') {
        const prevAuditCfg = prevAcc.auditSettings && typeof prevAcc.auditSettings === 'object' ? prevAcc.auditSettings : null;
        const nextAuditCfg = safeAcc.auditSettings && typeof safeAcc.auditSettings === 'object' ? safeAcc.auditSettings : null;
        if (prevAuditCfg || nextAuditCfg) {
          const safeDismissed = nextAuditCfg?.dismissed && typeof nextAuditCfg.dismissed === 'object' && !Array.isArray(nextAuditCfg.dismissed)
            ? nextAuditCfg.dismissed
            : (prevAuditCfg?.dismissed && typeof prevAuditCfg.dismissed === 'object' ? prevAuditCfg.dismissed : {});
          const mergedCfg = { dismissed: safeDismissed };
          if (prevAuditCfg?.thresholds !== undefined) mergedCfg.thresholds = prevAuditCfg.thresholds;
          if (prevAuditCfg?.enabledRules !== undefined) mergedCfg.enabledRules = prevAuditCfg.enabledRules;
          safeAcc.auditSettings = mergedCfg;
        }
      }
    }

    // Append-only accounting audit log enforcement
    const prevAudit = Array.isArray(prevAcc?.audit) ? prevAcc.audit : [];
    const nextAudit = Array.isArray(nextAcc?.audit) ? nextAcc.audit : [];
    const seenIds = new Set(prevAudit.map((e) => e?.id).filter(Boolean));
    const appended = nextAudit.filter((e) => e && e.id && !seenIds.has(e.id));
    safeAcc.audit = [...appended, ...prevAudit].slice(0, 5000);

    // Non-admin users (including accountant) cannot unlock an already-closed accounting period.
    if (user.role !== 'admin' && prevAcc?.periods && typeof prevAcc.periods === 'object') {
      const nextPeriods = { ...(nextAcc.periods || {}) };
      for (const [ym, meta] of Object.entries(prevAcc.periods)) {
        if (meta && meta.closedAt && !nextPeriods[ym]?.closedAt) {
          nextPeriods[ym] = meta;
        }
      }
      safeAcc.periods = nextPeriods;
    }

    merged.accData = safeAcc;
  }

  return merged;
}

const rawAllowedOrigins = (
  process.env.ALLOWED_ORIGINS ||
  'https://appassets.androidplatform.net,https://sadeghmosavifard76-byte.github.io,https://emperor-leather.weblines.ir'
)
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);
if (rawAllowedOrigins.includes('*')) {
  console.warn('SECURITY WARNING: Wildcard "*" in ALLOWED_ORIGINS is ignored for authenticated API safety.');
}
const ALLOWED_ORIGINS = new Set(rawAllowedOrigins.filter((o) => o !== '*'));

const MIME_TYPES = Object.freeze({
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.webp': 'image/webp',
  '.ico': 'image/x-icon',
  '.woff2': 'font/woff2',
  '.ttf': 'font/ttf',
  '.txt': 'text/plain; charset=utf-8',
});

function base64UrlEncode(input) {
  return Buffer.from(input)
    .toString('base64')
    .replace(/=/g, '')
    .replace(/\+/g, '-')
    .replace(/\//g, '_');
}

function base64UrlDecode(str) {
  const pad = str.length % 4 === 0 ? '' : '='.repeat(4 - (str.length % 4));
  const b64 = str.replace(/-/g, '+').replace(/_/g, '/') + pad;
  return Buffer.from(b64, 'base64').toString('utf8');
}

const revokedTokens = new Map();
const MAX_REVOKED_TOKENS = 10_000;

function revokeTokenJti(jti, expSec) {
  if (!jti || typeof jti !== 'string') return;
  const nowSec = Math.floor(Date.now() / 1000);
  revokedTokens.set(jti, Number(expSec) || nowSec + TOKEN_TTL_SECONDS);
  if (revokedTokens.size > MAX_REVOKED_TOKENS) {
    for (const [k, exp] of revokedTokens.entries()) {
      if (exp <= nowSec) revokedTokens.delete(k);
    }
    while (revokedTokens.size > MAX_REVOKED_TOKENS) {
      const oldest = revokedTokens.keys().next().value;
      if (!oldest) break;
      revokedTokens.delete(oldest);
    }
  }
}

function isTokenRevoked(jti) {
  if (!jti || !revokedTokens.has(jti)) return false;
  const exp = revokedTokens.get(jti);
  if (exp <= Math.floor(Date.now() / 1000)) {
    revokedTokens.delete(jti);
    return false;
  }
  return true;
}

function signToken(payload) {
  const header = base64UrlEncode(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const now = Math.floor(Date.now() / 1000);
  const jti = crypto.randomBytes(12).toString('hex');
  const body = base64UrlEncode(
    JSON.stringify({ ...payload, jti, iat: now, exp: now + TOKEN_TTL_SECONDS })
  );
  const sig = crypto
    .createHmac('sha256', JWT_SECRET)
    .update(`${header}.${body}`)
    .digest('base64')
    .replace(/=/g, '')
    .replace(/\+/g, '-')
    .replace(/\//g, '_');
  return `${header}.${body}.${sig}`;
}

function verifyToken(token) {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [header, body, sig] = parts;
  const expected = crypto
    .createHmac('sha256', JWT_SECRET)
    .update(`${header}.${body}`)
    .digest('base64')
    .replace(/=/g, '')
    .replace(/\+/g, '-')
    .replace(/\//g, '_');
  const a = Buffer.from(sig);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const parsedHeader = safeJsonParse(base64UrlDecode(header));
    if (!isPlainObject(parsedHeader) || parsedHeader.alg !== 'HS256' || parsedHeader.typ !== 'JWT') {
      return null;
    }
    const data = safeJsonParse(base64UrlDecode(body));
    if (!isPlainObject(data) || !data.exp || data.exp < Math.floor(Date.now() / 1000)) return null;
    return data;
  } catch {
    return null;
  }
}

let dbCache = { mtimeMs: -1, size: -1, data: null };
const syncResponseCache = new Map();
const SYNC_CACHE_MAX_ENTRIES = 24;

function invalidateSyncCache() {
  syncResponseCache.clear();
}

function readDb() {
  if (!fs.existsSync(DB_FILE)) {
    dbCache = { mtimeMs: -1, size: -1, data: null };
    return { publicPart: {}, privatePart: {}, rev: 1, updatedAt: Date.now() };
  }
  try {
    const st = fs.statSync(DB_FILE);
    if (dbCache.data && dbCache.mtimeMs === st.mtimeMs && dbCache.size === st.size) {
      return dbCache.data;
    }
    const parsed = safeJsonParse(fs.readFileSync(DB_FILE, 'utf8'));
    if (isPlainObject(parsed)) {
      dbCache = { mtimeMs: st.mtimeMs, size: st.size, data: parsed };
      invalidateSyncCache();
      return parsed;
    }
  } catch (err) {
    console.error('DB read failed:', err.message);
  }
  dbCache = { mtimeMs: -1, size: -1, data: null };
  invalidateSyncCache();
  // هرگز فایل خراب را خالی فرض نکن؛ وگرنه ذخیره بعدی همه چیز را پاک می‌کند
  throw Object.assign(new Error('فایل اطلاعات سرور خوانده نشد. از پشتیبان بازیابی کنید.'), { status: 503, expose: true });
}

function collectAccountsBackupFiles() {
  const out = {};
  try {
    if (!fs.existsSync(ACCOUNTS_DIR)) return out;
    for (const name of fs.readdirSync(ACCOUNTS_DIR)) {
      if (!SAFE_ACCOUNT_FILENAME_RE.test(name)) continue;
      if (name.includes('.tmp.') || name.includes('.corrupt.')) continue;
      const full = resolveSafePath(ACCOUNTS_DIR, name);
      if (!full) continue;
      try {
        const st = fs.statSync(full);
        if (!st.isFile() || st.size > 16 * 1024 * 1024) continue;
        out[name] = fs.readFileSync(full, 'utf8');
      } catch {
        // skip unreadable account file
      }
    }
  } catch {
    // ignore missing dir
  }
  return out;
}

function computeDbContentHash(db, accountsFiles = null) {
  const acctCore = {};
  if (accountsFiles && typeof accountsFiles === 'object') {
    for (const k of ['users.json', 'sessions.json', 'invites.json']) {
      if (typeof accountsFiles[k] === 'string') acctCore[k] = accountsFiles[k];
    }
  }
  const canonical = {
    rev: Number(db?.rev) || 1,
    publicPart: db?.publicPart || {},
    privatePart: db?.privatePart || {},
    ...(Object.keys(acctCore).length ? { acctCore } : {}),
  };
  return crypto.createHash('sha256').update(JSON.stringify(canonical)).digest('hex');
}

function readBackupContentHash(filePath) {
  try {
    const raw = fs.readFileSync(filePath, 'utf8');
    const parsed = safeJsonParse(raw);
    if (parsed && typeof parsed === 'object') {
      if (typeof parsed.contentHash === 'string' && parsed.contentHash.length === 64) {
        return parsed.contentHash;
      }
      if (parsed.db && typeof parsed.db === 'object') {
        return computeDbContentHash(parsed.db);
      }
      return computeDbContentHash(parsed);
    }
  } catch {
    // ignore corrupt or unreadable backup
  }
  return '';
}

function encryptBackupPayload(plainJsonString, secret, contentHash) {
  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const key = crypto.scryptSync(String(secret), salt, 32, SCRYPT_PARAMS);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(plainJsonString, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return JSON.stringify({
    format: 'emperor-enc-backup-v1',
    alg: 'aes-256-gcm',
    kdf: 'scrypt',
    createdAt: Date.now(),
    contentHash,
    salt: salt.toString('hex'),
    iv: iv.toString('hex'),
    tag: tag.toString('hex'),
    ciphertext: encrypted.toString('base64'),
  });
}

function decryptBackupPayload(rawEncJson, secret) {
  const pkg = typeof rawEncJson === 'string' ? safeJsonParse(rawEncJson) : rawEncJson;
  if (
    !isPlainObject(pkg) ||
    pkg.format !== 'emperor-enc-backup-v1' ||
    pkg.alg !== 'aes-256-gcm' ||
    typeof pkg.salt !== 'string' ||
    typeof pkg.iv !== 'string' ||
    typeof pkg.tag !== 'string' ||
    typeof pkg.ciphertext !== 'string'
  ) {
    throw Object.assign(new Error('فرمت فایل پشتیبان رمزنگاری‌شده نامعتبر است.'), { status: 400, expose: true });
  }
  const pass = String(secret || '').trim();
  if (!pass) {
    throw Object.assign(new Error('گذرواژه رمزگشایی وارد نشده است.'), { status: 400, expose: true });
  }
  try {
    const key = crypto.scryptSync(pass, Buffer.from(pkg.salt, 'hex'), 32, SCRYPT_PARAMS);
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(pkg.iv, 'hex'));
    decipher.setAuthTag(Buffer.from(pkg.tag, 'hex'));
    const plain = Buffer.concat([
      decipher.update(Buffer.from(pkg.ciphertext, 'base64')),
      decipher.final(),
    ]).toString('utf8');
    const parsed = safeJsonParse(plain);
    if (!isPlainObject(parsed)) {
      throw new Error('invalid json');
    }
    return parsed;
  } catch {
    throw Object.assign(new Error('گذرواژه نادرست است یا فایل پشتیبان دستکاری شده است.'), { status: 400, expose: true });
  }
}

function listBackupFilesMeta(prefix = '') {
  try {
    return fs
      .readdirSync(BACKUPS_DIR)
      .filter((f) => SAFE_BACKUP_FILENAME_RE.test(f) && (!prefix || f.startsWith(prefix)))
      .map((name) => {
        const full = resolveSafeBackupPath(name);
        if (!full) return null;
        try {
          const st = fs.statSync(full);
          if (!st.isFile()) return null;
          return { name, full, mtimeMs: st.mtimeMs, size: st.size };
        } catch {
          return null;
        }
      })
      .filter(Boolean)
      .sort((a, b) => b.mtimeMs - a.mtimeMs || b.name.localeCompare(a.name));
  } catch {
    return [];
  }
}

/**
 * پاک‌سازی دوره‌ای و ایمن پشتیبان‌های قدیمی سرور (سقف ۳۰ روز و حداکثر فایل مجاز + فایل‌های موقت سرگردان)
 * همواره دست‌کم ۱ نسخه پشتیبان اخیر را حفظ می‌کند تا سرور هیچ‌گاه بدون پشتیبان نماند.
 */
function cleanupServerBackups({
  retentionDays = BACKUP_RETENTION_DAYS,
  maxFiles = BACKUP_MAX_FILES,
  now = Date.now(),
} = {}) {
  const safeDays = Math.max(1, Number(retentionDays) || BACKUP_RETENTION_DAYS);
  const safeMax = Math.max(1, Number(maxFiles) || BACKUP_MAX_FILES);
  const cutoff = now - safeDays * 86_400_000;
  const all = listBackupFilesMeta();

  const removedFiles = [];
  let freedBytes = 0;

  for (let i = 0; i < all.length; i += 1) {
    // همیشه جدیدترین پشتیبان را حفظ کن
    if (i === 0) continue;
    const item = all[i];
    const expired = item.mtimeMs < cutoff;
    const overCap = i >= safeMax;
    if (expired || overCap) {
      try {
        fs.unlinkSync(item.full);
        removedFiles.push(item.name);
        freedBytes += item.size;
      } catch {
        // ignore race conditions
      }
    }
  }

  // حذف ایمن فایل‌های موقت نیمه‌کاره (*.tmp.*) قدیمی‌تر از ۱ ساعت
  let staleTmpRemoved = 0;
  for (const dir of [DATA_DIR, BACKUPS_DIR]) {
    try {
      for (const name of fs.readdirSync(dir)) {
        if (!name.includes('.tmp.')) continue;
        const full = resolveSafePath(dir, name);
        if (!full) continue;
        try {
          const st = fs.statSync(full);
          if (st.isFile() && now - st.mtimeMs >= STALE_TMP_MAX_AGE_MS) {
            fs.unlinkSync(full);
            staleTmpRemoved += 1;
            freedBytes += st.size;
          }
        } catch {
          // ignore
        }
      }
    } catch {
      // ignore
    }
  }

  return {
    retentionDays: safeDays,
    maxFiles: safeMax,
    removedCount: removedFiles.length,
    removedFiles,
    keptCount: Math.max(0, all.length - removedFiles.length),
    staleTmpRemoved,
    freedBytes,
  };
}

/** پیش از اولین تغییر هر روز یک نسخه خودکار نگه می‌دارد (با حذف تکراری، رمزنگاری اختیاری و سقف ۳۰ روز) */
function dailyAutoBackup() {
  if (!fs.existsSync(DB_FILE)) return;
  const ext = BACKUP_ENCRYPTION_KEY ? '.json.enc' : '.json';
  const fileName = `auto_${new Date().toISOString().slice(0, 10)}${ext}`;
  const target = resolveSafeBackupPath(fileName);
  if (!target || fs.existsSync(target)) return;

  try {
    const db = safeJsonParse(fs.readFileSync(DB_FILE, 'utf8'));
    const accountsFiles = collectAccountsBackupFiles();
    const currentHash = computeDbContentHash(db, accountsFiles);
    const latestAuto = listBackupFilesMeta('auto_')[0];
    if (currentHash && latestAuto && readBackupContentHash(latestAuto.full) === currentHash) {
      cleanupServerBackups();
      return;
    }
    const bundle = JSON.stringify({ createdAt: Date.now(), createdBy: 'auto', contentHash: currentHash, db, accountsFiles });
    const tmp = `${target}.tmp.${process.pid}.${Date.now()}`;
    if (BACKUP_ENCRYPTION_KEY) {
      const enc = encryptBackupPayload(bundle, BACKUP_ENCRYPTION_KEY, currentHash);
      fs.writeFileSync(tmp, enc, { encoding: 'utf8', mode: 0o600 });
    } else {
      fs.writeFileSync(tmp, bundle, { encoding: 'utf8', mode: 0o600 });
    }
    fs.renameSync(tmp, target);
    cleanupServerBackups();
  } catch {
    // never block writeDbAtomic on auto backup failure
  }
}

function writeDbAtomic(nextData) {
  dailyAutoBackup();
  const tmpFile = `${DB_FILE}.tmp.${process.pid}.${Date.now()}`;
  const serialized = JSON.stringify(nextData);
  fs.writeFileSync(tmpFile, serialized, { encoding: 'utf8', mode: 0o600 });
  fs.renameSync(tmpFile, DB_FILE);
  try {
    const st = fs.statSync(DB_FILE);
    dbCache = { mtimeMs: st.mtimeMs, size: st.size, data: nextData };
  } catch {
    dbCache = { mtimeMs: -1, size: -1, data: null };
  }
  invalidateSyncCache();
}

function readJsonBody(req, limit = MAX_BODY_BYTES, { requireJsonContentType = true } = {}) {
  return new Promise((resolve, reject) => {
    let total = 0;
    let settled = false;
    const chunks = [];
    const finishResolve = (val) => {
      if (settled) return;
      settled = true;
      resolve(val);
    };
    const finishReject = (err) => {
      if (settled) return;
      settled = true;
      reject(err);
    };
    req.on('data', (chunk) => {
      if (settled) return;
      total += chunk.length;
      if (total > limit) {
        finishReject(Object.assign(new Error('حجم درخواست بیش از حد مجاز است.'), { status: 413 }));
        req.pause();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (settled) return;
      let raw = Buffer.concat(chunks);
      if (raw.length > 0 && requireJsonContentType && req.method !== 'GET' && req.method !== 'HEAD') {
        const ctype = String(req.headers['content-type'] || '').toLowerCase();
        if (!ctype.includes('json')) {
          finishReject(Object.assign(new Error('نوع محتوای درخواست باید application/json باشد.'), { status: 415 }));
          return;
        }
      }
      if (String(req.headers['content-encoding'] || '').toLowerCase() === 'gzip') {
        try {
          raw = zlib.gunzipSync(raw, { maxOutputLength: limit });
        } catch (e) {
          const tooBig = e && e.code === 'ERR_BUFFER_TOO_LARGE';
          finishReject(Object.assign(new Error(tooBig ? 'حجم درخواست بیش از حد مجاز است.' : 'فشرده‌سازی نامعتبر است.'), { status: tooBig ? 413 : 400 }));
          return;
        }
      }
      const text = raw.toString('utf8').trim();
      if (!text) {
        finishResolve({});
        return;
      }
      try {
        const parsed = safeJsonParse(text);
        if (!parsed || typeof parsed !== 'object') throw new Error('bad');
        finishResolve(parsed);
      } catch {
        finishReject(Object.assign(new Error('ساختار JSON نامعتبر است.'), { status: 400 }));
      }
    });
    req.on('error', finishReject);
  });
}

function setCommonHeaders(req, res) {
  const origin = req.headers.origin;
  const isAllowedCrossOrigin = Boolean(origin && ALLOWED_ORIGINS.has(origin));
  if (isAllowedCrossOrigin) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Content-Encoding, Authorization, X-Requested-With');
  }
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'camera=(self), microphone=(), geolocation=(), payment=()');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Resource-Policy', isAllowedCrossOrigin ? 'cross-origin' : 'same-origin');
  res.setHeader('X-Permitted-Cross-Domain-Policies', 'none');
  if (req.socket?.encrypted || String(req.headers['x-forwarded-proto'] || '').toLowerCase() === 'https') {
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }
}

function sendJson(req, res, status, payload, { cacheKey = '' } = {}) {
  setCommonHeaders(req, res);
  const headers = {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'",
  };
  const acceptsGzip = /\bgzip\b/.test(String(req.headers['accept-encoding'] || ''));

  if (cacheKey && status === 200) {
    const cached = syncResponseCache.get(cacheKey);
    if (cached) {
      if (acceptsGzip && cached.gzip) {
        headers['Content-Encoding'] = 'gzip';
        headers.Vary = 'Accept-Encoding';
        res.writeHead(status, headers);
        res.end(cached.gzip);
        return;
      }
      if (!acceptsGzip || !cached.gzip) {
        res.writeHead(status, headers);
        res.end(cached.raw);
        return;
      }
    }
  }

  const rawBuf = Buffer.from(JSON.stringify(payload), 'utf8');
  let gzipBuf = null;
  if (rawBuf.length > 2048 && (acceptsGzip || cacheKey)) {
    gzipBuf = zlib.gzipSync(rawBuf, { level: 1 });
  }

  if (cacheKey && status === 200) {
    if (syncResponseCache.size >= SYNC_CACHE_MAX_ENTRIES) {
      const oldestKey = syncResponseCache.keys().next().value;
      if (oldestKey !== undefined) syncResponseCache.delete(oldestKey);
    }
    syncResponseCache.set(cacheKey, { raw: rawBuf, gzip: gzipBuf });
  }

  if (acceptsGzip && gzipBuf) {
    headers['Content-Encoding'] = 'gzip';
    headers.Vary = 'Accept-Encoding';
    res.writeHead(status, headers);
    res.end(gzipBuf);
    return;
  }

  res.writeHead(status, headers);
  res.end(rawBuf);
}

// اثر انگشت رمز: با تغییر رمز، ورودهای قبلی همان نقش باطل می‌شوند
function passwordVersion(role) {
  const cred = ROLE_CREDENTIALS[role];
  return cred
    ? crypto.createHmac('sha256', JWT_SECRET).update(`pv:${role}:${cred.fingerprintSource}`).digest('hex').slice(0, 16)
    : '';
}

function authenticate(req) {
  const auth = req.headers.authorization || '';
  if (!auth.startsWith('Bearer ')) return null;
  const user = verifyToken(auth.slice(7).trim());
  if (!user) return null;
  if (user.jti && isTokenRevoked(user.jti)) return null;
  if (user.sid) {
    // حساب مستقل: نشست و وضعیت کاربر در سرور بررسی می‌شود؛ نقش همیشه از ذخیره‌گاه می‌آید، نه از توکن
    const u = accounts.validateSession(String(user.sid), String(user.uid || ''));
    if (!u) return null;
    accounts.touchSession(String(user.sid));
    return {
      email: u.email, role: u.role, hasPrivateAccess: u.role === 'accountant',
      uid: u.id, sid: String(user.sid), name: u.name, jti: user.jti, exp: user.exp,
      perms: Array.isArray(u.permissions) ? { keys: u.permissions, sections: u.sections || [], roleKey: u.roleKey || '' } : null,
      customRules: u.role !== 'admin' && Array.isArray(u.permissions) ? deriveCustomRules({ keys: u.permissions }) : null,
    };
  }
  if (!user.pv || user.pv !== passwordVersion(user.role)) return null;
  return user.name ? user : { ...user, name: ENV_ROLE_NAMES[user.role] || '' };
}

function issueAccountLogin(req, u) {
  const session = accounts.createSession(u.id, { ip: clientIp(req), ua: req.headers['user-agent'] || '' });
  if (!session) return null;
  const user = {
    email: u.email, role: u.role, hasPrivateAccess: u.role === 'accountant',
    uid: u.id, name: u.name, mustChangePassword: Boolean(u.mustChangePassword),
    permissions: Array.isArray(u.permissions) ? u.permissions : null,
    sections: Array.isArray(u.sections) ? u.sections : null,
    roleKey: u.roleKey || '',
  };
  const accessToken = signToken({ email: u.email, uid: u.id, sid: session.id });
  return { accessToken, expiresIn: TOKEN_TTL_SECONDS, user };
}

function isAllowedMutationOrigin(req) {
  const origin = String(req.headers.origin || '').trim();
  if (!origin) return true;
  if (ALLOWED_ORIGINS.has(origin)) return true;
  const host = String(req.headers.host || '').trim().toLowerCase();
  if (!host) return false;
  try {
    const parsed = new URL(origin);
    return parsed.host.toLowerCase() === host;
  } catch {
    return false;
  }
}

function cleanStr(val, max = 200) {
  return String(val ?? '').replace(/\s+/g, ' ').trim().slice(0, max);
}


// ---------- دریافت خودکار تماس‌ها از تلفنچی (CDR Webhook) ----------
const CDR_WEBHOOK_SECRET = (process.env.CDR_WEBHOOK_SECRET || '').trim();
const CDR_INBOX_FILE = path.join(RAW_DATA_DIR, 'cdr-inbox.json');

function gregorianToJalaliParts(gy, gm, gd) {
  const gdm = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];
  const gy2 = gm > 2 ? gy + 1 : gy;
  let days =
    355666 + 365 * gy + Math.floor((gy2 + 3) / 4) - Math.floor((gy2 + 99) / 100) + Math.floor((gy2 + 399) / 400) + gd + gdm[gm - 1];
  let jy = -1595 + 33 * Math.floor(days / 12053);
  days %= 12053;
  jy += 4 * Math.floor(days / 1461);
  days %= 1461;
  if (days > 365) {
    jy += Math.floor((days - 1) / 365);
    days = (days - 1) % 365;
  }
  const jm = days < 186 ? 1 + Math.floor(days / 31) : 7 + Math.floor((days - 186) / 30);
  const jd = 1 + (days < 186 ? days % 31 : (days - 186) % 30);
  return [jy, jm, jd];
}

function tehranDateTimeFromEpoch(epochSec) {
  const d = new Date((epochSec + 3.5 * 3600) * 1000);
  const [jy, jm, jd] = gregorianToJalaliParts(d.getUTCFullYear(), d.getUTCMonth() + 1, d.getUTCDate());
  const p2 = (n) => String(n).padStart(2, '0');
  return {
    date: `${jy}/${p2(jm)}/${p2(jd)}`,
    time: `${p2(d.getUTCHours())}:${p2(d.getUTCMinutes())}:${p2(d.getUTCSeconds())}`,
  };
}

function cdrPhoneDigits(v) {
  return String(v ?? '').replace(/[^0-9]/g, '');
}

/** جهت تماس: از فیلد نوع، و اگر نبود از روی «داخلی کوتاه → شماره‌ی بلند» تشخیص می‌دهد */
function cdrIsOutbound(d) {
  const t = String(d.type || d.direction || d.call_type || d.calltype || d.call_direction || '').toLowerCase();
  if (t.startsWith('out') || t === 'o' || t === 'dialout') return true;
  if (t.startsWith('in') || t === 'i') return false;
  const src = cdrPhoneDigits(d.src || d.call_source);
  const dst = cdrPhoneDigits(d.dst || d.dest || d.call_dest);
  return src.length > 0 && src.length <= 6 && dst.length >= 8;
}

function cdrToPbxCall(payload) {
  const d = payload?.data && typeof payload.data === 'object' ? payload.data : payload || {};
  // فقط رویداد پایان تماس (hangup) تماس ثبت می‌کند؛ رویداد ringing فقط زنگ خوردن است
  const ev = String(d.event || '').toLowerCase();
  if (ev && ev !== 'hangup') return null;
  const callId = String(d.unique_id || d.call_id || d.cuid || d.uniqueid || '').slice(0, 64);
  if (!callId) return null;
  const outbound = cdrIsOutbound(d);
  const status = String(d.disposition || d.status || '').toUpperCase();
  const dur = Math.max(0, Math.round(Number(d.duration ?? 0) || 0));
  const wait = Math.max(0, Math.round(Number(d.wait ?? d.time_wait ?? 0) || 0));
  const bill = d.billsec ?? d.time_talk;
  const talk = Math.max(0, Math.round(Number(bill ?? 0) || 0));
  const answered = status === 'ANSWERED' || (!status && talk > 0);
  const did = cdrPhoneDigits(d.did || d.trunk_number || '');
  const stripDid = (raw) => {
    const x = cdrPhoneDigits(raw);
    if (did && x.startsWith(did) && x.length > did.length) return x.slice(did.length);
    if (did && x === did) return '';
    return x;
  };
  const cust = outbound ? cdrPhoneDigits(d.dst || d.dest || d.call_dest) : cdrPhoneDigits(d.src || d.call_source);
  if (!cust) return null;
  const own = outbound ? cdrPhoneDigits(d.src || d.call_source) : stripDid(d.dst || d.dest || d.call_dest);
  const local = cust.startsWith('98') ? `0${cust.slice(2)}` : cust.startsWith('0') ? cust : `0${cust}`;
  const intl = cust.startsWith('98') ? cust : `98${cust.replace(/^0+/, '')}`;
  let epoch = Number(String(d.cuid || callId).split('.')[0]);
  if (!(epoch > 1_000_000_000 && epoch < 4_000_000_000)) epoch = Math.floor(Date.now() / 1000);
  const { date, time } = tehranDateTimeFromEpoch(epoch);
  return {
    id: callId,
    phone: intl,
    date,
    time,
    direction: outbound ? 'outbound' : 'inbound',
    durationSec: answered ? talk || Math.max(0, dur - wait) : 0,
    missed: !answered,
    extName: own,
    extPhone: own,
    via: 'telefonchy',
    legacy: [callId, own, local, outbound ? 'o' : 'i', answered ? 'a' : status === 'BUSY' ? 'b' : 'm', wait, talk, date, time],
  };
}

function resolveCdrOperator(ownNumber) {
  let cfg = {};
  try {
    cfg = JSON.parse(fs.readFileSync(TELEFONCHY_CFG_FILE, 'utf8')) || {};
  } catch {
    cfg = {};
  }
  const map = cfg.operators && typeof cfg.operators === 'object' ? cfg.operators : {};
  const last10 = (v) => cdrPhoneDigits(v).slice(-10);
  for (const [k, v] of Object.entries(map)) {
    if (last10(k) && last10(k) === last10(ownNumber)) return String(v).slice(0, 60);
  }
  return String(cfg.defaultOperator || 'منصوری').slice(0, 60);
}

function ingestCdrCall(call) {
  call.op = resolveCdrOperator(call.extPhone);
  const db = readDb();
  const priv = db.privatePart || {};
  const crmData = priv.crmData && typeof priv.crmData === 'object' ? priv.crmData : {};
  const list = Array.isArray(crmData.pbxCalls) ? crmData.pbxCalls : [];
  if (list.some((c) => c && c.id === call.id)) return 'duplicate';
  writeDbAtomic({
    ...db,
    privatePart: { ...priv, crmData: { ...crmData, pbxCalls: [...list, call] } },
    rev: (db.rev || 1) + 1,
    updatedAt: Date.now(),
  });
  return 'stored';
}

function pushCdrInbox(entry) {
  try {
    let arr = [];
    try {
      arr = JSON.parse(fs.readFileSync(CDR_INBOX_FILE, 'utf8'));
    } catch {
      arr = [];
    }
    arr.unshift(entry);
    fs.writeFileSync(CDR_INBOX_FILE, JSON.stringify(arr.slice(0, 50)));
  } catch {
    /* بدون خطا برای وبهوک */
  }
}


// ---------- تماس زنده (Live Calls): زنگ خوردن تلفنچی، استعلام مشتری و ثبت سریع گزارش ----------
// جریان کار: وبهوک تلفنچی (ringing/answer/hangup) → فهرست تماس‌های زنده → Long-Poll برای وب و اپ اندروید
// پنجره‌ی شناور اندروید و بنر داخل برنامه هر دو از همین رابط‌ها می‌خوانند.
const LIVE_REPORTS_FILE = path.join(RAW_DATA_DIR, 'live-reports.json');
const LIVE_CALL_LOG_FILE = path.join(RAW_DATA_DIR, 'live-call-log.json');
const LIVE_MAX_EVENTS = 200;
const LIVE_CALL_TTL_MS = 10 * 60 * 1000;
let liveSeq = 0;
const liveEvents = []; // {seq, at, type, call}
const liveCalls = new Map(); // id -> call
const liveWaiters = new Set(); // { res, after, timer }

function liveNormalizePhone(raw) {
  const d = cdrPhoneDigits(raw);
  if (!d) return '';
  if (d.startsWith('98') && d.length >= 12) return d;
  return `98${d.replace(/^0+/, '')}`;
}

function liveLocalPhone(intl) {
  return intl.startsWith('98') ? `0${intl.slice(2)}` : intl;
}

function livePublicCall(c) {
  return {
    id: c.id,
    phone: c.phone,
    localPhone: liveLocalPhone(c.phone),
    direction: c.direction,
    state: c.state,
    ext: c.ext || '',
    operator: c.operator || '',
    startedAt: c.startedAt,
    updatedAt: c.updatedAt,
    answeredAt: c.answeredAt || 0,
    endedAt: c.endedAt || 0,
    durationSec: c.durationSec || 0,
  };
}

function liveFlushWaiters() {
  for (const w of Array.from(liveWaiters)) {
    const items = liveEvents.filter((e) => e.seq > w.after);
    if (!items.length) continue;
    liveWaiters.delete(w);
    clearTimeout(w.timer);
    w.respond(items);
  }
}

function livePublish(type, call) {
  liveSeq += 1;
  liveEvents.push({ seq: liveSeq, at: Date.now(), type, call: livePublicCall(call) });
  while (liveEvents.length > LIVE_MAX_EVENTS) liveEvents.shift();
  if (type === 'ended') liveLogEndedCall(call);
  liveFlushWaiters();
}

/** رویداد پیام چت (فقط پیش‌نمایش کوتاه؛ فیلتر هر کاربر هنگام تحویل انجام می‌شود) */
function livePublishChat(msg) {
  liveSeq += 1;
  liveEvents.push({
    seq: liveSeq,
    at: Date.now(),
    type: 'chat',
    chat: {
      id: String(msg.id || '').slice(0, 64),
      from: String(msg.sender || '').slice(0, 80),
      dmTo: String(msg.peer || '').slice(0, 80),
      channelId: String(msg.channelId || '').slice(0, 64),
      preview: String(msg.body || '').replace(/\s+/g, ' ').trim().slice(0, 80),
    },
  });
  while (liveEvents.length > LIVE_MAX_EVENTS) liveEvents.shift();
  liveFlushWaiters();
}

// ثبت تماس‌های پاسخ‌داده‌شده برای اخطار «گزارش ثبت‌نشده» (۴۸ ساعت، روی دیسک)
const LIVE_CALL_LOG_TTL_MS = 48 * 60 * 60 * 1000;
function liveCallLogRead() {
  try {
    const arr = JSON.parse(fs.readFileSync(LIVE_CALL_LOG_FILE, 'utf8'));
    return Array.isArray(arr) ? arr : [];
  } catch {
    return [];
  }
}
function liveCallLogWrite(arr) {
  const cutoff = Date.now() - LIVE_CALL_LOG_TTL_MS;
  const keep = arr.filter((r) => r && r.endedAt >= cutoff).slice(-500);
  try {
    fs.writeFileSync(LIVE_CALL_LOG_FILE, JSON.stringify(keep), { mode: 0o600 });
  } catch {
    /* ignore */
  }
}
function liveLogEndedCall(c) {
  if (!c || !c.id || !c.phone) return;
  if (!(c.durationSec > 0)) return;
  const list = liveCallLogRead().filter((r) => r.id !== c.id);
  list.push({
    id: c.id,
    phone: c.phone,
    direction: c.direction,
    operator: c.operator || '',
    endedAt: c.endedAt || Date.now(),
    durationSec: c.durationSec || 0,
    reported: false,
  });
  liveCallLogWrite(list);
}
function liveMarkReported(callId, phone, by) {
  const list = liveCallLogRead();
  let hit = list.find((r) => !r.reported && callId && r.id === callId);
  if (!hit) {
    const mine = String(by || '').trim();
    hit = list
      .filter((r) => !r.reported && r.phone === phone && (!r.operator || !mine || operatorMatches(r.operator, mine)))
      .sort((a, b) => b.endedAt - a.endedAt)[0];
  }
  if (hit) {
    hit.reported = true;
    liveCallLogWrite(list);
  }
}

function livePrune() {
  const now = Date.now();
  for (const [id, c] of liveCalls) {
    if (now - c.updatedAt > LIVE_CALL_TTL_MS) liveCalls.delete(id);
  }
}

/** رویداد خام تلفنچی را به وضعیت تماس زنده تبدیل می‌کند (ringing | answer | hangup) */
function handleLiveCdrEvent(payload) {
  try {
    const d = payload?.data && typeof payload.data === 'object' ? payload.data : payload || {};
    const ev = String(d.event || '').toLowerCase();
    if (!ev) return;
    const id = String(d.unique_id || d.call_id || d.cuid || d.uniqueid || '').slice(0, 64);
    if (!id) return;
    const outbound = cdrIsOutbound(d);
    const did = cdrPhoneDigits(d.did || d.trunk_number || '');
    const stripDid = (raw) => {
      const x = cdrPhoneDigits(raw);
      if (did && x.startsWith(did) && x.length > did.length) return x.slice(did.length);
      return x;
    };
    const cust = outbound ? cdrPhoneDigits(d.dst || d.dest || d.call_dest) : cdrPhoneDigits(d.src || d.call_source);
    if (!cust) return;
    const own = outbound ? cdrPhoneDigits(d.src || d.call_source) : stripDid(d.dst || d.dest || d.call_dest);
    livePrune();
    const now = Date.now();
    let c = liveCalls.get(id);
    if (!c) {
      c = {
        id,
        phone: liveNormalizePhone(cust),
        direction: outbound ? 'outbound' : 'inbound',
        state: 'ringing',
        ext: own,
        operator: resolveCdrOperator(own) || '',
        startedAt: now,
        updatedAt: now,
      };
      liveCalls.set(id, c);
    }
    c.updatedAt = now;
    if (ev === 'ringing' || ev === 'ring' || ev === 'start' || ev === 'dial') {
      c.state = 'ringing';
      livePublish('ringing', c);
    } else if (ev === 'answer' || ev === 'answered' || ev === 'bridge' || ev === 'connect') {
      c.state = 'answered';
      c.answeredAt = now;
      livePublish('answered', c);
    } else if (ev === 'hangup' || ev === 'end') {
      const status = String(d.disposition || d.status || '').toUpperCase();
      const talk = Math.max(0, Math.round(Number(d.billsec ?? d.time_talk ?? 0) || 0));
      c.state = status === 'ANSWERED' || talk > 0 ? 'ended' : 'missed';
      c.endedAt = now;
      c.durationSec = talk;
      livePublish(c.state, c);
    }
  } catch {
    /* وبهوک هرگز نباید به‌خاطر رویداد زنده خطا بدهد */
  }
}

function liveSummarizeCustomer(phoneIntl) {
  const db = readDb();
  const pub = db.publicPart || {};
  const priv = db.privatePart || {};
  const last10 = phoneIntl.slice(-10);
  const sameCust = (p) => {
    const d = cdrPhoneDigits(p);
    return d.length >= 10 && d.slice(-10) === last10;
  };
  const orders = (Array.isArray(pub.orders) ? pub.orders : []).filter((o) => o && !o.archived && sameCust(o.phone));
  const calls = (Array.isArray(pub.calls) ? pub.calls : priv.calls || []).filter((c) => c && sameCust(c.phone));
  const crmData = priv.crmData && typeof priv.crmData === 'object' ? priv.crmData : {};
  const cx = crmData.cx && typeof crmData.cx === 'object' ? crmData.cx[phoneIntl] || {} : {};
  const cd = crmData.cd && typeof crmData.cd === 'object' ? crmData.cd[phoneIntl] || {} : {};
  const done = orders.filter((o) => o.status !== 'cancelled');
  const spent = done.reduce((s, o) => s + (Number(o.amount) || 0), 0);
  const sorted = orders.slice().sort((a, b) => String(b.date || '').localeCompare(String(a.date || '')));
  const lastOrder = sorted[0];
  const open = orders.filter((o) => ['pending', 'packing'].includes(o.status)).length;
  const recentCalls = calls
    .slice()
    .sort((a, b) => Number(b.ts || 0) - Number(a.ts || 0))
    .slice(0, 3)
    .map((c) => ({ date: c.date, time: c.time, topic: c.topic || '', result: c.result || '', summary: String(c.summary || '').slice(0, 120) }));
  const nm = cx.name || (lastOrder && lastOrder.customerName) || (calls[0] && calls[0].customerName) || '';
  const notes = Array.isArray(cd.notes) ? cd.notes : [];
  let tier = 'new';
  if (done.length >= 5 || spent >= 30_000_000) tier = 'vip';
  else if (done.length >= 2) tier = 'repeat';
  else if (done.length === 1) tier = 'buyer';
  else if (calls.length) tier = 'lead';
  return {
    found: Boolean(orders.length || calls.length || cx.name),
    name: String(nm || ''),
    phone: phoneIntl,
    localPhone: liveLocalPhone(phoneIntl),
    code: crmData.codes && crmData.codes[phoneIntl] ? String(crmData.codes[phoneIntl]) : '',
    tier,
    orderCount: done.length,
    totalSpent: spent,
    openOrders: open,
    lastOrder: lastOrder
      ? { date: lastOrder.date || '', product: String(lastOrder.product || lastOrder.productName || '').slice(0, 60), status: lastOrder.status || '', amount: Number(lastOrder.amount) || 0 }
      : null,
    recentCalls,
    lastNote: notes[0] ? String(notes[0].text || '').slice(0, 160) : '',
  };
}

function liveReadReports() {
  try {
    const arr = JSON.parse(fs.readFileSync(LIVE_REPORTS_FILE, 'utf8'));
    return Array.isArray(arr) ? arr : [];
  } catch {
    return [];
  }
}

function liveWriteReports(arr) {
  fs.writeFileSync(LIVE_REPORTS_FILE, JSON.stringify(arr.slice(-500)), { mode: 0o600 });
}

const LIVE_ALLOWED_RESULTS = new Set(['پاسخ داد', 'عدم پاسخ', 'درخواست پیگیری مجدد', 'منجر به خرید شد', 'نیاز به تعویض']);

async function handleLiveApi(req, res, pathname) {
  const user = authenticate(req);
  if (!user) {
    sendJson(req, res, 401, { error: 'ابتدا با حساب کاربری خود وارد سرور شوید.' });
    return true;
  }
  const routeKey = `${req.method}:${pathname}`;
  if (!hasRouteRole(user, routeKey)) {
    auditLog.append({ event: 'forbidden_403', actor: user.email, role: user.role, target: pathname, ip: clientIp(req) });
    sendJson(req, res, 403, { error: 'نقش کاربری شما اجازه این کار را ندارد.' });
    return true;
  }
  // تماس زنده شماره و سوابق مشتری را برمی‌گرداند؛ فقط کسی که واقعاً دسترسی مشتریان/تماس‌ها دارد
  if (
    user.role !== 'admin' &&
    !canRole(user, 'calls', 'view') &&
    !canRole(user, 'customers', 'view')
  ) {
    auditLog.append({ event: 'forbidden_403', actor: user.email, role: user.role, target: pathname, ip: clientIp(req) });
    sendJson(req, res, 403, { error: 'دسترسی تماس زنده برای حساب شما فعال نیست.' });
    return true;
  }
  const url = new URL(req.url || '/', 'http://localhost');

  if (pathname === '/api/v1/live/events' && req.method === 'GET') {
    const after = Math.max(0, Number(url.searchParams.get('after') || 0) || 0);
    const wait = Math.min(25, Math.max(0, Number(url.searchParams.get('wait') || 0) || 0));
    livePrune();
    const scopeCalls = (rows) => filterLiveCallsStrict(rows, user);
    const active = scopeCalls(Array.from(liveCalls.values()).filter((c) => c.state === 'ringing' || c.state === 'answered')).map(livePublicCall);
    const meName = String(user.name || '').trim();
    // پیش‌نمایش چت فقط برای کسی که دسترسی چت تیمی دارد
    const canSeeChat = user.role === 'admin' || canRole(user, 'teamChat', 'view');
    const canSupChat = canSuperviseChats(user);
    const scopeEvents = (list) =>
      list
        .map((e) => {
          if (e.type !== 'chat') return e;
          if (!canSeeChat) return null;
          const ch = e.chat || {};
          if (ch.from && operatorMatches(ch.from, meName)) return null;
          if (ch.dmTo && !operatorMatches(ch.dmTo, meName) && !canSupChat) return null;
          return { ...e, chat: { id: ch.id, from: ch.from, channelId: ch.channelId, preview: ch.preview, toMe: Boolean(ch.dmTo && operatorMatches(ch.dmTo, meName)) } };
        })
        .filter((e) => e && (e.type === 'chat' || scopeCalls([e.call || {}]).length > 0));
    const reply = (items) => sendJson(req, res, 200, { seq: liveSeq, items: scopeEvents(items), active });
    // اگر کلاینت شماره‌ی خیلی بزرگ‌تری دارد (ری‌استارت سرور)، همگام شو
    if (after > liveSeq) return reply([]), true;
    const items = liveEvents.filter((e) => e.seq > after);
    if (items.length || !wait) return reply(items), true;
    await new Promise((resolve) => {
      const w = {
        after,
        timer: setTimeout(() => {
          liveWaiters.delete(w);
          reply([]);
          resolve();
        }, wait * 1000),
        respond: (list) => {
          reply(list);
          resolve();
        },
      };
      liveWaiters.add(w);
      req.on('close', () => {
        if (liveWaiters.delete(w)) {
          clearTimeout(w.timer);
          resolve();
        }
      });
    });
    return true;
  }

  if (pathname === '/api/v1/live/lookup' && req.method === 'GET') {
    const phone = liveNormalizePhone(url.searchParams.get('phone') || '');
    if (phone.length < 11) {
      sendJson(req, res, 400, { error: 'شماره تلفن نامعتبر است.' });
      return true;
    }
    sendJson(req, res, 200, liveSummarizeCustomer(phone));
    return true;
  }

  if (pathname === '/api/v1/live/report' && req.method === 'POST') {
    const body = await readJsonBody(req, 16 * 1024);
    const phone = liveNormalizePhone(body?.phone || '');
    if (phone.length < 11) {
      sendJson(req, res, 400, { error: 'شماره تلفن نامعتبر است.' });
      return true;
    }
    const result = LIVE_ALLOWED_RESULTS.has(body?.result) ? body.result : 'پاسخ داد';
    const rec = {
      id: `lr_${Date.now().toString(36)}${crypto.randomBytes(3).toString('hex')}`,
      at: Date.now(),
      callId: cleanStr(body?.callId, 64),
      phone,
      name: cleanStr(body?.name, 80),
      topic: cleanStr(body?.topic, 60) || 'پیگیری',
      result,
      summary: cleanStr(body?.summary, 500),
      followUpDays: Math.min(60, Math.max(0, Math.round(Number(body?.followUpDays) || 0))),
      direction: body?.direction === 'outbound' ? 'outbound' : 'inbound',
      durationSec: Math.min(36000, Math.max(0, Math.round(Number(body?.durationSec) || 0))),
      by: cleanStr(user.name || user.email, 60),
    };
    const list = liveReadReports();
    list.push(rec);
    liveWriteReports(list);
    liveMarkReported(rec.callId, rec.phone, rec.by);
    auditLog.append({ event: 'live_call_report', actor: user.email, role: user.role, target: rec.phone, ip: clientIp(req) });
    sendJson(req, res, 200, { ok: true, id: rec.id });
    return true;
  }

  if (pathname === '/api/v1/live/unreported' && req.method === 'GET') {
    const cutoff = Date.now() - LIVE_CALL_LOG_TTL_MS;
    const rows = liveCallLogRead().filter((r) => !r.reported && r.endedAt >= cutoff);
    const items = filterLiveCallsStrict(rows, user)
      .sort((a, b) => b.endedAt - a.endedAt)
      .slice(0, 50)
      .map((r) => ({ id: r.id, phone: r.phone, direction: r.direction, endedAt: r.endedAt, durationSec: r.durationSec }));
    sendJson(req, res, 200, { items });
    return true;
  }

  if (pathname === '/api/v1/live/reports' && req.method === 'GET') {
    const all = liveReadReports();
    const mine = normalizeRoleName(user) === 'admin' || (user.perms?.keys || []).includes('crm.view_all')
      ? all
      : all.filter((r) => String(r.by || '').trim() === String(user.name || user.email || '').trim());
    sendJson(req, res, 200, { items: mine });
    return true;
  }

  if (pathname === '/api/v1/live/reports/ack' && req.method === 'POST') {
    const body = await readJsonBody(req, 16 * 1024);
    const ids = new Set(Array.isArray(body?.ids) ? body.ids.map((x) => String(x)) : []);
    const isAll = normalizeRoleName(user) === 'admin' || (user.perms?.keys || []).includes('crm.view_all');
    const me = String(user.name || user.email || '').trim();
    const left = liveReadReports().filter((r) => !ids.has(r.id) || (!isAll && String(r.by || '').trim() !== me));
    liveWriteReports(left);
    sendJson(req, res, 200, { ok: true, left: left.length });
    return true;
  }

  sendJson(req, res, 404, { error: 'پیدا نشد.' });
  return true;
}


// ---------- پراکسی امن تلفنچی (جزئیات تماس و صدا؛ صدا ذخیره نمی‌شود) ----------
const TELEFONCHY_CFG_FILE = path.join(RAW_DATA_DIR, 'telefonchy.json');
function resolveTelefonchyBase() {
  const raw = String(process.env.TELEFONCHY_BASE_URL || '').trim().replace(/\/+$/, '');
  if (!raw) return 'https://panel.telefonchy.com/webservice/v1';
  try {
    const u = new URL(raw);
    const isLoopback = u.hostname === '127.0.0.1' || u.hostname === 'localhost' || u.hostname === '::1';
    if (u.protocol === 'https:' || (u.protocol === 'http:' && isLoopback)) {
      return u.toString().replace(/\/+$/, '');
    }
  } catch {
    // fallback to official Telefonchy host
  }
  return 'https://panel.telefonchy.com/webservice/v1';
}
const TELEFONCHY_BASE = resolveTelefonchyBase();
const TELEFONCHY_MAX_AUDIO = 60 * 1024 * 1024;

function readTelefonchyCfg() {
  let cfg = {};
  try {
    cfg = JSON.parse(fs.readFileSync(TELEFONCHY_CFG_FILE, 'utf8')) || {};
  } catch {
    cfg = {};
  }
  const token = String(process.env.TELEFONCHY_TOKEN || cfg.token || '').trim();
  return { token, serviceId: String(cfg.serviceId || process.env.TELEFONCHY_SERVICE_ID || '').trim(), operators: cfg.operators || {}, defaultOperator: String(cfg.defaultOperator || 'منصوری') };
}

async function telefonchyFetch(pathAndQuery, { binary = false } = {}) {
  const { token } = readTelefonchyCfg();
  if (!token) throw Object.assign(new Error('توکن تلفنچی هنوز در تنظیمات سرور ذخیره نشده است.'), { status: 412 });
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), 20000);
  try {
    const r = await fetch(`${TELEFONCHY_BASE}${pathAndQuery}`, {
      headers: { 'webservice-token': token, Accept: binary ? 'audio/*, application/octet-stream, */*' : 'application/json' },
      signal: ctl.signal,
    });
    if (!r.ok) {
      if (r.status === 401 || r.status === 403) {
        throw Object.assign(new Error('توکن وب‌سرویس تلفنچی نامعتبر یا منقضی شده است.'), { status: 502 });
      }
      if (r.status === 404) {
        throw Object.assign(new Error('اطلاعات یا فایل صوتی برای این تماس در تلفنچی پیدا نشد.'), { status: 404 });
      }
      throw Object.assign(new Error(`خطا در پاسخ سرور تلفنچی (کد ${r.status}).`), { status: 502 });
    }
    if (binary) {
      const cType = String(r.headers.get('content-type') || '').toLowerCase();
      if (cType.includes('application/json') || cType.includes('text/html') || cType.includes('text/plain')) {
        throw Object.assign(new Error('فایل صوتی معتبری برای این تماس در تلفنچی ثبت نشده است.'), { status: 404 });
      }
      const len = Number(r.headers.get('content-length') || 0);
      if (len > TELEFONCHY_MAX_AUDIO) throw Object.assign(new Error('حجم فایل صوتی بیشتر از سقف مجاز (۶۰ مگابایت) است.'), { status: 413 });
      const buf = Buffer.from(await r.arrayBuffer());
      if (!buf.length) throw Object.assign(new Error('فایل صوتی خالی بود.'), { status: 404 });
      if (buf.length > TELEFONCHY_MAX_AUDIO) throw Object.assign(new Error('حجم فایل صوتی بیشتر از سقف مجاز (۶۰ مگابایت) است.'), { status: 413 });
      return { buf, type: cType || 'audio/mpeg' };
    }
    return await r.json();
  } catch (e) {
    if (e?.name === 'AbortError') throw Object.assign(new Error('پاسخ سرور تلفنچی دیر آمد؛ کمی بعد دوباره تلاش کنید.'), { status: 504 });
    if (e?.status) throw e;
    throw Object.assign(new Error('ارتباط با سرور تلفنچی برقرار نشد.'), { status: 502 });
  } finally {
    clearTimeout(timer);
  }
}

function findDeepKey(obj, keys, depth = 0) {
  if (!obj || typeof obj !== 'object' || depth > 5) return '';
  const list = Array.isArray(keys) ? keys : [keys];
  for (const key of list) {
    if (obj[key] !== undefined && obj[key] !== null && obj[key] !== false && obj[key] !== '') return obj[key];
  }
  for (const v of Object.values(obj)) {
    const r = findDeepKey(v, list, depth + 1);
    if (r) return r;
  }
  return '';
}

function cleanCallIdParam(v) {
  const id = String(v || '').trim();
  return /^[A-Za-z0-9._-]{3,80}$/.test(id) ? id : '';
}

const ACCOUNT_ERROR_STATUS = {
  not_found: 404, email_exists: 409, reserved_email: 409, bad_email: 400, bad_role: 400, bad_name: 400,
  bad_status: 400, no_password: 409, not_invited: 409, invited: 409, inactive: 409,
  weak_password: 400, invalid_token: 400, bad_old: 400,
};
const USER_ID_RE = /^usr_[0-9a-f]{24}$/;
const SESSION_ID_RE = /^ses_[0-9a-f]{32}$/;
const INVITE_ID_RE = /^inv_[0-9a-f]{24}$/;

function accountFail(req, res, result) {
  return sendJson(req, res, ACCOUNT_ERROR_STATUS[result.code] || 400, { error: result.error, code: result.code });
}
function invitePayload(inv) {
  // توکن خام فقط همین یک بار برمی‌گردد و در سرور ذخیره نمی‌شود
  return { token: inv.token, kind: inv.kind, expiresAt: inv.expiresAt, inviteId: inv.inviteId, path: `/#/invite/${inv.token}` };
}

/** مسیرهای حساب‌های مستقل. true یعنی درخواست رسیدگی شد. */
async function handleAccountsApi(req, res, pathname) {
  const method = req.method;

  if (pathname === '/api/v1/auth/me' && method === 'GET') {
    const user = authenticate(req);
    if (!user) return sendJson(req, res, 401, { error: 'نشست کاربری معتبر نیست.' }), true;
    const { customRules: _cr, perms: _pm, ...safeMe } = user;
    safeMe.permissions = _pm ? _pm.keys : null;
    safeMe.sections = _pm ? _pm.sections : null;
    safeMe.roleKey = _pm ? _pm.roleKey : '';
    return sendJson(req, res, 200, { user: safeMe }), true;
  }

  if (pathname === '/api/v1/auth/invite/accept' && method === 'POST') {
    const ip = clientIp(req);
    if (loginBlocked(ip)) {
      const retryAfterSec = loginRetryAfterSeconds(ip);
      res.setHeader('Retry-After', String(retryAfterSec));
      auditLog.append({ event: 'login_fail', status: 'rate_limited', ip, target: 'invite_accept' });
      return sendJson(req, res, 429, {
        error: 'تلاش ناموفق زیاد بود. ۱۵ دقیقه دیگر دوباره امتحان کنید.',
        code: 'rate_limited',
        retryAfterSec,
      }), true;
    }
    const body = await readJsonBody(req, 4096);
    const result = await accounts.acceptToken(String(body.token || ''), String(body.password || ''));
    if (!result.ok) {
      if (result.code === 'invalid_token') recordLoginFail(ip);
      auditLog.append({ event: 'login_fail', status: result.code || 'bad', ip, target: 'invite_accept' });
      return accountFail(req, res, result), true;
    }
    auditLog.append({
      event: result.kind === 'reset' ? 'password_change' : 'invite_accept',
      actor: result.user.email,
      role: result.user.role,
      target: result.user.id,
      ip,
    });
    const login = issueAccountLogin(req, result.user);
    return sendJson(req, res, 200, login || { ok: true }), true;
  }

  if (pathname === '/api/v1/auth/password/change' && method === 'POST') {
    const user = authenticate(req);
    if (!user) return sendJson(req, res, 401, { error: 'نشست کاربری معتبر نیست.' }), true;
    if (!user.sid) {
      return sendJson(req, res, 400, { error: 'رمز حساب‌های اصلی سامانه از تنظیمات سرور تغییر می‌کند.', code: 'env_account' }), true;
    }
    const body = await readJsonBody(req, 4096);
    const result = await accounts.changePassword(user.uid, String(body.oldPassword || ''), String(body.newPassword || ''), user.sid);
    if (!result.ok) {
      auditLog.append({ event: 'password_change', actor: user.email, role: user.role, status: result.code || 'fail', ip: clientIp(req) });
      return accountFail(req, res, result), true;
    }
    if (user.jti) revokeTokenJti(user.jti, user.exp);
    auditLog.append({ event: 'password_change', actor: user.email, role: user.role, target: user.uid, ip: clientIp(req) });
    const fresh = result.session
      ? { accessToken: signToken({ email: user.email, uid: user.uid, sid: result.session.id }), expiresIn: TOKEN_TTL_SECONDS }
      : {};
    return sendJson(req, res, 200, { ok: true, ...fresh }), true;
  }

  if (!pathname.startsWith('/api/v1/admin/')) return false;

  // ---- فقط مالک (حساب ADMIN محیطی). حساب‌های مستقل هرگز مدیر نمی‌شوند ----
  const owner = authenticate(req);
  if (!owner) return sendJson(req, res, 401, { error: 'ابتدا وارد شوید.' }), true;
  if (owner.role !== 'admin' || owner.sid) {
    auditLog.append({ event: 'forbidden_403', actor: owner.email, role: owner.role, target: pathname, ip: clientIp(req) });
    return sendJson(req, res, 403, { error: 'این بخش فقط برای مالک سامانه است.' }), true;
  }

  if (pathname === '/api/v1/admin/supervisor' || pathname.startsWith('/api/v1/admin/supervisor/')) {
    const qs = new URL(req.url || '/', 'http://localhost').searchParams;
    const body = method === 'GET' ? {} : await readJsonBody(req, 65536);
    const out = await supervisor.handle(method, pathname.slice('/api/v1/admin/supervisor'.length), qs, body, owner.email);
    return sendJson(req, res, out.status, out.body), true;
  }

  if (pathname === '/api/v1/admin/audit' && method === 'GET') {
    const reqUrl = new URL(req.url || '/', 'http://localhost');
    const page = Number(reqUrl.searchParams.get('page') || 1);
    const limit = Number(reqUrl.searchParams.get('limit') || 50);
    const event = String(reqUrl.searchParams.get('event') || '').trim();
    return sendJson(req, res, 200, { ok: true, ...auditLog.query({ page, limit, event }) }), true;
  }

  if (pathname === '/api/v1/admin/users' && method === 'GET') {
    return sendJson(req, res, 200, { users: accounts.listUsers(), invites: accounts.listInvites() }), true;
  }
  if (pathname === '/api/v1/admin/users' && method === 'POST') {
    const body = await readJsonBody(req, 4096);
    const result = accounts.createUser({
      email: body.email, name: body.name, title: body.title, role: String(body.role || ''), createdBy: owner.email,
    });
    if (!result.ok) return accountFail(req, res, result), true;
    auditLog.append({
      event: 'user_create',
      actor: owner.email,
      role: owner.role,
      target: result.user.email,
      ip: clientIp(req),
      detail: { assignedRole: result.user.role, inviteId: result.invite.inviteId },
    });
    return sendJson(req, res, 201, { user: result.user, invite: invitePayload(result.invite) }), true;
  }
  if (pathname === '/api/v1/admin/sessions' && method === 'GET') {
    return sendJson(req, res, 200, { sessions: accounts.listSessions() }), true;
  }

  let m = pathname.match(/^\/api\/v1\/admin\/sessions\/([^/]+)\/revoke$/);
  if (m && method === 'POST') {
    if (!SESSION_ID_RE.test(m[1])) return sendJson(req, res, 404, { error: 'نشست پیدا نشد.' }), true;
    const result = accounts.revokeSession(m[1]);
    if (result.ok) auditLog.append({ event: 'session_revoke', actor: owner.email, role: owner.role, target: m[1], ip: clientIp(req) });
    return (result.ok ? sendJson(req, res, 200, { ok: true }) : accountFail(req, res, result)), true;
  }
  m = pathname.match(/^\/api\/v1\/admin\/invites\/([^/]+)\/revoke$/);
  if (m && method === 'POST') {
    if (!INVITE_ID_RE.test(m[1])) return sendJson(req, res, 404, { error: 'دعوت‌نامه پیدا نشد.' }), true;
    const result = accounts.revokeInvite(m[1]);
    if (result.ok) auditLog.append({ event: 'invite_revoke', actor: owner.email, role: owner.role, target: m[1], ip: clientIp(req) });
    return (result.ok ? sendJson(req, res, 200, { ok: true }) : accountFail(req, res, result)), true;
  }

  m = pathname.match(/^\/api\/v1\/admin\/users\/([^/]+)(?:\/([a-z-]+))?$/);
  if (m) {
    const id = m[1];
    const action = m[2] || '';
    if (!USER_ID_RE.test(id)) return sendJson(req, res, 404, { error: 'کاربر پیدا نشد.' }), true;
    if (!action && method === 'GET') {
      const u = accounts.getUser(id);
      return (u ? sendJson(req, res, 200, { user: u }) : sendJson(req, res, 404, { error: 'کاربر پیدا نشد.' })), true;
    }
    if (!action && method === 'PATCH') {
      const before = accounts.getUser(id);
      const body = await readJsonBody(req, 32768);
      const patch = {};
      for (const k of ['name', 'title', 'role', 'permissions', 'sections', 'roleKey', 'clearPermissions']) if (body[k] !== undefined) patch[k] = body[k];
      const result = accounts.updateUser(id, patch);
      if (result.ok) {
        const ev = before && patch.role !== undefined && before.role !== result.user.role ? 'role_change' : 'user_update';
        auditLog.append({
          event: ev,
          actor: owner.email,
          role: owner.role,
          target: result.user.email,
          ip: clientIp(req),
          detail: { fromRole: before?.role, toRole: result.user.role },
        });
      }
      return (result.ok ? sendJson(req, res, 200, { user: result.user }) : accountFail(req, res, result)), true;
    }
    if (method === 'POST') {
      const statusMap = { disable: 'disabled', enable: 'active', block: 'blocked', delete: 'deleted' };
      let result = null;
      if (statusMap[action]) result = accounts.setStatus(id, statusMap[action]);
      else if (action === 'revoke-sessions') result = accounts.revokeUserSessions(id);
      else if (action === 'invite') result = accounts.reissueInvite(id);
      else if (action === 'reset-link') result = accounts.issueResetLink(id);
      if (result) {
        if (!result.ok) return accountFail(req, res, result), true;
        const ev = statusMap[action]
          ? 'user_status'
          : action === 'revoke-sessions'
            ? 'session_revoke'
            : 'invite_issue';
        auditLog.append({
          event: ev,
          actor: owner.email,
          role: owner.role,
          target: id,
          ip: clientIp(req),
          detail: { action, status: result.user?.status, kind: result.invite?.kind },
        });
        const out = { ok: true };
        if (result.user) out.user = result.user;
        if (result.invite) out.invite = invitePayload(result.invite);
        if (result.revoked !== undefined) out.revoked = result.revoked;
        return sendJson(req, res, 200, out), true;
      }
    }
  }
  return sendJson(req, res, 404, { error: 'مسیر API یافت نشد.' }), true;
}

async function handleApi(req, res, pathname) {
  if (req.method === 'OPTIONS') {
    setCommonHeaders(req, res);
    res.writeHead(204);
    res.end();
    return;
  }

  if (pathname !== '/api/v1/health' && !checkApiRateLimit(req)) {
    res.setHeader('Retry-After', String(Math.ceil(API_RATE_WINDOW_MS / 1000)));
    return sendJson(req, res, 429, { error: 'تعداد درخواست‌ها بیش از حد مجاز است. کمی صبر کنید.', code: 'rate_limited' });
  }

  if (
    req.method !== 'GET' &&
    req.method !== 'HEAD' &&
    pathname !== '/api/v1/link-orders' &&
    !pathname.startsWith('/api/v1/cdr/telefonchy/') &&
    !isAllowedMutationOrigin(req)
  ) {
    auditLog.append({ event: 'forbidden_403', target: pathname, status: 'bad_origin', ip: clientIp(req) });
    return sendJson(req, res, 403, { error: 'مبدا درخواست (Origin) مجاز نیست.' });
  }

  if (pathname === '/api/v1/health' && req.method === 'GET') {
    return sendJson(req, res, 200, {
      ok: true,
      ...(ADMIN_AUTH_READY ? {} : { authConfigured: false }),
    });
  }

  if (pathname === '/api/v1/auth/login' && req.method === 'POST') {
    if (!ADMIN_AUTH_READY) {
      auditLog.append({ event: 'login_fail', status: 'auth_closed', ip: clientIp(req) });
      return sendJson(req, res, 503, {
        error: ADMIN_PASSWORD_WEAK
          ? 'رمز ورود مدیر (ADMIN_PASSWORD) ضعیف یا پیش‌فرض است (حداقل ۸ کاراکتر ترکیبی نیاز است). ورود مسدود شد.'
          : 'رمز ورود مدیر (ADMIN_PASSWORD) در فایل تنظیمات سرور (.env) تعیین نشده است.',
        code: 'auth_closed',
      });
    }
    const ip = clientIp(req);
    if (loginBlocked(ip)) {
      const retryAfterSec = loginRetryAfterSeconds(ip);
      res.setHeader('Retry-After', String(retryAfterSec));
      auditLog.append({ event: 'login_fail', status: 'rate_limited', ip });
      return sendJson(req, res, 429, {
        error: 'تلاش ناموفق زیاد بود. ۱۵ دقیقه دیگر دوباره امتحان کنید.',
        code: 'rate_limited',
        retryAfterSec,
      });
    }
    const body = await readJsonBody(req, 4096);
    const email = String(body.email || '').trim().toLowerCase().slice(0, 120);
    const password = String(body.password || '');
    // بررسی دوباره پس از دریافت بدنه (هم IP و هم ایمیل) تا درخواست‌های هم‌زمان از سقف رد نشوند
    if (loginBlocked(ip, email)) {
      const retryAfterSec = loginRetryAfterSeconds(ip, email);
      res.setHeader('Retry-After', String(retryAfterSec));
      auditLog.append({ event: 'login_fail', target: email, status: 'rate_limited', ip });
      return sendJson(req, res, 429, {
        error: 'تلاش ناموفق زیاد بود. ۱۵ دقیقه دیگر دوباره امتحان کنید.',
        code: 'rate_limited',
        retryAfterSec,
      });
    }

    let candidateRole = '';
    let candidateCred = null;
    if (email === ADMIN_EMAIL && ROLE_CREDENTIALS.admin) {
      candidateRole = 'admin';
      candidateCred = ROLE_CREDENTIALS.admin;
    } else if (ROLE_CREDENTIALS.accountant && email === ACCOUNTANT_EMAIL) {
      candidateRole = 'accountant';
      candidateCred = ROLE_CREDENTIALS.accountant;
    } else if (ROLE_CREDENTIALS.staff && email === STAFF_EMAIL) {
      candidateRole = 'staff';
      candidateCred = ROLE_CREDENTIALS.staff;
    } else if (ROLE_CREDENTIALS.viewer && email === VIEWER_EMAIL) {
      candidateRole = 'viewer';
      candidateCred = ROLE_CREDENTIALS.viewer;
    }

    // یک scrypt در هر مسیر: حساب محیطی همین‌جا، حساب‌های مستقل در accounts.verifyLogin (با هش ساختگی)
    const verified = candidateCred ? verifyScryptCredential(password, candidateCred) : false;
    const role = verified ? candidateRole : '';

    if (!role && !candidateCred) {
      const acct = await accounts.verifyLogin(email, password);
      if (acct.ok) {
        const login = issueAccountLogin(req, acct.user);
        if (login) {
          clearLoginFails(ip, email);
          auditLog.append({ event: 'login_ok', actor: acct.user.email, role: acct.user.role, ip });
          return sendJson(req, res, 200, login);
        }
      }
    }

    if (!role) {
      recordLoginFail(ip, email);
      auditLog.append({ event: 'login_fail', target: email, status: 'invalid_credentials', ip });
      return sendJson(req, res, 401, { error: 'ایمیل یا رمز عبور نادرست است.' });
    }

    clearLoginFails(ip, email);
    const user = { email, role, name: ENV_ROLE_NAMES[role] || '', hasPrivateAccess: role === 'admin' || role === 'accountant' };
    const accessToken = signToken({ ...user, pv: passwordVersion(role) });
    auditLog.append({ event: 'login_ok', actor: email, role, ip });
    return sendJson(req, res, 200, {
      accessToken,
      expiresIn: TOKEN_TTL_SECONDS,
      user,
    });
  }

  if (pathname === '/api/v1/auth/logout' && req.method === 'POST') {
    const user = authenticate(req);
    if (!user) {
      return sendJson(req, res, 401, { error: 'نشست کاربری معتبر نیست.' });
    }
    if (user.jti) revokeTokenJti(user.jti, user.exp);
    if (user.sid) accounts.revokeSession(user.sid);
    auditLog.append({ event: 'logout', actor: user.email, role: user.role, ip: clientIp(req) });
    return sendJson(req, res, 200, { ok: true });
  }

  if (pathname.startsWith('/api/v1/auth/') || pathname.startsWith('/api/v1/admin/')) {
    if (await handleAccountsApi(req, res, pathname)) return;
  }

  // Stage 7: Public rate-limited customer link-order submission (INSERT ONLY, never returns other orders)
  // دریافت تماس از تلفنچی: آدرس شامل کلید مخفی است
  if (pathname.startsWith('/api/v1/cdr/telefonchy/')) {
    const rest = pathname.slice('/api/v1/cdr/telefonchy/'.length).split('/');
    const given = Buffer.from(decodeURIComponent(rest[0] || ''));
    const want = Buffer.from(CDR_WEBHOOK_SECRET);
    if (!CDR_WEBHOOK_SECRET || given.length !== want.length || !crypto.timingSafeEqual(given, want)) {
      return sendJson(req, res, 404, { error: 'پیدا نشد.' });
    }
    if (req.method === 'GET' && rest[1] === 'inbox') {
      let arr = [];
      try {
        arr = JSON.parse(fs.readFileSync(CDR_INBOX_FILE, 'utf8'));
      } catch {
        arr = [];
      }
      return sendJson(req, res, 200, { count: arr.length, items: arr });
    }
    if (req.method === 'GET' && rest[1] === 'reprocess') {
      let arr = [];
      try {
        arr = JSON.parse(fs.readFileSync(CDR_INBOX_FILE, 'utf8'));
      } catch {
        arr = [];
      }
      let stored = 0;
      let skipped = 0;
      for (const it of arr.slice().reverse()) {
        const call = cdrToPbxCall(it?.body);
        if (!call) {
          skipped += 1;
          continue;
        }
        if (ingestCdrCall(call) === 'stored') stored += 1;
      }
      return sendJson(req, res, 200, { ok: true, stored, skipped });
    }
    if (req.method === 'POST') {
      const body = await readJsonBody(req, 64 * 1024, { requireJsonContentType: false });
      handleLiveCdrEvent(body);
      const call = cdrToPbxCall(body);
      pushCdrInbox({ at: Date.now(), parsed: Boolean(call), body });
      if (!call) return sendJson(req, res, 200, { ok: true, stored: false });
      return sendJson(req, res, 200, { ok: true, stored: ingestCdrCall(call) === 'stored' });
    }
    return sendJson(req, res, 405, { error: 'روش درخواست مجاز نیست.' });
  }

  if (pathname.startsWith('/api/v1/live/')) {
    if (await handleLiveApi(req, res, pathname)) return;
  }

  // ---- مرحله ۳: چت خصوصی واقعی، تایپ زنده، پیوست امن و گزارش مدیریتی پرسنل ----
  if (pathname.startsWith('/api/v1/chat/')) {
    const user = authenticate(req);
    if (!user) return sendJson(req, res, 401, { error: 'ابتدا با حساب کاربری خود وارد سرور شوید.' });
    if (normalizeRoleName(user) !== 'admin' && !canRole(user, 'teamChat', 'view')) {
      auditLog.append({ event: 'forbidden_403', actor: user.email, role: user.role, target: pathname, ip: clientIp(req) });
      return sendJson(req, res, 403, { error: 'دسترسی چت تیمی برای حساب شما فعال نیست.' });
    }

    // ۱) خواندن امن یک گفتگوی خصوصی با بررسی عضویت در سرور + لاگ نظارت
    const dmMatch = pathname.match(/^\/api\/v1\/chat\/dm\/(.+)$/);
    if (dmMatch && req.method === 'GET') {
      const threadId = decodeURIComponent(dmMatch[1] || '').trim();
      const access = checkDmThreadAccess(threadId, user);
      if (!access.valid) return sendJson(req, res, 400, { error: 'شناسه گفتگوی خصوصی نامعتبر است.' });
      if (!access.allowed) {
        auditLog.append({ event: 'dm_forbidden', actor: user.email, role: user.role, target: threadId, ip: clientIp(req) });
        return sendJson(req, res, 403, { error: 'شما عضو این گفتگوی خصوصی نیستید.' });
      }
      if (access.requiresAudit) {
        auditLog.append({
          event: 'dm_supervise_view',
          actor: user.email,
          role: user.role,
          target: threadId,
          ip: clientIp(req),
          detail: { participants: access.participants },
        });
      }
      const db = readDb();
      const messages = getDmMessagesForThread(db?.privatePart?.teamChat, threadId);
      return sendJson(req, res, 200, { ok: true, threadId, supervised: access.requiresAudit, messages });
    }

    // ۲) وضعیت «در حال تایپ...» (موقت در حافظه با بررسی عضویت)
    if (pathname === '/api/v1/chat/typing' && req.method === 'POST') {
      const body = await readJsonBody(req, 4096);
      const scopeId = String(body.scopeId || '').trim().slice(0, 160);
      if (!scopeId) return sendJson(req, res, 400, { error: 'شناسه گفتگو الزامی است.' });
      if (scopeId.startsWith('dm:')) {
        const access = checkDmThreadAccess(scopeId, user);
        if (!access.allowed) return sendJson(req, res, 403, { error: 'شما عضو این گفتگوی خصوصی نیستید.' });
      }
      const now = Date.now();
      let room = chatTypingMap.get(scopeId);
      if (!room) {
        room = new Map();
        chatTypingMap.set(scopeId, room);
      }
      const who = String(user.name || user.email || '').trim().slice(0, 80);
      if (who) room.set(who, now + 5000);
      for (const [k, exp] of room.entries()) if (exp <= now) room.delete(k);
      return sendJson(req, res, 200, { ok: true });
    }

    if (pathname === '/api/v1/chat/typing' && req.method === 'GET') {
      const reqUrl = new URL(req.url || '/', 'http://localhost');
      const scopeId = String(reqUrl.searchParams.get('scopeId') || '').trim().slice(0, 160);
      if (!scopeId) return sendJson(req, res, 200, { ok: true, typing: [] });
      if (scopeId.startsWith('dm:')) {
        const access = checkDmThreadAccess(scopeId, user);
        if (!access.allowed) return sendJson(req, res, 403, { error: 'شما عضو این گفتگوی خصوصی نیستید.' });
      }
      const now = Date.now();
      const me = String(user.name || user.email || '').trim();
      const room = chatTypingMap.get(scopeId);
      const typing = [];
      if (room) {
        for (const [k, exp] of room.entries()) {
          if (exp <= now) room.delete(k);
          else if (!operatorMatches(k, me)) typing.push(k);
        }
      }
      return sendJson(req, res, 200, { ok: true, typing });
    }

    // ۳) آپلود امن پیوست چت (صدا، عکس، PDF، اکسل) با بررسی magic bytes و سقف حجم
    if (pathname === '/api/v1/chat/attachments' && req.method === 'POST') {
      if (normalizeRoleName(user) !== 'admin' && !canRole(user, 'teamChat', 'create')) {
        return sendJson(req, res, 403, { error: 'اجازه ارسال فایل در چت را ندارید.' });
      }
      const body = await readJsonBody(req, 12 * 1024 * 1024);
      const saved = chatAttachments.saveAttachment({
        dataBase64: body.dataBase64,
        fileName: body.fileName,
        scope: body.scope === 'dm' ? 'dm' : 'channel',
        channelId: body.channelId,
        peer: body.peer,
        user,
      });
      if (!saved.ok) return sendJson(req, res, saved.status || 400, { error: saved.error });
      auditLog.append({
        event: 'chat_attachment_upload',
        actor: user.email,
        role: user.role,
        target: saved.attachment.id,
        ip: clientIp(req),
        detail: { kind: saved.attachment.kind, size: saved.attachment.size, scope: saved.attachment.scope },
      });
      return sendJson(req, res, 201, { ok: true, attachment: saved.attachment });
    }

    // ۴) دانلود/مشاهده امن پیوست چت (فقط برای اعضای مجاز همان گفتگو)
    const attMatch = pathname.match(/^\/api\/v1\/chat\/attachments\/([A-Za-z0-9_-]+)$/);
    if (attMatch && req.method === 'GET') {
      const attId = attMatch[1];
      const found = chatAttachments.getAttachmentForUser(attId, user);
      if (!found.ok) {
        if (found.status === 403) {
          auditLog.append({ event: 'dm_attachment_forbidden', actor: user.email, role: user.role, target: attId, ip: clientIp(req) });
        }
        return sendJson(req, res, found.status || 404, { error: found.error });
      }
      if (found.requiresAudit) {
        auditLog.append({
          event: 'dm_attachment_supervise_view',
          actor: user.email,
          role: user.role,
          target: attId,
          ip: clientIp(req),
          detail: { dmThreadId: found.record.dmThreadId },
        });
      }
      const { record, filePath } = found;
      const disp = record.kind === 'image' || record.kind === 'audio' ? 'inline' : 'attachment';
      const safeEncodedName = encodeURIComponent(record.fileName || 'file');
      res.writeHead(200, {
        'Content-Type': record.mime,
        'Content-Length': record.size,
        'Content-Disposition': `${disp}; filename*=UTF-8''${safeEncodedName}`,
        'X-Content-Type-Options': 'nosniff',
        'Content-Security-Policy': "default-src 'none'",
        'Cache-Control': 'private, no-store',
      });
      fs.createReadStream(filePath).pipe(res);
      return;
    }

    return sendJson(req, res, 404, { error: 'مسیر چت یافت نشد.' });
  }

  // ---- مرحله ۳ (#8): گزارش مدیریتی پرسنل (فقط مدیر کل یا مجوز صریح analytics.staff) ----
  // گزارش رویداد کلیدها از وب/اپ (هر کاربر واردشده؛ فقط شمارش، بدون محتوای کاربر)
  if (pathname === '/api/v1/supervisor/client-events' && req.method === 'POST') {
    const user = authenticate(req);
    if (!user) return sendJson(req, res, 401, { error: 'ابتدا وارد شوید.' });
    const body = await readJsonBody(req, 32768);
    return sendJson(req, res, 200, { ok: true, accepted: supervisor.recordClientEvents(body?.events, user.role) });
  }

  if (pathname === '/api/v1/analytics/staff-report' && req.method === 'GET') {
    const user = authenticate(req);
    if (!user) return sendJson(req, res, 401, { error: 'ابتدا با حساب کاربری خود وارد سرور شوید.' });
    if (!canViewStaffReport(user)) {
      auditLog.append({ event: 'forbidden_403', actor: user.email, role: user.role, target: pathname, ip: clientIp(req) });
      return sendJson(req, res, 403, { error: 'دسترسی به گزارش مدیریتی پرسنل فقط برای مدیر کل یا دارای مجوز است.' });
    }
    const db = readDb();
    const report = computeStaffManagementReport(db, {
      accountsUsers: accounts.listUsers(),
    });
    return sendJson(req, res, 200, { ok: true, report });
  }

  if (pathname.startsWith('/api/v1/telefonchy/') && pathname !== '/api/v1/telefonchy/') {
    const sub = pathname.slice('/api/v1/telefonchy/'.length);
    const user = authenticate(req);
    if (!user) return sendJson(req, res, 401, { error: 'ابتدا با حساب کاربری خود وارد سرور شوید.' });
    if (!hasRouteRole(user, `${req.method}:/api/v1/telefonchy/${sub}`)) {
      auditLog.append({ event: 'forbidden_403', actor: user.email, role: user.role, target: pathname, ip: clientIp(req) });
      return sendJson(req, res, 403, { error: 'نقش کاربری شما اجازه این کار را ندارد.' });
    }
    try {
      if (sub === 'config' && req.method === 'GET') {
        const c = readTelefonchyCfg();
        return sendJson(req, res, 200, { configured: Boolean(c.token), serviceId: c.serviceId, operators: c.operators, defaultOperator: c.defaultOperator });
      }
      if (sub === 'config' && req.method === 'PUT') {
        const body = await readJsonBody(req, 8 * 1024);
        const token = String(body.token || '').trim().slice(0, 200);
        const serviceId = String(body.serviceId || '').trim().slice(0, 80);
        const prev = readTelefonchyCfg();
        let operators = prev.operators;
        if (body.operators && typeof body.operators === 'object') {
          operators = {};
          for (const [k, v] of Object.entries(body.operators).slice(0, 40)) {
            const key = cdrPhoneDigits(k).slice(0, 20);
            const name = String(v || '').trim().slice(0, 60);
            if (key && name) operators[key] = name;
          }
        }
        const defaultOperator = body.defaultOperator ? String(body.defaultOperator).trim().slice(0, 60) : prev.defaultOperator;
        fs.writeFileSync(TELEFONCHY_CFG_FILE, JSON.stringify({ token: token || prev.token, serviceId: serviceId || prev.serviceId, operators, defaultOperator }), { mode: 0o600 });
        return sendJson(req, res, 200, { ok: true, configured: Boolean(token || prev.token) });
      }
      const reqUrl = new URL(req.url || '/', 'http://localhost');
      const callId = cleanCallIdParam(reqUrl.searchParams.get('call_id'));
      if (!callId) return sendJson(req, res, 400, { error: 'شناسه تماس نامعتبر است.' });
      if (sub === 'call' && req.method === 'GET') {
        const data = await telefonchyFetch(`/call?call_id=${encodeURIComponent(callId)}`);
        return sendJson(req, res, 200, data);
      }
      if (sub === 'audio' && req.method === 'GET') {
        const kind = reqUrl.searchParams.get('kind') === 'voicemail' ? 'voicemail' : 'call';
        const asDownload = reqUrl.searchParams.get('download') === '1';
        const detail = await telefonchyFetch(`/call?call_id=${encodeURIComponent(callId)}`);
        const vmObj = findDeepKey(detail, ['voicemail', 'voicemail_data', 'voice_mail']);
        const fileId = kind === 'voicemail'
          ? String(
              (vmObj && typeof vmObj === 'object' ? findDeepKey(vmObj, ['file_id', 'voice_file_id', 'record_id']) : '') ||
              findDeepKey(detail, ['voicemail_file_id', 'voice_file_id', 'voicemail_id']) ||
              findDeepKey(detail, ['file_id'])
            ).trim().slice(0, 120)
          : String(findDeepKey(detail, ['file_id', 'file_record', 'record_id'])).trim().slice(0, 120);
        const cuid = String(findDeepKey(detail, ['cuid', 'call_id', 'unique_id']) || callId).trim().slice(0, 120);
        if (!fileId) {
          return sendJson(req, res, 404, {
            error: kind === 'voicemail'
              ? 'برای این تماس پیام صندوق صوتی ثبت نشده است.'
              : 'برای این تماس فایل صوتی ضبط نشده است.',
          });
        }
        const upstreamPath = kind === 'voicemail'
          ? `/calls/voicemail/voice?file_id=${encodeURIComponent(fileId)}`
          : `/calls/record?file_id=${encodeURIComponent(fileId)}&cuid=${encodeURIComponent(cuid)}`;
        const audio = await telefonchyFetch(upstreamPath, { binary: true });
        setCommonHeaders(req, res);
        const safeAudioName = `telefonchy-${kind}-${callId.replace(/[^A-Za-z0-9._-]/g, '_')}.mp3`;
        const outHeaders = {
          'Content-Type': /^audio\//i.test(audio.type) ? audio.type : 'audio/mpeg',
          'Content-Length': audio.buf.length,
          'Cache-Control': 'no-store',
          'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'",
        };
        if (asDownload) {
          outHeaders['Content-Disposition'] = `attachment; filename="${safeAudioName}"`;
        }
        res.writeHead(200, outHeaders);
        res.end(audio.buf);
        return;
      }
      return sendJson(req, res, 405, { error: 'روش درخواست مجاز نیست.' });
    } catch (e) {
      return sendJson(req, res, e?.status || 502, { error: e?.message || 'ارتباط با تلفنچی ناموفق بود.' });
    }
  }

  if (pathname === '/api/v1/link-orders' && req.method === 'POST') {
    if (!checkLinkRateLimit(req)) {
      res.setHeader('Retry-After', String(Math.ceil(LINK_RATE_WINDOW_MS / 1000)));
      return sendJson(req, res, 429, { error: 'تعداد درخواست‌های ثبت سفارش بیش از حد مجاز است. کمی بعد تلاش کنید.' });
    }
    const body = await readJsonBody(req, MAX_LINK_BODY_BYTES);
    const name = cleanStr(body.name, 80);
    const phone = cleanStr(body.phone, 24);
    const product = cleanStr(body.product, 160);
    const amount = Number(body.amount) || 0;

    if (!name || !phone || !product) {
      return sendJson(req, res, 400, { error: 'نام، شماره تماس و محصول الزامی است.' });
    }
    if (!Number.isFinite(amount) || amount < 0 || amount > 50_000_000_000) {
      return sendJson(req, res, 400, { error: 'مبلغ نامعتبر است.' });
    }

    const photo = body.photo || '';
    const receipt = body.receipt || '';
    const images = Array.isArray(body.images) ? body.images.slice(0, 4) : [];
    if (
      !isValidLinkImageDataUrl(photo) ||
      !isValidLinkImageDataUrl(receipt) ||
      images.some((img) => !isValidLinkImageDataUrl(img))
    ) {
      return sendJson(req, res, 400, { error: 'فرمت یا حجم تصویر پیوست نامعتبر است (فقط JPEG/PNG/WebP مجاز است).' });
    }

    const db = readDb();
    const list = Array.isArray(db.publicPart?.linkOrders) ? [...db.publicPart.linkOrders] : [];
    const newItem = {
      id: `lnk_${crypto.randomBytes(16).toString('hex')}`,
      createdAt: Date.now(),
      updatedAt: Date.now(),
      name,
      phone,
      city: cleanStr(body.city, 40),
      address: cleanStr(body.address, 260),
      postal_code: cleanStr(body.postal_code || body.postalCode, 14),
      product,
      color: cleanStr(body.color, 40),
      size: cleanStr(body.size, 24),
      amount: Math.round(amount),
      seller: cleanStr(body.seller || body.s, 40),
      note: cleanStr(body.note, 300),
      photo,
      receipt,
      images,
      status: 'new',
    };
    const pending = list.filter((l) => l?.status === 'new' && !l.deletedAt).length;
    if (pending >= LINK_MAX_PENDING || JSON.stringify(list).length + JSON.stringify(newItem).length > LINK_MAX_TOTAL_BYTES) {
      return sendJson(req, res, 429, { error: 'ظرفیت دریافت سفارش آنلاین پر است. با فروشگاه تماس بگیرید.' });
    }
    list.unshift(newItem);

    const next = {
      ...db,
      publicPart: { ...(db.publicPart || {}), linkOrders: list },
      rev: (db.rev || 1) + 1,
      updatedAt: Date.now(),
    };
    writeDbAtomic(next);
    return sendJson(req, res, 201, { ok: true, id: newItem.id, createdAt: newItem.createdAt });
  }

  // Authenticated read of link orders
  if (pathname === '/api/v1/link-orders' && req.method === 'GET') {
    const user = authenticate(req);
    if (!user) {
      return sendJson(req, res, 401, { error: 'ابتدا با حساب کاربری خود وارد سرور شوید.' });
    }
    if (!hasRouteRole(user, 'GET:/api/v1/link-orders')) {
      return sendJson(req, res, 403, { error: 'نقش کاربری شما اجازه مشاهده سفارش‌های آنلاین را ندارد.' });
    }
    const db = readDb();
    const rawLinks = Array.isArray(db.publicPart?.linkOrders) ? db.publicPart.linkOrders : [];
    const safeLinks = normalizeRoleName(user) === 'viewer'
      ? rawLinks.map((item) => sanitizeLinkOrderForRole(item, user))
      : rawLinks;
    return sendJson(req, res, 200, {
      ok: true,
      linkOrders: safeLinks,
    });
  }

  // فهرست عمومی محصولات (فقط نام، کد، دسته و قیمت فروش — بدون قیمت خرید، سود یا تأمین‌کننده)
  if (pathname === '/api/v1/products/public' && req.method === 'GET') {
    const user = authenticate(req);
    if (!user) {
      return sendJson(req, res, 401, { error: 'ابتدا با حساب کاربری خود وارد سرور شوید.' });
    }
    if (!hasRouteRole(user, 'GET:/api/v1/products/public')) {
      return sendJson(req, res, 403, { error: 'نقش کاربری شما اجازه مشاهده محصولات را ندارد.' });
    }
    const db = readDb();
    const catalog = Array.isArray(db.privatePart?.accData?.productCatalog)
      ? db.privatePart.accData.productCatalog
      : [];
    return sendJson(req, res, 200, {
      ok: true,
      items: filterPublicProductCatalog(catalog),
    });
  }

  // منبع واحد فهرست همکاران فعال (برای همه‌ی کاربران واردشده، بدون ایمیل؛ مدیر کل همیشه در لیست است)
  if (pathname === '/api/v1/team/directory' && req.method === 'GET') {
    const user = authenticate(req);
    if (!user) {
      return sendJson(req, res, 401, { error: 'ابتدا با حساب کاربری خود وارد سرور شوید.' });
    }
    if (!hasRouteRole(user, 'GET:/api/v1/team/directory')) {
      return sendJson(req, res, 403, { error: 'نقش کاربری شما اجازه مشاهده فهرست همکاران را ندارد.' });
    }
    const seen = new Set();
    const people = [];
    const pushPerson = (raw) => {
      const name = String(raw?.name || '').replace(/\s+/g, ' ').trim();
      const key = normalizePersonName(name);
      if (!name || !key || seen.has(key)) return;
      seen.add(key);
      people.push({
        name,
        title: String(raw?.title || '').replace(/\s+/g, ' ').trim(),
        role: String(raw?.role || 'staff').trim().toLowerCase() || 'staff',
        roleKey: String(raw?.roleKey || raw?.role || 'staff').trim().toLowerCase() || 'staff',
      });
    };
    pushPerson({
      name: ENV_ROLE_NAMES.admin,
      title: 'مدیر کل',
      role: 'admin',
      roleKey: 'admin',
    });
    for (const u of accounts.listUsers()) {
      if (!u || u.status !== 'active') continue;
      pushPerson({
        name: u.name,
        title: u.title || '',
        role: u.role || 'staff',
        roleKey: u.perms?.roleKey || u.role || 'staff',
      });
    }
    return sendJson(req, res, 200, { ok: true, people });
  }

  // کاتالوگ کامل محصولات (شامل قیمت خرید و تاریخچه — صرفاً مدیر و حسابدار با مجوز accounting.view)
  if (pathname === '/api/v1/products' && req.method === 'GET') {
    const user = authenticate(req);
    if (!user) {
      return sendJson(req, res, 401, { error: 'ابتدا با حساب کاربری خود وارد سرور شوید.' });
    }
    if (!canRole(user, 'accounting', 'view')) {
      return sendJson(req, res, 403, { error: 'دسترسی به قیمت خرید و سود محصولات فقط برای مدیر و حسابدار مجاز است.' });
    }
    const db = readDb();
    const catalog = Array.isArray(db.privatePart?.accData?.productCatalog)
      ? db.privatePart.accData.productCatalog
      : [];
    return sendJson(req, res, 200, {
      ok: true,
      items: catalog,
    });
  }

  // ---- تغییر ۱۳: مدیریت امن عکس محصولات (ذخیره خارج از وب‌روت با احراز هویت و مجوز مجزا) ----
  if (pathname === '/api/v1/products/photos' || pathname.startsWith('/api/v1/products/photos/')) {
    const user = authenticate(req);
    if (!user) {
      return sendJson(req, res, 401, { error: 'ابتدا با حساب کاربری خود وارد سرور شوید.' });
    }
    const url = new URL(req.url || '/', 'http://localhost');

    // آمار فضای دیسک عکس‌ها — فقط مدیر کل
    if (pathname === '/api/v1/products/photos/stats' && req.method === 'GET') {
      if (normalizeRoleName(user) !== 'admin') {
        auditLog.append({ event: 'forbidden_403', actor: user.email, role: user.role, target: pathname, ip: clientIp(req) });
        return sendJson(req, res, 403, { error: 'مشاهده آمار فضای عکس‌ها فقط برای مدیر کل مجاز است.' });
      }
      return sendJson(req, res, 200, { ok: true, stats: productPhotos.getStats() });
    }

    // نقشه کاور همه محصولات دارای عکس (برای نمایش تنبل تصویر بندانگشتی)
    if (pathname === '/api/v1/products/photos/covers' && req.method === 'GET') {
      if (!canProductPhoto(user, 'view')) {
        auditLog.append({ event: 'forbidden_403', actor: user.email, role: user.role, target: pathname, ip: clientIp(req) });
        return sendJson(req, res, 403, { error: 'اجازه مشاهده عکس محصولات را ندارید.' });
      }
      return sendJson(req, res, 200, { ok: true, covers: productPhotos.listCoverMap() });
    }

    // دانلود ZIP همه‌ی عکس‌های یک محصول با کیفیت انتخابی
    if (pathname === '/api/v1/products/photos/zip' && req.method === 'GET') {
      if (!canProductPhoto(user, 'view')) {
        auditLog.append({ event: 'forbidden_403', actor: user.email, role: user.role, target: pathname, ip: clientIp(req) });
        return sendJson(req, res, 403, { error: 'اجازه دانلود عکس محصولات را ندارید.' });
      }
      const productKey = url.searchParams.get('productKey') || '';
      const quality = url.searchParams.get('quality') || 'original';
      const zipRes = productPhotos.buildProductZip(productKey, quality);
      if (!zipRes.ok) return sendJson(req, res, zipRes.status || 404, { error: zipRes.error });
      auditLog.append({
        event: 'product_photo_zip_download',
        actor: user.email,
        role: user.role,
        target: productKey,
        ip: clientIp(req),
        detail: { quality, size: zipRes.buffer.length },
      });
      const safeEncoded = encodeURIComponent(zipRes.zipName);
      res.writeHead(200, {
        'Content-Type': 'application/zip',
        'Content-Length': zipRes.buffer.length,
        'Content-Disposition': `attachment; filename*=UTF-8''${safeEncoded}`,
        'X-Content-Type-Options': 'nosniff',
        'Content-Security-Policy': "default-src 'none'",
        'Cache-Control': 'private, no-store',
      });
      res.end(zipRes.buffer);
      return;
    }

    // فهرست عکس‌های یک محصول
    if (pathname === '/api/v1/products/photos' && req.method === 'GET') {
      if (!canProductPhoto(user, 'view')) {
        auditLog.append({ event: 'forbidden_403', actor: user.email, role: user.role, target: pathname, ip: clientIp(req) });
        return sendJson(req, res, 403, { error: 'اجازه مشاهده عکس محصولات را ندارید.' });
      }
      const productKey = url.searchParams.get('productKey') || '';
      return sendJson(req, res, 200, { ok: true, photos: productPhotos.listPhotos(productKey) });
    }

    // آپلود عکس جدید (حداکثر ۱۰ عکس در محصول، ۲۰ مگابایت هر عکس، بررسی واقعی محتوا)
    if (pathname === '/api/v1/products/photos' && req.method === 'POST') {
      if (!canProductPhoto(user, 'edit')) {
        auditLog.append({ event: 'forbidden_403', actor: user.email, role: user.role, target: pathname, ip: clientIp(req) });
        return sendJson(req, res, 403, { error: 'اجازه افزودن یا ویرایش عکس محصولات را ندارید.' });
      }
      const body = await readJsonBody(req, 36 * 1024 * 1024);
      const added = productPhotos.addPhoto({
        productKey: body.productKey,
        productName: body.productName,
        productCode: body.productCode,
        fileName: body.fileName,
        dataBase64: body.dataBase64,
        variants: body.variants && typeof body.variants === 'object' ? body.variants : {},
        user,
      });
      if (!added.ok) return sendJson(req, res, added.status || 400, { error: added.error });
      auditLog.append({
        event: 'product_photo_upload',
        actor: user.email,
        role: user.role,
        target: added.photo.productKey,
        ip: clientIp(req),
        detail: { photoId: added.photo.id, size: added.photo.sizes?.original || 0, fileName: added.photo.fileName },
      });
      return sendJson(req, res, 201, { ok: true, photo: added.photo });
    }

    // تغییر ترتیب یا تعیین عکس اصلی (کاور)
    if (pathname === '/api/v1/products/photos/reorder' && req.method === 'POST') {
      if (!canProductPhoto(user, 'edit')) {
        auditLog.append({ event: 'forbidden_403', actor: user.email, role: user.role, target: pathname, ip: clientIp(req) });
        return sendJson(req, res, 403, { error: 'اجازه ویرایش ترتیب عکس محصولات را ندارید.' });
      }
      const body = await readJsonBody(req, 32 * 1024);
      const r = productPhotos.reorderOrSetCover(body.productKey, {
        orderedIds: Array.isArray(body.orderedIds) ? body.orderedIds : [],
        coverId: typeof body.coverId === 'string' ? body.coverId : '',
      });
      if (!r.ok) return sendJson(req, res, r.status || 400, { error: r.error });
      auditLog.append({
        event: 'product_photo_reorder',
        actor: user.email,
        role: user.role,
        target: String(body.productKey || ''),
        ip: clientIp(req),
        detail: { coverId: body.coverId || '' },
      });
      return sendJson(req, res, 200, { ok: true, photos: r.photos });
    }

    // جایگزینی عکس موجود (یا ذخیره نسخه چرخیده/برش‌خورده)
    const replaceMatch = pathname.match(/^\/api\/v1\/products\/photos\/(pph_[a-f0-9]{20})\/replace$/);
    if (replaceMatch && req.method === 'PUT') {
      if (!canProductPhoto(user, 'edit')) {
        auditLog.append({ event: 'forbidden_403', actor: user.email, role: user.role, target: pathname, ip: clientIp(req) });
        return sendJson(req, res, 403, { error: 'اجازه جایگزینی عکس محصولات را ندارید.' });
      }
      const body = await readJsonBody(req, 36 * 1024 * 1024);
      const rep = productPhotos.replacePhoto(replaceMatch[1], {
        fileName: body.fileName,
        dataBase64: body.dataBase64,
        variants: body.variants && typeof body.variants === 'object' ? body.variants : {},
        user,
      });
      if (!rep.ok) return sendJson(req, res, rep.status || 400, { error: rep.error });
      auditLog.append({
        event: 'product_photo_replace',
        actor: user.email,
        role: user.role,
        target: rep.photo.productKey,
        ip: clientIp(req),
        detail: { photoId: rep.photo.id, size: rep.photo.sizes?.original || 0 },
      });
      return sendJson(req, res, 200, { ok: true, photo: rep.photo });
    }

    // دریافت/دانلود یک عکس با کیفیت انتخابی (بدون لینک عمومی)
    const fileMatch = pathname.match(/^\/api\/v1\/products\/photos\/(pph_[a-f0-9]{20})\/file$/);
    if (fileMatch && req.method === 'GET') {
      if (!canProductPhoto(user, 'view')) {
        auditLog.append({ event: 'forbidden_403', actor: user.email, role: user.role, target: pathname, ip: clientIp(req) });
        return sendJson(req, res, 403, { error: 'اجازه مشاهده یا دانلود عکس محصولات را ندارید.' });
      }
      const quality = url.searchParams.get('quality') || 'original';
      const asDownload = url.searchParams.get('download') === '1';
      const found = productPhotos.getPhotoFile(fileMatch[1], quality);
      if (!found.ok) return sendJson(req, res, found.status || 404, { error: found.error });
      if (asDownload) {
        auditLog.append({
          event: 'product_photo_download',
          actor: user.email,
          role: user.role,
          target: found.rec.productKey,
          ip: clientIp(req),
          detail: { photoId: found.rec.id, quality: found.quality, size: found.size },
        });
      }
      const disp = asDownload ? 'attachment' : 'inline';
      const safeEncoded = encodeURIComponent(found.downloadName);
      res.writeHead(200, {
        'Content-Type': found.mime,
        'Content-Length': found.size,
        'Content-Disposition': `${disp}; filename*=UTF-8''${safeEncoded}`,
        'X-Content-Type-Options': 'nosniff',
        'Content-Security-Policy': "default-src 'none'",
        'Cache-Control': 'private, no-store',
      });
      fs.createReadStream(found.filePath).pipe(res);
      return;
    }

    // حذف عکس (مجوز جداگانه products.photos.delete)
    const delMatch = pathname.match(/^\/api\/v1\/products\/photos\/(pph_[a-f0-9]{20})$/);
    if (delMatch && req.method === 'DELETE') {
      if (!canProductPhoto(user, 'delete')) {
        auditLog.append({ event: 'forbidden_403', actor: user.email, role: user.role, target: pathname, ip: clientIp(req) });
        return sendJson(req, res, 403, { error: 'اجازه حذف عکس محصولات را ندارید.' });
      }
      const del = productPhotos.deletePhoto(delMatch[1]);
      if (!del.ok) return sendJson(req, res, del.status || 404, { error: del.error });
      auditLog.append({
        event: 'product_photo_delete',
        actor: user.email,
        role: user.role,
        target: del.productKey,
        ip: clientIp(req),
        detail: { photoId: del.removedId },
      });
      return sendJson(req, res, 200, { ok: true, removedId: del.removedId });
    }

    return sendJson(req, res, 404, { error: 'مسیر عکس محصول یافت نشد.' });
  }

  // Stage 8: Admin-only daily backups (with SHA-256 deduplication, optional AES-256-GCM encryption, accounts bundle & 30-day retention)
  if (pathname === '/api/v1/backups' && req.method === 'POST') {
    const user = authenticate(req);
    if (!user) {
      return sendJson(req, res, 401, { error: 'ابتدا وارد سرور شوید.' });
    }
    if (!hasRouteRole(user, 'POST:/api/v1/backups')) {
      auditLog.append({ event: 'forbidden_403', actor: user.email, role: user.role, target: pathname, ip: clientIp(req) });
      return sendJson(req, res, 403, { error: 'فقط مدیر سیستم مجاز به ایجاد پشتیبان سرور است.' });
    }
    const body = await readJsonBody(req, 4096);
    const reqPassphrase = typeof body?.passphrase === 'string' ? body.passphrase.trim() : '';
    const wantEncrypt = body?.encrypt === true || Boolean(reqPassphrase) || Boolean(BACKUP_ENCRYPTION_KEY);
    const encSecret = reqPassphrase || BACKUP_ENCRYPTION_KEY;
    if (wantEncrypt && !isPasswordStrong(encSecret)) {
      return sendJson(req, res, 400, {
        error: 'کلید رمزنگاری پشتیبان باید حداقل ۸ کاراکتر ترکیبی و غیرپیش‌فرض باشد.',
      });
    }

    const db = readDb();
    const accountsFiles = collectAccountsBackupFiles();
    const contentHash = computeDbContentHash(db, accountsFiles);
    const latestManual = listBackupFilesMeta('backup_')[0];
    if (
      latestManual &&
      Boolean(latestManual.name.endsWith('.enc')) === Boolean(wantEncrypt) &&
      readBackupContentHash(latestManual.full) === contentHash
    ) {
      const cleanup = cleanupServerBackups();
      return sendJson(req, res, 201, {
        ok: true,
        file: latestManual.name,
        rev: db.rev || 1,
        encrypted: wantEncrypt,
        deduplicated: true,
        cleanup,
      });
    }
    const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
    const safeRev = Math.max(1, Math.floor(Number(db.rev) || 1));
    const fileName = `backup_${stamp}_rev${safeRev}.json${wantEncrypt ? '.enc' : ''}`;
    const filePath = resolveSafeBackupPath(fileName);
    if (!filePath) {
      return sendJson(req, res, 500, { error: 'نام فایل پشتیبان نامعتبر است.' });
    }
    const plainPayload = JSON.stringify({ createdAt: Date.now(), createdBy: user.email, contentHash, db, accountsFiles });
    const toWrite = wantEncrypt ? encryptBackupPayload(plainPayload, encSecret, contentHash) : plainPayload;
    const tmp = `${filePath}.tmp.${process.pid}.${Date.now()}`;
    fs.writeFileSync(tmp, toWrite, { encoding: 'utf8', mode: 0o600 });
    fs.renameSync(tmp, filePath);
    auditLog.append({
      event: 'backup_create',
      actor: user.email,
      role: user.role,
      target: fileName,
      ip: clientIp(req),
      detail: { encrypted: wantEncrypt, accountsFiles: Object.keys(accountsFiles).length },
    });
    const cleanup = cleanupServerBackups();
    return sendJson(req, res, 201, {
      ok: true,
      file: fileName,
      rev: safeRev,
      encrypted: wantEncrypt,
      deduplicated: false,
      cleanup,
    });
  }

  if (pathname === '/api/v1/backups' && req.method === 'GET') {
    const user = authenticate(req);
    if (!user) {
      return sendJson(req, res, 401, { error: 'ابتدا وارد سرور شوید.' });
    }
    if (!hasRouteRole(user, 'GET:/api/v1/backups')) {
      auditLog.append({ event: 'forbidden_403', actor: user.email, role: user.role, target: pathname, ip: clientIp(req) });
      return sendJson(req, res, 403, { error: 'فقط مدیر سیستم مجاز به مشاهده فهرست پشتیبان‌های سرور است.' });
    }
    const files = listBackupFilesMeta().slice(0, 30).map((f) => f.name);
    return sendJson(req, res, 200, {
      ok: true,
      backups: files,
      retentionDays: BACKUP_RETENTION_DAYS,
      maxFiles: BACKUP_MAX_FILES,
      encryptionEnabled: Boolean(BACKUP_ENCRYPTION_KEY),
    });
  }

  if (pathname === '/api/v1/backups/restore' && req.method === 'POST') {
    const user = authenticate(req);
    if (!user) {
      return sendJson(req, res, 401, { error: 'ابتدا وارد سرور شوید.' });
    }
    if (user.role !== 'admin' || user.sid) {
      auditLog.append({ event: 'forbidden_403', actor: user.email, role: user.role, target: pathname, ip: clientIp(req) });
      return sendJson(req, res, 403, { error: 'فقط مالک سامانه مجاز به بازیابی پشتیبان سرور است.' });
    }
    const body = await readJsonBody(req, 4096);
    const fileName = typeof body?.file === 'string' ? body.file.trim() : '';
    const targetPath = resolveSafeBackupPath(fileName);
    if (!targetPath) {
      return sendJson(req, res, 400, { error: 'نام فایل پشتیبان نامعتبر است.' });
    }
    if (!fs.existsSync(targetPath)) {
      return sendJson(req, res, 404, { error: 'فایل پشتیبان یافت نشد.' });
    }
    const rawFile = fs.readFileSync(targetPath, 'utf8');
    let parsedPkg;
    if (fileName.endsWith('.enc')) {
      const secret = typeof body?.passphrase === 'string' && body.passphrase.trim()
        ? body.passphrase.trim()
        : BACKUP_ENCRYPTION_KEY;
      parsedPkg = decryptBackupPayload(rawFile, secret);
    } else {
      parsedPkg = safeJsonParse(rawFile);
    }
    const nextDb = isPlainObject(parsedPkg?.db)
      ? parsedPkg.db
      : isPlainObject(parsedPkg?.publicPart) || isPlainObject(parsedPkg?.privatePart)
        ? parsedPkg
        : null;
    if (!nextDb) {
      return sendJson(req, res, 400, { error: 'ساختار فایل پشتیبان برای بازیابی معتبر نیست.' });
    }
    const cleanDb = stripDangerousKeys(nextDb);
    const restoredRev = Math.max(1, Number(cleanDb.rev) || 1);
    writeDbAtomic({
      publicPart: isPlainObject(cleanDb.publicPart) ? cleanDb.publicPart : {},
      privatePart: isPlainObject(cleanDb.privatePart) ? cleanDb.privatePart : {},
      rev: restoredRev,
      updatedAt: Date.now(),
      updatedBy: user.email,
    });

    let restoredAccountFiles = 0;
    if (isPlainObject(parsedPkg?.accountsFiles)) {
      fs.mkdirSync(ACCOUNTS_DIR, { recursive: true, mode: 0o700 });
      for (const [name, content] of Object.entries(parsedPkg.accountsFiles)) {
        if (!SAFE_ACCOUNT_FILENAME_RE.test(name) || name.includes('.tmp.') || name.includes('.corrupt.')) continue;
        if (typeof content !== 'string') continue;
        const dst = resolveSafePath(ACCOUNTS_DIR, name);
        if (!dst) continue;
        const tmp = `${dst}.tmp.${process.pid}.${Date.now()}`;
        fs.writeFileSync(tmp, content, { encoding: 'utf8', mode: 0o600 });
        fs.renameSync(tmp, dst);
        restoredAccountFiles += 1;
      }
      accounts.reload();
    }
    auditLog.append({
      event: 'backup_restore',
      actor: user.email,
      role: user.role,
      target: fileName,
      ip: clientIp(req),
      detail: { rev: restoredRev, restoredAccountFiles },
    });
    return sendJson(req, res, 200, { ok: true, file: fileName, rev: restoredRev, restoredAccountFiles });
  }

  if (pathname.startsWith('/api/v1/backups/') && pathname !== '/api/v1/backups/cleanup' && req.method === 'GET') {
    const user = authenticate(req);
    if (!user) {
      return sendJson(req, res, 401, { error: 'ابتدا وارد سرور شوید.' });
    }
    if (!hasRouteRole(user, 'GET:/api/v1/backups/download')) {
      auditLog.append({ event: 'forbidden_403', actor: user.email, role: user.role, target: pathname, ip: clientIp(req) });
      return sendJson(req, res, 403, { error: 'فقط مدیر سیستم مجاز به دریافت فایل پشتیبان سرور است.' });
    }
    let requestedName = '';
    try {
      requestedName = decodeURIComponent(pathname.slice('/api/v1/backups/'.length));
    } catch {
      return sendJson(req, res, 400, { error: 'نام فایل پشتیبان نامعتبر است.' });
    }
    const targetPath = resolveSafeBackupPath(requestedName);
    if (!targetPath) {
      return sendJson(req, res, 400, { error: 'نام فایل پشتیبان غیرمجاز است.' });
    }
    if (!fs.existsSync(targetPath)) {
      return sendJson(req, res, 404, { error: 'فایل پشتیبان یافت نشد.' });
    }
    auditLog.append({ event: 'backup_download', actor: user.email, role: user.role, target: requestedName, ip: clientIp(req) });
    setCommonHeaders(req, res);
    res.writeHead(200, {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'Content-Disposition': `attachment; filename="${requestedName}"`,
      'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'",
    });
    streamFileSafely(targetPath, res);
    return;
  }

  if (pathname === '/api/v1/backups/cleanup' && req.method === 'POST') {
    const user = authenticate(req);
    if (!user) {
      return sendJson(req, res, 401, { error: 'ابتدا وارد سرور شوید.' });
    }
    if (!hasRouteRole(user, 'POST:/api/v1/backups/cleanup')) {
      auditLog.append({ event: 'forbidden_403', actor: user.email, role: user.role, target: pathname, ip: clientIp(req) });
      return sendJson(req, res, 403, { error: 'فقط مدیر سیستم مجاز به پاک‌سازی پشتیبان‌های قدیمی سرور است.' });
    }
    const result = cleanupServerBackups();
    auditLog.append({ event: 'backup_cleanup', actor: user.email, role: user.role, ip: clientIp(req), detail: { removedCount: result.removedCount } });
    return sendJson(req, res, 200, { ok: true, ...result });
  }

  if (pathname === '/api/v1/backups/decrypt' && req.method === 'POST') {
    const user = authenticate(req);
    if (!user) {
      return sendJson(req, res, 401, { error: 'ابتدا وارد سرور شوید.' });
    }
    if (!hasRouteRole(user, 'POST:/api/v1/backups/decrypt')) {
      auditLog.append({ event: 'forbidden_403', actor: user.email, role: user.role, target: pathname, ip: clientIp(req) });
      return sendJson(req, res, 403, { error: 'فقط مدیر سیستم مجاز به رمزگشایی پشتیبان سرور است.' });
    }
    const body = await readJsonBody(req, 4096);
    const fileName = typeof body?.file === 'string' ? body.file.trim() : '';
    const targetPath = resolveSafeBackupPath(fileName);
    if (!targetPath || !fileName.endsWith('.enc')) {
      return sendJson(req, res, 400, { error: 'نام فایل پشتیبان رمزنگاری‌شده نامعتبر است.' });
    }
    if (!fs.existsSync(targetPath)) {
      return sendJson(req, res, 404, { error: 'فایل پشتیبان یافت نشد.' });
    }
    const secret = typeof body?.passphrase === 'string' && body.passphrase.trim()
      ? body.passphrase.trim()
      : BACKUP_ENCRYPTION_KEY;
    const decrypted = decryptBackupPayload(fs.readFileSync(targetPath, 'utf8'), secret);
    auditLog.append({ event: 'backup_decrypt', actor: user.email, role: user.role, target: fileName, ip: clientIp(req) });
    return sendJson(req, res, 200, { ok: true, file: fileName, data: decrypted });
  }

  if (pathname === '/api/v1/sync/snapshot' && req.method === 'GET') {
    const user = authenticate(req);
    if (!user) {
      return sendJson(req, res, 401, { error: 'ابتدا با حساب کاربری خود وارد سرور شوید.' });
    }
    if (!hasRouteRole(user, 'GET:/api/v1/sync/snapshot')) {
      auditLog.append({ event: 'forbidden_403', actor: user.email, role: user.role, target: pathname, ip: clientIp(req) });
      return sendJson(req, res, 403, { error: 'نقش کاربری شما اجازه دریافت اطلاعات سرور را ندارد.' });
    }
    const db = readDb();
    const currentRev = db.rev || 1;
    const reqUrl = new URL(req.url || '/', 'http://localhost');
    const sinceRevParam = reqUrl.searchParams.get('sinceRev');
    if (sinceRevParam !== null && sinceRevParam !== '') {
      const sinceRev = Number(sinceRevParam);
      if (Number.isInteger(sinceRev) && sinceRev > 0 && sinceRev === currentRev) {
        return sendJson(req, res, 200, {
          unchanged: true,
          rev: currentRev,
          updatedAt: db.updatedAt || Date.now(),
        });
      }
    }

    const sinceUpdatedAtRaw = Number(reqUrl.searchParams.get('sinceUpdatedAt') || 0);
    const sinceUpdatedAt = Number.isFinite(sinceUpdatedAtRaw) && sinceUpdatedAtRaw > 0 ? sinceUpdatedAtRaw : 0;
    const sectionsParam = String(reqUrl.searchParams.get('sections') || '').trim();
    const requestedSections = sectionsParam
      ? sectionsParam
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean)
          .slice(0, 20)
      : null;

    const filterSectionValue = (key, val) => {
      if (!sinceUpdatedAt || !DELTA_ARRAY_SECTIONS.has(key) || !Array.isArray(val)) return val;
      return val.filter((item) => {
        if (!item || typeof item !== 'object') return false;
        const ts = Number(item.updatedAt || item.createdAt || item.at || 0);
        return ts === 0 || ts >= sinceUpdatedAt;
      });
    };

    // کلید کش باید شامل دسترسی دقیق همان کاربر و مجوز نظارت چت باشد؛ وگرنه پاسخ فیلترشده‌ی کاربر دیگر برگردانده می‌شود
    const chatScope = getChatCacheScopeToken(user);
    const roleScope = user.customRules
      ? `${normalizeRoleName(user)}#${crypto.createHash('sha1').update(JSON.stringify([user.perms?.keys || [], chatScope])).digest('hex').slice(0, 12)}`
      : `${normalizeRoleName(user)}@${crypto.createHash('sha1').update(chatScope).digest('hex').slice(0, 12)}`;
    const scopedPriv = normalizeRoleName(user) === 'staff' ? buildScopedPrivatePartForUser(db, user) : null;
    const hasScopedPriv = normalizeRoleName(user) === 'staff' && Boolean(scopedPriv?.accData?.delegations?.length);
    const fullPub = filterPublicSnapshotForRole(db.publicPart || {}, user);
    const rawFullPriv = filterPrivateSnapshotForRole(db.privatePart || {}, user, scopedPriv);
    const fullPriv = rawFullPriv?.teamChat
      ? { ...rawFullPriv, teamChat: filterPrivateDmsForUser(rawFullPriv.teamChat, user) }
      : rawFullPriv;

    if (!requestedSections || !requestedSections.length) {
      const fullCacheKey = !sinceUpdatedAt && !hasScopedPriv ? `${currentRev}:${roleScope}:*` : '';
      if (fullCacheKey && syncResponseCache.has(fullCacheKey)) {
        return sendJson(req, res, 200, null, { cacheKey: fullCacheKey });
      }
      let publicPart = fullPub;
      let privatePart = fullPriv;
      if (sinceUpdatedAt) {
        publicPart = {};
        for (const [k, v] of Object.entries(fullPub)) publicPart[k] = filterSectionValue(k, v);
        privatePart = {};
        for (const [k, v] of Object.entries(fullPriv)) privatePart[k] = filterSectionValue(k, v);
      }
      return sendJson(
        req,
        res,
        200,
        {
          publicPart,
          privatePart,
          rev: currentRev,
          updatedAt: db.updatedAt || Date.now(),
          ...(sinceUpdatedAt ? { delta: true } : {}),
        },
        { cacheKey: fullCacheKey }
      );
    }

    const sortedSecKey = Array.from(new Set(requestedSections)).sort().join(',');
    const secCacheKey = !sinceUpdatedAt && !hasScopedPriv ? `${currentRev}:${roleScope}:${sortedSecKey}` : '';
    if (secCacheKey && syncResponseCache.has(secCacheKey)) {
      return sendJson(req, res, 200, null, { cacheKey: secCacheKey });
    }

    const publicPart = {};
    const privatePart = {};
    const servedSections = [];
    for (const sec of requestedSections) {
      if (!isSectionAllowedInGetSnapshot(sec, user, { hasScopedDelegation: hasScopedPriv })) continue;
      if (PUBLIC_SYNC_SECTIONS.has(sec) && sec in fullPub) {
        publicPart[sec] = filterSectionValue(sec, fullPub[sec]);
        servedSections.push(sec);
      } else if (PRIVATE_SYNC_SECTIONS.has(sec) && sec in fullPriv) {
        privatePart[sec] = filterSectionValue(sec, fullPriv[sec]);
        servedSections.push(sec);
      }
    }

    return sendJson(
      req,
      res,
      200,
      {
        publicPart,
        privatePart,
        sections: servedSections,
        partial: true,
        ...(sinceUpdatedAt ? { delta: true } : {}),
        rev: currentRev,
        updatedAt: db.updatedAt || Date.now(),
      },
      { cacheKey: secCacheKey }
    );
  }

  if (pathname === '/api/v1/sync/snapshot' && req.method === 'PUT') {
    const user = authenticate(req);
    if (!user) {
      return sendJson(req, res, 401, { error: 'ابتدا با حساب کاربری خود وارد سرور شوید.' });
    }
    if (!hasRouteRole(user, 'PUT:/api/v1/sync/snapshot')) {
      auditLog.append({ event: 'forbidden_403', actor: user.email, role: user.role, target: pathname, ip: clientIp(req) });
      return sendJson(req, res, 403, { error: 'حساب کاربری شما فقط دسترسی مشاهده دارد و مجاز به ثبت تغییر روی سرور نیست.' });
    }
    const body = await readJsonBody(req);
    const prev = readDb();
    const currentRev = prev.rev || 1;
    const isDelta = body?.delta === true;
    const isReset = body?.reset === true;

    if (isReset && user.role !== 'admin') {
      auditLog.append({ event: 'forbidden_403', actor: user.email, role: user.role, target: 'PUT:/sync/snapshot:reset', ip: clientIp(req) });
      return sendJson(req, res, 403, { error: 'فقط مدیر سیستم مجاز به پاک‌سازی کامل داده‌های سرور است.' });
    }

    // Optimistic concurrency check: reject stale client writes with 409 Conflict
    if (currentRev > 1 || (body.expectedRev !== undefined && body.expectedRev !== null)) {
      const expected = Number(body.expectedRev);
      if (!Number.isInteger(expected) || expected !== currentRev) {
        return sendJson(req, res, 409, {
          error: 'تداخل همزمانی: داده از دستگاه دیگری ویرایش شده است. ابتدا نسخه جدید را دریافت کنید.',
          code: 'CONFLICT',
          serverRev: currentRev,
        });
      }
    }

    let nextPublic;
    let nextPrivate;
    if (isReset) {
      const incPub = isPlainObject(body.publicPart) ? stripDangerousKeys(body.publicPart) : {};
      const incPriv = isPlainObject(body.privatePart) ? stripDangerousKeys(body.privatePart) : {};
      const prevPub = prev.publicPart || {};
      const prevPriv = prev.privatePart || {};
      nextPublic = {
        ...prevPub,
        ...incPub,
        orders: Array.isArray(incPub.orders) ? incPub.orders : [],
        parcels: Array.isArray(incPub.parcels) ? incPub.parcels : [],
        linkOrders: Array.isArray(incPub.linkOrders) ? incPub.linkOrders : [],
        ordersMeta: isPlainObject(incPub.ordersMeta)
          ? incPub.ordersMeta
          : { notes: {}, flags: {}, edits: {}, om: {}, pk: {}, codes: { orderCodes: {}, nextOc: 1001 } },
      };
      const prevLog = Array.isArray(prevPriv.auditLog) ? prevPriv.auditLog : [];
      const resetLogEntry = {
        id: `aud_reset_${Date.now()}`,
        at: Date.now(),
        actor: user.email,
        action: 'پاک‌سازی کامل داده‌های سرور توسط مدیر برای بارگذاری تازه',
      };
      nextPrivate = {
        ...prevPriv,
        ...incPriv,
        customers: Array.isArray(incPriv.customers) ? incPriv.customers : [],
        calls: Array.isArray(incPriv.calls) ? incPriv.calls : [],
        legacyArchive: isPlainObject(incPriv.legacyArchive)
          ? incPriv.legacyArchive
          : { importedAt: 0, sources: [], buckets: {} },
        crmData: isPlainObject(incPriv.crmData)
          ? incPriv.crmData
          : {
              crm: {},
              rem: [],
              cx: {},
              om: {},
              cd: {},
              codes: { customers: {}, orders: {}, nextCustomerCode: 1001, nextOrderCode: 1001 },
              pbxCalls: [],
              promises: [],
            },
        auditLog: [resetLogEntry, ...prevLog].slice(0, 1000),
      };
    } else {
      nextPublic =
        body.publicPart && typeof body.publicPart === 'object'
          ? mergePublicPartSecurely(prev.publicPart || {}, body.publicPart, user, { delta: isDelta })
          : prev.publicPart || {};

      nextPrivate =
        body.privatePart && typeof body.privatePart === 'object'
          ? mergePrivatePartSecurely(prev.privatePart || {}, body.privatePart, user, { delta: isDelta })
          : prev.privatePart || {};
    }

    const next = {
      publicPart: nextPublic,
      privatePart: nextPrivate,
      rev: currentRev + 1,
      updatedAt: Date.now(),
      updatedBy: user.email,
    };
    writeDbAtomic(next);
    try {
      const pc = prev?.privatePart?.teamChat || {};
      const nc = nextPrivate?.teamChat || {};
      for (const k of ['messages', 'dms']) {
        const known = new Set((Array.isArray(pc[k]) ? pc[k] : []).map((r) => r && r.id));
        for (const r of Array.isArray(nc[k]) ? nc[k] : []) {
          if (r && r.id && !known.has(r.id) && !isReset) livePublishChat(r);
        }
      }
    } catch {
      /* رویداد چت نباید ذخیره‌ی داده را خراب کند */
    }
    const privInc = isPlainObject(body.privatePart) ? body.privatePart : {};
    if (isReset || ('accData' in privInc) || ('expenses' in privInc) || ('accountingSettings' in privInc)) {
      if (canRole(user, 'accounting', 'edit') || isReset) {
        auditLog.append({
          event: 'financial_op',
          actor: user.email,
          role: user.role,
          target: isReset ? 'snapshot_reset' : 'snapshot_accounting',
          ip: clientIp(req),
          detail: { rev: next.rev, delta: isDelta, reset: isReset },
        });
      }
    }
    return sendJson(req, res, 200, { ok: true, rev: next.rev, updatedAt: next.updatedAt, delta: isDelta, reset: isReset });
  }

  // وضعیت اتصال Supabase (فقط مدیر و حسابدار — بدون افشای کلیدها)
  if (pathname === '/api/v1/supabase/status' && req.method === 'GET') {
    const user = authenticate(req);
    if (!user) {
      return sendJson(req, res, 401, { error: 'ابتدا با حساب کاربری خود وارد سرور شوید.' });
    }
    if (!hasRouteRole(user, 'GET:/api/v1/supabase/status')) {
      return sendJson(req, res, 403, { error: 'فقط مدیر سیستم و حسابدار مجاز به بررسی اتصال Supabase هستند.' });
    }
    const cfg = getSupabaseConfig(process.env);
    const health = await checkSupabaseHealth(cfg, { timeoutMs: 12000 });
    return sendJson(req, res, 200, { ok: true, ...health });
  }

  // استخراج دقیق و صفحه‌بندی‌شده داده مشتریان از Supabase (فقط مدیر و حسابدار)
  if (pathname === '/api/v1/supabase/customers/extract' && req.method === 'POST') {
    const user = authenticate(req);
    if (!user) {
      return sendJson(req, res, 401, { error: 'ابتدا با حساب کاربری خود وارد سرور شوید.' });
    }
    if (!hasRouteRole(user, 'POST:/api/v1/supabase/customers/extract')) {
      return sendJson(req, res, 403, { error: 'فقط مدیر سیستم و حسابدار مجاز به استخراج داده مشتریان از Supabase هستند.' });
    }
    const cfg = getSupabaseConfig(process.env);
    if (!cfg.configured) {
      return sendJson(req, res, 503, { error: cfg.reason });
    }

    const body = await readJsonBody(req, 64 * 1024);
    const requestedTables = Array.isArray(body?.tables)
      ? body.tables.map((t) => String(t || '').trim()).filter(Boolean).slice(0, 25)
      : null;
    const persistToServer = body?.persistToServer === true;

    let result;
    try {
      result = await extractSupabaseCustomers(cfg, { tables: requestedTables });
    } catch (err) {
      const msg = cleanStr(err?.message, 220) || 'خطا در دریافت داده از Supabase';
      const status = msg.includes('نام جدول غیرمجاز') ? 400 : 502;
      return sendJson(req, res, status, { error: msg });
    }

    let persisted = false;
    let newRev = null;
    if (persistToServer && (result.customers.length > 0 || result.orders.length > 0)) {
      const prev = readDb();
      const prevPub = prev.publicPart && typeof prev.publicPart === 'object' ? prev.publicPart : {};
      const prevPriv = prev.privatePart && typeof prev.privatePart === 'object' ? prev.privatePart : {};

      // ۱) ادغام ایمن سفارش‌ها بدون بازگردانی بایگانی‌ها
      const existingOrders = Array.isArray(prevPub.orders) ? prevPub.orders : [];
      const ordersById = new Map();
      const ordersByCode = new Map();
      for (const o of existingOrders) {
        if (!o || typeof o !== 'object') continue;
        const copy = { ...o };
        if (copy.id) ordersById.set(copy.id, copy);
        if (Number(copy.code) >= 1001) ordersByCode.set(Number(copy.code), copy);
      }
      for (const incOrd of result.backupPayload?.orders || []) {
        const cur = (incOrd.id && ordersById.get(incOrd.id)) || (Number(incOrd.code) >= 1001 && ordersByCode.get(Number(incOrd.code))) || null;
        if (!cur) {
          const added = { ...incOrd, updatedAt: Date.now() };
          ordersById.set(added.id, added);
          if (Number(added.code) >= 1001) ordersByCode.set(Number(added.code), added);
        } else {
          const mergedOrd = {
            ...incOrd,
            ...cur,
            archived: Boolean(cur.archived || incOrd.archived),
            updatedAt: Date.now(),
          };
          ordersById.set(cur.id, mergedOrd);
        }
      }

      // ۲) ادغام ایمن سفارش‌های لینکی
      const existingLinks = Array.isArray(prevPub.linkOrders) ? prevPub.linkOrders : [];
      const linksById = new Map(existingLinks.filter((l) => l && l.id).map((l) => [l.id, { ...l }]));
      for (const lnk of result.linkOrders || []) {
        if (lnk && lnk.id && !linksById.has(lnk.id)) {
          linksById.set(lnk.id, { ...lnk });
        }
      }

      // ۳) ادغام ایمن مشتریان
      const existingCustomers = Array.isArray(prevPriv.customers) ? prevPriv.customers : [];
      const byPhoneOrId = new Map();

      for (const c of existingCustomers) {
        if (!c || typeof c !== 'object') continue;
        const ph = normalizeIranPhone(c.phone);
        const k = ph ? `ph:${ph}` : c.id ? `id:${c.id}` : '';
        if (k) byPhoneOrId.set(k, { ...c });
      }

      for (const incoming of result.customers) {
        const ph = incoming.canonicalPhone || normalizeIranPhone(incoming.phone);
        const k = ph ? `ph:${ph}` : `id:${incoming.id}`;
        const cur = byPhoneOrId.get(k);
        if (!cur) {
          byPhoneOrId.set(k, {
            id: incoming.id,
            code: incoming.code,
            name: incoming.name,
            phone: incoming.phone,
            city: incoming.city,
            address: incoming.address,
            postalCode: incoming.postalCode,
            birthday: incoming.birthday,
            instagram: incoming.instagram,
            email: incoming.email,
            favoriteColor: incoming.favoriteColor,
            favoriteStyle: incoming.favoriteStyle,
            shoeSize: incoming.shoeSize,
            bonusPoints: incoming.bonusPoints,
            archived: incoming.archived,
            notes: incoming.notes,
            updatedAt: Date.now(),
          });
        } else {
          byPhoneOrId.set(k, {
            ...cur,
            code: cur.code >= 1001 ? cur.code : incoming.code,
            name: cur.name && cur.name !== 'مشتری' ? cur.name : incoming.name,
            phone: cur.phone || incoming.phone,
            city: cur.city || incoming.city,
            address: cur.address || incoming.address,
            postalCode: cur.postalCode || incoming.postalCode,
            birthday: cur.birthday || incoming.birthday,
            instagram: cur.instagram || incoming.instagram,
            email: cur.email || incoming.email,
            favoriteColor: cur.favoriteColor || incoming.favoriteColor,
            favoriteStyle: cur.favoriteStyle || incoming.favoriteStyle,
            shoeSize: cur.shoeSize || incoming.shoeSize,
            notes: cur.notes || incoming.notes,
            updatedAt: Date.now(),
          });
        }
      }

      const prevCrm = prevPriv.crmData && typeof prevPriv.crmData === 'object' ? prevPriv.crmData : {};
      const mergedCrmData = {
        ...prevCrm,
        crm: { ...(result.crmData?.crm || {}), ...(prevCrm.crm || {}) },
        cx: { ...(result.crmData?.cx || {}), ...(prevCrm.cx || {}) },
        cd: { ...(result.crmData?.cd || {}), ...(prevCrm.cd || {}) },
        codes: {
          ...(prevCrm.codes || {}),
          customers: { ...(result.crmData?.codes?.customers || {}), ...(prevCrm.codes?.customers || {}) },
        },
      };

      const prevAudit = Array.isArray(prevPriv.auditLog) ? prevPriv.auditLog : [];
      const auditEntry = {
        id: `aud_${crypto.randomBytes(6).toString('hex')}`,
        at: Date.now(),
        actor: user.email,
        action: `استخراج و ادغام ${result.customers.length} مشتری و ${result.orders.length} سفارش از Supabase (${cfg.host})`,
      };

      const next = {
        ...prev,
        publicPart: {
          ...prevPub,
          orders: Array.from(ordersById.values()),
          linkOrders: Array.from(linksById.values()),
        },
        privatePart: {
          ...prevPriv,
          customers: Array.from(byPhoneOrId.values()),
          crmData: mergedCrmData,
          auditLog: [auditEntry, ...prevAudit].slice(0, 500),
        },
        rev: (prev.rev || 1) + 1,
        updatedAt: Date.now(),
        updatedBy: user.email,
      };
      writeDbAtomic(next);
      persisted = true;
      newRev = next.rev;
    }

    return sendJson(req, res, 200, {
      ...result,
      persisted,
      rev: newRev,
    });
  }

  if (pathname === '/api/v1/delegations/record' && req.method === 'GET') {
    const user = authenticate(req);
    if (!user) return sendJson(req, res, 401, { error: 'ابتدا با حساب کاربری خود وارد سرور شوید.' });
    if (!hasRouteRole(user, 'GET:/api/v1/delegations/record')) {
      return sendJson(req, res, 403, { error: 'نقش کاربری شما اجازه مشاهده رکورد واگذاری را ندارد.' });
    }
    const reqUrl = new URL(req.url || '/', 'http://localhost');
    const delegationId = String(reqUrl.searchParams.get('delegationId') || '').trim();
    const refType = String(reqUrl.searchParams.get('refType') || '').trim();
    const refId = String(reqUrl.searchParams.get('refId') || '').trim();
    const db = readDb();
    const delegations = Array.isArray(db?.privatePart?.accData?.delegations) ? db.privatePart.accData.delegations : [];
    const d = delegationId
      ? delegations.find((x) => x && !x.deletedAt && x.id === delegationId)
      : delegations.find(
          (x) =>
            x &&
            !x.deletedAt &&
            String(x.scope?.refType || '') === refType &&
            String(x.scope?.refId || '') === refId &&
            (canAccessPrivate(user) || isDelegationActiveForUser(x, user, '', { refType, refId }))
        );
    if (!d) {
      return sendJson(req, res, 403, { error: 'واگذاری معتبر برای این رکورد وجود ندارد.' });
    }
    const isPriv = canAccessPrivate(user);
    if (!isPriv) {
      const refCheck = refType && refId ? { refType, refId } : null;
      if (!isDelegationActiveForUser(d, user, '', refCheck)) {
        return sendJson(req, res, 403, { error: 'دسترسی موقت این کار منقضی، لغو یا خارج از محدوده مجاز است.' });
      }
    }
    const record = findScopedRecordForServer(db, d);
    if (!record) {
      return sendJson(req, res, 404, { error: 'رکورد متصل به واگذاری یافت نشد.' });
    }
    return sendJson(req, res, 200, { ok: true, delegation: d, record });
  }

  if (pathname === '/api/v1/delegations/submit-result' && req.method === 'POST') {
    const user = authenticate(req);
    if (!user) return sendJson(req, res, 401, { error: 'ابتدا با حساب کاربری خود وارد سرور شوید.' });
    if (!hasRouteRole(user, 'POST:/api/v1/delegations/submit-result')) {
      return sendJson(req, res, 403, { error: 'نقش کاربری شما اجازه ثبت نتیجه واگذاری را ندارد.' });
    }
    const body = await readJsonBody(req);
    if (!body || typeof body !== 'object') {
      return sendJson(req, res, 400, { error: 'بدنه درخواست نامعتبر است.' });
    }
    // جلوگیری از دستکاری مستقیم مالی/حسابداری یا تأیید خودکار از سمت همکار
    for (const forbidden of ['cashTxns', 'accounts', 'journal', 'buy', 'profit', 'approved', 'approvalStatus']) {
      if (forbidden in body && body[forbidden] !== undefined && body[forbidden] !== 'pending_accountant') {
        return sendJson(req, res, 403, { error: 'تغییر مستقیم اسناد مالی یا تأیید حسابداری توسط همکار مجاز نیست.' });
      }
    }
    const delegationId = String(body.delegationId || '').trim();
    if (!delegationId) return sendJson(req, res, 400, { error: 'شناسه واگذاری الزامی است.' });

    const prev = readDb();
    const prevPriv = prev.privatePart || {};
    const accData = prevPriv.accData && typeof prevPriv.accData === 'object' ? { ...prevPriv.accData } : {};
    const delegations = Array.isArray(accData.delegations) ? [...accData.delegations] : [];
    const idx = delegations.findIndex((x) => x && !x.deletedAt && x.id === delegationId);
    if (idx < 0) {
      return sendJson(req, res, 403, { error: 'واگذاری معتبر یافت نشد.' });
    }
    const cur = delegations[idx];
    const reqType = String(body.resultType || 'followup').trim();
    const reqAction =
      reqType === 'payment_receipt'
        ? 'record_payment_receipt'
        : cur.scope?.refType === 'supplier_dispatch' && reqType === 'supplier_dispatch'
          ? 'confirm_supplier_dispatch'
          : 'record_followup';

    const refCheck =
      body.refType && body.refId ? { refType: String(body.refType), refId: String(body.refId) } : null;

    if (!canAccessPrivate(user) && !isDelegationActiveForUser(cur, user, reqAction, refCheck)) {
      return sendJson(req, res, 403, { error: 'این واگذاری منقضی یا لغو شده یا مجوز ثبت این عملیات برای شما فعال نیست.' });
    }

    const amountVal = Math.max(0, Math.round(Number(body.amount || 0)));
    const noteVal = String(body.note || '').trim().slice(0, 300);
    const receiptTextVal = String(body.receiptText || '').trim().slice(0, 400);
    const receiptImageIdVal = String(body.receiptImageId || '').trim().slice(0, 120);
    if (reqAction === 'record_payment_receipt' && amountVal <= 0 && !receiptTextVal && !receiptImageIdVal) {
      return sendJson(req, res, 400, { error: 'ثبت مبلغ یا مشخصات رسید پرداخت الزامی است.' });
    }
    if (reqAction !== 'record_payment_receipt' && !noteVal && !receiptImageIdVal) {
      return sendJson(req, res, 400, { error: 'ثبت شرح نتیجه پیگیری الزامی است.' });
    }

    const now = Date.now();
    const submission = {
      id: `sub_${crypto.randomBytes(6).toString('hex')}`,
      type: reqType.slice(0, 40),
      action: reqAction,
      amount: amountVal,
      paidAt: String(body.paidAt || '').trim().slice(0, 20),
      accountHint: String(body.accountHint || '').trim().slice(0, 80),
      receiptImageId: receiptImageIdVal,
      receiptText: receiptTextVal,
      note: noteVal,
      nextDate: String(body.nextDate || '').trim().slice(0, 20),
      submittedBy: user.email,
      submittedAt: now,
      approvalStatus: 'pending_accountant',
      reviewedBy: '',
      reviewedAt: 0,
      rejectReason: '',
    };

    const nextDel = {
      ...cur,
      pendingSubmission: submission,
      resultNote: noteVal,
      resultType: submission.type,
      version: (cur.version || 0) + 1,
      updatedAt: now,
      updatedBy: user.email,
    };
    delegations[idx] = nextDel;
    accData.delegations = delegations;
    const prevAudit = Array.isArray(accData.audit) ? accData.audit : [];
    accData.audit = [
      {
        id: `aud_del_${crypto.randomBytes(6).toString('hex')}`,
        at: now,
        by: user.email,
        action: 'submit_delegated_result',
        entity: 'delegation',
        entityId: nextDel.id,
        after: { submissionId: submission.id, approvalStatus: 'pending_accountant', amount: amountVal },
      },
      ...prevAudit,
    ].slice(0, 5000);

    const next = {
      ...prev,
      privatePart: { ...prevPriv, accData },
      rev: (prev.rev || 1) + 1,
      updatedAt: now,
      updatedBy: user.email,
    };
    writeDbAtomic(next);
    return sendJson(req, res, 200, { ok: true, delegation: nextDel, rev: next.rev });
  }

  if (pathname === '/api/v1/delegations/approve' && req.method === 'POST') {
    const user = authenticate(req);
    if (!user) return sendJson(req, res, 401, { error: 'ابتدا با حساب کاربری خود وارد سرور شوید.' });
    if (!hasRouteRole(user, 'POST:/api/v1/delegations/approve')) {
      return sendJson(req, res, 403, { error: 'فقط مدیر یا حسابدار مجاز به تأیید واگذاری است.' });
    }
    const body = await readJsonBody(req);
    const delegationId = String(body?.delegationId || '').trim();
    const mode = String(body?.mode || 'submission').trim();
    if (!delegationId) return sendJson(req, res, 400, { error: 'شناسه واگذاری الزامی است.' });

    const prev = readDb();
    const prevPriv = prev.privatePart || {};
    const accData = prevPriv.accData && typeof prevPriv.accData === 'object' ? { ...prevPriv.accData } : {};
    const delegations = Array.isArray(accData.delegations) ? [...accData.delegations] : [];
    const idx = delegations.findIndex((x) => x && !x.deletedAt && x.id === delegationId);
    if (idx < 0) return sendJson(req, res, 404, { error: 'واگذاری یافت نشد.' });

    const cur = delegations[idx];
    const now = Date.now();
    let nextDel;
    if (mode === 'access') {
      const ttlHours = Math.max(1, Math.min(720, Number(body?.ttlHours || 72) || 72));
      nextDel = {
        ...cur,
        status: 'active',
        expiresAt: cur.expiresAt > now && !body?.ttlHours ? cur.expiresAt : now + ttlHours * 3_600_000,
        approvedBy: user.email,
        approvedAt: now,
        version: (cur.version || 0) + 1,
        updatedAt: now,
        updatedBy: user.email,
      };
    } else {
      const sub = cur.pendingSubmission;
      if (!sub || sub.approvalStatus !== 'pending_accountant') {
        return sendJson(req, res, 400, { error: 'نتیجه منتظر تأییدی برای این واگذاری وجود ندارد.' });
      }
      const approveDecision = body?.decision === 'reject' ? 'rejected' : 'approved';
      nextDel = {
        ...cur,
        status: approveDecision === 'approved' ? 'completed' : cur.status,
        completedAt: approveDecision === 'approved' ? now : cur.completedAt || 0,
        pendingSubmission: {
          ...sub,
          approvalStatus: approveDecision,
          reviewedBy: user.email,
          reviewedAt: now,
          rejectReason: approveDecision === 'rejected' ? String(body?.reason || '').trim().slice(0, 200) : '',
        },
        version: (cur.version || 0) + 1,
        updatedAt: now,
        updatedBy: user.email,
      };
    }

    delegations[idx] = nextDel;
    accData.delegations = delegations;
    const prevAudit = Array.isArray(accData.audit) ? accData.audit : [];
    accData.audit = [
      {
        id: `aud_del_${crypto.randomBytes(6).toString('hex')}`,
        at: now,
        by: user.email,
        action: mode === 'access' ? 'approve_delegation' : 'review_delegated_submission',
        entity: 'delegation',
        entityId: nextDel.id,
        after: { status: nextDel.status, approvalStatus: nextDel.pendingSubmission?.approvalStatus || '' },
      },
      ...prevAudit,
    ].slice(0, 5000);

    const next = {
      ...prev,
      privatePart: { ...prevPriv, accData },
      rev: (prev.rev || 1) + 1,
      updatedAt: now,
      updatedBy: user.email,
    };
    writeDbAtomic(next);
    auditLog.append({
      event: 'financial_op',
      actor: user.email,
      role: user.role,
      target: `delegation:${delegationId}`,
      ip: clientIp(req),
      detail: { mode, decision: nextDel.pendingSubmission?.approvalStatus || nextDel.status },
    });
    return sendJson(req, res, 200, { ok: true, delegation: nextDel, rev: next.rev });
  }

  if (pathname === '/api/v1/delegations/revoke' && req.method === 'POST') {
    const user = authenticate(req);
    if (!user) return sendJson(req, res, 401, { error: 'ابتدا با حساب کاربری خود وارد سرور شوید.' });
    if (!hasRouteRole(user, 'POST:/api/v1/delegations/revoke')) {
      auditLog.append({ event: 'forbidden_403', actor: user.email, role: user.role, target: pathname, ip: clientIp(req) });
      return sendJson(req, res, 403, { error: 'فقط مدیر یا حسابدار مجاز به لغو واگذاری است.' });
    }
    const body = await readJsonBody(req);
    const delegationId = String(body?.delegationId || '').trim();
    if (!delegationId) return sendJson(req, res, 400, { error: 'شناسه واگذاری الزامی است.' });

    const prev = readDb();
    const prevPriv = prev.privatePart || {};
    const accData = prevPriv.accData && typeof prevPriv.accData === 'object' ? { ...prevPriv.accData } : {};
    const delegations = Array.isArray(accData.delegations) ? [...accData.delegations] : [];
    const idx = delegations.findIndex((x) => x && !x.deletedAt && x.id === delegationId);
    if (idx < 0) return sendJson(req, res, 404, { error: 'واگذاری یافت نشد.' });

    const cur = delegations[idx];
    const now = Date.now();
    const nextDel = {
      ...cur,
      status: 'revoked',
      revokedBy: user.email,
      revokedAt: now,
      revokeReason: String(body?.reason || 'لغو دستی').trim().slice(0, 200),
      version: (cur.version || 0) + 1,
      updatedAt: now,
      updatedBy: user.email,
    };
    delegations[idx] = nextDel;
    accData.delegations = delegations;
    const prevAudit = Array.isArray(accData.audit) ? accData.audit : [];
    accData.audit = [
      {
        id: `aud_del_${crypto.randomBytes(6).toString('hex')}`,
        at: now,
        by: user.email,
        action: 'revoke_delegation',
        entity: 'delegation',
        entityId: nextDel.id,
        after: { status: 'revoked', reason: nextDel.revokeReason },
      },
      ...prevAudit,
    ].slice(0, 5000);

    const next = {
      ...prev,
      privatePart: { ...prevPriv, accData },
      rev: (prev.rev || 1) + 1,
      updatedAt: now,
      updatedBy: user.email,
    };
    writeDbAtomic(next);
    auditLog.append({
      event: 'financial_op',
      actor: user.email,
      role: user.role,
      target: `delegation_revoke:${delegationId}`,
      ip: clientIp(req),
    });
    return sendJson(req, res, 200, { ok: true, delegation: nextDel, rev: next.rev });
  }

  return sendJson(req, res, 404, { error: 'مسیر API یافت نشد.' });
}

const STATIC_COMPRESSIBLE = new Set(['.html', '.js', '.mjs', '.css', '.json', '.svg', '.txt', '.webmanifest']);
const STATIC_ENTRY_CACHE = new Map();
const MAX_STATIC_CACHE_ENTRIES = 500;
const WEB_ROOT_REAL = fs.existsSync(WEB_ROOT) ? fs.realpathSync(WEB_ROOT) : WEB_ROOT;

function getStaticEntry(filePath) {
  try {
    const st = fs.statSync(filePath);
    const cached = STATIC_ENTRY_CACHE.get(filePath);
    if (cached && cached.mtimeMs === st.mtimeMs && cached.size === st.size) return cached;
    if (st.size > 8 * 1024 * 1024) return null;
    const raw = fs.readFileSync(filePath);
    const gz = raw.length > 800 ? zlib.gzipSync(raw, { level: 9 }) : null;
    const etag = `"${crypto.createHash('sha1').update(raw).digest('hex').slice(0, 20)}"`;
    const entry = { mtimeMs: st.mtimeMs, size: st.size, raw, gz, etag };
    if (STATIC_ENTRY_CACHE.size >= MAX_STATIC_CACHE_ENTRIES) {
      const oldestKey = STATIC_ENTRY_CACHE.keys().next().value;
      if (oldestKey) STATIC_ENTRY_CACHE.delete(oldestKey);
    }
    STATIC_ENTRY_CACHE.set(filePath, entry);
    return entry;
  } catch {
    return null;
  }
}

function serveStatic(req, res, pathname) {
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    setCommonHeaders(req, res);
    res.writeHead(405);
    res.end('Method Not Allowed');
    return;
  }

  let decoded;
  try {
    decoded = decodeURIComponent(pathname);
  } catch {
    res.writeHead(400);
    res.end('Bad Request');
    return;
  }

  if (decoded.includes('\0') || decoded.includes('\\') || /(^|[\\/])\./.test(decoded)) {
    setCommonHeaders(req, res);
    res.writeHead(403);
    res.end('Forbidden');
    return;
  }

  const relative = decoded === '/' ? 'index.html' : decoded.replace(/^\/+/, '');
  const resolved = path.resolve(WEB_ROOT, relative);

  if (resolved !== WEB_ROOT && !resolved.startsWith(WEB_ROOT + path.sep)) {
    res.writeHead(403);
    res.end('Forbidden');
    return;
  }

  let filePath = resolved;
  if (fs.existsSync(filePath) && fs.statSync(filePath).isDirectory()) {
    filePath = path.join(filePath, 'index.html');
  }

  if (!fs.existsSync(filePath) || !fs.statSync(filePath).isFile()) {
    filePath = path.join(WEB_ROOT, 'index.html');
  }

  try {
    const realFile = fs.realpathSync(filePath);
    if (realFile !== WEB_ROOT_REAL && !realFile.startsWith(WEB_ROOT_REAL + path.sep)) {
      setCommonHeaders(req, res);
      res.writeHead(403);
      res.end('Forbidden');
      return;
    }
    filePath = realFile;
  } catch {
    setCommonHeaders(req, res);
    res.writeHead(403);
    res.end('Forbidden');
    return;
  }

  const ext = path.extname(filePath).toLowerCase();
  const contentType = MIME_TYPES[ext] || 'application/octet-stream';
  setCommonHeaders(req, res);
  res.removeHeader('X-Frame-Options');
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; media-src 'self' blob:; font-src 'self' data:; connect-src 'self' https: http://localhost:* http://127.0.0.1:*; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'self' https://aistudio.google.com https://*.google.com https://*.googleusercontent.com https://*.run.app;"
  );
  const isCodeAsset = ext === '.html' || ext === '.js' || ext === '.mjs' || ext === '.css';
  res.setHeader('Cache-Control', isCodeAsset ? 'no-cache' : 'public, max-age=86400');

  // فایل‌های متنی: فشرده‌سازی (gzip) و ETag تا بارگذاری روی اینترنت موبایل سریع باشد
  // و بار دوم به‌جای دانلود دوباره فقط «۳۰۴ تغییر نکرده» برگردد.
  if (STATIC_COMPRESSIBLE.has(ext)) {
    const entry = getStaticEntry(filePath);
    if (entry) {
      res.setHeader('ETag', entry.etag);
      res.setHeader('Vary', 'Accept-Encoding');
      if (req.headers['if-none-match'] === entry.etag) {
        res.writeHead(304);
        res.end();
        return;
      }
      const acceptsGzip = /\bgzip\b/.test(String(req.headers['accept-encoding'] || ''));
      const body = acceptsGzip && entry.gz ? entry.gz : entry.raw;
      if (acceptsGzip && entry.gz) res.setHeader('Content-Encoding', 'gzip');
      res.setHeader('Content-Length', body.length);
      res.writeHead(200, { 'Content-Type': contentType });
      if (req.method === 'HEAD') {
        res.end();
        return;
      }
      res.end(body);
      return;
    }
  }

  res.writeHead(200, { 'Content-Type': contentType });

  if (req.method === 'HEAD') {
    res.end();
    return;
  }
  streamFileSafely(filePath, res);
}

function streamFileSafely(filePath, res) {
  const stream = fs.createReadStream(filePath);
  stream.on('error', () => {
    if (!res.headersSent) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Not Found');
    } else if (!res.writableEnded) {
      res.end();
    }
  });
  res.on('close', () => {
    if (!stream.destroyed) stream.destroy();
  });
  stream.pipe(res);
}

/* ---------- سرویس‌ورکر برنامه (نسخه‌بندی‌شده؛ کد برنامه روی گوشی می‌ماند) ---------- */
const SW_PRECACHE_DIRS = ['src', 'styles', 'config', 'assets'];
let swCache = { at: 0, body: '', build: '', builtAt: 0 };

function listSwFiles(dirAbs, relBase, out) {
  let items = [];
  try {
    items = fs.readdirSync(dirAbs, { withFileTypes: true });
  } catch {
    return;
  }
  for (const it of items) {
    if (it.name.startsWith('.')) continue;
    const abs = path.join(dirAbs, it.name);
    const rel = `${relBase}/${it.name}`;
    if (it.isDirectory()) listSwFiles(abs, rel, out);
    else if (it.isFile()) out.push({ abs, rel });
  }
}

function buildServiceWorkerSource() {
  const now = Date.now();
  if (swCache.body && now - swCache.at < 30_000) return swCache.body;
  const files = [];
  for (const d of SW_PRECACHE_DIRS) listSwFiles(path.join(WEB_ROOT, d), `/${d}`, files);
  files.push({ abs: path.join(WEB_ROOT, 'index.html'), rel: '/index.html' });
  files.sort((a, b) => (a.rel < b.rel ? -1 : 1));
  const h = crypto.createHash('sha1');
  const urls = [];
  let builtAt = 0;
  for (const f of files) {
    const entry = getStaticEntry(f.abs);
    if (!entry) continue;
    urls.push(f.rel);
    h.update(`${f.rel}:${entry.etag}\n`);
    try {
      builtAt = Math.max(builtAt, fs.statSync(f.abs).mtimeMs);
    } catch {
      /* ignore */
    }
  }
  const build = h.digest('hex').slice(0, 16);
  const body = `/* Emperor service worker — build ${build} */
const BUILD = ${JSON.stringify(build)};
const APP_CACHE = 'emperor-app-' + BUILD;
const VENDOR_CACHE = 'emperor-vendor-v1';
const PRECACHE = ${JSON.stringify(urls)};

self.addEventListener('install', (event) => {
  event.waitUntil((async () => {
    const cache = await caches.open(APP_CACHE);
    for (let i = 0; i < PRECACHE.length; i += 8) {
      await Promise.all(PRECACHE.slice(i, i + 8).map(async (u) => {
        const res = await fetch(u, { cache: 'reload' });
        if (!res.ok) throw new Error('precache failed: ' + u);
        await cache.put(u, res);
      }));
    }
  })());
});

self.addEventListener('activate', (event) => {
  event.waitUntil((async () => {
    const keys = await caches.keys();
    await Promise.all(keys.filter((k) => k.startsWith('emperor-app-') && k !== APP_CACHE).map((k) => caches.delete(k)));
  })());
});

self.addEventListener('message', (event) => {
  if (event.data === 'SKIP_WAITING') self.skipWaiting();
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET' || req.headers.has('range')) return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;
  const p = url.pathname;
  if (p.startsWith('/api/') || p === '/sw.js' || p === '/version.json') return;
  if (p.startsWith('/vendor/')) {
    event.respondWith((async () => {
      const cache = await caches.open(VENDOR_CACHE);
      const hit = await cache.match(req, { ignoreSearch: true });
      if (hit) return hit;
      const res = await fetch(req);
      if (res.ok) cache.put(req, res.clone());
      return res;
    })());
    return;
  }
  event.respondWith((async () => {
    const cache = await caches.open(APP_CACHE);
    const key = req.mode === 'navigate' ? '/index.html' : req;
    const hit = await cache.match(key, { ignoreSearch: true });
    return hit || fetch(req);
  })());
});
`;
  swCache = { at: now, body, build, builtAt: Math.round(builtAt) };
  return body;
}

function serveVersionInfo(req, res) {
  buildServiceWorkerSource();
  setCommonHeaders(req, res);
  const body = Buffer.from(JSON.stringify({ build: swCache.build, builtAt: swCache.builtAt }), 'utf8');
  res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'Content-Length': body.length });
  res.end(req.method === 'HEAD' ? undefined : body);
}

function serveServiceWorker(req, res) {
  setCommonHeaders(req, res);
  const body = Buffer.from(buildServiceWorkerSource(), 'utf8');
  res.writeHead(200, {
    'Content-Type': 'application/javascript; charset=utf-8',
    'Cache-Control': 'no-cache, max-age=0',
    'Service-Worker-Allowed': '/',
    'Content-Length': body.length,
  });
  res.end(req.method === 'HEAD' ? undefined : body);
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url || '/', 'http://localhost');
    if (url.pathname.startsWith('/api/v1/')) {
      const t0 = Date.now();
      res.on('finish', () => supervisor.recordRequest(req.method || 'GET', url.pathname, res.statusCode, Date.now() - t0));
      await handleApi(req, res, url.pathname);
    } else if (url.pathname.startsWith('/api/')) {
      sendJson(req, res, 404, { error: 'مسیر API یافت نشد.' });
    } else if (url.pathname === '/version.json' && (req.method === 'GET' || req.method === 'HEAD')) {
      serveVersionInfo(req, res);
    } else if (url.pathname === '/sw.js' && (req.method === 'GET' || req.method === 'HEAD')) {
      serveServiceWorker(req, res);
    } else {
      serveStatic(req, res, url.pathname);
    }
  } catch (err) {
    const status = err?.status || 500;
    if (status >= 500) console.error(err);
    const safe = status < 500 || err?.expose;
    sendJson(req, res, status, { error: safe ? err.message : 'خطای داخلی سرور' });
  }
});
server.headersTimeout = 15_000;
server.keepAliveTimeout = 65_000;
server.requestTimeout = 300_000;

server.listen(PORT, HOST, () => {
  try {
    const initCleanup = cleanupServerBackups();
    if (initCleanup.removedCount > 0 || initCleanup.staleTmpRemoved > 0) {
      console.log(
        `Startup backup retention cleanup: removed ${initCleanup.removedCount} old backup(s) and ${initCleanup.staleTmpRemoved} stale temp file(s).`
      );
    }
  } catch (err) {
    console.warn('Startup backup cleanup warning:', err?.message || err);
  }
  const cleanupTimer = setInterval(() => {
    try {
      cleanupServerBackups();
    } catch (err) {
      console.warn('Periodic backup cleanup warning:', err?.message || err);
    }
  }, BACKUP_CLEANUP_INTERVAL_MS);
  if (typeof cleanupTimer.unref === 'function') cleanupTimer.unref();

  supervisor.start();
  console.log(`Emperor Panel Server listening on http://${HOST}:${PORT}`);
  console.log(`Serving web from: ${WEB_ROOT}`);
  console.log(`Data volume path: ${DATA_DIR}`);
  console.log(`Backup retention policy: ${BACKUP_RETENTION_DAYS} days (max ${BACKUP_MAX_FILES} files)`);
  if (BACKUP_ENCRYPTION_KEY) {
    console.log('Server backup encryption: AES-256-GCM (scrypt) enabled.');
  } else {
    console.warn('SECURITY WARNING: BACKUP_ENCRYPTION_KEY is empty. Server backups are stored unencrypted.');
  }
  if (JWT_SECRET_WEAK_ENV) {
    console.warn('SECURITY WARNING: JWT_SECRET in .env is shorter than 32 characters.');
  }
  if (!CDR_WEBHOOK_SECRET) {
    console.warn('SECURITY WARNING: CDR_WEBHOOK_SECRET is empty. Telefonchy CDR webhook endpoint is disabled.');
  }
  if (!ADMIN_AUTH_READY) {
    console.warn(
      ADMIN_PASSWORD_WEAK
        ? 'SECURITY WARNING: ADMIN_PASSWORD is weak or default. Login endpoint is CLOSED until a strong password (min 8 mixed chars) is set in .env.'
        : 'SECURITY WARNING: ADMIN_PASSWORD is not set. Login endpoint is CLOSED until ADMIN_PASSWORD is configured in .env.'
    );
  }
});
