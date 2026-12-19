/* Work Tracker — payments API (direct UPI with owner approval + optional Razorpay UPI Autopay). */
'use strict';

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const QRCode = require('qrcode');

const GRACE_HOURS_DEFAULT = 72;
const RAZORPAY_BASE_DEFAULT = 'https://api.razorpay.com/v1';
const BODY_LIMIT_JSON = 16 * 1024;
const BODY_LIMIT_WEBHOOK = 256 * 1024;
const DEFAULT_UPI_ID = '8124452846@axl';
const DEFAULT_UPI_NAME = 'RANGHARAJ S';
const UPI_ID_RE = /^[A-Za-z0-9._-]{2,256}@[A-Za-z]{2,64}$/;
const UTR_RE = /^\d{12}$/;
const UPI_ORDER_TTL_MS = 24 * 3600 * 1000;
const MAX_UPI_ORDERS_PER_INSTALL = 50;

const PLANS = {
  annual: {
    id: 'annual',
    name: 'Annual',
    price: 499,
    amount: 49900,
    display: '₹499',
    cadence: 'year',
    cadenceLabel: 'per year',
    period: 'yearly',
    totalCount: 10,
    days: 365,
    envPlan: 'RAZORPAY_PLAN_ANNUAL'
  },
  monthly: {
    id: 'monthly',
    name: 'Monthly',
    price: 129,
    amount: 12900,
    display: '₹129',
    cadence: 'month',
    cadenceLabel: 'per month',
    period: 'monthly',
    totalCount: 120,
    days: 30,
    envPlan: 'RAZORPAY_PLAN_MONTHLY'
  }
};
const PLAN_ORDER = ['annual', 'monthly'];
const INSTALLATION_RE = /^[A-Za-z0-9_-]{16,80}$/;

class BillingError extends Error {
  constructor(status, code, message) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

function normalizePem(value) {
  let key = String(value || '').trim();
  if ((key.startsWith('"') && key.endsWith('"')) || (key.startsWith("'") && key.endsWith("'"))) {
    key = key.slice(1, -1);
  }
  return key.replace(/\\n/g, '\n');
}

function toUnix(value) {
  const n = Number(value);
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : null;
}

function isoFromUnix(value) {
  const n = toUnix(value);
  return n ? new Date(n * 1000).toISOString() : null;
}

function timeMs(value) {
  const t = Date.parse(value || '');
  return Number.isFinite(t) ? t : 0;
}

function corsHeaders() {
  return {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET,POST,OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
    'Access-Control-Max-Age': '600'
  };
}

function sendJson(res, status, payload, extraHeaders) {
  if (res.headersSent) return;
  const body = Buffer.from(JSON.stringify(payload));
  res.writeHead(status, Object.assign({
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': body.length,
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff'
  }, corsHeaders(), extraHeaders || {}));
  res.end(body);
}

function readRaw(req, limit) {
  return new Promise((resolve, reject) => {
    let settled = false;
    let size = 0;
    const chunks = [];
    const fail = err => {
      if (settled) return;
      settled = true;
      reject(err);
    };
    req.on('data', chunk => {
      if (settled) return;
      size += chunk.length;
      if (size > limit) {
        fail(new BillingError(413, 'payload_too_large', 'The request is too large.'));
        req.resume();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (settled) return;
      settled = true;
      resolve(Buffer.concat(chunks));
    });
    req.on('error', () => fail(new BillingError(400, 'bad_request', 'Could not read the request.')));
  });
}

function parseJsonBody(raw) {
  if (!raw || !raw.length) return {};
  try {
    const parsed = JSON.parse(raw.toString('utf8'));
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('not an object');
    return parsed;
  } catch (err) {
    throw new BillingError(400, 'invalid_json', 'The request body is not valid JSON.');
  }
}

function planPublic(plan) {
  return {
    id: plan.id,
    name: plan.name,
    price: plan.price,
    amount: plan.amount,
    display: plan.display,
    cadence: plan.cadence,
    cadenceLabel: plan.cadenceLabel,
    period: plan.period,
    totalCount: plan.totalCount,
    days: plan.days
  };
}

function resolveUpiConfig(env) {
  const id = String(env.BILLING_UPI_ID === undefined ? DEFAULT_UPI_ID : env.BILLING_UPI_ID || '').trim();
  const name = String(env.BILLING_UPI_NAME === undefined ? DEFAULT_UPI_NAME : env.BILLING_UPI_NAME || '').trim();
  return {
    id,
    name: name || DEFAULT_UPI_NAME,
    configured: !!id && UPI_ID_RE.test(id),
    invalid: !!id && !UPI_ID_RE.test(id)
  };
}

function buildUpiUri({ upiId, payeeName, amount, note, orderId }) {
  const params = [
    ['pa', upiId],
    ['pn', payeeName],
    ['am', (amount / 100).toFixed(2)],
    ['cu', 'INR'],
    ['tn', note]
  ];
  return 'upi://pay?' + params.map(([key, value]) => key + '=' + encodeURIComponent(value)).join('&');
}

function createBilling(options) {
  options = options || {};
  const env = options.env || process.env;
  const fetchImpl = options.fetchImpl || globalThis.fetch;
  const dataFile = options.dataFile || env.BILLING_DATA_FILE || path.join(__dirname, 'data', 'billing.json');
  const apiBase = String(env.RAZORPAY_API_BASE || RAZORPAY_BASE_DEFAULT).replace(/\/+$/, '');
  const graceHours = Math.max(0, Number(env.BILLING_GRACE_HOURS || GRACE_HOURS_DEFAULT) || GRACE_HOURS_DEFAULT);
  const upi = resolveUpiConfig(env);

  let store = loadStore();
  let privateKey = null;
  let keyError = null;
  let publicKeyJwk = null;
  if (env.BILLING_SIGNING_PRIVATE_KEY) {
    try {
      privateKey = crypto.createPrivateKey(normalizePem(env.BILLING_SIGNING_PRIVATE_KEY));
      if (privateKey.asymmetricKeyType !== 'ec' || privateKey.asymmetricKeyDetails.namedCurve !== 'prime256v1') {
        privateKey = null;
        keyError = 'BILLING_SIGNING_PRIVATE_KEY must be an EC P-256 key.';
      } else {
        try {
          const pub = crypto.createPublicKey(privateKey);
          publicKeyJwk = pub.export({ format: 'jwk' });
        } catch (err) {
          publicKeyJwk = null;
        }
      }
    } catch (err) {
      keyError = 'BILLING_SIGNING_PRIVATE_KEY is not a valid PEM private key.';
    }
  }

  function loadStore() {
    const empty = { version: 1, installations: {} };
    let raw;
    try {
      raw = fs.readFileSync(dataFile, 'utf8');
    } catch (err) {
      if (err.code !== 'ENOENT') console.warn('[billing] Could not read billing data:', err.message);
      return empty;
    }
    try {
      const parsed = JSON.parse(raw);
      if (!parsed || typeof parsed !== 'object' || typeof parsed.installations !== 'object' || !parsed.installations) {
        throw new Error('unexpected format');
      }
      return parsed;
    } catch (err) {
      const backup = dataFile + '.corrupt-' + Date.now();
      try { fs.copyFileSync(dataFile, backup); } catch (copyErr) {}
      console.warn('[billing] Billing data was unreadable. A backup was saved to', backup);
      return empty;
    }
  }

  function saveStore() {
    fs.mkdirSync(path.dirname(dataFile), { recursive: true });
    const tmp = dataFile + '.' + process.pid + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(store, null, 2));
    fs.renameSync(tmp, dataFile);
  }

  function razorpayMissing() {
    const missing = [];
    if (!env.RAZORPAY_KEY_ID) missing.push('RAZORPAY_KEY_ID');
    if (!env.RAZORPAY_KEY_SECRET) missing.push('RAZORPAY_KEY_SECRET');
    if (!env.RAZORPAY_PLAN_MONTHLY) missing.push('RAZORPAY_PLAN_MONTHLY');
    if (!env.RAZORPAY_PLAN_ANNUAL) missing.push('RAZORPAY_PLAN_ANNUAL');
    return missing;
  }

  function isRazorpayConfigured() {
    return razorpayMissing().length === 0;
  }

  function missingConfig() {
    const missing = [];
    if (!env.BILLING_SIGNING_PRIVATE_KEY) missing.push('BILLING_SIGNING_PRIVATE_KEY');
    else if (!privateKey) missing.push('BILLING_SIGNING_PRIVATE_KEY (invalid: ' + keyError + ')');
    if (!upi.configured && !isRazorpayConfigured()) {
      if (upi.invalid) missing.push('BILLING_UPI_ID (invalid)');
      razorpayMissing().forEach(item => missing.push(item));
    }
    return missing;
  }

  function signingKeyReady() {
    return !!env.BILLING_SIGNING_PRIVATE_KEY && !!privateKey;
  }

  function isConfigured() {
    return signingKeyReady() && (upi.configured || isRazorpayConfigured());
  }

  function configPayload() {
    const missing = missingConfig();
    const razorpayConfigured = isRazorpayConfigured();
    const upiReady = signingKeyReady() && upi.configured;
    const methods = [];
    if (upiReady) methods.push('upi');
    if (signingKeyReady() && razorpayConfigured) methods.push('razorpay');
    return {
      configured: missing.length === 0,
      provider: upiReady && razorpayConfigured ? 'upi+razorpay' : upiReady ? 'upi' : 'razorpay',
      country: 'IN',
      currency: 'INR',
      webhookConfigured: !!env.RAZORPAY_WEBHOOK_SECRET,
      graceHours,
      plans: PLAN_ORDER.map(key => planPublic(PLANS[key])),
      methods,
      upi: upiReady ? { id: upi.id, name: upi.name } : null,
      publicKey: publicKeyJwk ? { kty: publicKeyJwk.kty, crv: publicKeyJwk.crv, x: publicKeyJwk.x, y: publicKeyJwk.y, ext: true } : null,
      razorpayConfigured: signingKeyReady() && razorpayConfigured,
      directUpiConfigured: upiReady,
      missing: missing.map(item => item.replace(/ \(invalid:.*$/, ''))
    };
  }

  function requireConfigured() {
    if (!isConfigured()) {
      throw new BillingError(503, 'billing_not_configured', 'Payments are not set up yet.');
    }
  }

  function requireUpiConfigured() {
    requireConfigured();
    if (!upi.configured) {
      throw new BillingError(503, 'upi_not_configured', 'UPI payments are not set up yet.');
    }
  }

  function requireRazorpayConfigured() {
    requireConfigured();
    if (!isRazorpayConfigured()) {
      throw new BillingError(503, 'billing_not_configured', 'Razorpay auto-debit is not set up yet.');
    }
  }

  function adminKey() {
    return String(env.BILLING_ADMIN_KEY || '').trim();
  }

  function requireAdmin(req) {
    const wanted = adminKey();
    if (!wanted) {
      throw new BillingError(503, 'admin_not_configured', 'The owner approval page is not set up yet. Add BILLING_ADMIN_KEY on the server.');
    }
    const given = String((req.headers && req.headers['x-admin-key']) || '');
    const a = Buffer.from(given, 'utf8');
    const b = Buffer.from(wanted, 'utf8');
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      throw new BillingError(401, 'invalid_admin_key', 'The owner key is not correct.');
    }
  }

  async function razorpay(method, endpoint, body) {
    if (!env.RAZORPAY_KEY_ID || !env.RAZORPAY_KEY_SECRET) {
      throw new BillingError(503, 'billing_not_configured', 'Payments are not set up yet.');
    }
    const auth = Buffer.from(env.RAZORPAY_KEY_ID + ':' + env.RAZORPAY_KEY_SECRET).toString('base64');
    const headers = {
      'Authorization': 'Basic ' + auth,
      'Accept': 'application/json'
    };
    const init = { method, headers };
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(body);
    }
    if (typeof AbortSignal !== 'undefined' && AbortSignal.timeout) init.signal = AbortSignal.timeout(15000);
    let response;
    try {
      response = await fetchImpl(apiBase + endpoint, init);
    } catch (err) {
      console.error('[billing] Payment provider could not be reached:', err && err.message);
      throw new BillingError(502, 'provider_unreachable', 'Could not reach the payment service. Try again.');
    }
    let text = '';
    try { text = await response.text(); } catch (err) {}
    let data = null;
    try { data = text ? JSON.parse(text) : null; } catch (err) {}
    if (!response.ok) {
      const detail = data && data.error ? (data.error.description || data.error.code || '') : '';
      console.error('[billing] Payment provider error ' + response.status + ' on ' + method + ' ' + endpoint + (detail ? ': ' + String(detail).slice(0, 240) : ''));
      if (response.status === 404) {
        throw new BillingError(404, 'subscription_not_found', 'That subscription was not found at the payment service.');
      }
      throw new BillingError(502, 'provider_error', 'The payment service could not complete this request. Try again.');
    }
    return data;
  }

  function validateInstallationId(value) {
    if (typeof value !== 'string' || !INSTALLATION_RE.test(value)) {
      throw new BillingError(400, 'invalid_installation', 'This device could not be identified for billing.');
    }
    return value;
  }

  function getInstallation(installationId, create) {
    let inst = store.installations[installationId];
    if (!inst && create) {
      inst = {
        order: [],
        subscriptions: {},
        upiOrder: [],
        upiOrders: {},
        createdAt: new Date().toISOString()
      };
      store.installations[installationId] = inst;
    }
    if (inst) {
      if (!Array.isArray(inst.order)) inst.order = [];
      if (!inst.subscriptions || typeof inst.subscriptions !== 'object') inst.subscriptions = {};
      if (!Array.isArray(inst.upiOrder)) inst.upiOrder = [];
      if (!inst.upiOrders || typeof inst.upiOrders !== 'object') inst.upiOrders = {};
    }
    return inst || null;
  }

  function allRecords() {
    const out = [];
    Object.keys(store.installations).forEach(installationId => {
      const inst = getInstallation(installationId, false);
      if (!inst) return;
      Object.keys(inst.subscriptions).forEach(id => {
        const rec = inst.subscriptions[id];
        if (rec && typeof rec === 'object') out.push({ installationId, rec, inst });
      });
    });
    return out;
  }

  function allUpiRecords() {
    const out = [];
    Object.keys(store.installations).forEach(installationId => {
      const inst = getInstallation(installationId, false);
      if (!inst) return;
      Object.keys(inst.upiOrders).forEach(id => {
        const rec = inst.upiOrders[id];
        if (rec && typeof rec === 'object' && rec.orderId) out.push({ installationId, rec, inst });
      });
    });
    return out;
  }

  function findUpiOrder(orderId) {
    const wanted = String(orderId || '');
    if (!wanted) return null;
    return allUpiRecords().find(entry => entry.rec.orderId === wanted) || null;
  }

  // Make sure an env plan ID really charges the advertised amount and cycle.
  const planCheckCache = new Map();
  async function validatePlan(planKey) {
    const plan = PLANS[planKey];
    const planId = env[plan.envPlan];
    if (!plan || !planId) {
      throw new BillingError(503, 'billing_not_configured', 'Payments are not set up yet.');
    }
    const cached = planCheckCache.get(planId);
    if (cached && cached.until > Date.now()) return planId;
    let remote;
    try {
      remote = await razorpay('GET', '/plans/' + encodeURIComponent(planId));
    } catch (err) {
      if (err instanceof BillingError) throw err;
      throw new BillingError(502, 'provider_error', 'The payment service could not verify this plan. Try again.');
    }
    const item = remote && remote.item;
    const interval = Number(remote && remote.interval);
    const period = String((remote && remote.period) || '').toLowerCase();
    const amount = Number(item && item.amount);
    if (!item || amount !== plan.amount || period !== plan.period || interval !== 1) {
      console.error('[billing] Plan mismatch for ' + plan.envPlan + ': expected ' + plan.display + ' ' + plan.period + ', got amount=' + amount + ' period=' + period + ' interval=' + interval);
      throw new BillingError(503, 'plan_misconfigured', 'This plan is not set up correctly. Please contact support.');
    }
    planCheckCache.set(planId, { until: Date.now() + 10 * 60 * 1000 });
    return planId;
  }

  function applyRemote(rec, remote) {
    if (!remote || typeof remote !== 'object') return rec;
    if (remote.plan_id) rec.planId = String(remote.plan_id);
    if (typeof remote.status === 'string') rec.status = remote.status;
    rec.currentStart = toUnix(remote.current_start);
    rec.currentEnd = toUnix(remote.current_end);
    rec.chargeAt = toUnix(remote.charge_at);
    rec.endsAt = toUnix(remote.ended_at);
    rec.paidCount = toUnix(remote.paid_count) || 0;
    if (remote.status === 'created' && typeof remote.short_url === 'string' && /^https:\/\//i.test(remote.short_url)) {
      rec.paymentUrl = remote.short_url;
    }
    rec.updatedAt = new Date().toISOString();
    return rec;
  }

  async function refreshRecord(installationId, rec) {
    let remote;
    try {
      remote = await razorpay('GET', '/subscriptions/' + encodeURIComponent(rec.subscriptionId));
    } catch (err) {
      if (err instanceof BillingError && err.status === 404) {
        rec.status = 'not_found';
        rec.updatedAt = new Date().toISOString();
        return rec;
      }
      throw err;
    }
    const notes = (remote && remote.notes) || {};
    if (!remote || remote.id !== rec.subscriptionId || (notes.installation_id && notes.installation_id !== installationId)) {
      console.error('[billing] Subscription ownership check failed for', rec.subscriptionId);
      rec.status = 'invalid';
      rec.updatedAt = new Date().toISOString();
      return rec;
    }
    if (notes.plan && PLANS[notes.plan]) rec.plan = notes.plan;
    return applyRemote(rec, remote);
  }

  function isActiveRecord(rec, nowSec) {
    return !!rec
      && (rec.status === 'active' || rec.status === 'authenticated')
      && typeof rec.currentEnd === 'number'
      && rec.currentEnd > nowSec;
  }

  function isActiveUpiRecord(rec, nowSec) {
    return !!rec
      && rec.status === 'approved'
      && typeof rec.currentEnd === 'number'
      && rec.currentEnd > nowSec;
  }

  function signReceipt(fields) {
    if (!privateKey) throw new BillingError(503, 'billing_not_configured', 'Payments are not set up yet.');
    const payload = {
      v: 1,
      installationId: fields.installationId,
      active: true,
      plan: fields.plan,
      status: fields.status,
      method: fields.method === 'upi' ? 'upi' : 'razorpay',
      orderId: fields.orderId || null,
      autoRenew: !!fields.autoRenew,
      currentEnd: fields.currentEndMs,
      cancelAtCycleEnd: !!fields.cancelAtCycleEnd,
      issuedAt: fields.nowMs,
      exp: fields.expMs
    };
    const encoded = Buffer.from(JSON.stringify(payload)).toString('base64url');
    const signature = crypto.createSign('SHA256')
      .update(encoded)
      .sign({ key: privateKey, dsaEncoding: 'ieee-p1363' })
      .toString('base64url');
    return encoded + '.' + signature;
  }

  function statusPayload(installationId, rec, nowMs) {
    const nowSec = Math.floor(nowMs / 1000);
    const isUpi = !!(rec && rec.orderId);
    const active = isUpi ? isActiveUpiRecord(rec, nowSec) : isActiveRecord(rec, nowSec);
    const plan = rec && PLANS[rec.plan] ? PLANS[rec.plan] : null;
    let statusName = rec ? rec.status : 'none';
    if (isUpi && rec.status === 'approved') statusName = active ? 'active' : 'expired';
    const autoRenew = isUpi ? false : !!(active && rec && !rec.cancelAtCycleEnd);
    const payload = {
      configured: isConfigured(),
      active,
      status: statusName,
      plan: plan ? plan.id : null,
      planName: plan ? plan.name : null,
      price: plan ? plan.price : null,
      display: plan ? plan.display : null,
      cadence: plan ? plan.cadence : null,
      cadenceLabel: plan ? plan.cadenceLabel : null,
      paymentMethod: isUpi ? 'upi' : 'razorpay',
      autoRenew,
      subscriptionId: !isUpi && rec ? rec.subscriptionId : null,
      orderId: isUpi ? rec.orderId : null,
      currentStart: rec ? isoFromUnix(rec.currentStart) : null,
      currentEnd: rec ? isoFromUnix(rec.currentEnd) : null,
      accessEndsAt: rec ? isoFromUnix(rec.currentEnd) : null,
      renewsAt: active && autoRenew ? isoFromUnix(rec.currentEnd) : null,
      cancelAtCycleEnd: !isUpi && !!(rec && rec.cancelAtCycleEnd),
      paymentUrl: !isUpi && rec && rec.status === 'created' && rec.paymentUrl ? rec.paymentUrl : null,
      upiOrder: isUpi ? publicUpiOrder(rec) : null,
      verifiedAt: new Date(nowMs).toISOString(),
      receipt: null
    };
    if (active) {
      const currentEndMs = rec.currentEnd * 1000;
      payload.receipt = signReceipt({
        installationId,
        plan: plan.id,
        status: 'active',
        method: isUpi ? 'upi' : 'razorpay',
        orderId: isUpi ? rec.orderId : null,
        autoRenew,
        currentEndMs,
        cancelAtCycleEnd: payload.cancelAtCycleEnd,
        nowMs,
        expMs: currentEndMs + graceHours * 3600 * 1000
      });
      payload.accessEndsAt = new Date(currentEndMs).toISOString();
      payload.currentEnd = new Date(currentEndMs).toISOString();
      payload.renewsAt = autoRenew ? new Date(currentEndMs).toISOString() : null;
    }
    return payload;
  }

  /* ------------------------------------------------------------------ */
  /* Direct UPI orders                                                   */
  /* ------------------------------------------------------------------ */

  function publicUpiOrder(rec) {
    const plan = rec && PLANS[rec.plan] ? PLANS[rec.plan] : null;
    return {
      orderId: rec.orderId,
      plan: plan ? plan.id : rec.plan,
      planName: plan ? plan.name : '',
      display: plan ? plan.display : '',
      amount: rec.amount,
      status: rec.status,
      utr: rec.utr || null,
      payeeName: rec.payeeName || upi.name,
      upiId: rec.upiId || upi.id,
      upiUri: rec.upiUri || null,
      qrDataUrl: rec.qrDataUrl || null,
      note: rec.note || '',
      createdAt: rec.createdAt,
      submittedAt: rec.submittedAt || null,
      approvedAt: rec.approvedAt || null,
      rejectedAt: rec.rejectedAt || null,
      rejectReason: rec.rejectReason || null,
      currentEnd: isoFromUnix(rec.currentEnd)
    };
  }

  function adminOrderView(entry) {
    const view = publicUpiOrder(entry.rec);
    view.installationId = entry.installationId;
    view.updatedAt = entry.rec.updatedAt || null;
    return view;
  }

  function makeOrderId() {
    return 'WT' + Date.now().toString(36).toUpperCase() + crypto.randomBytes(3).toString('hex').toUpperCase();
  }

  function pruneUpiOrders(inst) {
    while (inst.upiOrder.length > MAX_UPI_ORDERS_PER_INSTALL) {
      const index = inst.upiOrder.findIndex(id => inst.upiOrders[id] && inst.upiOrders[id].status !== 'awaiting_verification');
      if (index < 0) break;
      const [oldId] = inst.upiOrder.splice(index, 1);
      delete inst.upiOrders[oldId];
    }
  }

  async function createUpiOrder(body) {
    requireUpiConfigured();
    const installationId = validateInstallationId(body.installationId);
    const planKey = String(body.plan || '');
    const plan = PLANS[planKey];
    if (!plan) throw new BillingError(400, 'invalid_plan', 'Choose the monthly or annual plan.');
    const inst = getInstallation(installationId, true);
    const nowMs = Date.now();

    const existing = inst.upiOrder.map(id => inst.upiOrders[id]).filter(Boolean);
    const inReview = existing.find(rec => rec.status === 'awaiting_verification');
    if (inReview) {
      throw new BillingError(409, 'verification_pending', 'A payment is already waiting for verification. Please wait for it to be approved or rejected.');
    }

    const reusable = existing.find(rec => rec.status === 'awaiting_payment'
      && rec.plan === plan.id
      && rec.amount === plan.amount
      && rec.upiId === upi.id
      && rec.upiUri
      && nowMs - timeMs(rec.createdAt) < UPI_ORDER_TTL_MS);
    if (reusable) return publicUpiOrder(reusable);

    // A new order replaces any unpaid older order so only one QR is active.
    existing.forEach(rec => {
      if (rec.status === 'awaiting_payment') {
        rec.status = 'cancelled';
        rec.updatedAt = new Date(nowMs).toISOString();
      }
    });

    let orderId = makeOrderId();
    while (store.installations[installationId].upiOrders[orderId] || findUpiOrder(orderId)) orderId = makeOrderId();
    const note = ('Work Tracker ' + plan.name).slice(0, 25);
    const upiUri = buildUpiUri({
      upiId: upi.id,
      payeeName: upi.name,
      amount: plan.amount,
      note
    });
    let qrDataUrl = null;
    try {
      qrDataUrl = await QRCode.toDataURL(upiUri, { errorCorrectionLevel: 'M', margin: 1, width: 360 });
    } catch (err) {
      console.error('[billing] Could not make the UPI QR code:', err && err.message);
    }
    const now = new Date(nowMs).toISOString();
    const rec = {
      orderId,
      plan: plan.id,
      amount: plan.amount,
      status: 'awaiting_payment',
      utr: null,
      payeeName: upi.name,
      upiId: upi.id,
      upiUri,
      qrDataUrl,
      note,
      createdAt: now,
      updatedAt: now,
      submittedAt: null,
      approvedAt: null,
      rejectedAt: null,
      rejectReason: null,
      currentStart: null,
      currentEnd: null
    };
    inst.upiOrders[orderId] = rec;
    inst.upiOrder = [orderId].concat(inst.upiOrder.filter(id => id !== orderId));
    pruneUpiOrders(inst);
    try { saveStore(); } catch (err) {
      console.error('[billing] Could not save the UPI order:', err.message);
      throw new BillingError(500, 'storage_error', 'Could not start the UPI payment. Try again.');
    }
    return publicUpiOrder(rec);
  }

  function normalizeUtr(value) {
    return String(value == null ? '' : value).replace(/[\s-]/g, '');
  }

  async function submitUpiUtr(body) {
    requireUpiConfigured();
    const installationId = validateInstallationId(body.installationId);
    const orderId = String(body.orderId || '');
    const utr = normalizeUtr(body.utr);
    if (!UTR_RE.test(utr)) {
      throw new BillingError(400, 'invalid_utr', 'Enter the 12-digit UTR / reference number from your UPI app.');
    }
    const inst = getInstallation(installationId, false);
    const rec = inst && inst.upiOrders[orderId];
    if (!rec) throw new BillingError(404, 'order_not_found', 'That UPI payment could not be found for this device.');
    if (rec.status === 'approved') return publicUpiOrder(rec);
    if (rec.status === 'awaiting_verification') {
      if (rec.utr === utr) return publicUpiOrder(rec);
      throw new BillingError(409, 'verification_pending', 'A UTR is already submitted for this payment and is waiting for verification.');
    }
    if (rec.status === 'cancelled') {
      throw new BillingError(409, 'order_closed', 'This payment order is closed. Choose a plan to start again.');
    }
    const duplicate = allUpiRecords().find(entry => entry.rec.orderId !== orderId
      && entry.rec.utr === utr
      && (entry.rec.status === 'awaiting_verification' || entry.rec.status === 'approved'));
    if (duplicate) {
      throw new BillingError(409, 'utr_in_use', 'This UTR is already linked to another Work Tracker payment. Check the number and try again.');
    }
    const now = new Date().toISOString();
    rec.utr = utr;
    rec.status = 'awaiting_verification';
    rec.submittedAt = now;
    rec.updatedAt = now;
    rec.rejectedAt = null;
    rec.rejectReason = null;
    try { saveStore(); } catch (err) {
      console.error('[billing] Could not save the UTR:', err.message);
      throw new BillingError(500, 'storage_error', 'Could not submit the UTR. Try again.');
    }
    return publicUpiOrder(rec);
  }

  function pickPendingUpi(records, nowMs) {
    const fresh = rec => nowMs - timeMs(rec.updatedAt || rec.createdAt) < UPI_ORDER_TTL_MS;
    const newest = (a, b) => timeMs(b.submittedAt || b.updatedAt || b.createdAt) - timeMs(a.submittedAt || a.updatedAt || a.createdAt);
    const reviewing = records.filter(rec => rec.status === 'awaiting_verification').sort(newest);
    if (reviewing.length) return reviewing[0];
    const paying = records.filter(rec => rec.status === 'awaiting_payment' && fresh(rec)).sort((a, b) => timeMs(b.createdAt) - timeMs(a.createdAt));
    if (paying.length) return paying[0];
    const rejected = records.filter(rec => rec.status === 'rejected' && fresh(rec)).sort(newest);
    return rejected[0] || null;
  }

  function listUpiOrders(filter) {
    let entries = allUpiRecords();
    const pendingCount = entries.filter(entry => entry.rec.status === 'awaiting_verification').length;
    const total = entries.length;
    if (filter === 'pending') entries = entries.filter(entry => entry.rec.status === 'awaiting_verification');
    const rank = rec => (rec.status === 'awaiting_verification' ? 0 : rec.status === 'awaiting_payment' ? 1 : rec.status === 'rejected' ? 2 : rec.status === 'approved' ? 3 : 4);
    entries.sort((a, b) => {
      const byRank = rank(a.rec) - rank(b.rec);
      if (byRank !== 0) return byRank;
      return timeMs(b.rec.submittedAt || b.rec.updatedAt || b.rec.createdAt) - timeMs(a.rec.submittedAt || a.rec.updatedAt || a.rec.createdAt);
    });
    return {
      orders: entries.map(adminOrderView),
      pendingCount,
      total,
      payeeName: upi.name,
      upiId: upi.id,
      adminConfigured: !!adminKey()
    };
  }

  async function approveUpiOrder(body) {
    if (!signingKeyReady()) throw new BillingError(503, 'billing_not_configured', 'Payments are not set up yet.');
    const entry = findUpiOrder(body.orderId);
    if (!entry) throw new BillingError(404, 'order_not_found', 'That UPI payment was not found.');
    const { rec, inst } = entry;
    if (rec.status === 'approved') return { ok: true, order: adminOrderView(entry) };
    if (rec.status !== 'awaiting_verification') {
      throw new BillingError(409, 'not_submitted', 'The customer has not submitted a UTR for this payment yet.');
    }
    const plan = PLANS[rec.plan];
    if (!plan) throw new BillingError(400, 'invalid_plan', 'This payment has an unknown plan.');
    const nowSec = Math.floor(Date.now() / 1000);
    let base = nowSec;
    Object.keys(inst.upiOrders).forEach(id => {
      const other = inst.upiOrders[id];
      if (other && other.orderId !== rec.orderId && isActiveUpiRecord(other, nowSec) && other.currentEnd > base) {
        base = other.currentEnd;
      }
    });
    const now = new Date().toISOString();
    rec.status = 'approved';
    rec.approvedAt = now;
    rec.updatedAt = now;
    rec.rejectedAt = null;
    rec.rejectReason = null;
    rec.currentStart = base;
    rec.currentEnd = base + plan.days * 86400;
    // Any other unpaid order from this device is no longer needed.
    Object.keys(inst.upiOrders).forEach(id => {
      const other = inst.upiOrders[id];
      if (other && other.orderId !== rec.orderId && other.status === 'awaiting_payment') {
        other.status = 'cancelled';
        other.updatedAt = now;
      }
    });
    try { saveStore(); } catch (err) {
      console.error('[billing] Could not save the approval:', err.message);
      throw new BillingError(500, 'storage_error', 'Could not save the approval. Try again.');
    }
    return { ok: true, order: adminOrderView(entry) };
  }

  async function rejectUpiOrder(body) {
    const entry = findUpiOrder(body.orderId);
    if (!entry) throw new BillingError(404, 'order_not_found', 'That UPI payment was not found.');
    const { rec } = entry;
    if (rec.status === 'rejected') return { ok: true, order: adminOrderView(entry) };
    if (rec.status !== 'awaiting_verification') {
      throw new BillingError(409, 'not_submitted', 'There is no submitted payment to reject.');
    }
    const reason = String(body.reason || '').trim().slice(0, 300) || 'Payment not found for this UTR. Check the UTR and try again.';
    const now = new Date().toISOString();
    rec.status = 'rejected';
    rec.rejectedAt = now;
    rec.rejectReason = reason;
    rec.updatedAt = now;
    try { saveStore(); } catch (err) {
      console.error('[billing] Could not save the rejection:', err.message);
      throw new BillingError(500, 'storage_error', 'Could not save the rejection. Try again.');
    }
    return { ok: true, order: adminOrderView(entry) };
  }

  /* ------------------------------------------------------------------ */
  /* Status                                                              */
  /* ------------------------------------------------------------------ */

  async function computeStatus(installationId) {
    requireConfigured();
    const inst = getInstallation(installationId, false);
    const nowMs = Date.now();
    const nowSec = Math.floor(nowMs / 1000);
    if (!inst) return statusPayload(installationId, null, nowMs);

    const upiRecords = inst.upiOrder.map(id => inst.upiOrders[id]).filter(rec => rec && rec.orderId);
    const activeUpi = upiRecords.filter(rec => isActiveUpiRecord(rec, nowSec)).sort((a, b) => b.currentEnd - a.currentEnd)[0] || null;
    const pendingUpi = pickPendingUpi(upiRecords, nowMs);

    const refreshed = [];
    let failed = 0;
    let lastError = null;
    if (isRazorpayConfigured() && inst.order.length) {
      const candidates = [];
      inst.order.slice(0, 10).forEach(id => { if (inst.subscriptions[id] && !candidates.includes(id)) candidates.push(id); });
      Object.keys(inst.subscriptions).forEach(id => {
        const rec = inst.subscriptions[id];
        if (rec && isActiveRecord(rec, nowSec) && !candidates.includes(id)) candidates.push(id);
      });
      for (const id of candidates) {
        try {
          const rec = await refreshRecord(installationId, inst.subscriptions[id]);
          refreshed.push(rec);
        } catch (err) {
          failed++;
          lastError = err;
        }
      }
      if (!refreshed.length && failed > 0 && !activeUpi && !pendingUpi) {
        throw lastError || new BillingError(502, 'provider_unreachable', 'Could not reach the payment service. Try again.');
      }
      if (refreshed.length) {
        try { saveStore(); } catch (err) { console.error('[billing] Could not save billing data:', err.message); }
      }
    }

    const activeRazor = refreshed.find(rec => isActiveRecord(rec, nowSec)) || null;
    let activeRec = null;
    if (activeUpi && activeRazor) activeRec = activeUpi.currentEnd >= activeRazor.currentEnd ? activeUpi : activeRazor;
    else activeRec = activeUpi || activeRazor;
    if (activeRec) return statusPayload(installationId, activeRec, nowMs);
    if (pendingUpi) return statusPayload(installationId, pendingUpi, nowMs);

    if (refreshed.length) return statusPayload(installationId, refreshed[0], nowMs);
    if (upiRecords.length) {
      const latest = upiRecords.slice().sort((a, b) => timeMs(b.updatedAt || b.createdAt) - timeMs(a.updatedAt || a.createdAt))[0];
      return statusPayload(installationId, latest, nowMs);
    }
    return statusPayload(installationId, null, nowMs);
  }

  /* ------------------------------------------------------------------ */
  /* Razorpay subscriptions                                              */
  /* ------------------------------------------------------------------ */

  async function createCheckout(body) {
    requireRazorpayConfigured();
    const installationId = validateInstallationId(body.installationId);
    const planKey = String(body.plan || '');
    const plan = PLANS[planKey];
    if (!plan) throw new BillingError(400, 'invalid_plan', 'Choose the monthly or annual plan.');
    const planId = await validatePlan(planKey);
    const remote = await razorpay('POST', '/subscriptions', {
      plan_id: planId,
      total_count: plan.totalCount,
      quantity: 1,
      customer_notify: true,
      notes: {
        app: 'Work Tracker',
        plan: plan.id,
        installation_id: installationId
      }
    });
    if (!remote || typeof remote.id !== 'string' || !/^sub_[A-Za-z0-9]+$/.test(remote.id)
      || typeof remote.short_url !== 'string' || !/^https:\/\//i.test(remote.short_url)) {
      console.error('[billing] Payment provider returned an unexpected subscription response.');
      throw new BillingError(502, 'provider_error', 'The payment service returned an unexpected response. Try again.');
    }
    const inst = getInstallation(installationId, true);
    const now = new Date().toISOString();
    const rec = {
      subscriptionId: remote.id,
      plan: plan.id,
      planId,
      status: 'created',
      currentStart: null,
      currentEnd: null,
      chargeAt: null,
      endsAt: null,
      paidCount: 0,
      cancelAtCycleEnd: false,
      paymentUrl: remote.short_url,
      createdAt: now,
      updatedAt: now
    };
    applyRemote(rec, remote);
    inst.subscriptions[remote.id] = rec;
    inst.order = [remote.id].concat(inst.order.filter(id => id !== remote.id));
    try { saveStore(); } catch (err) {
      console.error('[billing] Could not save new subscription:', err.message);
      throw new BillingError(500, 'storage_error', 'Could not save the subscription. Try again.');
    }
    return { subscriptionId: rec.subscriptionId, shortUrl: rec.paymentUrl, plan: plan.id, status: rec.status };
  }

  async function cancelSubscription(body) {
    requireRazorpayConfigured();
    const installationId = validateInstallationId(body.installationId);
    const subscriptionId = String(body.subscriptionId || '');
    if (!/^sub_[A-Za-z0-9]+$/.test(subscriptionId)) {
      throw new BillingError(400, 'invalid_subscription', 'The subscription could not be found.');
    }
    const inst = getInstallation(installationId, false);
    const rec = inst && inst.subscriptions[subscriptionId];
    if (!rec) throw new BillingError(404, 'subscription_not_found', 'The subscription could not be found for this device.');
    await refreshRecord(installationId, rec);
    if (rec.status === 'active' || rec.status === 'authenticated') {
      const remote = await razorpay('POST', '/subscriptions/' + encodeURIComponent(subscriptionId) + '/cancel', {
        cancel_at_cycle_end: true
      });
      if (remote && remote.id) applyRemote(rec, remote);
      rec.cancelAtCycleEnd = true;
    } else if (rec.status === 'cancelled') {
      return statusPayload(installationId, rec, Date.now());
    } else {
      throw new BillingError(409, 'not_active', 'Only an active subscription can be cancelled.');
    }
    rec.cancelAtCycleEnd = true;
    rec.updatedAt = new Date().toISOString();
    try { saveStore(); } catch (err) {
      console.error('[billing] Could not save cancellation:', err.message);
      throw new BillingError(500, 'storage_error', 'The cancellation could not be saved. Try again.');
    }
    return statusPayload(installationId, rec, Date.now());
  }

  function handleWebhook(rawBody, signature) {
    const secret = env.RAZORPAY_WEBHOOK_SECRET;
    if (!secret) throw new BillingError(503, 'webhook_not_configured', 'Webhooks are not configured.');
    if (!signature) throw new BillingError(400, 'invalid_signature', 'Missing webhook signature.');
    const expected = crypto.createHmac('sha256', secret).update(rawBody).digest('hex');
    const given = Buffer.from(String(signature), 'utf8');
    const wanted = Buffer.from(expected, 'utf8');
    if (given.length !== wanted.length || !crypto.timingSafeEqual(given, wanted)) {
      throw new BillingError(400, 'invalid_signature', 'Invalid webhook signature.');
    }
    let event;
    try { event = JSON.parse(rawBody.toString('utf8')); } catch (err) {
      throw new BillingError(400, 'invalid_json', 'Webhook body is not valid JSON.');
    }
    const sub = event && event.payload && event.payload.subscription && event.payload.subscription.entity;
    if (!sub || typeof sub.id !== 'string') return { received: true, ignored: true };
    const matches = allRecords().filter(entry => entry.rec.subscriptionId === sub.id);
    if (!matches.length) return { received: true, ignored: true };
    let changed = false;
    matches.forEach(entry => {
      const notes = sub.notes || {};
      if (notes.installation_id && notes.installation_id !== entry.installationId) return;
      applyRemote(entry.rec, sub);
      entry.rec.lastEvent = String(event.event || '');
      entry.rec.lastEventAt = new Date().toISOString();
      changed = true;
    });
    if (changed) {
      try { saveStore(); } catch (err) { console.error('[billing] Could not save webhook update:', err.message); }
    }
    return { received: true };
  }

  /* ------------------------------------------------------------------ */
  /* HTTP                                                                */
  /* ------------------------------------------------------------------ */

  function serveAdminPage(res) {
    let html;
    try {
      html = fs.readFileSync(path.join(__dirname, 'admin.html'), 'utf8');
    } catch (err) {
      sendJson(res, 404, { error: 'not_found', message: 'The owner page file was not found.' });
      return;
    }
    const body = Buffer.from(html);
    res.writeHead(200, Object.assign({
      'Content-Type': 'text/html; charset=utf-8',
      'Content-Length': body.length,
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer',
      'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'"
    }));
    res.end(body);
  }

  async function handle(req, res, url) {
    try {
      if (req.method === 'OPTIONS') {
        res.writeHead(204, corsHeaders());
        res.end();
        return;
      }
      const pathname = url.pathname;
      if ((pathname === '/admin' || pathname === '/admin/') && req.method === 'GET') {
        serveAdminPage(res);
        return;
      }
      if (pathname === '/api/billing/config' && req.method === 'GET') {
        sendJson(res, 200, configPayload());
        return;
      }
      if (pathname === '/api/billing/status' && req.method === 'GET') {
        const installationId = validateInstallationId(url.searchParams.get('installationId'));
        const payload = await computeStatus(installationId);
        sendJson(res, 200, payload);
        return;
      }
      if (pathname === '/api/billing/upi/order' && req.method === 'POST') {
        const body = parseJsonBody(await readRaw(req, BODY_LIMIT_JSON));
        const payload = await createUpiOrder(body);
        sendJson(res, 200, payload);
        return;
      }
      if (pathname === '/api/billing/upi/submit' && req.method === 'POST') {
        const body = parseJsonBody(await readRaw(req, BODY_LIMIT_JSON));
        const payload = await submitUpiUtr(body);
        sendJson(res, 200, payload);
        return;
      }
      if (pathname === '/api/billing/checkout' && req.method === 'POST') {
        const body = parseJsonBody(await readRaw(req, BODY_LIMIT_JSON));
        const payload = await createCheckout(body);
        sendJson(res, 200, payload);
        return;
      }
      if (pathname === '/api/billing/cancel' && req.method === 'POST') {
        const body = parseJsonBody(await readRaw(req, BODY_LIMIT_JSON));
        const payload = await cancelSubscription(body);
        sendJson(res, 200, payload);
        return;
      }
      if (pathname === '/api/billing/webhook' && req.method === 'POST') {
        const raw = await readRaw(req, BODY_LIMIT_WEBHOOK);
        const payload = handleWebhook(raw, req.headers['x-razorpay-signature']);
        sendJson(res, 200, payload);
        return;
      }
      if (pathname === '/api/billing/admin/orders' && req.method === 'GET') {
        requireAdmin(req);
        const filter = url.searchParams.get('status') === 'pending' ? 'pending' : 'all';
        sendJson(res, 200, { adminConfigured: true, payeeName: upi.name, upiId: upi.id, filter, ...listUpiOrders(filter) });
        return;
      }
      if (pathname === '/api/billing/admin/approve' && req.method === 'POST') {
        requireAdmin(req);
        const body = parseJsonBody(await readRaw(req, BODY_LIMIT_JSON));
        const payload = await approveUpiOrder(body);
        sendJson(res, 200, payload);
        return;
      }
      if (pathname === '/api/billing/admin/reject' && req.method === 'POST') {
        requireAdmin(req);
        const body = parseJsonBody(await readRaw(req, BODY_LIMIT_JSON));
        const payload = await rejectUpiOrder(body);
        sendJson(res, 200, payload);
        return;
      }
      sendJson(res, 404, { error: 'not_found', message: 'API route not found.' });
    } catch (err) {
      if (err instanceof BillingError) {
        sendJson(res, err.status, { error: err.code, message: err.message });
        return;
      }
      console.error('[billing] Unexpected error:', err && err.stack ? err.stack : err);
      sendJson(res, 500, { error: 'server_error', message: 'Something went wrong. Try again.' });
    }
  }

  return {
    handle,
    configPayload,
    computeStatus,
    createCheckout,
    cancelSubscription,
    handleWebhook,
    createUpiOrder,
    submitUpiUtr,
    approveUpiOrder,
    rejectUpiOrder,
    listUpiOrders,
    PLANS,
    dataFile
  };
}

module.exports = { createBilling, PLANS, BillingError };
