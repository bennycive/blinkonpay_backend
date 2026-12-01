// BlinqOn Pay for account holders (console), for integrating systems (API key) and for
// payers (public checkout). SIMULATOR ONLY.
import express, { Router } from 'express';
import {
  EVERY_ROLE, audit, body, clean, conflict, invalid, notFound, oneOf, requireMember, requireRecent, requireScope,
  sameBytes, string, uid, unprocessable, uuidField,
} from './core.js';
import {
  DOCUMENTS, KYC_FIELDS, PAYMENT, checkAmount, checkDetails, checkReturnUrl, createPayment, mediaTypeOf, post,
  profileOf, requireProfile, requireVerified, shapePayment,
} from './domain.js';

const BASE = '/tenants/:tenantId/pay';
const OWNERS = ['OWNER', 'ADMIN'];
const MONEY = ['OWNER', 'ADMIN', 'BILLING'];
const MAX_DOCUMENT = 2 * 1024 * 1024;
const anything = { check: () => null, optional: false };
const money = { check: (v) => (typeof v === 'string' || typeof v === 'number' ? null : 'must be an amount'), optional: false };
/** Sandbox only: the code a mobile money number would receive. */
export const SANDBOX_CODE = '123456';

const ACCOUNT = `SELECT uid AS id, kind, provider_name, number_last4, holder_name, status, review_note, created_at
                   FROM pay_payout_accounts`;
const WITHDRAWAL = `
  SELECT w.uid AS id, w.amount, w.currency, w.status, w.note, w.receipt_no, w.created_at, w.decided_at,
         a.provider_name, a.number_last4
    FROM pay_withdrawals w JOIN pay_payout_accounts a ON a.id = w.account_id`;

export function payRoutes(services) {
  const { db, crypto, limiter, config } = services;
  const router = Router();
  const shape = (row) => shapePayment(row, config.payUrl);
  const member = (req, roles) => requireMember(db, req.me, uid(req, 'tenantId'), roles);
  const list = (res, rows) => res.json({ items: rows.map(clean) });

  // ---------------------------------------------------------------- profile and summary
  router.get(`${BASE}`, async (req, res) => {
    const m = await member(req, EVERY_ROLE);
    res.json(await db.tenant(m.tenantId, async (tx) => {
      const p = await profileOf(tx, m.tenantId);
      if (!p) return { profile: null };
      const documents = await tx.rows(
        'SELECT doc_type, media_type, size_bytes, uploaded_at FROM pay_documents ORDER BY doc_type');
      const balance = await tx.one('SELECT available, held FROM pay_balances');
      const totals = await tx.one(`
        SELECT count(*) FILTER (WHERE status = 'SUCCEEDED') AS paid_count,
               coalesce(sum(amount) FILTER (WHERE status = 'SUCCEEDED'), 0)::numeric(18,2) AS collected,
               coalesce(sum(fee) FILTER (WHERE status = 'SUCCEEDED'), 0)::numeric(18,2) AS fees,
               count(*) FILTER (WHERE status IN ('PENDING','PROCESSING')) AS open_count,
               (SELECT count(*) FROM pay_withdrawals WHERE status IN ('REQUESTED','PAID')) AS withdrawal_count
          FROM pay_payments`);
      return {
        profile: { kind: p.kind, status: p.status, display_name: p.display_name, review_note: p.review_note, verified_name: p.verified_name },
        // identity numbers go only to those who may change them
        details: p.details_enc && OWNERS.includes(m.role) ? JSON.parse(crypto.decrypt(p.details_enc)) : null,
        fields: Object.keys(KYC_FIELDS[p.kind]), required_documents: DOCUMENTS[p.kind].required,
        optional_documents: DOCUMENTS[p.kind].optional, documents: documents.map(clean),
        balance: balance ?? { available: '0.00', held: '0.00' }, totals,
      };
    }));
  });

  router.post(`${BASE}/activate`, async (req, res) => {
    const b = body(req, { kind: oneOf(['INDIVIDUAL', 'BUSINESS']), display_name: string({ max: 80 }) });
    const m = await member(req, OWNERS);
    await db.tenant(m.tenantId, async (tx) => {
      if (await profileOf(tx, m.tenantId)) throw conflict('CONFLICT', 'BlinqOn Pay is already set up.');
      await tx.run('INSERT INTO pay_profiles (tenant_id, kind, display_name) VALUES ($1, $2, $3)',
        [m.tenantId, b.kind, b.display_name.trim()]);
      await audit(tx, m.tenantId, req.me, 'PAY_ACTIVATED', 'pay_profile', null);
    });
    res.status(201).end();
  });

  /** A verification can change only before review, or after it was rejected. */
  const editable = (p) => {
    if (!['NOT_SUBMITTED', 'REJECTED'].includes(p.status)) {
      throw conflict('CONFLICT', 'Verification details cannot change now.');
    }
  };

  /** One document, sent as the raw file. Its real type is read from its contents. */
  router.put(`${BASE}/documents/:docType`, express.raw({ type: () => true, limit: MAX_DOCUMENT }), async (req, res) => {
    const m = await member(req, OWNERS);
    limiter.check(`pay-upload:${m.tenantId}`, 30, 3_600_000);
    const bytes = Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0);
    const media = mediaTypeOf(bytes);
    if (!media) throw unprocessable('DOCUMENT_INVALID', 'Upload a JPG, PNG or PDF file of at most 2 MB.');
    await db.tenant(m.tenantId, async (tx) => {
      const p = await requireProfile(tx, m.tenantId);
      editable(p);
      const { docType } = req.params;
      if (![...DOCUMENTS[p.kind].required, ...DOCUMENTS[p.kind].optional].includes(docType)) throw notFound();
      await tx.run(
        `INSERT INTO pay_documents (tenant_id, doc_type, media_type, size_bytes, content_enc, uploaded_by)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (tenant_id, doc_type) DO UPDATE SET media_type = $3, size_bytes = $4, content_enc = $5,
             uploaded_by = $6, uploaded_at = now()`,
        [m.tenantId, docType, media, bytes.length, crypto.encrypt(bytes.toString('base64')), req.me.userId]);
      await audit(tx, m.tenantId, req.me, 'PAY_DOCUMENT_UPLOADED', 'pay_document', docType);
    });
    res.status(204).end();
  });

  router.post(`${BASE}/verification`, async (req, res) => {
    const b = body(req, { details: anything });
    const m = await member(req, OWNERS);
    await db.tenant(m.tenantId, async (tx) => {
      const p = await requireProfile(tx, m.tenantId);
      editable(p);
      const details = checkDetails(p.kind, b.details);
      const have = new Set((await tx.rows('SELECT doc_type FROM pay_documents')).map((d) => d.doc_type));
      const missing = DOCUMENTS[p.kind].required.filter((d) => !have.has(d));
      if (missing.length) throw unprocessable('DOCUMENTS_MISSING', `Upload first: ${missing.join(', ')}.`);
      await tx.run(
        `UPDATE pay_profiles SET details_enc = $1, status = 'PENDING', review_note = NULL, submitted_by = $2,
                submitted_at = now() WHERE tenant_id = $3`,
        [crypto.encrypt(JSON.stringify(details)), req.me.userId, m.tenantId]);
      await audit(tx, m.tenantId, req.me, 'PAY_VERIFICATION_SUBMITTED', 'pay_profile', null);
    });
    res.status(202).end();
  });

  // ---------------------------------------------------------------- payments and payment links
  router.get(`${BASE}/payments`, async (req, res) => {
    const m = await member(req, EVERY_ROLE);
    const rows = await db.tenant(m.tenantId, (tx) => tx.rows(`${PAYMENT} ORDER BY p.id DESC LIMIT 100`));
    res.json({ items: rows.map(shape) });
  });

  router.post(`${BASE}/payments`, async (req, res) => {
    const b = body(req, { amount: money, description: string({ max: 140 }), reference: string({ max: 60, optional: true }) });
    const m = await member(req, ['OWNER', 'ADMIN', 'BILLING', 'DEVELOPER']);
    limiter.check(`pay-link:${m.tenantId}`, 120, 3_600_000);
    const amount = checkAmount(b.amount);
    res.status(201).json(await db.tenant(m.tenantId, (tx) => createPayment(tx, services, m.tenantId, null,
      { amount, description: b.description.trim(), reference: b.reference, returnUrl: null })));
  });

  router.post(`${BASE}/payments/:paymentId/cancel`, async (req, res) => {
    const m = await member(req, MONEY);
    const id = uid(req, 'paymentId');
    await db.tenant(m.tenantId, async (tx) => {
      if (await tx.run("UPDATE pay_payments SET status = 'CANCELLED' WHERE uid = $1 AND status = 'PENDING'", [id]) === 0) {
        throw conflict('CONFLICT', 'Only a waiting payment can be cancelled.');
      }
    });
    res.status(204).end();
  });

  // ---------------------------------------------------------------- payout accounts
  router.get(`${BASE}/payout-accounts`, async (req, res) => {
    const m = await member(req, MONEY);
    list(res, await db.tenant(m.tenantId, (tx) => tx.rows(`${ACCOUNT} WHERE status <> 'REMOVED' ORDER BY id DESC`)));
  });

  router.post(`${BASE}/payout-accounts`, async (req, res) => {
    const b = body(req, {
      kind: oneOf(['MOBILE_MONEY', 'BANK']),
      provider_name: string({ min: 2, max: 60 }),
      account_number: string({ max: 34, pattern: /^\+?[0-9]{6,33}$/, patternMessage: 'must be digits, with + for a phone number' }),
      holder_name: string({ min: 3, max: 160 }),
    });
    const m = await member(req, OWNERS);
    // where money goes: only someone who signed in recently may add it
    requireRecent(req.me);
    limiter.check(`pay-account:${m.tenantId}`, 10, 3_600_000);
    const mobile = b.kind === 'MOBILE_MONEY';
    if (mobile && !/^\+255[67][0-9]{8}$/.test(b.account_number)) throw invalid('account_number must be a +255 mobile number');
    const made = await db.tenant(m.tenantId, async (tx) => {
      requireVerified(await requireProfile(tx, m.tenantId));
      const { n } = await tx.one("SELECT count(*) AS n FROM pay_payout_accounts WHERE status <> 'REMOVED'");
      if (n >= 5) throw conflict('CONFLICT', 'Remove an account before adding another.');
      const row = await tx.one(
        `INSERT INTO pay_payout_accounts (tenant_id, kind, provider_name, number_enc, number_last4, holder_name, status,
             code_hash, created_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING uid`,
        [m.tenantId, b.kind, b.provider_name.trim(), crypto.encrypt(b.account_number), b.account_number.slice(-4),
          b.holder_name.trim(), mobile ? 'NEEDS_CODE' : 'PENDING',
          mobile ? crypto.hmac(`payout:${m.tenantId}:${b.account_number}:${SANDBOX_CODE}`) : null, req.me.userId]);
      await audit(tx, m.tenantId, req.me, 'PAY_ACCOUNT_ADDED', 'pay_account', row.uid);
      return tx.one(`${ACCOUNT} WHERE uid = $1`, [row.uid]);
    });
    res.status(201).json({ ...clean(made), sandbox_code: mobile ? SANDBOX_CODE : undefined });
  });

  /** Proves that whoever adds a mobile money number receives its messages. */
  router.post(`${BASE}/payout-accounts/:accountId/confirm`, async (req, res) => {
    const b = body(req, { code: string({ pattern: /^[0-9]{6}$/, patternMessage: 'must be 6 digits' }) });
    const m = await member(req, OWNERS);
    const id = uid(req, 'accountId');
    const ok = await db.tenant(m.tenantId, async (tx) => {
      const a = await tx.one(
        "SELECT number_enc, code_hash, code_attempts FROM pay_payout_accounts WHERE uid = $1 AND status = 'NEEDS_CODE' FOR UPDATE", [id]);
      if (!a) throw notFound();
      if (a.code_attempts >= 5) throw conflict('CONFLICT', 'Too many wrong codes. Remove the account and add it again.');
      const right = sameBytes(a.code_hash, crypto.hmac(`payout:${m.tenantId}:${crypto.decrypt(a.number_enc)}:${b.code}`));
      await tx.run(right
        ? "UPDATE pay_payout_accounts SET status = 'PENDING', code_hash = NULL WHERE uid = $1"
        : 'UPDATE pay_payout_accounts SET code_attempts = code_attempts + 1 WHERE uid = $1', [id]);
      return right;
    });
    if (!ok) throw unprocessable('WRONG_CODE', 'That code is not right.');
    res.status(204).end();
  });

  router.delete(`${BASE}/payout-accounts/:accountId`, async (req, res) => {
    const m = await member(req, OWNERS);
    const id = uid(req, 'accountId');
    await db.tenant(m.tenantId, async (tx) => {
      if (await tx.one(`SELECT 1 FROM pay_withdrawals w JOIN pay_payout_accounts a ON a.id = w.account_id
                         WHERE a.uid = $1 AND w.status = 'REQUESTED'`, [id])) {
        throw conflict('CONFLICT', 'A withdrawal to this account is waiting.');
      }
      if (await tx.run("UPDATE pay_payout_accounts SET status = 'REMOVED', code_hash = NULL WHERE uid = $1 AND status <> 'REMOVED'", [id]) === 0) {
        throw notFound();
      }
      await audit(tx, m.tenantId, req.me, 'PAY_ACCOUNT_REMOVED', 'pay_account', id);
    });
    res.status(204).end();
  });

  // ---------------------------------------------------------------- withdrawals
  router.get(`${BASE}/withdrawals`, async (req, res) => {
    const m = await member(req, MONEY);
    list(res, await db.tenant(m.tenantId, (tx) => tx.rows(`${WITHDRAWAL} ORDER BY w.id DESC LIMIT 100`)));
  });

  router.post(`${BASE}/withdrawals`, async (req, res) => {
    const b = body(req, { account_id: uuidField(), amount: money });
    const m = await member(req, OWNERS);
    requireRecent(req.me);
    limiter.check(`pay-withdraw:${m.tenantId}`, 20, 3_600_000);
    const amount = checkAmount(b.amount);
    const made = await db.tenant(m.tenantId, async (tx) => {
      requireVerified(await requireProfile(tx, m.tenantId));
      const account = await tx.one("SELECT id FROM pay_payout_accounts WHERE uid = $1 AND status = 'VERIFIED'", [b.account_id]);
      if (!account) throw unprocessable('ACCOUNT_NOT_VERIFIED', 'Choose a verified payout account.');
      const row = await tx.one(
        'INSERT INTO pay_withdrawals (tenant_id, account_id, amount, requested_by) VALUES ($1, $2, $3, $4) RETURNING uid',
        [m.tenantId, account.id, amount, req.me.userId]);
      // set aside at once, so that the same money cannot be asked for twice
      await post(tx, m.tenantId, 'WITHDRAWAL_HOLD', `hold:${row.uid}`,
        [['MERCHANT_AVAILABLE', `-${amount}`], ['MERCHANT_HELD', amount]]);
      await audit(tx, m.tenantId, req.me, 'PAY_WITHDRAWAL_REQUESTED', 'pay_withdrawal', row.uid);
      return tx.one(`${WITHDRAWAL} WHERE w.uid = $1`, [row.uid]);
    });
    res.status(201).json(clean(made));
  });

  /** A receipt for a successful collection or a paid withdrawal. */
  router.get(`${BASE}/receipts`, async (req, res) => {
    const m = await member(req, MONEY);
    list(res, await db.tenant(m.tenantId, (tx) => tx.rows(`
      SELECT * FROM (
        SELECT receipt_no, 'COLLECTION' AS type, amount, fee, currency, description AS detail, payer_phone AS party,
               reference, paid_at AS at FROM pay_payments WHERE status = 'SUCCEEDED'
        UNION ALL
        SELECT w.receipt_no, 'WITHDRAWAL', w.amount, 0, w.currency, a.provider_name || ' …' || a.number_last4,
               a.holder_name, NULL, w.decided_at
          FROM pay_withdrawals w JOIN pay_payout_accounts a ON a.id = w.account_id WHERE w.status = 'PAID') r
      ORDER BY at DESC LIMIT 100`)));
  });

  return router;
}

// ---------------------------------------------------------------- the integration API
export function payApiRoutes(services) {
  const { db, idempotency, config } = services;
  const router = Router();

  router.post('/pay/payments', async (req, res) => {
    const { caller } = req;
    const b = body(req, {
      amount: money, description: string({ max: 140 }), reference: string({ max: 60, optional: true }),
      return_url: string({ max: 500, optional: true }),
    });
    requireScope(caller, 'pay:collect');
    if (caller.environment !== 'TEST') throw unprocessable('CHANNEL_UNAVAILABLE', 'Live payments are not available.');
    const input = { amount: checkAmount(b.amount), description: b.description.trim(), reference: b.reference, returnUrl: checkReturnUrl(b.return_url) };
    await idempotency(req, res, '/v1/pay/payments', b, (tx) => createPayment(tx, services, caller.tenantId, caller.applicationId, input));
  });

  /** A key sees only the payments of its own application. */
  router.get('/pay/payments/:paymentId', async (req, res) => {
    const id = uid(req, 'paymentId');
    requireScope(req.caller, 'pay:read');
    const row = await db.tenant(req.caller.tenantId, (tx) =>
      tx.one(`${PAYMENT} WHERE p.uid = $1 AND p.application_id = $2`, [id, req.caller.applicationId]));
    if (!row) throw notFound();
    res.json(shapePayment(row, config.payUrl));
  });

  router.get('/pay/balance', async (req, res) => {
    requireScope(req.caller, 'pay:read');
    const row = await db.tenant(req.caller.tenantId, (tx) => tx.one('SELECT available, held FROM pay_balances'));
    res.json({ currency: 'TZS', available: row?.available ?? '0.00', held: row?.held ?? '0.00' });
  });

  return router;
}

// ---------------------------------------------------------------- the payer's checkout
export function checkoutRoutes({ db, limiter }) {
  const router = Router();

  async function find(token) {
    if (!/^[A-Za-z0-9_-]{20,64}$/.test(token)) throw notFound();
    const found = await db.apiWithoutTenant.one('SELECT * FROM auth_find_checkout($1)', [token]);
    if (!found) throw notFound();
    return { tenantId: Number(found.tenant_id), paymentId: Number(found.payment_id) };
  }

  /** Only what a payer needs. The return address is given once the payment is over. */
  router.get('/checkout/:token', async (req, res) => {
    limiter.check(`checkout-view:${req.socket.remoteAddress}`, 600, 600_000);
    const { tenantId, paymentId } = await find(req.params.token);
    const row = await db.tenant(tenantId, (tx) => tx.one(
      `SELECT p.amount, p.currency, p.description, p.reference, p.method, p.payer_phone, p.failure_reason, p.receipt_no,
              p.paid_at, p.return_url, m.display_name AS merchant, m.status = 'VERIFIED' AS merchant_verified,
              CASE WHEN p.status = 'PENDING' AND p.expires_at <= now() THEN 'EXPIRED' ELSE p.status END AS status
         FROM pay_payments p JOIN pay_profiles m ON m.tenant_id = p.tenant_id WHERE p.id = $1`, [paymentId]));
    const done = ['SUCCEEDED', 'FAILED', 'CANCELLED', 'EXPIRED'].includes(row.status);
    const { payer_phone: phone, return_url: back, ...rest } = clean(row);
    res.json({
      ...rest, payer_phone: phone && `${phone.slice(0, 7)}***${phone.slice(-2)}`,
      return_url: done ? back : null, sandbox: true,
    });
  });

  router.post('/checkout/:token/pay', async (req, res) => {
    const b = body(req, {
      method: oneOf(['MOBILE_MONEY', 'CARD', 'BANK']),
      // the sandbox asks for a phone number only: never card numbers or PINs
      phone: string({ pattern: /^\+255[67][0-9]{8}$/, patternMessage: 'must be a +255 mobile number' }),
    });
    limiter.check(`checkout-pay:${req.socket.remoteAddress}`, 30, 600_000);
    const { tenantId, paymentId } = await find(req.params.token);
    await db.tenant(tenantId, async (tx) => {
      const changed = await tx.run(
        `UPDATE pay_payments SET status = 'PROCESSING', method = $1, payer_phone = $2, process_at = now() + interval '2 seconds'
          WHERE id = $3 AND status = 'PENDING' AND expires_at > now()`, [b.method, b.phone, paymentId]);
      if (changed === 0) throw conflict('CONFLICT', 'This payment can no longer be paid.');
    });
    res.status(202).end();
  });

  return router;
}
