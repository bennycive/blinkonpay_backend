// The Pay staff console. Every route names the permission it needs; roles and their
// permissions are the same ones BlinqOn Gate uses. These queries run as the platform
// role, which sees every business, so no route may skip its check.
import { Router } from 'express';
import {
  body, clean, conflict, forbidden, invalid, notFound, oneOf, requireRecent, staffAccess, string, uid,
} from './core.js';
import { nextReceipt, post } from './domain.js';

const EXTENSIONS = { 'image/jpeg': 'jpg', 'image/png': 'png', 'application/pdf': 'pdf' };
/** Sandbox: a payout to an account ending like this fails. */
const FAILING_ENDING = '99';

export function payAdminRoutes({ db, crypto }) {
  const router = Router();

  /** To anyone who is not staff these pages do not exist. */
  const may = (permission) => async (req, _res, next) => {
    const access = await staffAccess(db, req.me.userId);
    if (!access) throw notFound();
    if (!access.permissions.includes(permission)) throw forbidden('Your staff role does not allow this.');
    req.staff = access;
    next();
  };
  const can = (req, permission) => req.staff.permissions.includes(permission);
  const list = (res, rows) => res.json({ items: rows.map(clean) });
  const audit = (tx, tenantId, me, action, type, id, detail = null) => tx.run(
    `INSERT INTO audit_logs (tenant_id, user_id, action, entity_type, entity_id, detail)
     VALUES ($1, $2, $3, $4, $5, $6)`, [tenantId, me.userId, action, type, id, detail]);

  /** Staff never decide anything about a business they belong to. */
  async function notOwn(tx, tenantId, me) {
    if (await tx.one('SELECT 1 FROM tenant_users WHERE tenant_id = $1 AND user_id = $2', [tenantId, me.userId])) {
      throw forbidden('Someone outside this business must decide this.');
    }
  }

  const profileByUid = async (tx, businessUid, lock = false) => {
    const row = await tx.one(
      `SELECT p.*, t.uid AS business_uid FROM pay_profiles p JOIN tenants t ON t.id = p.tenant_id
        WHERE t.uid = $1 ${lock ? 'FOR UPDATE OF p' : ''}`, [businessUid]);
    if (!row) throw notFound();
    return row;
  };

  const noteRequired = (b) => {
    if (b.decision === 'REJECT' && !b.note?.trim()) throw invalid('note is required to reject');
  };

  // ---------------------------------------------------------------- overview and queues
  router.get('/pay-admin/overview', may('pay.view'), async (_req, res) => {
    const totals = await db.platform.one(`
      SELECT (SELECT count(*) FROM pay_profiles) AS accounts,
             (SELECT count(*) FROM pay_profiles WHERE status = 'VERIFIED') AS verified,
             (SELECT count(*) FROM pay_profiles WHERE status = 'PENDING') AS pending_verifications,
             (SELECT count(*) FROM pay_payout_accounts WHERE status = 'PENDING') AS pending_payout_accounts,
             (SELECT count(*) FROM pay_withdrawals WHERE status = 'REQUESTED') AS pending_withdrawals,
             (SELECT count(*) FROM pay_payments WHERE status = 'SUCCEEDED') AS paid_count,
             (SELECT coalesce(sum(amount), 0)::numeric(18,2) FROM pay_payments WHERE status = 'SUCCEEDED') AS collected,
             (SELECT coalesce(sum(fee), 0)::numeric(18,2) FROM pay_payments WHERE status = 'SUCCEEDED') AS fees,
             (SELECT coalesce(sum(available), 0)::numeric(18,2) FROM pay_balances) AS owed_available,
             (SELECT coalesce(sum(held), 0)::numeric(18,2) FROM pay_balances) AS owed_held,
             (SELECT coalesce(sum(amount), 0)::numeric(18,2) FROM pay_withdrawals WHERE status = 'PAID') AS paid_out`);
    res.json(totals);
  });

  router.get('/pay-admin/queue', may('pay.view'), async (req, res) => {
    const verifications = await db.platform.rows(`
      SELECT t.uid AS business_id, p.display_name, p.kind, p.submitted_at
        FROM pay_profiles p JOIN tenants t ON t.id = p.tenant_id
       WHERE p.status = 'PENDING' ORDER BY p.submitted_at LIMIT 100`);
    const accounts = await db.platform.rows(`
      SELECT a.uid AS id, t.uid AS business_id, p.display_name, p.verified_name, a.kind, a.provider_name,
             a.number_last4, a.number_enc, a.holder_name, a.created_at
        FROM pay_payout_accounts a JOIN pay_profiles p ON p.tenant_id = a.tenant_id JOIN tenants t ON t.id = a.tenant_id
       WHERE a.status = 'PENDING' ORDER BY a.id LIMIT 100`);
    const withdrawals = await db.platform.rows(`
      SELECT w.uid AS id, t.uid AS business_id, p.display_name, p.verified_name, w.amount, w.currency, w.created_at,
             a.provider_name, a.number_last4, a.number_enc, a.holder_name
        FROM pay_withdrawals w JOIN pay_payout_accounts a ON a.id = w.account_id
        JOIN pay_profiles p ON p.tenant_id = w.tenant_id JOIN tenants t ON t.id = w.tenant_id
       WHERE w.status = 'REQUESTED' ORDER BY w.id LIMIT 100`);
    // the full account number goes only to those who act on it
    const number = (permission) => ({ number_enc: sealed, ...row }) =>
      clean({ ...row, account_number: can(req, permission) ? crypto.decrypt(sealed) : null });
    res.json({
      verifications: verifications.map(clean),
      payout_accounts: accounts.map(number('pay.verify')),
      withdrawals: withdrawals.map(number('pay.payouts')),
    });
  });

  // ---------------------------------------------------------------- accounts
  router.get('/pay-admin/accounts', may('pay.view'), async (req, res) => {
    const q = typeof req.query.q === 'string' ? req.query.q.trim().slice(0, 100) : '';
    list(res, await db.platform.rows(`
      SELECT t.uid AS business_id, p.display_name, p.verified_name, p.kind, p.status, p.created_at, o.email AS owner,
             coalesce(b.available, 0)::numeric(18,2) AS available, coalesce(b.held, 0)::numeric(18,2) AS held
        FROM pay_profiles p JOIN tenants t ON t.id = p.tenant_id
        LEFT JOIN pay_balances b ON b.tenant_id = p.tenant_id
        LEFT JOIN LATERAL (SELECT u.email FROM tenant_users m JOIN users u ON u.id = m.user_id
                            WHERE m.tenant_id = p.tenant_id AND m.role = 'OWNER' ORDER BY u.id LIMIT 1) o ON true
       WHERE $1 = '' OR strpos(lower(p.display_name), lower($1)) > 0 OR strpos(lower(o.email), lower($1)) > 0
       ORDER BY p.created_at DESC LIMIT 100`, [q]));
  });

  router.get('/pay-admin/accounts/:businessId', may('pay.view'), async (req, res) => {
    const p = await profileByUid(db.platform, uid(req, 'businessId'));
    const id = p.tenant_id;
    const balance = await db.platform.one('SELECT available, held FROM pay_balances WHERE tenant_id = $1', [id]);
    const members = await db.platform.rows(
      `SELECT u.email, u.full_name, m.role FROM tenant_users m JOIN users u ON u.id = m.user_id
        WHERE m.tenant_id = $1 ORDER BY u.id`, [id]);
    const documents = await db.platform.rows(
      'SELECT uid AS id, doc_type, media_type, size_bytes, uploaded_at FROM pay_documents WHERE tenant_id = $1 ORDER BY doc_type', [id]);
    const payoutAccounts = await db.platform.rows(
      `SELECT uid AS id, kind, provider_name, number_last4, holder_name, status, review_note
         FROM pay_payout_accounts WHERE tenant_id = $1 ORDER BY id DESC`, [id]);
    const payments = await db.platform.rows(
      `SELECT uid AS id, amount, fee, currency, status, description, receipt_no, created_at
         FROM pay_payments WHERE tenant_id = $1 ORDER BY id DESC LIMIT 20`, [id]);
    const withdrawals = await db.platform.rows(
      `SELECT uid AS id, amount, currency, status, note, receipt_no, created_at
         FROM pay_withdrawals WHERE tenant_id = $1 ORDER BY id DESC LIMIT 20`, [id]);
    const notifications = await db.platform.rows(
      `SELECT uid AS id, kind, payload AS detail, created_at, read_at IS NOT NULL AS read
         FROM notifications WHERE tenant_id = $1 AND kind LIKE 'PAY\\_%' ORDER BY created_at DESC LIMIT 20`, [id]);
    let details = null;
    // identity numbers are personal data: only reviewers see them, and each look is recorded
    if (p.details_enc && can(req, 'pay.verify')) {
      details = JSON.parse(crypto.decrypt(p.details_enc));
      await audit(db.platform, id, req.me, 'PAY_DETAILS_VIEWED', 'pay_profile', p.business_uid);
    }
    res.json({
      ...clean({
        business_id: p.business_uid, display_name: p.display_name, verified_name: p.verified_name, kind: p.kind,
        status: p.status, review_note: p.review_note, submitted_at: p.submitted_at, reviewed_at: p.reviewed_at,
      }),
      balance: balance ?? { available: '0.00', held: '0.00' },
      details, members, documents: documents.map(clean), payout_accounts: payoutAccounts,
      payments: payments.map(clean), withdrawals: withdrawals.map(clean), notifications: notifications.map(clean),
    });
  });

  /** A verification document. Always a download: it is never shown inside this site. */
  router.get('/pay-admin/documents/:documentId', may('pay.verify'), async (req, res) => {
    const id = uid(req, 'documentId');
    const d = await db.platform.one(
      'SELECT tenant_id, doc_type, media_type, content_enc FROM pay_documents WHERE uid = $1', [id]);
    if (!d) throw notFound();
    await audit(db.platform, d.tenant_id, req.me, 'PAY_DOCUMENT_OPENED', 'pay_document', id);
    res.set({
      'Content-Type': d.media_type,
      'Content-Disposition': `attachment; filename="${d.doc_type.toLowerCase()}.${EXTENSIONS[d.media_type]}"`,
      'Content-Security-Policy': 'sandbox',
    }).send(Buffer.from(crypto.decrypt(d.content_enc), 'base64'));
  });

  router.post('/pay-admin/accounts/:businessId/verification', may('pay.verify'), async (req, res) => {
    const b = body(req, {
      decision: oneOf(['APPROVE', 'REJECT']), verified_name: string({ max: 160, optional: true }),
      note: string({ max: 300, optional: true }),
    });
    noteRequired(b);
    const approve = b.decision === 'APPROVE';
    if (approve && !b.verified_name?.trim()) throw invalid('verified_name is required to approve');
    const target = uid(req, 'businessId');
    await db.platformTx(async (tx) => {
      const p = await profileByUid(tx, target, true);
      if (p.status !== 'PENDING') throw conflict('CONFLICT', 'This verification was already decided.');
      await notOwn(tx, p.tenant_id, req.me);
      await tx.run(
        `UPDATE pay_profiles SET status = $1, verified_name = $2, review_note = $3, reviewed_by = $4, reviewed_at = now()
          WHERE tenant_id = $5`,
        [approve ? 'VERIFIED' : 'REJECTED', approve ? b.verified_name.trim() : null, b.note, req.me.userId, p.tenant_id]);
      await audit(tx, p.tenant_id, req.me, `PAY_VERIFICATION_${b.decision}`, 'pay_profile', target);
    });
    res.status(204).end();
  });

  router.post('/pay-admin/accounts/:businessId/status', may('pay.manage'), async (req, res) => {
    const b = body(req, { action: oneOf(['SUSPEND', 'RESTORE']), reason: string({ max: 300 }) });
    const target = uid(req, 'businessId');
    requireRecent(req.me);
    await db.platformTx(async (tx) => {
      const p = await profileByUid(tx, target, true);
      await notOwn(tx, p.tenant_id, req.me);
      const suspend = b.action === 'SUSPEND';
      if (suspend === (p.status === 'SUSPENDED')) throw conflict('CONFLICT', 'Nothing to change.');
      const status = suspend ? 'SUSPENDED' : p.verified_name ? 'VERIFIED' : 'NOT_SUBMITTED';
      await tx.run('UPDATE pay_profiles SET status = $1, review_note = $2, reviewed_by = $3, reviewed_at = now() WHERE tenant_id = $4',
        [status, b.reason, req.me.userId, p.tenant_id]);
      await audit(tx, p.tenant_id, req.me, `PAY_ACCOUNT_${b.action}`, 'pay_profile', target, { reason: b.reason });
    });
    res.status(204).end();
  });

  // ---------------------------------------------------------------- payout accounts and withdrawals
  router.post('/pay-admin/payout-accounts/:accountId/decision', may('pay.verify'), async (req, res) => {
    const b = body(req, { decision: oneOf(['APPROVE', 'REJECT']), note: string({ max: 300, optional: true }) });
    noteRequired(b);
    const id = uid(req, 'accountId');
    const approve = b.decision === 'APPROVE';
    await db.platformTx(async (tx) => {
      const a = await tx.one('SELECT tenant_id, status FROM pay_payout_accounts WHERE uid = $1 FOR UPDATE', [id]);
      if (!a) throw notFound();
      if (a.status !== 'PENDING') throw conflict('CONFLICT', 'This account was already decided.');
      await notOwn(tx, a.tenant_id, req.me);
      await tx.run(
        `UPDATE pay_payout_accounts SET status = $1, review_note = $2, reviewed_by = $3,
                verified_at = CASE WHEN $4 THEN now() END WHERE uid = $5`,
        [approve ? 'VERIFIED' : 'REJECTED', b.note, req.me.userId, approve, id]);
      await audit(tx, a.tenant_id, req.me, `PAY_ACCOUNT_${b.decision}`, 'pay_account', id);
    });
    res.status(204).end();
  });

  /** Approving sends the (simulated) payout. A refusal or a failure returns the money. */
  router.post('/pay-admin/withdrawals/:withdrawalId/decision', may('pay.payouts'), async (req, res) => {
    const b = body(req, { decision: oneOf(['APPROVE', 'REJECT']), note: string({ max: 300, optional: true }) });
    noteRequired(b);
    const id = uid(req, 'withdrawalId');
    requireRecent(req.me);
    const result = await db.platformTx(async (tx) => {
      const w = await tx.one(
        'SELECT tenant_id, account_id, amount, status FROM pay_withdrawals WHERE uid = $1 FOR UPDATE', [id]);
      if (!w) throw notFound();
      if (w.status !== 'REQUESTED') throw conflict('CONFLICT', 'This withdrawal was already decided.');
      await notOwn(tx, w.tenant_id, req.me);
      let status = 'REJECTED';
      let note = b.note;
      if (b.decision === 'APPROVE') {
        const still = await tx.one(
          `SELECT a.number_enc FROM pay_payout_accounts a JOIN pay_profiles p ON p.tenant_id = a.tenant_id
            WHERE a.id = $1 AND a.status = 'VERIFIED' AND p.status = 'VERIFIED'`, [w.account_id]);
        if (!still) throw conflict('CONFLICT', 'The account or payout account is no longer verified. Reject this request.');
        const fails = crypto.decrypt(still.number_enc).endsWith(FAILING_ENDING);
        status = fails ? 'FAILED' : 'PAID';
        if (fails) note = 'Simulated: the receiving bank or mobile money company refused the transfer';
      }
      const paid = status === 'PAID';
      await tx.run(
        `UPDATE pay_withdrawals SET status = $1, note = $2, receipt_no = $3, reviewed_by = $4, decided_at = now()
          WHERE uid = $5`, [status, note, paid ? await nextReceipt(tx) : null, req.me.userId, id]);
      await post(tx, w.tenant_id, paid ? 'WITHDRAWAL_PAID' : 'WITHDRAWAL_RETURN', `settle:${id}`,
        [['MERCHANT_HELD', `-${w.amount}`], [paid ? 'PAYOUT_CLEARING' : 'MERCHANT_AVAILABLE', w.amount]]);
      await audit(tx, w.tenant_id, req.me, `PAY_WITHDRAWAL_${status}`, 'pay_withdrawal', id);
      return { status };
    });
    res.json(result);
  });

  // ---------------------------------------------------------------- records
  router.get('/pay-admin/transactions', may('pay.view'), async (_req, res) => {
    list(res, await db.platform.rows(`
      SELECT y.uid AS id, m.display_name, y.amount, y.fee, y.currency, y.status, y.method, y.description,
             y.failure_reason, y.receipt_no, y.created_at
        FROM pay_payments y JOIN pay_profiles m ON m.tenant_id = y.tenant_id ORDER BY y.id DESC LIMIT 200`));
  });

  router.get('/pay-admin/receipts', may('pay.view'), async (req, res) => {
    const q = typeof req.query.q === 'string' ? req.query.q.trim().slice(0, 60) : '';
    list(res, await db.platform.rows(`
      SELECT * FROM (
        SELECT y.receipt_no, 'COLLECTION' AS type, m.display_name, y.amount, y.fee, y.currency, y.description AS detail,
               y.payer_phone AS party, y.reference, y.paid_at AS at
          FROM pay_payments y JOIN pay_profiles m ON m.tenant_id = y.tenant_id WHERE y.status = 'SUCCEEDED'
        UNION ALL
        SELECT w.receipt_no, 'WITHDRAWAL', m.display_name, w.amount, 0, w.currency,
               a.provider_name || ' …' || a.number_last4, a.holder_name, NULL, w.decided_at
          FROM pay_withdrawals w JOIN pay_payout_accounts a ON a.id = w.account_id
          JOIN pay_profiles m ON m.tenant_id = w.tenant_id WHERE w.status = 'PAID') r
       WHERE $1 = '' OR strpos(lower(r.receipt_no), lower($1)) > 0 OR strpos(lower(r.display_name), lower($1)) > 0
       ORDER BY at DESC LIMIT 200`, [q]));
  });

  router.get('/pay-admin/notifications', may('pay.view'), async (_req, res) => {
    list(res, await db.platform.rows(`
      SELECT n.uid AS id, n.kind, n.payload AS detail, n.created_at, n.read_at IS NOT NULL AS read, m.display_name
        FROM notifications n JOIN pay_profiles m ON m.tenant_id = n.tenant_id
       WHERE n.kind LIKE 'PAY\\_%' ORDER BY n.created_at DESC, n.id DESC LIMIT 100`));
  });

  // ---------------------------------------------------------------- fee
  router.get('/pay-admin/settings', may('pay.view'), async (_req, res) => {
    const row = await db.platform.one("SELECT value FROM platform_settings WHERE key = 'pay_fee_percent'");
    res.json({ fee_percent: row?.value ?? '0' });
  });

  router.put('/pay-admin/settings', may('pay.manage'), async (req, res) => {
    const b = body(req, {
      fee_percent: string({ max: 5, pattern: /^\d{1,2}(\.\d{1,2})?$/, patternMessage: 'must be a percentage such as 1.5' }),
    });
    if (Number(b.fee_percent) > 20) throw invalid('fee_percent must be at most 20');
    requireRecent(req.me);
    await db.platformTx(async (tx) => {
      await tx.run("UPDATE platform_settings SET value = $1, updated_by = $2, updated_at = now() WHERE key = 'pay_fee_percent'",
        [b.fee_percent, req.me.userId]);
      await audit(tx, null, req.me, 'PAY_FEE_CHANGED', 'setting', 'pay_fee_percent', { fee_percent: b.fee_percent });
    });
    res.status(204).end();
  });

  return router;
}
