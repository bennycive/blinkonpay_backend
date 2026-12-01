// The simulated payment provider. It answers payments that a payer has started, and
// expires old ones. No payment network is connected and no money moves.
// The last two digits of the payer's phone number choose the result.
import { RECORD_WEBHOOK } from './core.js';
import { nextReceipt, post } from './domain.js';

export const OUTCOMES = {
  '01': 'Simulated: the payer declined',
  '02': 'Simulated: not enough money in the payer’s account',
};

/** Tells the integrating system. The payload carries ids and status only. */
async function recordPaymentEvent(tx, paymentId, type) {
  await tx.run(`
    WITH source AS (
      SELECT uuidv7() AS event_uid, tenant_id, application_id, environment, $1::text AS type,
             jsonb_build_object('payment_id', uid, 'status', status, 'reference', reference) AS data
        FROM pay_payments WHERE id = $2 AND application_id IS NOT NULL)${RECORD_WEBHOOK}`, [type, paymentId]);
}

async function answer(tx) {
  const p = await tx.one(
    `SELECT p.id, p.uid, p.tenant_id, p.amount, right(p.payer_phone, 2) AS ending, m.status AS merchant
       FROM pay_payments p JOIN pay_profiles m ON m.tenant_id = p.tenant_id
      WHERE p.status = 'PROCESSING' AND p.process_at <= now()
      ORDER BY p.process_at LIMIT 1 FOR UPDATE OF p SKIP LOCKED`);
  if (!p) return false;
  const why = p.merchant === 'SUSPENDED' ? 'The receiving account cannot accept payments' : OUTCOMES[p.ending];
  if (why) {
    await tx.run("UPDATE pay_payments SET status = 'FAILED', failure_reason = $1, process_at = NULL WHERE id = $2",
      [why, p.id]);
    await recordPaymentEvent(tx, p.id, 'payment.failed');
    return true;
  }
  // the database does the arithmetic: money never passes through floating point
  const { fee, net } = await tx.one(
    `SELECT round($1::numeric * value::numeric / 100, 2) AS fee,
            $1::numeric - round($1::numeric * value::numeric / 100, 2) AS net
       FROM platform_settings WHERE key = 'pay_fee_percent'`, [p.amount]);
  await tx.run(
    `UPDATE pay_payments SET status = 'SUCCEEDED', fee = $1, receipt_no = $2, paid_at = now(), process_at = NULL
      WHERE id = $3`, [fee, await nextReceipt(tx), p.id]);
  await post(tx, p.tenant_id, 'COLLECTION', `collection:${p.uid}`,
    [['PROVIDER_CLEARING', `-${p.amount}`], ['MERCHANT_AVAILABLE', net], ['PLATFORM_FEES', fee]]);
  await recordPaymentEvent(tx, p.id, 'payment.succeeded');
  return true;
}

export function createPayWorker({ db }) {
  return async function run() {
    // one payment per transaction, at most 20 a round
    for (let i = 0; i < 20; i++) if (!await db.platformTx(answer)) break;
    await db.platform.run(
      `UPDATE pay_payments SET status = 'EXPIRED'
        WHERE id IN (SELECT id FROM pay_payments WHERE status = 'PENDING' AND expires_at <= now()
                      ORDER BY id LIMIT 100 FOR UPDATE SKIP LOCKED)`);
  };
}
