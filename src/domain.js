// Rules of BlinqOn Pay: verification fields, the ledger, and collections.
// SIMULATOR ONLY: no payment network is connected and no money moves.
import { ApiError, clean, invalid, requireService, unprocessable } from './core.js';

// ---------------------------------------------------------------- verification
const text = (max, pattern, why) => ({ max, pattern, why });
const PHONE = text(16, /^\+[1-9][0-9]{7,14}$/, 'must be a phone number such as +255712345678');

export const KYC_FIELDS = {
  INDIVIDUAL: {
    legal_name: text(120), date_of_birth: text(10, /^\d{4}-\d{2}-\d{2}$/, 'must be a date'),
    id_type: text(20, /^(NIDA|PASSPORT|DRIVING_LICENCE|VOTER_ID)$/, 'is not a known ID type'),
    id_number: text(40), phone: PHONE, address: text(200),
  },
  BUSINESS: {
    legal_name: text(160), business_type: text(30, /^(COMPANY|SOLE_PROPRIETOR|PARTNERSHIP|NGO|SCHOOL|RELIGIOUS|GOVERNMENT|OTHER)$/, 'is not a known type'),
    registration_number: text(60), tin: text(30), phone: PHONE, address: text(200),
    director_name: text(120), director_id_number: text(40),
  },
};
export const DOCUMENTS = {
  INDIVIDUAL: { required: ['ID_DOCUMENT', 'SELFIE'], optional: ['PROOF_OF_ADDRESS'] },
  BUSINESS: { required: ['REGISTRATION_CERTIFICATE', 'TIN_CERTIFICATE', 'DIRECTOR_ID'], optional: ['BUSINESS_LICENCE', 'PROOF_OF_ADDRESS'] },
};

export function checkDetails(kind, input) {
  const fields = KYC_FIELDS[kind];
  if (typeof input !== 'object' || input === null || Object.keys(input).some((k) => !Object.hasOwn(fields, k))) {
    throw invalid('The verification details could not be read.');
  }
  const out = {};
  for (const [name, f] of Object.entries(fields)) {
    const value = typeof input[name] === 'string' ? input[name].trim() : '';
    if (!value || value.length > f.max) throw invalid(`${name} is required (at most ${f.max} characters)`);
    if (f.pattern && !f.pattern.test(value)) throw invalid(`${name} ${f.why}`);
    out[name] = value;
  }
  if (kind === 'INDIVIDUAL') {
    const born = new Date(`${out.date_of_birth}T00:00:00Z`);
    const adult = new Date();
    adult.setUTCFullYear(adult.getUTCFullYear() - 18);
    if (Number.isNaN(born.getTime()) || born.toISOString().slice(0, 10) !== out.date_of_birth) throw invalid('date_of_birth is not a real date');
    if (born > adult) throw invalid('date_of_birth: the account holder must be at least 18');
  }
  return out;
}

/** The real type of a file, judged by its first bytes and not by its name. */
export function mediaTypeOf(bytes) {
  if (bytes.length > 4 && bytes.subarray(0, 3).equals(Buffer.from([0xff, 0xd8, 0xff]))) return 'image/jpeg';
  if (bytes.length > 8 && bytes.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) return 'image/png';
  if (bytes.subarray(0, 5).toString('latin1') === '%PDF-') return 'application/pdf';
  return null;
}

export async function profileOf(tx, tenantId) {
  return tx.one('SELECT * FROM pay_profiles WHERE tenant_id = $1', [tenantId]);
}

export async function requireProfile(tx, tenantId) {
  const profile = await profileOf(tx, tenantId);
  if (!profile) throw unprocessable('PAY_NOT_ACTIVATED', 'Set up BlinqOn Pay for this account first.');
  if (profile.status === 'SUSPENDED') throw new ApiError(403, 'PAY_SUSPENDED', 'BlinqOn Pay is suspended for this account.');
  return profile;
}

export function requireVerified(profile) {
  if (profile.status !== 'VERIFIED') {
    throw new ApiError(403, 'VERIFICATION_REQUIRED', 'Your account must be verified first.');
  }
}

// ---------------------------------------------------------------- ledger
/** Posts one balanced entry. Amounts are decimal strings; the database refuses an overdraft. */
export async function post(tx, tenantId, kind, reference, lines) {
  const entry = await tx.one('INSERT INTO pay_entries (tenant_id, kind, reference) VALUES ($1, $2, $3) RETURNING id',
    [tenantId, kind, reference]);
  try {
    for (const [account, amount] of lines) {
      if (Number(amount) === 0) continue;
      await tx.run('INSERT INTO pay_lines (entry_id, tenant_id, account, amount) VALUES ($1, $2, $3, $4)',
        [entry.id, tenantId, account, amount]);
    }
  } catch (e) {
    if (e.constraint?.startsWith('pay_balances')) {
      throw new ApiError(402, 'INSUFFICIENT_BALANCE', 'The available balance does not cover this.');
    }
    throw e;
  }
}

export const nextReceipt = async (tx) => (await tx.one(
  "SELECT 'BQP-' || to_char(now(), 'YYYY') || '-' || lpad(nextval('pay_receipt_seq')::text, 6, '0') AS no")).no;

// ---------------------------------------------------------------- collections
export const AMOUNT = /^\d{1,9}(\.\d{1,2})?$/;
export const MIN_AMOUNT = 100;
export const MAX_AMOUNT = 100_000_000;

export function checkAmount(value) {
  const s = String(value);
  if (!AMOUNT.test(s) || Number(s) < MIN_AMOUNT || Number(s) > MAX_AMOUNT) {
    throw invalid(`amount must be from ${MIN_AMOUNT} to ${MAX_AMOUNT} with at most 2 decimals`);
  }
  return s;
}

export function checkReturnUrl(value) {
  if (!value) return null;
  let url;
  try {
    url = new URL(value);
  } catch {
    throw invalid('return_url is not a valid address');
  }
  // only web addresses: never javascript: or data:
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && ['localhost', '127.0.0.1'].includes(url.hostname))) {
    throw invalid('return_url must start with https://');
  }
  return url.href;
}

export const PAYMENT = `
  SELECT p.uid AS id, p.amount, p.currency, p.fee, p.amount - p.fee AS net, p.description, p.reference, p.status,
         p.method, p.payer_phone, p.failure_reason, p.receipt_no, p.environment, p.checkout_token,
         p.created_at, p.expires_at, p.paid_at
    FROM pay_payments p`;

/** The shape given to the owner and to API callers. */
export function shapePayment(row, payUrl) {
  const { checkout_token: token, ...rest } = clean(row);
  return { ...rest, checkout_url: `${payUrl}/checkout/${token}` };
}

export async function createPayment(tx, { crypto, config }, tenantId, applicationId, input) {
  await requireService(tx, tenantId, 'PAYMENTS');
  const profile = await requireProfile(tx, tenantId);
  const made = await tx.one(
    `INSERT INTO pay_payments (tenant_id, application_id, environment, amount, description, reference, return_url, checkout_token)
     VALUES ($1, $2, 'TEST', $3, $4, $5, $6, $7) RETURNING uid`,
    [profile.tenant_id, applicationId, input.amount, input.description, input.reference, input.returnUrl,
      crypto.randomToken(24)]);
  return shapePayment(await tx.one(`${PAYMENT} WHERE p.uid = $1`, [made.uid]), config.payUrl);
}
