-- Development only: least-privilege grants for the Pay tables. Safe to run on every start.
-- The shared tables are granted by Gate's own grants file.

REVOKE ALL ON pay_profiles, pay_documents, pay_payments, pay_payout_accounts, pay_withdrawals,
    pay_balances, pay_entries, pay_lines FROM ucc_api, ucc_platform;

-- account holders and API callers: row-level security limits them to their own business
GRANT SELECT ON pay_profiles, pay_documents, pay_payments, pay_payout_accounts, pay_withdrawals,
    pay_balances, pay_entries, pay_lines TO ucc_api;
GRANT INSERT ON pay_profiles, pay_documents, pay_payments, pay_payout_accounts, pay_withdrawals,
    pay_entries, pay_lines TO ucc_api;
GRANT UPDATE (details_enc, status, review_note, submitted_by, submitted_at) ON pay_profiles TO ucc_api;
GRANT UPDATE (media_type, size_bytes, content_enc, uploaded_by, uploaded_at) ON pay_documents TO ucc_api;
GRANT UPDATE (status, method, payer_phone, process_at) ON pay_payments TO ucc_api;
GRANT UPDATE (status, code_hash, code_attempts) ON pay_payout_accounts TO ucc_api;
GRANT EXECUTE ON FUNCTION auth_find_checkout(text) TO ucc_api;

-- staff and the simulator worker
GRANT SELECT ON pay_profiles, pay_documents, pay_payments, pay_payout_accounts, pay_withdrawals,
    pay_balances, pay_entries, pay_lines TO ucc_platform;
GRANT UPDATE (status, verified_name, review_note, reviewed_by, reviewed_at) ON pay_profiles TO ucc_platform;
GRANT UPDATE (status, fee, failure_reason, receipt_no, paid_at, process_at) ON pay_payments TO ucc_platform;
GRANT UPDATE (status, review_note, reviewed_by, verified_at) ON pay_payout_accounts TO ucc_platform;
GRANT UPDATE (status, note, receipt_no, reviewed_by, decided_at) ON pay_withdrawals TO ucc_platform;
GRANT INSERT ON pay_entries, pay_lines TO ucc_platform;
GRANT USAGE ON SEQUENCE pay_receipt_seq TO ucc_platform;
