# Production release recovery (2026-12-29)

The runtime source of Vercel release `5a1b7be` (2026-12-12) was recovered and compared against the existing GitHub tree. It restores the missing accounting, CargoLedger, account and item-plan code. The Excel-file review change of commit `2df38eb` is merged into the archived shipping view; a literal-keyword regex escaping issue was corrected.

## Data and safety

- Vercel environment values are managed on Vercel only. Never commit .env, credentials, or real shipment/finance data. Production requires SESSION_SECRET.
- CargoLedger's original private demo seed is stored under `vc24:cargo:demo:release-20261212`; its live imported database and saved state are separate (`vc24:cargo:db` and `vc24:cargo:saved`). The committed JSON fixture is synthetic and is used only for local development without Redis.
- CargoLedger page, seed, read-state and write endpoints require an authenticated VC24 finance account. Shipping-only accounts are not allowed to access finance.
- All accounting Redis keys remain unchanged. Do not use Restore, flush, delete, reset, or import production data during a code release.
- Run `npm test` before deploying. These tests use only synthetic inputs and mock middleware, not live Redis. Validate a preview without writing to the production data store, promote the verified deployment explicitly, and preserve the current deployment for rollback.
