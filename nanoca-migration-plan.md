# Migration plan: replace Fleet's in-tree ACME server with nanoca

## Context

Fleet ships its own ACME (RFC 8555) + Apple device-attestation server at `server/mdm/acme/`
(~3,389 non-test LoC, 6,823 with tests), wired live in `cmd/fleet/serve.go`. `nanoca`
(github.com/brandonweeks/nanoca, ~3,644 LoC) is a near-duplicate of the same system, packaged as a
reusable library with pluggable `Storage` / `CertificateIssuer` / `Authorizer` / `AttestationVerifier`
/ `IssuanceObserver` interfaces. They use the same Apple Enterprise Attestation Root CA, the same
attestation OIDs (serial `1.2.840.113635.100.8.9.1`, nonce `…8.11.1`), the same CBOR parsing, and the
same DEP/ABM authorization gate.

This plan adopts nanoca and deletes Fleet's duplicate protocol + attestation logic, keeping Fleet's
MySQL/Redis persistence behind a new **Storage adapter**.

Goal: delete `server/mdm/acme/internal/service`, `…/api`, `…/internal/types` (~2,400 LoC + ~3,400
test LoC); replace with a nanoca wiring shim plus Fleet-backed adapters. Net result is consolidation,
not raw line reduction — the work concentrates in the Storage adapter and one architectural seam.

> Upstream library changes that make this fork-free are tracked separately in
> **`nanoca-feature-requests.md`**. FRs #1–#3 there are prerequisites for the preferred path below.

## The one hard problem: multi-tenancy vs. nanoca's single-tenant model

Fleet's ACME is **multi-tenant by enrollment**. Routes are `/api/mdm/acme/{identifier}/…`; each MDM
device gets a unique `path_identifier` (UUID) via `NewACMEEnrollment(hostIdentifier)` (an
`acme_enrollments` row), and every account/order/authz/challenge is scoped to it. The per-device URL
*is* the tenant key — it's embedded in the `com.apple.security.acme` MDM payload.

nanoca is **single-tenant**: `nanoca.New(...)` builds one `CA` with one fixed `WithPrefix`, and
`ca.url()` generates absolute URLs from a fixed `baseURL + prefix`. Its `Storage` is a flat,
opaque-string-keyed KV (the Badger reference impl just JSON-marshals each object). nanoca has no
enrollment dimension.

Two seams must bridge this:

1. **Storage scoping** — nanoca's `Storage` methods all take `ctx`. Fleet mounts nanoca under its
   own router, extracts `{identifier}` → resolves the `acme_enrollments` row, and injects it into
   `ctx`. The adapter scopes every query by `enrollment_id` from `ctx`. This works with nanoca
   **unchanged**.

2. **Per-enrollment URLs** — nanoca's fixed `baseURL+prefix` can't emit `/{identifier}/` URLs. This
   is the only thing nanoca cannot do as-is. Resolution (pick one, in order of preference):
   - **(A, preferred) Small upstream nanoca change** (`nanoca-feature-requests.md` FR #1): add a
     `WithURLBuilder(func(ctx) (base, prefix string))` option so `ca.url()`/`extractPathSegment`
     derive the prefix from `ctx`. ~30 LoC in nanoca, keeps a single mounted `CA`.
   - **(B, no-fork) Per-enrollment CA cache**: build one `nanoca.CA` per enrollment with
     `WithPrefix("/api/mdm/acme/<identifier>")`, cached by identifier (`lru`/`sync.Map`). The CA is
     cheap (holds interfaces, not connections). Mount a parent handler that resolves identifier →
     CA → `ca.Handler().ServeHTTP`.

   Decide A vs B before implementation — it changes the wiring shim but **not** the Storage adapter.

## Storage adapter (the centerpiece)

Package: `server/mdm/acme/nanocastore` (new). Implements `nanoca.Storage`. Strategy mirrors nanoca's
proven Badger backend: **store each entity as a JSON blob**, extracting only the columns nanoca looks
up by. This minimizes mapping bugs (Order/Authz/Challenge carry fields Fleet's normalized tables
lack — `Expires`, `NotBefore/After`, `Error *Problem`, `Validated`, `Attestation map`, challenge
`URL`/`KeyAuth`, account `Status`/`Contact`). A blob avoids re-modeling all of these.

### Schema (one new migration, `make migration name=AddNanocaACMEStore`)

Reuse `acme_enrollments` (tenant) and `identity_certificates` (issued certs). Add blob tables:

```sql
CREATE TABLE acme_nanoca_accounts (
  enrollment_id  INT UNSIGNED NOT NULL,
  account_id     VARCHAR(64)  NOT NULL,   -- nanoca opaque ID
  key_thumbprint VARCHAR(64)  NOT NULL,   -- index for GetAccountByKey
  data           JSON         NOT NULL,   -- json.Marshal(*nanoca.Account)
  PRIMARY KEY (enrollment_id, account_id),
  UNIQUE KEY  uk_thumbprint (enrollment_id, key_thumbprint),
  FOREIGN KEY (enrollment_id) REFERENCES acme_enrollments(id) ON DELETE CASCADE
);

CREATE TABLE acme_nanoca_orders (
  enrollment_id INT UNSIGNED NOT NULL,
  order_id      VARCHAR(64)  NOT NULL,
  account_id    VARCHAR(64)  NOT NULL,    -- index for GetOrdersByAccount
  data          JSON         NOT NULL,
  PRIMARY KEY (enrollment_id, order_id),
  KEY by_account (enrollment_id, account_id),
  FOREIGN KEY (enrollment_id) REFERENCES acme_enrollments(id) ON DELETE CASCADE
);

CREATE TABLE acme_nanoca_authorizations (
  enrollment_id INT UNSIGNED NOT NULL,
  authz_id      VARCHAR(64)  NOT NULL,
  data          JSON         NOT NULL,
  PRIMARY KEY (enrollment_id, authz_id),
  FOREIGN KEY (enrollment_id) REFERENCES acme_enrollments(id) ON DELETE CASCADE
);

CREATE TABLE acme_nanoca_challenges (
  enrollment_id INT UNSIGNED NOT NULL,
  challenge_id  VARCHAR(64)  NOT NULL,
  status        VARCHAR(16)  NOT NULL,    -- enables atomic CAS on status transitions
  data          JSON         NOT NULL,
  PRIMARY KEY (enrollment_id, challenge_id),
  FOREIGN KEY (enrollment_id) REFERENCES acme_enrollments(id) ON DELETE CASCADE
);
```

- **IDs**: generate opaque IDs in the adapter (`uuid.NewString()` or nanoca's `randomID`), stored in
  the `*_id` VARCHARs; these are the strings nanoca round-trips.
- **Nonces**: do **not** add a table. nanoca's `CreateNonce`/`ConsumeNonce(value, expiry)` map
  directly onto Fleet's existing Redis nonce store (`server/mdm/acme/internal/redis_nonces_store`).
  Wrap it to return `nanoca.ErrNonceNotFound` / `nanoca.ErrNonceExpired` (the only storage sentinels
  nanoca's handler branches on — see nanoca `handlers.go:37-38`).
- **Certificates**: `CreateCertificate`/`GetCertificate` map to `identity_certificates` (serial +
  DER), and set `acme_orders.issued_certificate_serial`. Reuse the existing serial allocation
  (`identity_serials`) already used by `scepdepot.Signer`.

### `nanoca.Storage` → adapter method mapping

| nanoca method | adapter impl |
|---|---|
| `CreateNonce` / `ConsumeNonce` | Redis store; `ConsumeNonce` = atomic GETDEL + expiry check |
| `CreateAccount` / `UpdateAccount` | upsert blob, scoped by `enrollment_id` from ctx |
| `GetAccount` / `GetAccountByKey` | SELECT by `(enrollment_id, account_id)` / `(enrollment_id, key_thumbprint)` |
| `CreateOrder` / `UpdateOrder` / `GetOrder` | blob by `(enrollment_id, order_id)` |
| `GetOrdersByAccount` | SELECT WHERE `(enrollment_id, account_id)` |
| `Create/Get/UpdateAuthorization` | blob by `(enrollment_id, authz_id)` |
| `CreateChallenge` / `GetChallenge` | blob by `(enrollment_id, challenge_id)` |
| `SetChallengeProcessing/Valid/Invalid` | `UPDATE … SET data=?, status=? WHERE id=? AND status=?` (CAS; mirror badger's `expectedStatus` guard) |
| `CreateCertificate` / `GetCertificate` | `identity_certificates` + order serial link |
| `Close` | no-op (Fleet owns the pool) |

Follow Fleet datastore conventions: `Datastore{...}` over `platform_mysql.DBConnections`,
`writer(ctx)`/`reader(ctx)`, `ctxerr.Wrap`, `tracer.Start`. Use the existing `internal/mysql` files
as the style reference; most can be deleted and a few SQL helpers lifted.

## Other adapters (small)

- **`CertificateIssuer`** — wrap the existing `scepdepot.NewSigner(...)` from `serve.go:613`.
  nanoca's `IssueCertificate(csr, []*DeviceInfo)` vs Fleet's `SignCSR(ctx, csr)`: thin shim calls
  `SignCSR`. **Verify SAN parity** — nanoca's `issuers/inprocess` adds a `permanent-identifier` SAN
  from `DeviceInfo` via `certutil`; confirm Fleet's current issued cert profile (key usage, validity,
  SANs) matches byte-for-byte (see Risks).
- **`Authorizer`** — implement `Authorize(ctx, *DeviceInfo)` calling the existing
  `IsDEPEnrolled(ctx, serial)` (today in `acmeacl.FleetDatastoreAdapter`). Do **not** use nanoca's
  `authorizers/abm` (that hits the ABM API directly; Fleet gates on DEP assignment).
- **`AttestationVerifier`** — use nanoca's `verifiers/apple` as-is (same root CA + OIDs as Fleet's
  `challenge.go`). Register via `WithVerifier`.
- **`IssuanceObserver`** — bridge to Fleet slog (`InfoContext`) for the audit/inventory side-effects
  Fleet's `challenge.go` does today; register via `WithObserver`.

## Wiring (`cmd/fleet/serve.go`)

Replace `createACMEServiceModule` (`serve.go:1065-1069`) and the `acme_bootstrap.New(...)` call:

```go
store  := nanocastore.New(dbConns, redisPool, logger)
issuer := nanocaIssuer{signer: scepdepot.NewSigner(scepStorage, ...)} // existing signer
authz  := nanocaAuthorizer{ds: ds}                                    // IsDEPEnrolled
ca, _ := nanoca.New(logger, issuer, authz, store, appCfg.MDMUrl(),
    nanoca.WithVerifier(appleverifier.New()),
    nanoca.WithObserver(fleetObserver{logger}),
    /* + WithURLBuilder (FR #1, option A) */)
// mount under /api/mdm/acme/{identifier}: middleware resolves identifier->enrollment into ctx,
// then delegates to ca.Handler() (option A) or the per-enrollment CA cache (option B).
```

Keep `NewACMEEnrollment` (the `acme_enrollments` writer) — nanoca does not own enrollment creation;
Fleet still mints `path_identifier`s when generating the MDM ACME payload.

Add `github.com/brandonweeks/nanoca` to `go.mod` (go 1.26, matches Fleet; deps already vendored:
smallstep/pkcs7, fxamacker/cbor, go-jose, micromdm/nanomdm). Given it's security-critical, pin to a
tagged commit and consider vendoring/forking under the Fleet org.

## Files

- **New**: `server/mdm/acme/nanocastore/*.go` (Storage adapter), migration
  `…/migrations/tables/<ts>_AddNanocaACMEStore.go`, issuer/authorizer/observer shims in `serve.go`
  (or a small `server/acl/acmeacl` update).
- **Deleted**: `server/mdm/acme/internal/service/*`, `server/mdm/acme/api/*`,
  `server/mdm/acme/internal/types/*`, most of `server/mdm/acme/internal/mysql/*` (keep enrollment
  writer), `server/mdm/acme/bootstrap`, `providers.go`.
- **Kept**: `acme_enrollments` + enrollment creation, `redis_nonces_store`, `identity_certificates`,
  the SCEP signer.
- **Untouched** (out of scope): all SCEP/WSTEP/external-CA code.

## Phased execution

1. **Spike / decide seam**: prototype `nanocastore` against an in-memory enrollment; choose URL
   option A (upstream `WithURLBuilder`) vs B (per-enrollment CA cache).
2. **Migration + Storage adapter**: tables + full `nanoca.Storage` impl + unit tests (port
   `internal/mysql/*_test.go`; assert CAS semantics on challenge transitions).
3. **Issuer/authorizer/verifier/observer adapters** + SAN/profile parity check vs current output.
4. **Wire `serve.go`** behind a config flag (e.g. `mdm.acme_use_nanoca`); run old and new side by
   side for one release.
5. **Cut over + delete** the duplicate `service`/`api`/`types` once parity is proven; remove flag.

## Verification

- `MYSQL_TEST=1 REDIS_TEST=1 go test ./server/mdm/acme/...` — port the existing ACME integration
  suite (`server/mdm/acme/internal/tests/integration_test.go`) to drive the nanoca-backed handler;
  it already exercises directory→account→order→authz→challenge(attest)→finalize→download.
- **Cert diff**: capture an issued cert from the current server and from the nanoca path for the same
  CSR; diff DER fields (subject, SANs, key usage, EKU, validity). Must match.
- **Attestation E2E**: enroll a real DEP-assigned, attested Apple device end-to-end; confirm a
  non-DEP serial is rejected (authorizer) and a stale nonce is rejected (verifier/nonce store).
- `make lint-go-incremental`, `go test ./server/service/` (mock-init guard per CLAUDE.md), and run
  the migration against `make db-reset`.

## Risks

1. **URL seam** (above) — the only true blocker; resolve via option A or B before building wiring.
2. **Cert profile drift** — nanoca's `inprocess` issuer is bypassed (Fleet keeps `scepdepot.Signer`),
   but verify SAN construction parity since attestation-derived SANs differ in source.
3. **Storage sentinels** — ensure nonce errors map to `nanoca.ErrNonceNotFound`/`ErrNonceExpired`;
   audit nanoca `handlers.go` for any other `errors.Is` checks before finalizing the adapter
   (addressed by FR #2).
4. **Security ownership** — moves attestation validation to an external repo; pin/vendor/fork.
5. **Data migration** — in-flight ACME orders in the old `acme_*` tables won't carry over to the blob
   tables; the flagged dual-run + short ACME order TTLs make this a non-issue if cutover waits one
   order lifetime.
