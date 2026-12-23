# Proposed nanoca changes for Fleet integration

These are upstream changes to [`nanoca`](https://github.com/brandonweeks/nanoca) that make it a clean
fit for Fleet — and for any multi-tenant or external-storage host — without forking. They are derived
from the Fleet ACME migration (see `nanoca-migration-plan.md`).

Context: Fleet currently has its own duplicate ACME + Apple-attestation server at `server/mdm/acme/`.
The plan replaces it with nanoca, keeping Fleet's MySQL/Redis persistence behind a `nanoca.Storage`
adapter. The FRs below are what surfaced while mapping Fleet onto nanoca's interfaces.

**FRs #1–#3 are prerequisites for a fork-free integration. #4–#7 are quality-of-life.**
All are small and backward-compatible **except #3** (an interface signature change — best done now,
before nanoca has external consumers).

---

## FR #1 — Context-derived URLs for multi-tenancy (blocker)

**Problem.** `ca.url()` and `ca.extractPathSegment()` build absolute URLs from a fixed `baseURL +
prefix` set once in `New()`. Fleet serves a distinct ACME directory per device enrollment at
`/api/mdm/acme/{identifier}/…` — the per-device URL is the tenant key embedded in Apple's
`com.apple.security.acme` MDM payload. A single fixed prefix cannot express this.

**Proposal.** Add an option to derive the base URL / prefix from the request context:

```go
// WithURLBuilder lets the host compute the base URL and path prefix per request,
// e.g. to serve a distinct ACME directory per tenant. When set, it takes precedence
// over the static baseURL/WithPrefix values.
func WithURLBuilder(fn func(ctx context.Context) (baseURL, prefix string, err error)) Option
```

`ca.url()` and `extractPathSegment()` call the builder (falling back to the static values when unset).
Lets a single mounted `CA` serve all tenants. ~30 LoC, fully backward-compatible.

**Without it**, hosts must run a per-tenant `CA` cache (one `nanoca.New` per tenant with a distinct
`WithPrefix`) — workable but wasteful and awkward to mount.

---

## FR #2 — Typed storage sentinel errors

**Problem.** nanoca exports only `ErrNonceNotFound` / `ErrNonceExpired` (`handlers.go`). The Badger
backend returns ad-hoc `errors.New("account not found")`, `"order not found"`, etc. An external
`Storage` implementation has no contract for signaling "not found," and the handler cannot reliably
map a miss to the correct ACME problem document (e.g. `404 / urn:ietf:params:acme:error:accountDoesNotExist`
vs a `500`).

**Proposal.** Export sentinels and have the handler `errors.Is` on them:

```go
var (
    ErrAccountNotFound       = errors.New("account not found")
    ErrOrderNotFound         = errors.New("order not found")
    ErrAuthorizationNotFound = errors.New("authorization not found")
    ErrChallengeNotFound     = errors.New("challenge not found")
    ErrCertificateNotFound   = errors.New("certificate not found")
)
```

Document them as the `Storage` contract and update the Badger backend to return them. Backward-
compatible.

---

## FR #3 — `context.Context` on `CertificateIssuer`

**Problem.** `IssueCertificate(csr *x509.CertificateRequest, deviceInfos []*DeviceInfo)` takes no
context. Issuers that allocate serials from a database, emit tracing spans, or honor cancellation
(Fleet's `scepdepot.Signer` does all three) must smuggle in a background context.

**Proposal.**

```go
type CertificateIssuer interface {
    IssueCertificate(ctx context.Context, csr *x509.CertificateRequest, deviceInfos []*DeviceInfo) (*Certificate, error)
}
```

The one breaking change here — worth making before nanoca has external consumers. Update
`issuers/inprocess` accordingly.

---

## FR #4 — Split nonce storage from ACME-object storage

**Problem.** The single `Storage` interface bundles `CreateNonce` / `ConsumeNonce` with the
account/order/authz/challenge/certificate operations. Fleet keeps nonces in **Redis** (short-lived,
high-churn) and ACME objects in **MySQL**. One adapter is forced to front two backends.

**Proposal.** Split into composable interfaces:

```go
type NonceStore interface {
    CreateNonce(ctx context.Context, nonce *Nonce) error
    ConsumeNonce(ctx context.Context, value string, expiry time.Duration) (*Nonce, error)
}
// Storage drops the two nonce methods.
```

Provide it via `New(...)` or a `WithNonceStore(NonceStore)` option (defaulting to the same backend for
single-store hosts, preserving current behavior).

---

## FR #5 — Configurable issued-cert chain

**Problem.** The download-certificate endpoint builds the chain from the in-process issuer's own
`caCert`. Fleet's CA cert/chain lives elsewhere (it already exposes `GetCACertificatePEM`) and the
signer is a separate component.

**Proposal.** Let the host supply the chain returned to clients, decoupled from the issuer:

```go
func WithCertificateChain(chain []*x509.Certificate) Option
// or a hook: func WithChainProvider(fn func(ctx context.Context) ([]*x509.Certificate, error)) Option
```

---

## FR #6 — Make `Storage.Close()` optional

**Problem.** `Storage` requires `Close() error`. When the host owns the DB/Redis pool (Fleet does),
`Close()` is a forced no-op on the adapter.

**Proposal.** Remove `Close()` from `Storage` and call it only when the backend implements
`io.Closer` (or a small `interface{ Close() error }`). Backward-compatible for existing backends.

---

## FR #7 — Tracing / metrics hooks (nice-to-have)

**Problem.** nanoca uses `slog` (good — matches Fleet). But Fleet wraps server operations in OpenTelemetry
spans; ACME calls would be opaque in traces.

**Proposal.** An optional hook to wrap handler/storage operations in a span (or simply document that
hosts can wrap the `http.Handler` and the `Storage` impl themselves). The existing `IssuanceObserver`
already covers the audit/event side, so this is the lowest-priority item.

---

## Summary

| FR | Change | Breaking? | Needed for Fleet |
|----|--------|-----------|------------------|
| #1 | `WithURLBuilder` (per-tenant URLs) | No | **Yes (blocker)** |
| #2 | Exported storage `ErrXNotFound` sentinels | No | **Yes** |
| #3 | `ctx` on `CertificateIssuer.IssueCertificate` | **Yes** | **Yes** |
| #4 | Split `NonceStore` from `Storage` | No (with default) | Strongly preferred |
| #5 | Configurable issued-cert chain | No | Preferred |
| #6 | Optional `Storage.Close()` | No | Minor |
| #7 | Tracing/metrics hooks | No | Minor |
