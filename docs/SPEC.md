# SPEC — lib-license

## Problem
A one-time-purchase product needs a way to turn a payment into something the app can
check, without anybody having to run a licence server for the next twenty years. If the
check needs a server, the product dies when the server does — and every customer who
already paid is locked out of software they own.

## In scope
- **Token format v1**: `base64url(JSON payload) "." base64url(64-byte Ed25519 signature)`.
  The signature covers the **base64url body text**, not a re-serialised object, so there
  is no canonicalisation gap to attack.
- **Payload fields**: `v` (=1), `product`, `email` (NFKC-normalised, lower-cased),
  `seats`, `iat`, optional `oid` (order id), optional `exp`. All epoch **seconds**.
- **Issuing** (`issueLicense`, `bin/license.js issue`) — operator-side, offline, with the
  private key. Invalid arguments throw; nothing is silently coerced.
- **Verification** (`verifyLicense`) — in-app, offline, public key only. Checks:
  canonical token form → signature → payload shape → format version → product →
  expiry, in that order. Nothing after the signature check is attacker-controlled.
- **Strict, canonical parsing.** One licence has exactly one valid string. Rejected:
  base64 padding, standard-base64 `+`/`/`, embedded whitespace, extra `.` segments,
  signatures not exactly 64 bytes, and signature encodings whose unused trailing bits
  differ from the issued one. Trimmed (not rejected): surrounding whitespace and a BOM,
  because customers paste keys out of email clients.
- **Fail closed.** A payload that is not a plain object, carries `__proto__` /
  `constructor` / `prototype`, has a non-numeric or out-of-range `exp` or `iat`, or
  declares an unknown `v`, is rejected — never promoted to "valid" or "perpetual".
- **Loud caller errors.** `product` and `now` are caller-supplied, never attacker-
  supplied; a bad value throws a `TypeError` rather than failing open.

## Explicitly OUT of scope
- **Machine/hardware binding.** A key verifies on any machine. `seats` is recorded for
  the record, not enforced.
- **Seat counting / activation limits.** Needs a server. There is no server.
- **Revocation.** A leaked customer key cannot be killed; a leaked *issuer* key means
  rotating the keypair and re-issuing (RUNBOOK §2).
- **A trusted clock.** Setting the system clock back revives an expired trial. Inherent
  to offline verification. Trials are a convenience, not a security control.
- **Transport.** Delivering the key to the buyer is the payment processor's job.
- **Obfuscation / anti-tamper.** A determined user can patch out the call to
  `verifyLicense` in any client-side product. This library makes licences unforgeable;
  it does not make binaries uncrackable.

## Real dependencies (NOT mocked)
- `node:crypto` Ed25519 (`generateKeyPairSync` / `sign` / `verify`) — the real primitive,
  not a stub. Node 18+.
- The real filesystem for `.keys/issuer.private.pem` (mode 600, directory 700),
  git-ignored. `LICENSE_KEY_DIR` relocates it for testing.
- Nothing else. No network, no database, no service, no account.

## Acceptance tests — each must run against the real thing
`npm test` (28 tests, `tests/license.test.js`) — every one uses a real generated Ed25519
keypair and the real sign/verify path:

1. A freshly issued licence verifies; email is normalised; defaults applied.
2. Any edit to the payload yields `bad_signature`.
3. A licence signed by a different issuer yields `bad_signature`.
4. A licence for another product yields `wrong_product`.
5. Expiry is enforced; a perpetual licence still verifies 20 years out.
6. Garbage input (including non-strings) is rejected without throwing.
7. `product` is mandatory — every falsy value throws instead of skipping the check.
8. No second string form of an issued licence verifies: padding, base64 confusion,
   internal whitespace, appended segments, trailing-bit flips, over-long signatures.
9. Exhaustive single-character mutation over the whole token finds no second valid form.
10. Truncation at every prefix length is rejected.
11. `now` as `null` / `NaN` / a string / seconds / `±Infinity` throws, not fails open.
12. A failed verification never returns a `license` object.
13. A signed scalar, array or `null` payload is `malformed`, not a crash.
14. `__proto__` / `constructor` / `prototype` in a payload is refused; `Object.prototype`
    is provably untouched afterwards.
15. A non-numeric or out-of-range `exp` fails closed instead of becoming perpetual.
16. An unknown `v` is `unsupported_version`.
17. Nonsense trial durations (`"seven"`, `0`, `-1`, `1.5`, `1e20`) throw instead of
    quietly issuing a perpetual licence.
18. 10 MB of input is rejected on a length check, and an unsigned 100k-deep JSON payload
    is rejected before anything parses it.
