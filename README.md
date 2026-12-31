# lib-license

> Offline-verifiable Ed25519 licence keys for paid software.

Shared infrastructure for the VENTURES products — not a product itself.

## Why offline

A licence *server* is infrastructure somebody must keep alive, pay for and patch.
When it dies, every paying customer is locked out of software they already bought.

These licences verify **inside the app**, using only a public key compiled into it.
No network call, no server, no domain, no maintainer. A licence issued today still
works in twenty years on a machine that has never been online — which is the point:
the product keeps serving the people who paid for it after everything else goes dark.

## Issue a licence without writing code

```bash
node bin/license.js keygen                          # once per product
node bin/license.js issue my-app buyer@example.com  # perpetual licence
node bin/license.js issue my-app buyer@example.com 14   # 14-day trial
node bin/license.js verify my-app <key>             # check a key a customer sent
```

`issue` prints **only the key** on stdout, so `... > key.txt` works. The human-readable
summary and short code go to stderr.

## Use it in a product

```js
import { verifyLicense } from 'lib-license';
const PUBLIC_KEY = `-----BEGIN PUBLIC KEY-----\n...`;   // safe to ship
const r = verifyLicense({ publicKey: PUBLIC_KEY, license: userKey, product: 'my-app' });
if (!r.valid) showUnlicensedState(r.reason);
// reason: bad_signature | wrong_product | expired | malformed | unsupported_version
// r.license is present ONLY when r.valid is true. On 'expired' you also get r.expiredAt.
```

### Three rules the API enforces for you

1. **`product` is required.** Without it a licence issued for the cheapest product in
   the programme would unlock the dearest one. Passing `undefined`, `''`, `null` or `0`
   throws a `TypeError` rather than silently skipping the check. If you genuinely want to
   read a licence for any product (support tooling only), call `inspectLicense` — never
   to gate a feature.
2. **A licence has exactly one canonical string.** Padding, standard-base64 characters,
   embedded whitespace, extra `.segments` and signatures whose unused trailing bits
   differ are all rejected, so one issued key cannot be rewritten into unlimited distinct
   strings that all verify. Surrounding whitespace and a BOM are trimmed, because
   customers paste keys out of email.
3. **A bad clock argument throws instead of failing open.** `now` must be milliseconds
   (or a `Date`). `null`, `NaN`, a date string, or seconds-instead-of-milliseconds all
   used to disable expiry entirely; they now throw.

### What this does NOT do

Offline licensing has hard limits, and the products built on it should assume them:

- **No machine binding.** A key verifies on any machine. `seats` is recorded in the
  payload but nothing counts activations — there is no server to count them with.
- **No revocation.** A leaked key cannot be killed. The only remedy is rotating the
  issuer key and re-issuing (see RUNBOOK).
- **No trusted clock.** A customer who sets their system clock back revives an expired
  trial. That is inherent to verifying offline; price trials accordingly.

## The one rule

**Back up `.keys/issuer.private.pem` offline.** Lose it and you can never issue another
licence (existing ones keep working). Leak it and anyone can mint licences for free.
It belongs in the password vault described in `00-OPS/SUCCESSION-TECHNICAL.md`.

## Tests

`npm test` — 28 tests covering forgery, tampering, cross-product reuse, expiry,
perpetual validity 20 years out, malformed input, and the adversarial regression set:
token malleability (padding / base64 confusion / appended segments / trailing-bit
flips), exhaustive single-character mutation, truncation at every length, clock-argument
abuse, prototype-pollution keys in the payload, non-numeric `exp` failing closed, and
nonsense trial durations.
