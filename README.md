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
if (!r.valid) showUnlicensedState(r.reason);   // bad_signature | wrong_product | expired | malformed
```

## The one rule

**Back up `.keys/issuer.private.pem` offline.** Lose it and you can never issue another
licence (existing ones keep working). Leak it and anyone can mint licences for free.
It belongs in the password vault described in `00-OPS/SUCCESSION-TECHNICAL.md`.

## Tests

`npm test` — 10 tests covering forgery, tampering, cross-product reuse, expiry,
perpetual validity 20 years out, and malformed input.
