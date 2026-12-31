# RUNBOOK — lib-license

## What breaks first
1. **The private key is lost.** You can no longer issue licences. Existing customers are
   fine. Recovery: generate new keys, ship an app update with the new public key, re-issue
   to every customer from your order records. Painful. Back the key up.
2. **The private key leaks.** Anyone can mint free licences. Recovery: same as above, plus
   the old public key must be removed from the app.
3. **A customer sets their clock back** and revives an expired trial. There is no fix
   that keeps the product offline — accept it, or make the trial feature-limited rather
   than time-limited.
4. **A customer shares their key.** Offline licences have no machine binding and no
   revocation. One key works on any number of machines. Price for it.
5. Nothing else. There is no server to go down.

## How to run it
`npm test` — needs Node 18+ and nothing else. No network, no accounts, no services.

## Hosting cost
**$0/month.** There is no hosting.

## Secrets
`.keys/issuer.private.pem`, mode 600 inside a mode-700 `.keys/`, git-ignored (verified:
no `.pem` has ever been committed on any branch). Back up to the password vault and to
an offline drive. The *public* key is safe to publish anywhere.

`bin/license.js verify` is a seller-side convenience, not a trust boundary: anyone can
point `LICENSE_KEY_DIR` at their own keypair and get `VALID`. The real boundary is
`verifyLicense()` inside the product, with the public key compiled into the binary.

## Monthly maintenance
None. Check once a year that Node still runs the tests.

## Fulfilling an order by hand (for a non-technical person)
1. Open Terminal in this folder.
2. `node bin/license.js issue <product> <customer-email>`
3. Copy the long key it prints and email it to the customer.
That is the whole job.

For a trial, add the number of days: `node bin/license.js issue <product> <email> 14`.
Anything that is not a whole number of days is refused — it used to be accepted and
quietly issued a **perpetual** licence, which gives the product away.
