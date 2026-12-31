# RUNBOOK — lib-license

## What breaks first
1. **The private key is lost.** You can no longer issue licences. Existing customers are
   fine. Recovery: generate new keys, ship an app update with the new public key, re-issue
   to every customer from your order records. Painful. Back the key up.
2. **The private key leaks.** Anyone can mint free licences. Recovery: same as above, plus
   the old public key must be removed from the app.
3. Nothing else. There is no server to go down.

## How to run it
`npm test` — needs Node 18+ and nothing else. No network, no accounts, no services.

## Hosting cost
**$0/month.** There is no hosting.

## Secrets
`.keys/issuer.private.pem`, mode 600, git-ignored. Back up to the password vault
and to an offline drive. The *public* key is safe to publish anywhere.

## Monthly maintenance
None. Check once a year that Node still runs the tests.

## Fulfilling an order by hand (for a non-technical person)
1. Open Terminal in this folder.
2. `node bin/license.js issue <product> <customer-email>`
3. Copy the long key it prints and email it to the customer.
That is the whole job.
