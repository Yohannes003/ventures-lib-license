#!/usr/bin/env node
/**
 * license — issue and check licence keys without writing any code.
 * Written so a non-technical person can fulfil an order by hand.
 *
 *   node bin/license.js keygen                         > create your keys (once per product)
 *   node bin/license.js issue <product> <email> [days] > make a key for a customer
 *   node bin/license.js verify <product> <key>         > check a key a customer sent you
 */
import { readFileSync, writeFileSync, existsSync, mkdirSync, chmodSync } from 'node:fs';
import { join } from 'node:path';
import { generateIssuerKeys, issueLicense, verifyLicense, shortCode } from '../src/index.js';

const KEYS = process.env.LICENSE_KEY_DIR || join(process.cwd(), '.keys');
const priv = join(KEYS, 'issuer.private.pem');
const pub = join(KEYS, 'issuer.public.pem');
const [cmd, ...args] = process.argv.slice(2);
const die = (m) => { console.error(`error: ${m}`); process.exit(1); };

if (cmd === 'keygen') {
  if (existsSync(priv)) die(`${priv} already exists. Refusing to overwrite — that would invalidate your ability to issue new keys. Delete it deliberately if you really mean to.`);
  mkdirSync(KEYS, { recursive: true });
  const k = generateIssuerKeys();
  writeFileSync(priv, k.privateKey); chmodSync(priv, 0o600);
  writeFileSync(pub, k.publicKey);
  console.log(`Created:\n  ${priv}  <- SECRET. Back this up offline. Never commit it.\n  ${pub}   <- paste this into your app`);
} else if (cmd === 'issue') {
  const [product, email, days] = args;
  if (!product || !email) die('usage: issue <product> <email> [days]');
  if (!existsSync(priv)) die(`no issuer key at ${priv} — run "keygen" first`);
  const lic = issueLicense({ privateKey: readFileSync(priv, 'utf8'), product, email, days: days ? Number(days) : undefined });
  // Human-facing text goes to stderr so stdout is ONLY the licence key —
  // that is what makes `issue ... > key.txt` and shell capture work.
  console.error(`\nLicence for ${email} (${product})${days ? `, valid ${days} days` : ', perpetual'}`);
  console.error(`Short code (for the receipt email): ${shortCode(lic)}\n`);
  console.log(lic);
} else if (cmd === 'verify') {
  const [product, lic] = args;
  if (!product || !lic) die('usage: verify <product> <key>');
  if (!existsSync(pub)) die(`no public key at ${pub}`);
  const r = verifyLicense({ publicKey: readFileSync(pub, 'utf8'), license: lic, product });
  if (r.valid) {
    console.log(`VALID — ${r.license.email}, issued ${new Date(r.license.iat * 1000).toISOString().slice(0, 10)}${r.license.exp ? `, expires ${new Date(r.license.exp * 1000).toISOString().slice(0, 10)}` : ', perpetual'}`);
  } else {
    console.log(`NOT VALID — ${r.reason}`);
    process.exit(2);
  }
} else {
  console.log(readFileSync(new URL(import.meta.url)).toString().split('*/')[0].split('/**')[1].replace(/^\s*\*ced?/gm, '').replace(/^\s*\* ?/gm, ''));
}
