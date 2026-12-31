#!/usr/bin/env node
/**
 * license — issue and check licence keys without writing any code.
 * Written so a non-technical person can fulfil an order by hand.
 *
 *   node bin/license.js keygen                         > create your keys (once per product)
 *   node bin/license.js issue <product> <email> [days] > make a key for a customer
 *   node bin/license.js verify <product> <key>         > check a key a customer sent you
 *
 * "verify" checks a key against YOUR public key in .keys/. It is a seller-side
 * convenience, not a security boundary: anyone can point LICENSE_KEY_DIR at their own
 * keypair. The boundary is verifyLicense() inside your app, with the public key
 * compiled in.
 */
import { readFileSync, writeFileSync, existsSync, mkdirSync, chmodSync } from 'node:fs';
import { join } from 'node:path';
import { generateIssuerKeys, issueLicense, verifyLicense, shortCode } from '../src/index.js';

const KEYS = process.env.LICENSE_KEY_DIR || join(process.cwd(), '.keys');
const priv = join(KEYS, 'issuer.private.pem');
const pub = join(KEYS, 'issuer.public.pem');
const [cmd, ...args] = process.argv.slice(2);
const die = (m) => { console.error(`error: ${m}`); process.exit(1); };
const day = (secs) => {
  const d = new Date(secs * 1000);
  return Number.isFinite(d.getTime()) ? d.toISOString().slice(0, 10) : `epoch+${secs}s`;
};

/** Days must be a whole positive number. "seven", "0" and "1e20" are operator errors,
 *  and silently turning them into a PERPETUAL licence would give the product away. */
function parseDays(raw) {
  if (raw === undefined) return undefined;
  if (!/^\d+$/.test(raw)) die(`days must be a whole number of days (got "${raw}"). Omit it for a perpetual licence.`);
  const n = Number(raw);
  if (n < 1 || n > 36500) die(`days must be between 1 and 36500 (got ${n}). Omit it for a perpetual licence.`);
  return n;
}

try {
  if (cmd === 'keygen') {
    if (existsSync(priv)) die(`${priv} already exists. Refusing to overwrite — that would invalidate your ability to issue new keys. Delete it deliberately if you really mean to.`);
    mkdirSync(KEYS, { recursive: true, mode: 0o700 });
    chmodSync(KEYS, 0o700);
    const k = generateIssuerKeys();
    writeFileSync(priv, k.privateKey, { mode: 0o600 }); chmodSync(priv, 0o600);
    writeFileSync(pub, k.publicKey);
    console.log(`Created:\n  ${priv}  <- SECRET. Back this up offline. Never commit it.\n  ${pub}   <- paste this into your app`);
  } else if (cmd === 'issue') {
    const [product, email, rawDays] = args;
    if (!product || !email) die('usage: issue <product> <email> [days]');
    if (!existsSync(priv)) die(`no issuer key at ${priv} — run "keygen" first`);
    const days = parseDays(rawDays);
    const lic = issueLicense({ privateKey: readFileSync(priv, 'utf8'), product, email, days });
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
      console.log(`VALID — ${r.license.email}, issued ${day(r.license.iat)}${r.license.exp ? `, expires ${day(r.license.exp)}` : ', perpetual'}`);
    } else {
      console.log(`NOT VALID — ${r.reason}${r.expiredAt ? ` on ${day(r.expiredAt)}` : ''}`);
      process.exit(2);
    }
  } else {
    console.log(readFileSync(new URL(import.meta.url)).toString().split('*/')[0].split('/**')[1].replace(/^\s*\*ced?/gm, '').replace(/^\s*\* ?/gm, ''));
  }
} catch (e) {
  // Never dump a raw stack (or anything read out of the key file) at an operator who
  // is just trying to fulfil an order.
  die(e instanceof TypeError ? e.message : `${e.message} — check ${priv} is a valid Ed25519 PEM private key`);
}
