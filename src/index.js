/**
 * Offline-verifiable license keys (Ed25519).
 *
 * Why offline: a license SERVER is infrastructure someone must keep alive, pay for,
 * and patch. If it dies, every paying customer is locked out of software they bought.
 * These licenses verify inside the app using only a public key compiled into the
 * binary. They keep working with no servers, no domain, and no maintainer.
 *
 * Keep the PRIVATE key offline and backed up. Lose it and you cannot issue new
 * licenses (existing ones keep working). Leak it and anyone can mint licenses.
 *
 * Token format (v1):   base64url(JSON payload) "." base64url(64-byte Ed25519 sig)
 * The signature covers the base64url BODY TEXT, not a re-serialised object, so there
 * is no canonicalisation gap: any change to the body changes the bytes that were signed.
 *
 * Parsing is deliberately STRICT. A licence has exactly one canonical string form.
 * Padding, standard-base64 characters, embedded whitespace, extra "." segments and
 * signatures whose unused trailing bits differ are all rejected, so one issued licence
 * cannot be rewritten into unlimited distinct strings that all verify (which would
 * defeat any dedupe/activation counting a product builds on top).
 */
import { generateKeyPairSync, sign, verify, createPublicKey, createPrivateKey } from 'node:crypto';

const b64u = (buf) => Buffer.from(buf).toString('base64url');
const unb64u = (str) => Buffer.from(str, 'base64url');

const SIG_BYTES = 64;                       // Ed25519 signature length
const SIG_CHARS = 86;                       // base64url of 64 bytes, unpadded
const B64URL = /^[A-Za-z0-9_-]+$/;
const TOKEN = /^([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)$/;
const CONTROL = /[\u0000-\u001F\u007F\u2028\u2029]/;   // NUL, newlines, separators
const RESERVED_KEYS = ['__proto__', 'constructor', 'prototype'];
const FORMAT_VERSION = 1;
/** A v1 licence is ~200 bytes. 8 KiB is 40x headroom and bounds the work an
 *  attacker can make a customer's app do with one paste. */
const MAX_TOKEN_CHARS = 8192;
const MAX_DAYS = 36500;                     // 100 years; keeps exp inside a sane Date range
/** Below this, a millisecond timestamp would be before 1973 — almost certainly seconds. */
const MS_FLOOR = 1e11;
/** Latest epoch-second a Date can render (year 9999). Beyond this, downstream
 *  `new Date(exp*1000).toISOString()` throws RangeError in the consuming app. */
const MAX_EPOCH_SECONDS = 253402300799;

/** Generate an issuer keypair. Run once per product; store privateKey offline. */
export function generateIssuerKeys() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return {
    publicKey: publicKey.export({ type: 'spki', format: 'pem' }),
    privateKey: privateKey.export({ type: 'pkcs8', format: 'pem' }),
  };
}

function requireText(value, name, { max = 512 } = {}) {
  if (typeof value !== 'string') throw new TypeError(`${name} must be a string`);
  const s = value.trim();
  if (!s) throw new TypeError(`${name} must not be empty`);
  if (s.length > max) throw new TypeError(`${name} must be at most ${max} characters`);
  if (CONTROL.test(s)) throw new TypeError(`${name} must not contain control characters`);
  return s;
}

/**
 * Issue a license.
 * @param {object} o
 * @param {string} o.privateKey  PEM private key
 * @param {string} o.product     product id the license is valid for
 * @param {string} o.email       buyer email (binds the licence to a human)
 * @param {string} [o.orderId]   payment processor order id, for support lookups
 * @param {number} [o.days]      validity in days (integer >= 1); omit for a perpetual licence
 * @param {number} [o.seats=1]
 * @throws {TypeError} on any invalid field — issuing is an offline, operator-driven act,
 *   so a bad argument must be loud. Silently turning `days: "seven"` into a PERPETUAL
 *   licence is a revenue bug, not a rounding error.
 */
export function issueLicense({ privateKey, product, email, orderId, days, seats = 1 }) {
  if (!privateKey) throw new TypeError('privateKey is required');
  const productId = requireText(product, 'product', { max: 128 });
  const buyer = requireText(email, 'email', { max: 254 }).normalize('NFKC').toLowerCase();

  if (!Number.isInteger(seats) || seats < 1 || seats > 1e6) {
    throw new TypeError(`seats must be an integer between 1 and 1000000 (got ${JSON.stringify(seats)})`);
  }
  if (days !== undefined && days !== null) {
    if (!Number.isInteger(days) || days < 1 || days > MAX_DAYS) {
      throw new TypeError(
        `days must be an integer between 1 and ${MAX_DAYS}, or omitted for a perpetual licence (got ${JSON.stringify(days)})`,
      );
    }
  }
  if (orderId !== undefined && orderId !== null) requireText(orderId, 'orderId', { max: 128 });

  const iat = Math.floor(Date.now() / 1000);
  const payload = {
    v: FORMAT_VERSION, product: productId, email: buyer, seats, iat,
    ...(orderId ? { oid: requireText(orderId, 'orderId', { max: 128 }) } : {}),
    ...(days ? { exp: iat + days * 86400 } : {}),
  };
  const body = b64u(JSON.stringify(payload));
  const sig = b64u(sign(null, Buffer.from(body), createPrivateKey(privateKey)));
  return `${body}.${sig}`;
}

/**
 * Split a licence string into its canonical parts.
 * Returns null for anything that is not EXACTLY one canonical token.
 * Leading/trailing whitespace and a UTF-8 BOM are stripped first, because customers
 * paste keys out of emails — but nothing inside the token is tolerated.
 */
function parseToken(license) {
  if (typeof license !== 'string') return null;
  if (license.length > MAX_TOKEN_CHARS) return null;     // bounded work on untrusted input
  const trimmed = license.replace(/^\uFEFF/, '').trim();
  const m = TOKEN.exec(trimmed);
  if (!m) return null;
  const [, body, sig] = m;
  if (sig.length !== SIG_CHARS) return null;
  const sigBytes = unb64u(sig);
  if (sigBytes.length !== SIG_BYTES) return null;
  // Reject non-canonical encodings (e.g. a differing final character whose spare
  // bits are ignored by the decoder) by requiring an exact round-trip.
  if (b64u(sigBytes) !== sig) return null;
  if (!B64URL.test(body)) return null;
  return { body, sig, sigBytes, token: `${body}.${sig}` };
}

function normaliseNow(now) {
  const n = now instanceof Date ? now.getTime() : now;
  if (typeof n !== 'number' || !Number.isFinite(n) || n < 0) {
    throw new TypeError(`now must be a finite millisecond timestamp or a Date (got ${JSON.stringify(now)})`);
  }
  if (n > 0 && n < MS_FLOOR) {
    throw new TypeError(`now looks like SECONDS (${n}); it must be MILLISECONDS since the epoch`);
  }
  return n;
}

/**
 * Verify a license offline.
 *
 * @param {object} o
 * @param {string} o.publicKey  the issuer public key, compiled into your app
 * @param {string} o.license    the licence string the customer gave you
 * @param {string} o.product    REQUIRED product id. Verifying without it would accept a
 *   licence issued for any other product in the programme; it is not optional.
 *   Use `inspectLicense` if you deliberately want to read a licence for any product.
 * @param {number|Date} [o.now] milliseconds since the epoch (NOT seconds)
 * @returns {{valid:boolean, reason?:string, license?:object, expiredAt?:number}}
 *   `license` is present ONLY when `valid` is true, so `if (r.license)` cannot
 *   accidentally unlock an expired or forged key.
 *   reason: malformed | bad_signature | wrong_product | expired | unsupported_version
 * @throws {TypeError} if `product` or `now` is not usable — those are caller bugs,
 *   never attacker input, and must not fail open.
 */
export function verifyLicense({ publicKey, license, product, now = Date.now() }) {
  const expectProduct = requireText(product, 'product', { max: 128 });
  return verifyInternal({ publicKey, license, product: expectProduct, now });
}

/**
 * Read a licence without binding it to a product. For support tooling only —
 * NEVER use this to gate a feature.
 */
export function inspectLicense({ publicKey, license, now = Date.now() }) {
  return verifyInternal({ publicKey, license, product: null, now });
}

function verifyInternal({ publicKey, license, product, now }) {
  const at = normaliseNow(now);
  const parts = parseToken(license);
  if (!parts) return { valid: false, reason: 'malformed' };

  let ok = false;
  try {
    ok = verify(null, Buffer.from(parts.body), createPublicKey(publicKey), parts.sigBytes);
  } catch {
    return { valid: false, reason: 'malformed' };
  }
  if (!ok) return { valid: false, reason: 'bad_signature' };

  let payload;
  try { payload = JSON.parse(unb64u(parts.body).toString('utf8')); }
  catch { return { valid: false, reason: 'malformed' }; }

  // Everything below here is signed data, so it cannot be attacker-controlled without
  // the private key — but a malformed payload must still never crash a paying
  // customer's app, and `__proto__` in a licence is a prototype-pollution gadget for
  // any downstream code that deep-merges the result.
  if (payload === null || typeof payload !== 'object' || Array.isArray(payload)) {
    return { valid: false, reason: 'malformed' };
  }
  for (const key of RESERVED_KEYS) {
    if (Object.prototype.hasOwnProperty.call(payload, key)) return { valid: false, reason: 'malformed' };
  }
  if (payload.v !== FORMAT_VERSION) return { valid: false, reason: 'unsupported_version' };
  if (typeof payload.product !== 'string' || typeof payload.email !== 'string') {
    return { valid: false, reason: 'malformed' };
  }
  const sane = (n) => Number.isFinite(n) && n >= 0 && n <= MAX_EPOCH_SECONDS;
  if (!sane(payload.iat)) return { valid: false, reason: 'malformed' };
  // fail CLOSED: a broken or out-of-range exp must never be promoted to "perpetual",
  // and must never be handed to a consumer that will call new Date() on it.
  if (payload.exp !== undefined && !sane(payload.exp)) return { valid: false, reason: 'malformed' };

  if (product !== null && payload.product !== product) return { valid: false, reason: 'wrong_product' };
  if (payload.exp !== undefined && at / 1000 > payload.exp) {
    return { valid: false, reason: 'expired', expiredAt: payload.exp };
  }
  return { valid: true, license: payload };
}

/**
 * Human-readable key for emails/receipts: XXXX-XXXX-XXXX-XXXX from the signature.
 * Computed from the CANONICAL token, so two spellings of the same licence can never
 * print two different short codes.
 */
export function shortCode(license) {
  if (typeof license !== 'string') throw new TypeError('license must be a string');
  const parts = parseToken(license);
  if (!parts) return '';
  const s = parts.sig.replace(/[^A-Za-z0-9]/g, '').toUpperCase();
  return (s.slice(0, 16).match(/.{1,4}/g) || []).join('-');
}
