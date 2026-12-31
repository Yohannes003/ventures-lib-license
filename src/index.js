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
 */
import { generateKeyPairSync, sign, verify, createPublicKey, createPrivateKey } from 'node:crypto';

const b64u = (buf) => Buffer.from(buf).toString('base64url');
const unb64u = (str) => Buffer.from(str, 'base64url');

/** Generate an issuer keypair. Run once per product; store privateKey offline. */
export function generateIssuerKeys() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return {
    publicKey: publicKey.export({ type: 'spki', format: 'pem' }),
    privateKey: privateKey.export({ type: 'pkcs8', format: 'pem' }),
  };
}

/**
 * Issue a license.
 * @param {object} o
 * @param {string} o.privateKey  PEM private key
 * @param {string} o.product     product id the license is valid for
 * @param {string} o.email       buyer email (binds the licence to a human)
 * @param {string} [o.orderId]   payment processor order id, for support lookups
 * @param {number} [o.days]      validity in days; omit for a perpetual licence
 * @param {number} [o.seats=1]
 */
export function issueLicense({ privateKey, product, email, orderId, days, seats = 1 }) {
  if (!privateKey || !product || !email) throw new Error('privateKey, product and email are required');
  const payload = {
    v: 1, product, email: String(email).trim().toLowerCase(), seats,
    iat: Math.floor(Date.now() / 1000),
    ...(orderId ? { oid: orderId } : {}),
    ...(days ? { exp: Math.floor(Date.now() / 1000) + days * 86400 } : {}),
  };
  const body = b64u(JSON.stringify(payload));
  const sig = b64u(sign(null, Buffer.from(body), createPrivateKey(privateKey)));
  return `${body}.${sig}`;
}

/**
 * Verify a license offline.
 * @returns {{valid:boolean, reason?:string, license?:object}}
 */
export function verifyLicense({ publicKey, license, product, now = Date.now() }) {
  if (typeof license !== 'string' || !license.includes('.')) {
    return { valid: false, reason: 'malformed' };
  }
  const [body, sig] = license.split('.');
  if (!body || !sig) return { valid: false, reason: 'malformed' };

  let ok = false;
  try {
    ok = verify(null, Buffer.from(body), createPublicKey(publicKey), unb64u(sig));
  } catch {
    return { valid: false, reason: 'malformed' };
  }
  if (!ok) return { valid: false, reason: 'bad_signature' };

  let payload;
  try { payload = JSON.parse(unb64u(body).toString('utf8')); }
  catch { return { valid: false, reason: 'malformed' }; }

  if (product && payload.product !== product) return { valid: false, reason: 'wrong_product' };
  if (payload.exp && now / 1000 > payload.exp) return { valid: false, reason: 'expired', license: payload };
  return { valid: true, license: payload };
}

/** Human-readable key for emails/receipts: XXXX-XXXX-XXXX-XXXX from the signature. */
export function shortCode(license) {
  const sig = license.split('.')[1] ?? '';
  const s = sig.replace(/[^A-Za-z0-9]/g, '').toUpperCase();
  return (s.slice(0, 16).match(/.{1,4}/g) || []).join('-');
}
