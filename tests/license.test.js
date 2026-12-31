import { test } from 'node:test';
import assert from 'node:assert';
import { sign, createPrivateKey, generateKeyPairSync } from 'node:crypto';
import { generateIssuerKeys, issueLicense, verifyLicense, inspectLicense, shortCode } from '../src/index.js';

const keys = generateIssuerKeys();
const base = { privateKey: keys.privateKey, product: 'acme-app', email: 'Buyer@Example.com ' };
const V = (license, o = {}) => verifyLicense({ publicKey: keys.publicKey, license, product: 'acme-app', ...o });
const mint = (raw) => {
  const body = Buffer.from(raw).toString('base64url');
  const s = Buffer.from(sign(null, Buffer.from(body), createPrivateKey(keys.privateKey))).toString('base64url');
  return `${body}.${s}`;
};

test('a freshly issued licence verifies', () => {
  const lic = issueLicense(base);
  const r = V(lic);
  assert.equal(r.valid, true);
  assert.equal(r.license.email, 'buyer@example.com', 'email is normalised');
  assert.equal(r.license.seats, 1);
});

test('tampering with the payload is rejected', () => {
  const lic = issueLicense(base);
  const [body, sig] = lic.split('.');
  const forged = JSON.parse(Buffer.from(body, 'base64url').toString());
  forged.seats = 9999;
  const tampered = Buffer.from(JSON.stringify(forged)).toString('base64url') + '.' + sig;
  assert.equal(V(tampered).reason, 'bad_signature');
});

test('a licence from a different issuer is rejected', () => {
  const attacker = generateIssuerKeys();
  const lic = issueLicense({ ...base, privateKey: attacker.privateKey });
  assert.equal(V(lic).reason, 'bad_signature');
});

test('a licence for another product is rejected', () => {
  const lic = issueLicense(base);
  assert.equal(V(lic, { product: 'other-app' }).reason, 'wrong_product');
});

test('expiry is enforced, and perpetual licences never expire', () => {
  const trial = issueLicense({ ...base, days: 7 });
  const future = Date.now() + 8 * 86400 * 1000;
  assert.equal(V(trial, { now: future }).reason, 'expired');
  assert.equal(V(trial).valid, true, 'valid before expiry');

  const perpetual = issueLicense(base);
  const farFuture = Date.now() + 365 * 20 * 86400 * 1000;
  assert.equal(V(perpetual, { now: farFuture }).valid, true,
    'a perpetual licence still works in 20 years — this is the inheritance guarantee');
});

test('garbage input is rejected without throwing', () => {
  for (const junk of ['', 'nonsense', 'a.b', '....', null, undefined, 42, {}, [], Buffer.alloc(4)]) {
    const r = V(junk);
    assert.equal(r.valid, false);
  }
});

test('orderId is retained for support lookups', () => {
  const lic = issueLicense({ ...base, orderId: 'paddle_12345' });
  assert.equal(V(lic).license.oid, 'paddle_12345');
});

test('shortCode is stable and human-typeable', () => {
  const lic = issueLicense(base);
  const c = shortCode(lic);
  assert.match(c, /^[A-Z0-9]{4}(-[A-Z0-9]{4}){3}$/);
  assert.equal(c, shortCode(lic));
});

test('issuing without required fields throws', () => {
  assert.throws(() => issueLicense({ privateKey: keys.privateKey, product: 'x' }));
  assert.throws(() => issueLicense({ product: 'x', email: 'a@b.c' }));
});

// ---------------------------------------------------------------------------
// Regression tests for the adversarial review. Each one is a real attack that
// the library used to accept.
// ---------------------------------------------------------------------------

test('REG product is mandatory — a verifier cannot forget it and accept any product', () => {
  const lic = issueLicense(base);
  for (const product of [undefined, null, '', 0, false, NaN, 123]) {
    assert.throws(
      () => verifyLicense({ publicKey: keys.publicKey, license: lic, product }),
      TypeError,
      `product=${JSON.stringify(product)} must throw, not silently skip the product check`,
    );
  }
  // the deliberate escape hatch is a separate, differently-named function
  assert.equal(inspectLicense({ publicKey: keys.publicKey, license: lic }).valid, true);
});

test('REG the token has exactly one canonical form (no malleability)', () => {
  const lic = issueLicense(base);
  const [body, sig] = lic.split('.');
  const mutants = [
    `${lic}.`, `${lic}.JUNK`, `${lic}.a.b.c`, `${lic}..`,
    `${body}.${sig}=`, `${body}.${sig}==`, `${body}.${sig}====`,
    `${body}.${sig.replace(/-/g, '+').replace(/_/g, '/')}`,
    `${body}.${sig.slice(0, 10)} ${sig.slice(10)}`,
    `${body}.${sig.slice(0, 10)}\n${sig.slice(10)}`,
    `${body}.${sig.slice(0, 10)}!!!!${sig.slice(10)}`,
    `${body}.${sig}${'A'.repeat(4)}`,
    `${body}.${Buffer.concat([Buffer.from(sig, 'base64url'), Buffer.alloc(8)]).toString('base64url')}`,
  ];
  for (const m of mutants) {
    assert.notEqual(m, lic);
    assert.equal(V(m).valid, false, `rewritten token must not verify: ${m.slice(-40)}`);
  }
  // whitespace a customer's email client added around the key is still forgiven
  for (const ok of [`${lic}\n`, ` ${lic} `, `﻿${lic}\r\n`]) {
    assert.equal(V(ok).valid, true, 'surrounding whitespace/BOM is trimmed, not treated as part of the token');
  }
});

test('REG flipping the signature\'s unused trailing bits does not produce a second valid token', () => {
  const lic = issueLicense(base);
  const [body, sig] = lic.split('.');
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  let accepted = 0;
  for (const ch of alphabet) {
    const m = `${body}.${sig.slice(0, -1)}${ch}`;
    if (m !== lic && V(m).valid) accepted++;
  }
  assert.equal(accepted, 0, 'only the exact issued signature encoding may verify');
});

test('REG exhaustive single-character mutation fuzz finds no second valid form', () => {
  const lic = issueLicense(base);
  const alphabet = 'ABCZaz09-_=+/. \n\t!';
  let accepted = 0;
  for (let i = 0; i < lic.length; i++) {
    for (const ch of alphabet) {
      const m = lic.slice(0, i) + ch + lic.slice(i + 1);
      if (m !== lic && V(m).valid) accepted++;
    }
  }
  assert.equal(accepted, 0);
});

test('REG truncation at every length is rejected', () => {
  const lic = issueLicense(base);
  for (let i = 1; i < lic.length; i++) assert.equal(V(lic.slice(0, i)).valid, false);
});

test('REG `now` must be real milliseconds — a bad clock argument cannot disable expiry', () => {
  const trial = issueLicense({ ...base, days: 7 });
  const expired = Date.now() + 8 * 86400 * 1000;
  for (const now of [null, NaN, '2099-01-01', Infinity, -Infinity, -1, {}, [], 'now']) {
    assert.throws(() => V(trial, { now }), TypeError, `now=${JSON.stringify(now)} must throw`);
  }
  // seconds-instead-of-milliseconds is the easy mistake, and it used to make every
  // expired licence valid forever
  assert.throws(() => V(trial, { now: Math.floor(expired / 1000) }), /SECONDS/);
  // Date objects work
  assert.equal(V(trial, { now: new Date(expired) }).reason, 'expired');
  assert.equal(V(trial, { now: new Date() }).valid, true);
});

test('REG a failed verification never hands back a licence object', () => {
  const trial = issueLicense({ ...base, days: 1 });
  const expired = V(trial, { now: Date.now() + 2 * 86400 * 1000 });
  assert.equal(expired.valid, false);
  assert.equal(expired.license, undefined, '`const {license} = verify(...)` must not unlock an expired key');
  assert.ok(Number.isFinite(expired.expiredAt), 'expiredAt is still available for the renewal prompt');
  assert.equal(V('junk.junk').license, undefined);
});

test('REG a signed payload can never be a scalar, array or null', () => {
  // only the real issuer could mint these, but they must not crash a customer's app
  for (const raw of ['null', '"a string"', '123', 'true', '[1,2,3]']) {
    const r = V(mint(raw));
    assert.equal(r.valid, false, `${raw} must not verify`);
    assert.equal(r.reason, 'malformed');
  }
});

test('REG __proto__ / constructor / prototype in a payload are refused outright', () => {
  for (const key of ['__proto__', 'constructor', 'prototype']) {
    const raw = `{"v":1,"product":"acme-app","email":"x@y.z","seats":1,"iat":1,"${key}":{"pwned":true}}`;
    assert.equal(V(mint(raw)).reason, 'malformed', `${key} must be refused`);
  }
  assert.equal(({}).pwned, undefined, 'Object.prototype must be untouched');
});

test('REG a non-numeric exp fails CLOSED instead of becoming perpetual', () => {
  for (const exp of ['"tomorrow"', 'null', '{}', '[]', 'true', '1e400', '1e308', '-1', '253402300800']) {
    const raw = `{"v":1,"product":"acme-app","email":"x@y.z","seats":1,"iat":1,"exp":${exp}}`;
    assert.equal(V(mint(raw)).valid, false, `exp=${exp} must not be treated as "never expires"`);
  }
});

test('REG an unknown format version is refused, not guessed at', () => {
  const raw = '{"v":99,"product":"acme-app","email":"x@y.z","seats":1,"iat":1}';
  assert.equal(V(mint(raw)).reason, 'unsupported_version');
});

test('REG issuing a trial with a nonsense duration throws instead of selling a perpetual licence', () => {
  for (const days of ['seven', NaN, 0, -1, 1.5, Infinity, 1e20, 36501, '7', true]) {
    assert.throws(() => issueLicense({ ...base, days }), TypeError,
      `days=${JSON.stringify(days)} must throw, not quietly issue a perpetual key`);
  }
  // omitting days is still how you get a perpetual licence
  assert.equal(JSON.parse(Buffer.from(issueLicense(base).split('.')[0], 'base64url')).exp, undefined);
  // and a real trial still works
  const t = issueLicense({ ...base, days: 7 });
  assert.ok(Number.isFinite(JSON.parse(Buffer.from(t.split('.')[0], 'base64url')).exp));
});

test('REG issuing with nonsense seats / control characters / empty fields throws', () => {
  for (const seats of [0, -1, 1.5, NaN, '3', Infinity, null]) {
    assert.throws(() => issueLicense({ ...base, seats }), TypeError);
  }
  assert.throws(() => issueLicense({ ...base, email: 'a@b.c\nINJECTED' }), TypeError);
  assert.throws(() => issueLicense({ ...base, product: 'acme app' }), TypeError);
  assert.throws(() => issueLicense({ ...base, email: '   ' }), TypeError);
  assert.throws(() => issueLicense({ ...base, email: 'a'.repeat(300) + '@b.c' }), TypeError);
});

test('REG email is NFKC-normalised so lookalike spellings resolve to one address', () => {
  const read = (l) => JSON.parse(Buffer.from(l.split('.')[0], 'base64url')).email;
  assert.equal(read(issueLicense({ ...base, email: 'ａdmin@x.com' })), 'admin@x.com', 'fullwidth a');
  assert.equal(read(issueLicense({ ...base, email: 'Kelvin@x.com' })), 'kelvin@x.com', 'KELVIN SIGN');
  // a genuine homoglyph from another script is NOT folded away — it stays distinct
  assert.notEqual(read(issueLicense({ ...base, email: 'аdmin@x.com' })), 'admin@x.com', 'cyrillic a stays cyrillic');
});

test('REG shortCode is immune to token malleability and to non-string input', () => {
  const lic = issueLicense(base);
  const [body, sig] = lic.split('.');
  assert.equal(shortCode(`${lic}\n`), shortCode(lic));
  assert.equal(shortCode(`${body}.${sig}====`), '', 'a non-canonical token has no short code');
  for (const junk of [null, undefined, 42, {}]) assert.throws(() => shortCode(junk), TypeError);
  assert.equal(shortCode('no-dot-here'), '');
});

test('REG verification stays linear and never parses JSON before checking the signature', () => {
  const deep = '['.repeat(100000) + '1' + ']'.repeat(100000);
  const body = Buffer.from(deep).toString('base64url');
  const t0 = Date.now();
  assert.equal(V(`${body}.${'A'.repeat(86)}`).valid, false);
  assert.ok(Date.now() - t0 < 2000, 'a 100k-deep unsigned payload must be cheap to reject');
  const huge = 'A'.repeat(1e7);
  const t1 = Date.now();
  assert.equal(V(`${huge}.${huge}`).reason, 'malformed');
  assert.equal(V(issueLicense(base) + 'A'.repeat(1e7)).reason, 'malformed');
  assert.ok(Date.now() - t1 < 500, '10MB of garbage must be rejected on a length check, not parsed');
});

test('REG a public key supplied by the attacker is never read out of the token', () => {
  const attacker = generateIssuerKeys();
  const evil = issueLicense({ ...base, privateKey: attacker.privateKey });
  assert.equal(V(evil).valid, false);
  assert.equal(V(`${evil}.${Buffer.from(attacker.publicKey).toString('base64url')}`).valid, false);
});

test('REG a wrong key type never verifies and never throws out of the library', () => {
  const lic = issueLicense(base);
  const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey.export({ type: 'spki', format: 'pem' });
  const x = generateKeyPairSync('x25519').publicKey.export({ type: 'spki', format: 'pem' });
  for (const pk of [rsa, x, null, undefined, '', 'not a pem', 42, {}]) {
    const r = verifyLicense({ publicKey: pk, license: lic, product: 'acme-app' });
    assert.equal(r.valid, false);
    assert.ok(!JSON.stringify(r).includes('BEGIN'), 'no key material in the error channel');
  }
});
