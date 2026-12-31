import { test } from 'node:test';
import assert from 'node:assert';
import { generateIssuerKeys, issueLicense, verifyLicense, shortCode } from '../src/index.js';

const keys = generateIssuerKeys();
const base = { privateKey: keys.privateKey, product: 'acme-app', email: 'Buyer@Example.com ' };

test('a freshly issued licence verifies', () => {
  const lic = issueLicense(base);
  const r = verifyLicense({ publicKey: keys.publicKey, license: lic, product: 'acme-app' });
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
  assert.equal(verifyLicense({ publicKey: keys.publicKey, license: tampered }).reason, 'bad_signature');
});

test('a licence from a different issuer is rejected', () => {
  const attacker = generateIssuerKeys();
  const lic = issueLicense({ ...base, privateKey: attacker.privateKey });
  assert.equal(verifyLicense({ publicKey: keys.publicKey, license: lic }).reason, 'bad_signature');
});

test('a licence for another product is rejected', () => {
  const lic = issueLicense(base);
  assert.equal(verifyLicense({ publicKey: keys.publicKey, license: lic, product: 'other-app' }).reason, 'wrong_product');
});

test('expiry is enforced, and perpetual licences never expire', () => {
  const trial = issueLicense({ ...base, days: 7 });
  const future = Date.now() + 8 * 86400 * 1000;
  assert.equal(verifyLicense({ publicKey: keys.publicKey, license: trial, now: future }).reason, 'expired');
  assert.equal(verifyLicense({ publicKey: keys.publicKey, license: trial }).valid, true, 'valid before expiry');

  const perpetual = issueLicense(base);
  const farFuture = Date.now() + 365 * 20 * 86400 * 1000;
  assert.equal(verifyLicense({ publicKey: keys.publicKey, license: perpetual, now: farFuture }).valid, true,
    'a perpetual licence still works in 20 years — this is the inheritance guarantee');
});

test('garbage input is rejected without throwing', () => {
  for (const junk of ['', 'nonsense', 'a.b', '....', null, undefined, 42]) {
    const r = verifyLicense({ publicKey: keys.publicKey, license: junk });
    assert.equal(r.valid, false);
  }
});

test('orderId is retained for support lookups', () => {
  const lic = issueLicense({ ...base, orderId: 'paddle_12345' });
  assert.equal(verifyLicense({ publicKey: keys.publicKey, license: lic }).license.oid, 'paddle_12345');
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
