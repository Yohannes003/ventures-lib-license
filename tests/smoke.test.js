import { test } from 'node:test';
import assert from 'node:assert';
test('module loads without throwing', async () => {
  const mod = await import('../src/index.js');
  assert.ok(mod);
});
