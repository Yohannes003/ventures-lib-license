import { test } from 'node:test';
import assert from 'node:assert';
import { hello } from '../src/index.js';
test('module loads', () => { assert.ok(hello()); });
