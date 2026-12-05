// node --test web/transfer/test
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

import { FrameError, openFrame, parseFrame, sealFrame } from '../transfer-core.mjs';

const BASE = 'https://somalabs.me/t/';
const body = (items) => ({ exp: 1000, items });
const item = {
  t: 'Exemple',
  f: [
    { l: 'username', v: 'camille', c: false },
    { l: 'password', v: 'pw', c: true },
  ],
  u: ['https://example.com'],
  n: '',
};

test('the vector sealed by the Rust core opens', async () => {
  const v = readFileSync(new URL('./vector.txt', import.meta.url), 'utf8').trim();
  const f = await openFrame(v);
  assert.equal(f.index, 1);
  assert.equal(f.count, 1);
  assert.equal(f.items[0].t, 'Exemple');
  assert.ok(f.items[0].f.some((x) => x.c && x.v === 'pw'));
});

test('round trip through the page decoder', async () => {
  const link = await sealFrame(BASE, 2, 3, body([item]));
  const f = await openFrame(link);
  assert.deepEqual(f, { index: 2, count: 3, expiresAt: 1000, items: [item] });
});

test('a frame moved to another position fails', async () => {
  const link = await sealFrame(BASE, 1, 2, body([item]));
  const parts = link.split('#')[1].split('.');
  const moved = ['CT1', '2', '2', parts[3], parts[4]].join('.');
  await assert.rejects(openFrame(moved), (e) => e instanceof FrameError && e.code === 'crypto');
});

test('bad shapes are refused', async () => {
  for (const bad of ['', 'CT1', 'CT2.1.1.a.b', 'CT1.0.1.a.b', 'CT1.2.1.a.b', 'CT1.1.17.a.b', 'CT1.1.1.a.b.c', 'CT1.1.1.AAAA.AAAA']) {
    assert.throws(() => parseFrame(bad), FrameError, bad);
  }
});

test('items of the wrong shape are refused', async () => {
  const link = await sealFrame(BASE, 1, 1, { exp: 1, items: [{ t: 1 }] });
  await assert.rejects(openFrame(link), (e) => e.code === 'format');
  const empty = await sealFrame(BASE, 1, 1, { exp: 1, items: [] });
  await assert.rejects(openFrame(empty), (e) => e.code === 'format');
});
