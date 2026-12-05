// Cleon wireless transfer, receiver side (OP-18). Pure functions, no DOM:
// the page (transfer-page.mjs) and the Node tests share them.
//
// A frame is the fragment `CT1.<index>.<count>.<key>.<sealed>` of a link
// shown as a QR code by the Cleon app: AES-256-GCM, key and nonce random per
// frame, additional data `"cleon/transfer/v1" || index-1 || count`. The
// rules match `onepass_core::transfer_link::open_frame`.

export const PREFIX = 'CT1';
export const MAX_FRAMES = 16;
const MAX_LINK = 1200;
const LABEL = new TextEncoder().encode('cleon/transfer/v1');

export class FrameError extends Error {
  constructor(code) {
    super(code);
    this.code = code;
  }
}

function b64url(text) {
  if (!/^[A-Za-z0-9_-]*$/.test(text) || text.length % 4 === 1) throw new FrameError('format');
  const b64 = text.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (text.length % 4)) % 4);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function digits(part) {
  if (!/^[0-9]{1,2}$/.test(part)) throw new FrameError('format');
  return Number(part);
}

/** Split a link or fragment into its parts, strictly. */
export function parseFrame(text) {
  if (typeof text !== 'string' || text.length > 4 * MAX_LINK) throw new FrameError('format');
  const hash = text.lastIndexOf('#');
  const fragment = hash >= 0 ? text.slice(hash + 1) : text;
  const parts = fragment.split('.');
  if (parts.length !== 5 || parts[0] !== PREFIX) throw new FrameError('format');
  const index = digits(parts[1]);
  const count = digits(parts[2]);
  if (count === 0 || count > MAX_FRAMES || index === 0 || index > count) {
    throw new FrameError('format');
  }
  const key = b64url(parts[3]);
  const sealed = b64url(parts[4]);
  if (key.length !== 32 || sealed.length < 12 + 16) throw new FrameError('format');
  return { index, count, key, nonce: sealed.slice(0, 12), ciphertext: sealed.slice(12) };
}

function isString(v) {
  return typeof v === 'string';
}

function checkItems(items) {
  if (!Array.isArray(items) || items.length === 0) return false;
  return items.every(
    (it) =>
      it &&
      isString(it.t) &&
      isString(it.n) &&
      Array.isArray(it.u) &&
      it.u.every(isString) &&
      Array.isArray(it.f) &&
      it.f.every((f) => f && isString(f.l) && isString(f.v) && typeof f.c === 'boolean'),
  );
}

/** Decrypt a frame. Throws FrameError('format' | 'crypto'). */
export async function openFrame(text, subtle = globalThis.crypto.subtle) {
  const frame = parseFrame(text);
  const aad = new Uint8Array(LABEL.length + 2);
  aad.set(LABEL);
  aad[LABEL.length] = frame.index - 1;
  aad[LABEL.length + 1] = frame.count;
  let plain;
  try {
    const key = await subtle.importKey('raw', frame.key, { name: 'AES-GCM' }, false, ['decrypt']);
    plain = await subtle.decrypt(
      { name: 'AES-GCM', iv: frame.nonce, additionalData: aad, tagLength: 128 },
      key,
      frame.ciphertext,
    );
  } catch {
    throw new FrameError('crypto');
  } finally {
    frame.key.fill(0);
  }
  let body;
  try {
    body = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(plain));
  } catch {
    throw new FrameError('format');
  }
  if (!body || !Number.isSafeInteger(body.exp) || !checkItems(body.items)) {
    throw new FrameError('format');
  }
  return { index: frame.index, count: frame.count, expiresAt: body.exp, items: body.items };
}

/** Seal a frame the way the Cleon core does (tests and the vector only). */
export async function sealFrame(base, index, count, body, subtle = globalThis.crypto.subtle) {
  const raw = globalThis.crypto.getRandomValues(new Uint8Array(32));
  const nonce = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const aad = new Uint8Array(LABEL.length + 2);
  aad.set(LABEL);
  aad[LABEL.length] = index - 1;
  aad[LABEL.length + 1] = count;
  const key = await subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt']);
  const ct = new Uint8Array(
    await subtle.encrypt(
      { name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: 128 },
      key,
      new TextEncoder().encode(JSON.stringify(body)),
    ),
  );
  const sealed = new Uint8Array(12 + ct.length);
  sealed.set(nonce);
  sealed.set(ct, 12);
  const enc = (b) =>
    btoa(String.fromCharCode(...b)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  return `${base}#${PREFIX}.${index}.${count}.${enc(raw)}.${enc(sealed)}`;
}
