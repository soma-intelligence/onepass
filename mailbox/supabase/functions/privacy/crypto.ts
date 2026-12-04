// Small WebCrypto helpers of the privacy function: keyed hashes of addresses and codes, the
// at-rest seal of addresses (AES-256-GCM), and the opening of profiles sealed by the app to
// the agent's X25519 key (format of core privacy::key::seal_to).

const enc = new TextEncoder();

export function b64(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}

export function unb64(s: string): Uint8Array {
  const norm = s.replace(/-/g, "+").replace(/_/g, "/");
  const pad = norm.length % 4 === 0 ? norm : norm + "=".repeat(4 - (norm.length % 4));
  const bin = atob(pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function b64url(bytes: Uint8Array): string {
  return b64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function hex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export async function sha256(data: Uint8Array | string): Promise<Uint8Array> {
  const d = typeof data === "string" ? enc.encode(data) : data;
  return new Uint8Array(await crypto.subtle.digest("SHA-256", d as BufferSource));
}

export async function hmac(secret: Uint8Array, data: Uint8Array | string): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey("raw", secret as BufferSource, { name: "HMAC", hash: "SHA-256" }, false, [
    "sign",
  ]);
  const d = typeof data === "string" ? enc.encode(data) : data;
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, d as BufferSource));
}

export function equal(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
  return d === 0;
}

function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

/** AES-256-GCM under a 32-byte key: nonce (12) then ciphertext and tag. */
export async function sealAtRest(key: Uint8Array, plain: Uint8Array | string, aad: Uint8Array): Promise<Uint8Array> {
  const k = await crypto.subtle.importKey("raw", key as BufferSource, "AES-GCM", false, ["encrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const p = typeof plain === "string" ? enc.encode(plain) : plain;
  const ct = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: aad as BufferSource },
      k,
      p as BufferSource,
    ),
  );
  return concat(iv, ct);
}

export async function openAtRest(key: Uint8Array, blob: Uint8Array, aad: Uint8Array): Promise<Uint8Array> {
  const k = await crypto.subtle.importKey("raw", key as BufferSource, "AES-GCM", false, ["decrypt"]);
  return new Uint8Array(
    await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: blob.slice(0, 12) as BufferSource, additionalData: aad as BufferSource },
      k,
      blob.slice(12) as BufferSource,
    ),
  );
}

const PKCS8_X25519 = new Uint8Array([
  0x30,
  0x2e,
  0x02,
  0x01,
  0x00,
  0x30,
  0x05,
  0x06,
  0x03,
  0x2b,
  0x65,
  0x6e,
  0x04,
  0x22,
  0x04,
  0x20,
]);
export const SEAL_SALT = enc.encode("onepass.privacy.seal.v1");
export const SEAL_VERSION = 1;

/** The agent key pair of a 32-byte X25519 private key. */
export async function agentKey(priv: Uint8Array): Promise<{ privateKey: CryptoKey; publicKey: Uint8Array }> {
  if (priv.length !== 32) throw new Error("agent key must be 32 bytes");
  const pk = await crypto.subtle.importKey("pkcs8", concat(PKCS8_X25519, priv) as BufferSource, "X25519", true, [
    "deriveBits",
  ]);
  const jwk = await crypto.subtle.exportKey("jwk", pk);
  const privateKey = await crypto.subtle.importKey("jwk", { ...jwk, key_ops: ["deriveBits"] }, "X25519", false, [
    "deriveBits",
  ]);
  return { privateKey, publicKey: unb64(jwk.x!) };
}

async function sealKey(
  shared: Uint8Array,
  eph: Uint8Array,
  recipient: Uint8Array,
  usage: KeyUsage,
): Promise<CryptoKey> {
  const ikm = await crypto.subtle.importKey("raw", shared as BufferSource, "HKDF", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: SEAL_SALT as BufferSource, info: concat(eph, recipient) as BufferSource },
    ikm,
    256,
  );
  return crypto.subtle.importKey("raw", bits, "AES-GCM", false, [usage]);
}

/** Opens a blob sealed by the app (version, ephemeral key, nonce, AES-GCM). Throws when it does not open. */
export async function openSealed(agent: { privateKey: CryptoKey; publicKey: Uint8Array }, blob: Uint8Array) {
  if (blob.length < 1 + 32 + 12 + 16 || blob[0] !== SEAL_VERSION) throw new Error("bad sealed blob");
  const eph = blob.slice(1, 33);
  const ephKey = await crypto.subtle.importKey("raw", eph as BufferSource, "X25519", false, []);
  const shared = new Uint8Array(
    await crypto.subtle.deriveBits({ name: "X25519", public: ephKey } as AlgorithmIdentifier, agent.privateKey, 256),
  );
  const k = await sealKey(shared, eph, agent.publicKey, "decrypt");
  return new Uint8Array(
    await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: blob.slice(33, 45) as BufferSource, additionalData: blob.slice(0, 33) as BufferSource },
      k,
      blob.slice(45) as BufferSource,
    ),
  );
}

/** Seals like the app does (tests, and the shared vector). */
export async function sealTo(recipient: Uint8Array, plain: Uint8Array): Promise<Uint8Array> {
  const eph = (await crypto.subtle.generateKey("X25519", true, ["deriveBits"])) as CryptoKeyPair;
  const ephPub = new Uint8Array(await crypto.subtle.exportKey("raw", eph.publicKey));
  const peer = await crypto.subtle.importKey("raw", recipient as BufferSource, "X25519", false, []);
  const shared = new Uint8Array(
    await crypto.subtle.deriveBits({ name: "X25519", public: peer } as AlgorithmIdentifier, eph.privateKey, 256),
  );
  const k = await sealKey(shared, ephPub, recipient, "encrypt");
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const head = concat(new Uint8Array([SEAL_VERSION]), ephPub);
  const ct = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: head as BufferSource },
      k,
      plain as BufferSource,
    ),
  );
  return concat(head, iv, ct);
}
