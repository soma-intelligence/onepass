// Small WebCrypto helpers of the privacy function: keyed hashes of addresses and codes, the
// at-rest seal of addresses (AES-256-GCM), and the opening of profiles sealed by the app to
// the agent's ML-KEM-1024 + X25519 key (format of core privacy::key::seal_to).

import { ml_kem1024 } from "@noble/post-quantum/ml-kem.js";
import { sha3_256 } from "@noble/hashes/sha3.js";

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
export const SEAL_SALT = enc.encode("onepass.privacy.seal.v2");
export const SEAL_VERSION = 2;
const MLKEM_DK_LEN = 3168;
const MLKEM_EK_LEN = 1568;
const MLKEM_CT_LEN = 1568;
/** FIPS 203 decapsulation key layout (k = 4): `dk_pke (1536) || ek (1568) || H(ek) (32) || z (32)`. */
const MLKEM_EK_START = 1536;
const HEADER_LEN = 1 + MLKEM_CT_LEN + 32;

/** The agent's seal key: ML-KEM-1024 + X25519. `publicKey` is what `/v1/config` publishes. */
export type AgentKey = {
  mlkemSecret: Uint8Array;
  privateKey: CryptoKey;
  x25519Public: Uint8Array;
  /** `ml-kem-1024 encapsulation key (1568) || x25519 public key (32)`. */
  publicKey: Uint8Array;
};

/**
 * The agent key of its secret: ML-KEM-1024 decapsulation key (3168 bytes) then X25519 private
 * key (32), the layout of core `HybridKemSecret::to_bytes`.
 */
export async function agentKey(secret: Uint8Array): Promise<AgentKey> {
  if (secret.length !== MLKEM_DK_LEN + 32) throw new Error("agent key must be 3200 bytes");
  const mlkemSecret = secret.slice(0, MLKEM_DK_LEN);
  const ek = mlkemSecret.slice(MLKEM_EK_START, MLKEM_EK_START + MLKEM_EK_LEN);
  // FIPS 203 input check: the embedded encapsulation key matches its hash.
  if (!equal(sha3_256(ek), mlkemSecret.slice(MLKEM_EK_START + MLKEM_EK_LEN, MLKEM_EK_START + MLKEM_EK_LEN + 32))) {
    throw new Error("agent key: bad ML-KEM decapsulation key");
  }
  const priv = secret.slice(MLKEM_DK_LEN);
  const pk = await crypto.subtle.importKey("pkcs8", concat(PKCS8_X25519, priv) as BufferSource, "X25519", true, [
    "deriveBits",
  ]);
  const jwk = await crypto.subtle.exportKey("jwk", pk);
  const privateKey = await crypto.subtle.importKey("jwk", { ...jwk, key_ops: ["deriveBits"] }, "X25519", false, [
    "deriveBits",
  ]);
  const x25519Public = unb64(jwk.x!);
  return { mlkemSecret, privateKey, x25519Public, publicKey: concat(ek, x25519Public) };
}

async function sealKey(
  ikm: Uint8Array,
  ct: Uint8Array,
  eph: Uint8Array,
  recipientX25519: Uint8Array,
  usage: KeyUsage,
): Promise<CryptoKey> {
  const k = await crypto.subtle.importKey("raw", ikm as BufferSource, "HKDF", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: SEAL_SALT as BufferSource,
      info: concat(ct, eph, recipientX25519) as BufferSource,
    },
    k,
    256,
  );
  return crypto.subtle.importKey("raw", bits, "AES-GCM", false, [usage]);
}

/**
 * Opens a blob sealed by the app (core privacy::key::seal_to): version (2), ML-KEM-1024
 * ciphertext (1568), ephemeral X25519 key (32), nonce (12), AES-GCM. Throws when it does not open.
 */
export async function openSealed(agent: AgentKey, blob: Uint8Array) {
  if (blob.length < HEADER_LEN + 12 + 16 || blob[0] !== SEAL_VERSION) throw new Error("bad sealed blob");
  const ct = blob.slice(1, 1 + MLKEM_CT_LEN);
  const eph = blob.slice(1 + MLKEM_CT_LEN, HEADER_LEN);
  const ssMlkem = ml_kem1024.decapsulate(ct, agent.mlkemSecret);
  const ephKey = await crypto.subtle.importKey("raw", eph as BufferSource, "X25519", false, []);
  const ssX = new Uint8Array(
    await crypto.subtle.deriveBits({ name: "X25519", public: ephKey } as AlgorithmIdentifier, agent.privateKey, 256),
  );
  const k = await sealKey(concat(ssMlkem, ssX), ct, eph, agent.x25519Public, "decrypt");
  return new Uint8Array(
    await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: blob.slice(HEADER_LEN, HEADER_LEN + 12) as BufferSource,
        additionalData: blob.slice(0, HEADER_LEN) as BufferSource,
      },
      k,
      blob.slice(HEADER_LEN + 12) as BufferSource,
    ),
  );
}

/** Seals like the app does (tests). `recipient` is the published 1600-byte key. */
export async function sealTo(recipient: Uint8Array, plain: Uint8Array): Promise<Uint8Array> {
  if (recipient.length !== MLKEM_EK_LEN + 32) throw new Error("seal key must be 1600 bytes");
  const recipientX = recipient.slice(MLKEM_EK_LEN);
  const { cipherText: ct, sharedSecret: ssMlkem } = ml_kem1024.encapsulate(recipient.slice(0, MLKEM_EK_LEN));
  const eph = (await crypto.subtle.generateKey("X25519", true, ["deriveBits"])) as CryptoKeyPair;
  const ephPub = new Uint8Array(await crypto.subtle.exportKey("raw", eph.publicKey));
  const peer = await crypto.subtle.importKey("raw", recipientX as BufferSource, "X25519", false, []);
  const ssX = new Uint8Array(
    await crypto.subtle.deriveBits({ name: "X25519", public: peer } as AlgorithmIdentifier, eph.privateKey, 256),
  );
  const k = await sealKey(concat(ssMlkem, ssX), ct, ephPub, recipientX, "encrypt");
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const head = concat(new Uint8Array([SEAL_VERSION]), ct, ephPub);
  const out = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: head as BufferSource },
      k,
      plain as BufferSource,
    ),
  );
  return concat(head, iv, out);
}

/**
 * A new agent secret (3200 bytes): ML-KEM-1024 decapsulation key from a 64-byte seed (FIPS 203
 * `d || z`), then an X25519 private key. Random when no seed is given. To make the production
 * key: `deno eval 'import { b64, newAgentSecret } from "./crypto.ts"; console.log(b64(newAgentSecret()))'`
 * in this folder, piped straight into the secret store, never written to disk.
 */
export function newAgentSecret(mlkemSeed?: Uint8Array, x25519?: Uint8Array): Uint8Array {
  const { secretKey } = ml_kem1024.keygen(mlkemSeed ?? crypto.getRandomValues(new Uint8Array(64)));
  return concat(secretKey, x25519 ?? crypto.getRandomValues(new Uint8Array(32)));
}
