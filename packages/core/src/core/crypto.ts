// Self-encryption for AgentNet blobs (memory, soul, session logs, skill state).
//
// Envelope v2 (default for all writes):
//   Pure symmetric AES-256-GCM with per-blob 32-byte HKDF-SHA256 salt and AAD.
//   Zero asymmetric X25519 / senderPub exposure on Solana or Google Drive.
//   Two key modes:
//     - "vault-csprng" (full post-quantum confidentiality, zero classical ECC):
//       Uses a 256-bit CSPRNG master vault key, either synced across devices
//       (Mac <-> Android Seeker) via a PBKDF2-SHA256 (600k..10M) + AES-256-GCM
//       passphrase-wrapped envelope in StorageAdapter (`syncVaultKey`), supplied
//       via platform KeyVault (`opts.vaultKey`), or persisted locally at 0600
//       when explicitly opted into (`opts.useLocalVaultKey: true`).
//     - "sym-fallback" (deterministic zero-config default):
//       Used when a caller invokes bare `deriveSessionKey(wallet)` without a
//       vault key/passphrase. Preserves `ephemeralKey()`'s zero-disk-write
//       contract and immediate Mac <-> Seeker compatibility while removing
//       ephemeral X25519 `senderPub` from the wire.
//       NOTE: `sym-fallback` still derives its root from deterministic
//       `wallet.signMessage` (Ed25519/secp256k1), so it is NOT quantum-safe
//       against a break of the wallet's on-chain public key — only `vault-csprng`
//       provides full post-quantum confidentiality.
//
// Envelope v1 (read-only backwards compatibility):
//   Legacy ephemeral X25519 dhEncrypt blobs ({ senderPub, iv, ciphertext })
//   continue to decrypt seamlessly via the wallet-derived X25519 keypair
//   unless strict PQ mode (`DecryptOptions.requireVaultKey` / `allowLegacyV1: false`) is set.

import { chmod, readFile, rename, rm, writeFile } from "node:fs/promises";
import { dirname } from "node:path";
import {
  deriveX25519Keypair,
  dhDecrypt,
  bytesToHex,
  hexToBytes,
} from "@iqlabs-official/solana-sdk/crypto";
import type { StorageAdapter, Wallet } from "../runtime/contract.js";
import { ensureDir, vaultKeyFile } from "./paths.js";

const enc = new TextEncoder();
const dec = new TextDecoder();

const V2_ALG = "aes-256-gcm-hkdf-sha256" as const;
const V2_BLOB_HKDF_INFO = "agentnet-self-blob-v2";
const V2_FALLBACK_HKDF_SALT = "agentnet-self-sym-v2";
const V2_FALLBACK_HKDF_INFO = "master-key";
const VAULT_KEY_BYTES = 32;
const SALT_BYTES = 32;
const IV_BYTES = 12;

/** StorageAdapter key for the passphrase-wrapped multi-device PQ vault key. */
export const VAULT_KEY_STORAGE_ID = "vault-key-v1";
export const VAULT_KEY_WRAP_ALG = "aes-256-gcm-pbkdf2-sha256" as const;
export const VAULT_KEY_WRAP_MIN_ITERATIONS = 600_000;
export const VAULT_KEY_WRAP_MAX_ITERATIONS = 10_000_000;
export const VAULT_KEY_MIN_PASSPHRASE_LENGTH = 12;

export type SyncVaultKeyMode = "auto" | "create" | "join";
export type VaultKeySyncStorage = Pick<StorageAdapter, "get" | "put"> &
  Partial<Pick<StorageAdapter, "cloudState">>;

export interface SessionKey {
  /** Legacy X25519 private key (retained for backwards-compatible v1 decrypt & sym-fallback). */
  privKey: Uint8Array;
  /** Legacy X25519 public key hex (retained for KeyPolicy / v1 compat). */
  pubHex: string;
  /** 256-bit CSPRNG master vault key for full PQ-safe v2 self-encryption (zero ECC). */
  vaultKey?: Uint8Array;
  /** Non-secret 16-hex-char SHA-256 fingerprint of vaultKey. */
  vaultKeyId?: string;
}

export interface DeriveSessionKeyOptions {
  /** Explicit 32-byte symmetric vault key (zero disk touch unless persistVaultKey is true). */
  vaultKey?: Uint8Array;
  /**
   * Shared StorageAdapter (e.g., Google Drive / mirror / local) used with `vaultPassphrase`
   * to sync a single PQ-safe 256-bit vault key across devices (Mac <-> Seeker).
   */
  syncStorage?: VaultKeySyncStorage;
  /** User passphrase (>=12 chars) for unwrapping/creating the synced PQ vault key. */
  vaultPassphrase?: string;
  /** Sync mode passed through to `syncVaultKey` ("auto" | "create" | "join", default "auto"). */
  syncVaultKeyMode?: SyncVaultKeyMode;
  /**
   * Opt in to a single-device local CSPRNG vault key at `~/.agentnet/vault-keys/<address>.key`
   * (0600). Off by default so bare `deriveSessionKey(wallet)` preserves `ephemeralKey()`'s
   * zero-disk-write guarantee and multi-device compatibility.
   */
  useLocalVaultKey?: boolean;
  /** Override local vault key file path (implies useLocalVaultKey). */
  localVaultPath?: string;
  /** Persist an explicit or synced vaultKey to `~/.agentnet/vault-keys/<address>.key` (0600). */
  persistVaultKey?: boolean;
}

export interface DecryptOptions {
  /** Reject legacy v1 X25519 dhEncrypt blobs when false (default true). */
  allowLegacyV1?: boolean;
  /** Reject v2 sym-fallback (wallet-derived) blobs when false (default true). */
  allowSymFallback?: boolean;
  /** Shorthand strict PQ mode: only accept v2 vault-csprng blobs authenticated by key.vaultKey. */
  requireVaultKey?: boolean;
}

export interface SelfEncryptedBlobV2 {
  v: 2;
  alg: typeof V2_ALG;
  keyMode: "vault-csprng" | "sym-fallback";
  kid?: string;
  salt: string;
  iv: string;
  ciphertext: string;
}

export interface WrappedVaultKeyV1 {
  v: 1;
  alg: typeof VAULT_KEY_WRAP_ALG;
  kdf: "pbkdf2-sha256";
  iterations: number;
  address: string;
  kid: string;
  salt: string;
  iv: string;
  ciphertext: string;
}

export interface SyncVaultKeyResult {
  vaultKey: Uint8Array;
  vaultKeyId: string;
  created: boolean;
}

function getSubtle() {
  const s = globalThis.crypto?.subtle;
  if (!s) throw new Error("Web Crypto API is required for AgentNet encryption");
  return s;
}

function toArrayBuffer(data: Uint8Array): ArrayBuffer {
  return data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength) as ArrayBuffer;
}

function randomBytes(n: number): Uint8Array {
  return globalThis.crypto.getRandomValues(new Uint8Array(n));
}

async function hkdfSha256(ikm: Uint8Array, salt: Uint8Array, info: string): Promise<Uint8Array> {
  const subtle = getSubtle();
  const baseKey = await subtle.importKey("raw", toArrayBuffer(ikm), "HKDF", false, ["deriveBits"]);
  const bits = await subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: toArrayBuffer(salt), info: toArrayBuffer(enc.encode(info)) },
    baseKey,
    256,
  );
  return new Uint8Array(bits);
}

async function pbkdf2Sha256(
  passphrase: string,
  salt: Uint8Array,
  iterations: number,
): Promise<Uint8Array> {
  const subtle = getSubtle();
  const baseKey = await subtle.importKey(
    "raw",
    toArrayBuffer(enc.encode(passphrase)),
    "PBKDF2",
    false,
    ["deriveBits"],
  );
  const bits = await subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: toArrayBuffer(salt), iterations },
    baseKey,
    256,
  );
  return new Uint8Array(bits);
}

async function computeVaultKeyId(vaultKey: Uint8Array): Promise<string> {
  const digest = await getSubtle().digest("SHA-256", toArrayBuffer(vaultKey));
  return bytesToHex(new Uint8Array(digest)).slice(0, 16);
}

function assertValidWrapAddress(address: string): void {
  if (!address || typeof address !== "string" || address.includes(":")) {
    throw new Error("Wallet address must be a non-empty string without ':'");
  }
}

function assertCloudHealthyForSync(storage: VaultKeySyncStorage): void {
  if (typeof storage.cloudState !== "function") return;
  const state = storage.cloudState();
  if (state === "reauth" || state === "transient") {
    throw new Error(
      `Refusing to sync vault key while cloud storage is degraded (${state})`,
    );
  }
}

function buildV2Aad(
  alg: string,
  keyMode: string,
  kid: string | undefined,
  saltHex: string,
): Uint8Array {
  return enc.encode(`agentnet:v2:${alg}:${keyMode}:${kid ?? ""}:${saltHex}`);
}

function buildWrapAad(
  address: string,
  kid: string,
  iterations: number,
  saltHex: string,
): Uint8Array {
  return enc.encode(
    `agentnet:vault-key-wrap:v1:${VAULT_KEY_WRAP_ALG}:${address}:${kid}:${iterations}:${saltHex}`,
  );
}

/** Generate a fresh 256-bit CSPRNG master key independent of classical ECC wallet keys. */
export function generateVaultKey(): Uint8Array {
  return randomBytes(VAULT_KEY_BYTES);
}

/**
 * Wrap a 256-bit CSPRNG vault key under a user passphrase via PBKDF2-SHA256 (600k..10M)
 * + AES-256-GCM with AAD binding wallet address, key fingerprint, iterations, and salt.
 * Safe to store in cloud StorageAdapter (Google Drive / iCloud / Solana) for multi-device
 * cloud resume with zero classical ECC exposure.
 */
export async function wrapVaultKeyWithPassphrase(
  vaultKey: Uint8Array,
  passphrase: string,
  address: string,
  opts?: { iterations?: number },
): Promise<WrappedVaultKeyV1> {
  if (vaultKey.length !== VAULT_KEY_BYTES) {
    throw new Error(`vaultKey must be ${VAULT_KEY_BYTES} bytes, got ${vaultKey.length}`);
  }
  if (typeof passphrase !== "string" || passphrase.length < VAULT_KEY_MIN_PASSPHRASE_LENGTH) {
    throw new Error(
      `Vault passphrase must be at least ${VAULT_KEY_MIN_PASSPHRASE_LENGTH} characters`,
    );
  }
  assertValidWrapAddress(address);

  const iterations = opts?.iterations ?? VAULT_KEY_WRAP_MIN_ITERATIONS;
  if (
    !Number.isInteger(iterations) ||
    iterations < VAULT_KEY_WRAP_MIN_ITERATIONS ||
    iterations > VAULT_KEY_WRAP_MAX_ITERATIONS
  ) {
    throw new Error(
      `PBKDF2 iterations must be an integer between ${VAULT_KEY_WRAP_MIN_ITERATIONS} and ${VAULT_KEY_WRAP_MAX_ITERATIONS}`,
    );
  }

  const kid = await computeVaultKeyId(vaultKey);
  const salt = randomBytes(SALT_BYTES);
  const saltHex = bytesToHex(salt);
  const iv = randomBytes(IV_BYTES);
  const kekBytes = await pbkdf2Sha256(passphrase, salt, iterations);

  const subtle = getSubtle();
  const kek = await subtle.importKey("raw", toArrayBuffer(kekBytes), "AES-GCM", false, ["encrypt"]);
  const aad = buildWrapAad(address, kid, iterations, saltHex);
  const ct = await subtle.encrypt(
    { name: "AES-GCM", iv: toArrayBuffer(iv), additionalData: toArrayBuffer(aad) },
    kek,
    toArrayBuffer(vaultKey),
  );

  return {
    v: 1,
    alg: VAULT_KEY_WRAP_ALG,
    kdf: "pbkdf2-sha256",
    iterations,
    address,
    kid,
    salt: saltHex,
    iv: bytesToHex(iv),
    ciphertext: bytesToHex(new Uint8Array(ct)),
  };
}

/** Unwrap a multi-device `WrappedVaultKeyV1` envelope and verify its address + fingerprint. */
export async function unwrapVaultKeyWithPassphrase(
  envelope: WrappedVaultKeyV1,
  passphrase: string,
  expectedAddress: string,
): Promise<Uint8Array> {
  if (
    !envelope ||
    envelope.v !== 1 ||
    envelope.alg !== VAULT_KEY_WRAP_ALG ||
    envelope.kdf !== "pbkdf2-sha256"
  ) {
    throw new Error("Unsupported or malformed wrapped vault key envelope");
  }
  if (typeof passphrase !== "string" || passphrase.length === 0) {
    throw new Error("Vault passphrase is required to unwrap vault key");
  }
  assertValidWrapAddress(expectedAddress);
  if (
    !Number.isInteger(envelope.iterations) ||
    envelope.iterations < VAULT_KEY_WRAP_MIN_ITERATIONS ||
    envelope.iterations > VAULT_KEY_WRAP_MAX_ITERATIONS
  ) {
    throw new Error(
      `Rejected wrapped vault key with out-of-range PBKDF2 iterations (${String(envelope.iterations)})`,
    );
  }
  if (envelope.address !== expectedAddress) {
    throw new Error("Wrapped vault key belongs to a different wallet address");
  }
  if (
    typeof envelope.kid !== "string" ||
    !/^[0-9a-f]{16}$/.test(envelope.kid) ||
    typeof envelope.salt !== "string" ||
    !/^[0-9a-f]{64}$/i.test(envelope.salt) ||
    typeof envelope.iv !== "string" ||
    !/^[0-9a-f]{24}$/i.test(envelope.iv) ||
    typeof envelope.ciphertext !== "string" ||
    !/^[0-9a-f]{96}$/i.test(envelope.ciphertext)
  ) {
    throw new Error("Malformed wrapped vault key fields");
  }

  const kekBytes = await pbkdf2Sha256(passphrase, hexToBytes(envelope.salt), envelope.iterations);
  const subtle = getSubtle();
  const kek = await subtle.importKey("raw", toArrayBuffer(kekBytes), "AES-GCM", false, ["decrypt"]);
  const aad = buildWrapAad(envelope.address, envelope.kid, envelope.iterations, envelope.salt);

  const plain = await subtle.decrypt(
    {
      name: "AES-GCM",
      iv: toArrayBuffer(hexToBytes(envelope.iv)),
      additionalData: toArrayBuffer(aad),
    },
    kek,
    toArrayBuffer(hexToBytes(envelope.ciphertext)),
  );
  const vaultKey = new Uint8Array(plain);
  if (vaultKey.length !== VAULT_KEY_BYTES) {
    throw new Error(`Unwrapped vault key has invalid length: ${vaultKey.length}`);
  }
  const actualKid = await computeVaultKeyId(vaultKey);
  if (actualKid !== envelope.kid) {
    throw new Error(`Unwrapped vault key fingerprint mismatch (${actualKid} != ${envelope.kid})`);
  }
  return vaultKey;
}

/**
 * Multi-device PQ vault-key sync over any AgentNet `StorageAdapter` (Google Drive,
 * iCloud, mirror, or local).
 * - Fails closed if `storage.cloudState?.()` reports degraded cloud (`reauth` / `transient`),
 *   preventing silent-null offline creation from clobbering an existing cloud key.
 * - Supports explicit `mode: "auto" | "create" | "join"`:
 *   - `"join"` refuses to create a fresh key if `vault-key-v1` is absent.
 *   - `"create"` refuses to overwrite if `vault-key-v1` already exists.
 *   - `"auto"` unwraps if present, else creates and performs post-write readback verification
 *     so a concurrent first-sync winner is adopted rather than silently producing an orphaned key.
 */
export async function syncVaultKey(
  storage: VaultKeySyncStorage,
  address: string,
  passphrase: string,
  opts?: { initialVaultKey?: Uint8Array; iterations?: number; mode?: SyncVaultKeyMode },
): Promise<SyncVaultKeyResult> {
  assertCloudHealthyForSync(storage);
  const mode: SyncVaultKeyMode = opts?.mode ?? "auto";

  const existing = await storage.get(VAULT_KEY_STORAGE_ID);
  assertCloudHealthyForSync(storage);

  if (existing) {
    if (mode === "create") {
      throw new Error(
        `Synced vault key (${VAULT_KEY_STORAGE_ID}) already exists in storage; refusing to overwrite in create mode`,
      );
    }
    const parsed = JSON.parse(dec.decode(existing)) as WrappedVaultKeyV1;
    const vaultKey = await unwrapVaultKeyWithPassphrase(parsed, passphrase, address);
    return { vaultKey, vaultKeyId: parsed.kid, created: false };
  }

  if (mode === "join") {
    throw new Error(
      `No synced vault key (${VAULT_KEY_STORAGE_ID}) found in storage; refusing to create a new key in join mode`,
    );
  }

  const vaultKey = opts?.initialVaultKey
    ? new Uint8Array(opts.initialVaultKey)
    : generateVaultKey();
  const wrapped = await wrapVaultKeyWithPassphrase(vaultKey, passphrase, address, {
    iterations: opts?.iterations,
  });
  await storage.put(VAULT_KEY_STORAGE_ID, enc.encode(JSON.stringify(wrapped)));

  // Post-write readback verification: if a concurrent device won the first-sync write race,
  // unwrap and adopt the stored winner instead of encrypting blobs under an orphaned key.
  const confirm = await storage.get(VAULT_KEY_STORAGE_ID);
  if (!confirm) {
    throw new Error(`Vault key write verification failed: ${VAULT_KEY_STORAGE_ID} missing after put`);
  }
  const confirmParsed = JSON.parse(dec.decode(confirm)) as WrappedVaultKeyV1;
  const confirmKey = await unwrapVaultKeyWithPassphrase(confirmParsed, passphrase, address);
  if (confirmParsed.kid !== wrapped.kid) {
    return { vaultKey: confirmKey, vaultKeyId: confirmParsed.kid, created: false };
  }
  return { vaultKey, vaultKeyId: wrapped.kid, created: true };
}

/** Atomically persist a 256-bit vault key to disk with enforced owner-only permissions (dir 0700, file 0600). */
export async function saveLocalVaultKey(
  address: string,
  vaultKey: Uint8Array,
  opts?: { path?: string },
): Promise<string> {
  if (vaultKey.length !== VAULT_KEY_BYTES) {
    throw new Error(`vaultKey must be ${VAULT_KEY_BYTES} bytes, got ${vaultKey.length}`);
  }
  const filePath = opts?.path ?? vaultKeyFile(address);
  await ensureDir(dirname(filePath));
  const tmpPath = `${filePath}.tmp-${bytesToHex(randomBytes(8))}`;
  try {
    await writeFile(tmpPath, `${bytesToHex(vaultKey)}\n`, { mode: 0o600, flag: "wx" });
    await chmod(tmpPath, 0o600);
    await rename(tmpPath, filePath);
    await chmod(filePath, 0o600);
  } catch (err) {
    await rm(tmpPath, { force: true }).catch(() => undefined);
    throw err;
  }
  return filePath;
}

/**
 * Load an existing local 256-bit CSPRNG vault key for `address`, or generate and
 * atomically persist one with owner-only permissions (dir 0700, file 0600).
 */
export async function loadOrCreateLocalVaultKey(
  address: string,
  opts?: { path?: string },
): Promise<Uint8Array> {
  const filePath = opts?.path ?? vaultKeyFile(address);
  try {
    const raw = (await readFile(filePath, "utf8")).trim();
    if (!/^[0-9a-f]{64}$/i.test(raw)) {
      throw new Error(`Corrupt local AgentNet vault key at ${filePath}`);
    }
    return hexToBytes(raw);
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code !== "ENOENT") throw err;
  }

  const created = generateVaultKey();
  await ensureDir(dirname(filePath));
  try {
    await writeFile(filePath, `${bytesToHex(created)}\n`, { mode: 0o600, flag: "wx" });
    await chmod(filePath, 0o600);
    return created;
  } catch (err) {
    // Another concurrent caller won the atomic wx create race; read its persisted key.
    if ((err as NodeJS.ErrnoException)?.code === "EEXIST") {
      const raw = (await readFile(filePath, "utf8")).trim();
      if (!/^[0-9a-f]{64}$/i.test(raw)) {
        throw new Error(`Corrupt local AgentNet vault key at ${filePath}`);
      }
      return hexToBytes(raw);
    }
    throw err;
  }
}

export async function deriveSessionKey(
  wallet: Wallet,
  opts?: DeriveSessionKeyOptions,
): Promise<SessionKey> {
  const hasSyncStorage = opts?.syncStorage !== undefined;
  const hasPassphrase = opts?.vaultPassphrase !== undefined;
  if (!opts?.vaultKey && hasSyncStorage !== hasPassphrase) {
    throw new Error("syncStorage and vaultPassphrase must both be provided together");
  }

  const { privKey, pubKey } = await deriveX25519Keypair(wallet.signMessage);
  const pubHex = bytesToHex(pubKey);

  let vaultKey: Uint8Array | undefined;
  let vaultKeyId: string | undefined;

  if (opts?.vaultKey) {
    if (opts.vaultKey.length !== VAULT_KEY_BYTES) {
      throw new Error(`vaultKey must be ${VAULT_KEY_BYTES} bytes, got ${opts.vaultKey.length}`);
    }
    vaultKey = new Uint8Array(opts.vaultKey);
    vaultKeyId = await computeVaultKeyId(vaultKey);
    if (opts.persistVaultKey && wallet.address) {
      await saveLocalVaultKey(wallet.address, vaultKey, { path: opts.localVaultPath });
    }
  } else if (opts?.syncStorage && opts?.vaultPassphrase) {
    const synced = await syncVaultKey(opts.syncStorage, wallet.address, opts.vaultPassphrase, {
      mode: opts.syncVaultKeyMode,
    });
    vaultKey = synced.vaultKey;
    vaultKeyId = synced.vaultKeyId;
    if (opts.persistVaultKey && wallet.address) {
      await saveLocalVaultKey(wallet.address, vaultKey, { path: opts.localVaultPath });
    }
  } else if ((opts?.useLocalVaultKey || opts?.localVaultPath) && wallet.address) {
    vaultKey = await loadOrCreateLocalVaultKey(wallet.address, { path: opts.localVaultPath });
    vaultKeyId = await computeVaultKeyId(vaultKey);
  }

  return {
    privKey,
    pubHex,
    ...(vaultKey ? { vaultKey, vaultKeyId } : {}),
  };
}

/**
 * Encrypt a self-owned blob using pure symmetric AES-256-GCM v2 + per-blob
 * 32-byte HKDF-SHA256 salt (zero X25519 / classical asymmetric key exchange).
 */
export async function encryptForWallet(
  key: SessionKey,
  plaintext: Uint8Array,
): Promise<Uint8Array> {
  let masterSymKey: Uint8Array;
  let keyMode: SelfEncryptedBlobV2["keyMode"];
  let kid: string | undefined;

  if (key.vaultKey) {
    if (key.vaultKey.length !== VAULT_KEY_BYTES) {
      throw new Error(`vaultKey must be ${VAULT_KEY_BYTES} bytes`);
    }
    masterSymKey = key.vaultKey;
    keyMode = "vault-csprng";
    kid = key.vaultKeyId ?? (await computeVaultKeyId(key.vaultKey));
  } else {
    masterSymKey = await hkdfSha256(
      key.privKey,
      enc.encode(V2_FALLBACK_HKDF_SALT),
      V2_FALLBACK_HKDF_INFO,
    );
    keyMode = "sym-fallback";
  }

  const salt = randomBytes(SALT_BYTES);
  const saltHex = bytesToHex(salt);
  const blobKey = await hkdfSha256(masterSymKey, salt, V2_BLOB_HKDF_INFO);

  const subtle = getSubtle();
  const aesKey = await subtle.importKey("raw", toArrayBuffer(blobKey), "AES-GCM", false, ["encrypt"]);
  const iv = randomBytes(IV_BYTES);
  const aad = buildV2Aad(V2_ALG, keyMode, kid, saltHex);
  const ct = await subtle.encrypt(
    { name: "AES-GCM", iv: toArrayBuffer(iv), additionalData: toArrayBuffer(aad) },
    aesKey,
    toArrayBuffer(plaintext),
  );

  const envelope: SelfEncryptedBlobV2 = {
    v: 2,
    alg: V2_ALG,
    keyMode,
    ...(kid ? { kid } : {}),
    salt: saltHex,
    iv: bytesToHex(iv),
    ciphertext: bytesToHex(new Uint8Array(ct)),
  };
  return enc.encode(JSON.stringify(envelope));
}

/**
 * Decrypt either a v2 pure-symmetric AES-256-GCM blob (`vault-csprng` or `sym-fallback`)
 * OR a legacy v1 classical X25519 dhEncrypt blob ({ senderPub, iv, ciphertext }).
 * Pass `{ requireVaultKey: true }` (or `allowLegacyV1: false` / `allowSymFallback: false`)
 * to fail closed against classical downgrade / spoofing injection.
 */
export async function decryptForWallet(
  key: SessionKey,
  payload: Uint8Array,
  opts?: DecryptOptions,
): Promise<Uint8Array> {
  const allowLegacyV1 = opts?.requireVaultKey ? false : (opts?.allowLegacyV1 ?? true);
  const allowSymFallback = opts?.requireVaultKey ? false : (opts?.allowSymFallback ?? true);
  const parsed = JSON.parse(dec.decode(payload)) as Record<string, unknown>;

  if (parsed && parsed.v === 2) {
    if (parsed.alg !== V2_ALG) {
      throw new Error(`Unsupported v2 encryption algorithm: ${String(parsed.alg)}`);
    }
    if (
      typeof parsed.salt !== "string" ||
      !/^[0-9a-f]{64}$/i.test(parsed.salt) ||
      typeof parsed.iv !== "string" ||
      !/^[0-9a-f]{24}$/i.test(parsed.iv) ||
      typeof parsed.ciphertext !== "string" ||
      !/^[0-9a-f]{32,}$/i.test(parsed.ciphertext) ||
      parsed.ciphertext.length % 2 !== 0
    ) {
      throw new Error("Malformed v2 encrypted blob");
    }

    const keyMode = parsed.keyMode;
    let kid: string | undefined;
    let masterSymKey: Uint8Array;

    if (keyMode === "vault-csprng") {
      if (!key.vaultKey || key.vaultKey.length !== VAULT_KEY_BYTES) {
        throw new Error(
          "Missing 256-bit vaultKey required to decrypt v2 vault-csprng blob (sync via syncVaultKey or provide vaultPassphrase)",
        );
      }
      if (typeof parsed.kid !== "string" || !/^[0-9a-f]{16}$/.test(parsed.kid)) {
        throw new Error("Missing or malformed vault key fingerprint (kid) on v2 vault-csprng blob");
      }
      kid = parsed.kid;
      const actualKid = key.vaultKeyId ?? (await computeVaultKeyId(key.vaultKey));
      if (kid !== actualKid) {
        throw new Error(`Vault key fingerprint mismatch (blob kid=${kid}, local kid=${actualKid})`);
      }
      masterSymKey = key.vaultKey;
    } else if (keyMode === "sym-fallback") {
      if (!allowSymFallback) {
        throw new Error("Rejected v2 sym-fallback blob: strict PQ mode requires vault-csprng");
      }
      kid = typeof parsed.kid === "string" ? parsed.kid : undefined;
      masterSymKey = await hkdfSha256(
        key.privKey,
        enc.encode(V2_FALLBACK_HKDF_SALT),
        V2_FALLBACK_HKDF_INFO,
      );
    } else {
      throw new Error(`Unsupported v2 keyMode: ${String(keyMode)}`);
    }

    const blobKey = await hkdfSha256(masterSymKey, hexToBytes(parsed.salt), V2_BLOB_HKDF_INFO);
    const subtle = getSubtle();
    const aesKey = await subtle.importKey("raw", toArrayBuffer(blobKey), "AES-GCM", false, ["decrypt"]);
    const aad = buildV2Aad(V2_ALG, keyMode, kid, parsed.salt);
    const plain = await subtle.decrypt(
      {
        name: "AES-GCM",
        iv: toArrayBuffer(hexToBytes(parsed.iv)),
        additionalData: toArrayBuffer(aad),
      },
      aesKey,
      toArrayBuffer(hexToBytes(parsed.ciphertext)),
    );
    return new Uint8Array(plain);
  }

  // Legacy v1 backwards-compatible readback: { senderPub, iv, ciphertext }
  if (
    parsed &&
    parsed.v === undefined &&
    typeof parsed.senderPub === "string" &&
    typeof parsed.iv === "string" &&
    typeof parsed.ciphertext === "string"
  ) {
    if (!allowLegacyV1) {
      throw new Error("Rejected legacy v1 dhEncrypt blob: strict PQ mode forbids classical X25519 blobs");
    }
    return dhDecrypt(key.privKey, parsed.senderPub, parsed.iv, parsed.ciphertext);
  }

  throw new Error("Unsupported or malformed AgentNet encrypted payload");
}
