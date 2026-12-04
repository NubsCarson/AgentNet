import { access, chmod, mkdtemp, rm, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { Keypair } from "@solana/web3.js";
import { dhEncrypt } from "@iqlabs-official/solana-sdk/crypto";
import { keypairWallet } from "../account/keypairWallet.js";
import { ephemeralKey, persistedKey, type KeyVault } from "../account/keyPolicy.js";
import type { StorageAdapter } from "../runtime/contract.js";
import {
  VAULT_KEY_STORAGE_ID,
  VAULT_KEY_WRAP_MAX_ITERATIONS,
  decryptForWallet,
  deriveSessionKey,
  encryptForWallet,
  generateVaultKey,
  saveLocalVaultKey,
  syncVaultKey,
  unwrapVaultKeyWithPassphrase,
  wrapVaultKeyWithPassphrase,
  type DeriveSessionKeyOptions,
  type SelfEncryptedBlobV2,
  type SessionKey,
  type VaultKeySyncStorage,
  type WrappedVaultKeyV1,
} from "./crypto.js";
import { vaultKeyFile } from "./paths.js";

const enc = new TextEncoder();
const dec = new TextDecoder();

const tempDirs: string[] = [];
const prevHome = process.env.AGENTNET_HOME;

afterEach(async () => {
  if (prevHome === undefined) delete process.env.AGENTNET_HOME;
  else process.env.AGENTNET_HOME = prevHome;
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    await rm(dir, { recursive: true, force: true });
  }
});

async function makeTempHome(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), "agentnet-pqc-test-"));
  tempDirs.push(dir);
  process.env.AGENTNET_HOME = dir;
  return dir;
}

function makeMemoryStorage(
  initialCloudState?: ReturnType<NonNullable<StorageAdapter["cloudState"]>>,
): VaultKeySyncStorage & {
  map: Map<string, Uint8Array>;
  setCloudState: (s: ReturnType<NonNullable<StorageAdapter["cloudState"]>>) => void;
} {
  const map = new Map<string, Uint8Array>();
  let state = initialCloudState;
  return {
    map,
    setCloudState(s) {
      state = s;
    },
    ...(initialCloudState !== undefined ? { cloudState: () => state! } : {}),
    async get(id: string) {
      return map.get(id) ?? null;
    },
    async put(id: string, blob: Uint8Array) {
      map.set(id, new Uint8Array(blob));
    },
  };
}

describe("AgentNet self-encryption v2 (PQ-safe symmetric AES-256-GCM + multi-device vault sync) + v1 readback", () => {
  it("default bare deriveSessionKey writes nothing to disk and cross-decrypts deterministically across devices (sym-fallback)", async () => {
    const macHome = await makeTempHome();
    const kp = Keypair.generate();
    const wallet = keypairWallet(kp);

    // Device 1 (Mac) using ephemeralKey() — must NOT touch disk
    const macKey = await ephemeralKey().getKey(wallet);
    expect(macKey.vaultKey).toBeUndefined();
    await expect(access(vaultKeyFile(wallet.address))).rejects.toThrow();

    const msg = "mac-to-seeker default cloud resume message";
    const blob = await encryptForWallet(macKey, enc.encode(msg));
    expect(dec.decode(blob)).not.toContain("\n");

    const parsed = JSON.parse(dec.decode(blob)) as SelfEncryptedBlobV2 & Record<string, unknown>;
    expect(parsed.v).toBe(2);
    expect(parsed.alg).toBe("aes-256-gcm-hkdf-sha256");
    expect(parsed.keyMode).toBe("sym-fallback");
    expect("senderPub" in parsed).toBe(false);

    // Device 2 (Android Seeker) with completely separate AGENTNET_HOME decrypts cleanly
    const seekerHome = await makeTempHome();
    expect(seekerHome).not.toBe(macHome);
    const seekerKey = await deriveSessionKey(wallet);
    const out = await decryptForWallet(seekerKey, blob);
    expect(dec.decode(out)).toBe(msg);
  });

  it("syncs one PQ-safe 256-bit CSPRNG vault key across Mac <-> Android Seeker via passphrase-wrapped StorageAdapter envelope", async () => {
    const cloudStorage = makeMemoryStorage("ok");
    const kp = Keypair.generate();
    const wallet = keypairWallet(kp);
    const passphrase = "quantum-safe-multi-device-passphrase-2026";

    // Device 1 (Mac) creates & uploads wrapped vault-key-v1 to shared cloud storage
    await makeTempHome();
    const macKey = await deriveSessionKey(wallet, {
      syncStorage: cloudStorage,
      vaultPassphrase: passphrase,
      syncVaultKeyMode: "create",
    });
    expect(macKey.vaultKey).toBeInstanceOf(Uint8Array);
    expect(macKey.vaultKey?.length).toBe(32);
    expect(macKey.vaultKeyId).toMatch(/^[0-9a-f]{16}$/);
    expect(cloudStorage.map.has(VAULT_KEY_STORAGE_ID)).toBe(true);
    // Zero disk writes when persistVaultKey is not requested
    await expect(access(vaultKeyFile(wallet.address))).rejects.toThrow();

    const secret = "synced PQ agent memory across Mac and Seeker";
    const blob = await encryptForWallet(macKey, enc.encode(secret));
    const parsed = JSON.parse(dec.decode(blob)) as SelfEncryptedBlobV2 & Record<string, unknown>;
    expect(parsed.v).toBe(2);
    expect(parsed.keyMode).toBe("vault-csprng");
    expect(parsed.kid).toBe(macKey.vaultKeyId);
    expect("senderPub" in parsed).toBe(false);

    // Device 2 (Android Seeker, empty local home) joins & unwraps the identical 256-bit vault key
    await makeTempHome();
    const seekerKey = await deriveSessionKey(wallet, {
      syncStorage: cloudStorage,
      vaultPassphrase: passphrase,
      syncVaultKeyMode: "join",
    });
    expect(seekerKey.vaultKeyId).toBe(macKey.vaultKeyId);
    expect(Buffer.from(seekerKey.vaultKey!).equals(Buffer.from(macKey.vaultKey!))).toBe(true);

    const decrypted = await decryptForWallet(seekerKey, blob, { requireVaultKey: true });
    expect(dec.decode(decrypted)).toBe(secret);

    // Wrong passphrase or wrong wallet address fails closed
    await expect(
      syncVaultKey(cloudStorage, wallet.address, "wrong-passphrase-that-is-long-enough"),
    ).rejects.toThrow();
    const otherWallet = keypairWallet(Keypair.generate());
    await expect(
      syncVaultKey(cloudStorage, otherWallet.address, passphrase),
    ).rejects.toThrow();
  });

  it("fails closed on degraded cloudState, enforces create/join modes, and converges on concurrent first-sync race", async () => {
    const wallet = keypairWallet(Keypair.generate());
    const passphrase = "quantum-safe-multi-device-passphrase-2026";

    // Degraded cloudState ("reauth" or "transient") MUST refuse to create or read
    const degradedReauth = makeMemoryStorage("reauth");
    await expect(syncVaultKey(degradedReauth, wallet.address, passphrase)).rejects.toThrow(/degraded/i);
    expect(degradedReauth.map.size).toBe(0);

    const degradedTransient = makeMemoryStorage("transient");
    await expect(syncVaultKey(degradedTransient, wallet.address, passphrase)).rejects.toThrow(/degraded/i);
    expect(degradedTransient.map.size).toBe(0);

    // mode: "join" MUST fail when vault-key-v1 is absent (never silently creates conflicting key)
    const emptyCloud = makeMemoryStorage("ok");
    await expect(
      syncVaultKey(emptyCloud, wallet.address, passphrase, { mode: "join" }),
    ).rejects.toThrow(/join mode/i);
    expect(emptyCloud.map.size).toBe(0);

    // mode: "create" succeeds once, then refuses overwrite
    const created = await syncVaultKey(emptyCloud, wallet.address, passphrase, { mode: "create" });
    expect(created.created).toBe(true);
    await expect(
      syncVaultKey(emptyCloud, wallet.address, passphrase, { mode: "create" }),
    ).rejects.toThrow(/create mode/i);

    // Concurrent first-sync race: winner's wrapped key appears before post-write readback -> loser adopts winner
    const winnerKey = generateVaultKey();
    const winnerWrapped = await wrapVaultKeyWithPassphrase(winnerKey, passphrase, wallet.address);
    let getCalls = 0;
    const racingStorage: VaultKeySyncStorage = {
      cloudState: () => "ok",
      async get() {
        getCalls += 1;
        // 1st get sees absent (race window); 2nd get (post-write readback) sees winner's key
        if (getCalls === 1) return null;
        return enc.encode(JSON.stringify(winnerWrapped));
      },
      async put() {
        // Loser's put was superseded by winner
      },
    };
    const loserResult = await syncVaultKey(racingStorage, wallet.address, passphrase);
    expect(loserResult.created).toBe(false);
    expect(loserResult.vaultKeyId).toBe(winnerWrapped.kid);
    expect(Buffer.from(loserResult.vaultKey).equals(Buffer.from(winnerKey))).toBe(true);
  });

  it("supports explicit local 0600 CSPRNG vault key opt-in, atomic chmod tightening, custom parent dir, and rejects tampered blobs", async () => {
    const dir = await makeTempHome();
    const wallet = keypairWallet(Keypair.generate());
    const key = await deriveSessionKey(wallet, { useLocalVaultKey: true });

    expect(key.vaultKey).toBeInstanceOf(Uint8Array);
    expect(key.vaultKey?.length).toBe(32);
    expect(key.vaultKeyId).toMatch(/^[0-9a-f]{16}$/);

    const keyPath = vaultKeyFile(wallet.address);
    const st = await stat(keyPath);
    expect(st.mode & 0o777).toBe(0o600);

    // saveLocalVaultKey creates nested parent dirs and tightens existing 0644 file back to 0600
    const customPath = join(dir, "nested", "custom", "vault.key");
    const savedPath = await saveLocalVaultKey(wallet.address, key.vaultKey!, { path: customPath });
    expect(savedPath).toBe(customPath);
    await chmod(customPath, 0o644);
    expect((await stat(customPath)).mode & 0o777).toBe(0o644);
    await saveLocalVaultKey(wallet.address, key.vaultKey!, { path: customPath });
    expect((await stat(customPath)).mode & 0o777).toBe(0o600);

    // Partial syncStorage / vaultPassphrase options fail closed instead of silently falling back
    await expect(
      deriveSessionKey(wallet, { vaultPassphrase: "quantum-safe-multi-device-passphrase-2026" }),
    ).rejects.toThrow(/both be provided/i);
    await expect(
      deriveSessionKey(wallet, { syncStorage: makeMemoryStorage("ok") }),
    ).rejects.toThrow(/both be provided/i);

    const reloaded = await deriveSessionKey(wallet, { useLocalVaultKey: true });
    expect(reloaded.vaultKeyId).toBe(key.vaultKeyId);
    expect(Buffer.from(reloaded.vaultKey!).equals(Buffer.from(key.vaultKey!))).toBe(true);

    const plaintext = enc.encode("agent memory: never ship classical X25519 self-encryption on-chain");
    const blob1 = await encryptForWallet(key, plaintext);
    const blob2 = await encryptForWallet(key, plaintext);
    const parsed1 = JSON.parse(dec.decode(blob1)) as SelfEncryptedBlobV2;
    const parsed2 = JSON.parse(dec.decode(blob2)) as SelfEncryptedBlobV2;

    expect(parsed1.salt).not.toBe(parsed2.salt);
    expect(parsed1.iv).not.toBe(parsed2.iv);
    expect(parsed1.ciphertext).not.toBe(parsed2.ciphertext);
    expect(dec.decode(await decryptForWallet(reloaded, blob1, { requireVaultKey: true }))).toBe(
      dec.decode(plaintext),
    );

    // Tamper ciphertext, non-hex ciphertext, missing kid, salt, and wrong vault key all rejected
    const badCt = {
      ...parsed1,
      ciphertext: (parsed1.ciphertext[0] === "0" ? "1" : "0") + parsed1.ciphertext.slice(1),
    };
    await expect(decryptForWallet(key, enc.encode(JSON.stringify(badCt)))).rejects.toThrow();

    const nonHexCt = {
      ...parsed1,
      ciphertext: "z".repeat(parsed1.ciphertext.length),
    };
    await expect(decryptForWallet(key, enc.encode(JSON.stringify(nonHexCt)))).rejects.toThrow(
      /Malformed v2/i,
    );

    const missingKid = { ...parsed1 };
    delete missingKid.kid;
    await expect(decryptForWallet(key, enc.encode(JSON.stringify(missingKid)))).rejects.toThrow(
      /fingerprint \(kid\)/i,
    );

    const badSalt = {
      ...parsed1,
      salt: (parsed1.salt[0] === "0" ? "1" : "0") + parsed1.salt.slice(1),
    };
    await expect(decryptForWallet(key, enc.encode(JSON.stringify(badSalt)))).rejects.toThrow();

    const wrongKey: SessionKey = {
      privKey: key.privKey,
      pubHex: key.pubHex,
      vaultKey: generateVaultKey(),
    };
    await expect(decryptForWallet(wrongKey, blob1)).rejects.toThrow();
  });

  it("enforces PBKDF2 min/max bounds, address ':' guard, strict hex validation, and AAD integrity on WrappedVaultKeyV1", async () => {
    const vk = generateVaultKey();
    const addr = Keypair.generate().publicKey.toBase58();

    await expect(wrapVaultKeyWithPassphrase(vk, "short", addr)).rejects.toThrow();
    await expect(
      wrapVaultKeyWithPassphrase(vk, "valid-passphrase-1234", "bad:address"),
    ).rejects.toThrow(/without ':'/i);
    await expect(
      wrapVaultKeyWithPassphrase(vk, "valid-passphrase-1234", addr, { iterations: 100_000 }),
    ).rejects.toThrow();
    await expect(
      wrapVaultKeyWithPassphrase(vk, "valid-passphrase-1234", addr, {
        iterations: VAULT_KEY_WRAP_MAX_ITERATIONS + 1,
      }),
    ).rejects.toThrow();

    const wrapped = await wrapVaultKeyWithPassphrase(vk, "valid-passphrase-1234", addr);
    const unwrapped = await unwrapVaultKeyWithPassphrase(wrapped, "valid-passphrase-1234", addr);
    expect(Buffer.from(unwrapped).equals(Buffer.from(vk))).toBe(true);

    // Reject DoS excessive iterations before PBKDF2 runs
    const dosIter: WrappedVaultKeyV1 = { ...wrapped, iterations: 2_000_000_000 };
    await expect(
      unwrapVaultKeyWithPassphrase(dosIter, "valid-passphrase-1234", addr),
    ).rejects.toThrow(/out-of-range/i);

    // Reject non-hex ciphertext and uppercase kid
    const nonHexWrap: WrappedVaultKeyV1 = { ...wrapped, ciphertext: "g".repeat(96) };
    await expect(
      unwrapVaultKeyWithPassphrase(nonHexWrap, "valid-passphrase-1234", addr),
    ).rejects.toThrow(/Malformed wrapped/i);

    const upperKid: WrappedVaultKeyV1 = { ...wrapped, kid: wrapped.kid.toUpperCase() };
    await expect(
      unwrapVaultKeyWithPassphrase(upperKid, "valid-passphrase-1234", addr),
    ).rejects.toThrow(/Malformed wrapped/i);

    const tamperedIter: WrappedVaultKeyV1 = { ...wrapped, iterations: wrapped.iterations + 1 };
    await expect(
      unwrapVaultKeyWithPassphrase(tamperedIter, "valid-passphrase-1234", addr),
    ).rejects.toThrow();
  });

  it("enforces ephemeralKey zero-disk-write runtime guard, wallet-address cache isolation, and persistedKey legacy upgrade", async () => {
    await makeTempHome();
    const walletA = keypairWallet(Keypair.generate());
    const walletB = keypairWallet(Keypair.generate());

    // Untyped JS/cast disk options MUST throw in ephemeralKey()
    expect(() =>
      ephemeralKey({ useLocalVaultKey: true } as unknown as Parameters<typeof ephemeralKey>[0]),
    ).toThrow(/forbids disk-persisting/i);
    expect(() =>
      ephemeralKey({ persistVaultKey: true } as unknown as Parameters<typeof ephemeralKey>[0]),
    ).toThrow(/forbids disk-persisting/i);
    expect(() =>
      ephemeralKey({ localVaultPath: "/tmp/should-not-write" } as unknown as Parameters<typeof ephemeralKey>[0]),
    ).toThrow(/forbids disk-persisting/i);

    // ephemeralKey() cache MUST isolate distinct wallet addresses
    const eph = ephemeralKey();
    const kA = await eph.getKey(walletA);
    const kB = await eph.getKey(walletB);
    expect(kA.pubHex).not.toBe(kB.pubHex);

    // persistedKey() MUST upgrade a pre-PR legacy SessionKey (missing vaultKey) when PQ opts are configured
    const legacyOnly = await deriveSessionKey(walletA);
    expect(legacyOnly.vaultKey).toBeUndefined();
    const vaultMap = new Map<string, SessionKey>([[walletA.address, legacyOnly]]);
    let writes = 0;
    const vault: KeyVault = {
      async read(a) {
        return vaultMap.get(a) ?? null;
      },
      async write(a, k) {
        writes += 1;
        vaultMap.set(a, k);
      },
      async remove(a) {
        vaultMap.delete(a);
      },
    };
    const pqOpts: DeriveSessionKeyOptions = { vaultKey: generateVaultKey() };
    const policy = persistedKey(vault, pqOpts);
    const upgradedA = await policy.getKey(walletA);
    expect(upgradedA.vaultKey).toBeInstanceOf(Uint8Array);
    expect(writes).toBe(1);

    // persistedKey() cache MUST also isolate walletB without returning walletA's key
    const keyB = await policy.getKey(walletB);
    expect(keyB.pubHex).not.toBe(upgradedA.pubHex);
    expect(keyB.vaultKey).toBeInstanceOf(Uint8Array);
  });

  it("preserves backwards-compatible v1/sym-fallback readback AND rejects downgrades under strict DecryptOptions", async () => {
    await makeTempHome();
    const wallet = keypairWallet(Keypair.generate());
    const symKey = await deriveSessionKey(wallet);
    const pqKey = await deriveSessionKey(wallet, { useLocalVaultKey: true });

    const legacyText = "legacy agent session from before PQC upgrade";
    const legacyEnc = await dhEncrypt(pqKey.pubHex, enc.encode(legacyText));
    const legacyBytes = enc.encode(JSON.stringify(legacyEnc));

    const symFallbackBytes = await encryptForWallet(symKey, enc.encode("sym-fallback blob"));
    const pqBytes = await encryptForWallet(pqKey, enc.encode("strict pq blob"));

    // Default migration mode decrypts all three cleanly
    expect(dec.decode(await decryptForWallet(pqKey, legacyBytes))).toBe(legacyText);
    expect(dec.decode(await decryptForWallet(pqKey, symFallbackBytes))).toBe("sym-fallback blob");
    expect(dec.decode(await decryptForWallet(pqKey, pqBytes))).toBe("strict pq blob");

    // Strict PQ mode rejects both v1 dhEncrypt and v2 sym-fallback spoofing/downgrade
    await expect(
      decryptForWallet(pqKey, legacyBytes, { requireVaultKey: true }),
    ).rejects.toThrow(/legacy v1/i);
    await expect(
      decryptForWallet(pqKey, symFallbackBytes, { requireVaultKey: true }),
    ).rejects.toThrow(/sym-fallback/i);
    await expect(
      decryptForWallet(pqKey, legacyBytes, { allowLegacyV1: false }),
    ).rejects.toThrow(/legacy v1/i);
    await expect(
      decryptForWallet(pqKey, symFallbackBytes, { allowSymFallback: false }),
    ).rejects.toThrow(/sym-fallback/i);
    expect(dec.decode(await decryptForWallet(pqKey, pqBytes, { requireVaultKey: true }))).toBe(
      "strict pq blob",
    );
  });
});
