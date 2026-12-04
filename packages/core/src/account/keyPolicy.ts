// KeyPolicy — the LIFETIME of the session encryption key, separate from how it's
// derived (crypto.ts) and from where the wallet comes (Wallet impls). The session
// key is deterministic (same wallet → same key), so "not stored" never means "data
// lost" — re-deriving from the wallet reproduces it. The only question a policy
// answers is: keep it in memory for this run, or persist it so the next run skips
// the wallet signature?
//
//   ephemeralKey()  — memory only; cleared on disconnect/exit. The safe default:
//                     the key (a master secret for all sessions) never touches disk.
//                     Cost: one wallet signature per process start.
//   persistedKey()  — read from a device secure store first; derive + save on miss.
//                     The "local storage mode" toggle. Needs a KeyVault (Android
//                     Keystore / OS keychain) — added when a surface supplies one.
//
// SessionStore depends only on this interface, so flipping the toggle is swapping the
// policy at construction — no change to storage, crypto, or the dispatcher.

import type { Wallet } from "../runtime/contract.js";
import {
  deriveSessionKey,
  type DeriveSessionKeyOptions,
  type SessionKey,
} from "../core/crypto.js";

/** Options permitted for `ephemeralKey()` — disk-persisting options are forbidden. */
export type EphemeralKeyOptions = Omit<
  DeriveSessionKeyOptions,
  "useLocalVaultKey" | "localVaultPath" | "persistVaultKey"
>;

export interface KeyPolicy {
  // Obtain the session key for this wallet, applying the policy's caching/persistence.
  getKey(wallet: Wallet): Promise<SessionKey>;
  // Forget the cached key (disconnect/logout). After this, getKey re-obtains it.
  // NOTE: today disconnect rebuilds the runtime (new SessionStore → new policy), so
  // an ephemeral key is already dropped without calling this. clear() is the explicit
  // path for when a surface keeps one store across logins (e.g. the persisted toggle
  // wiping the in-memory copy while the vault entry stays) — wired when that lands.
  clear(): void;
}

function assertEphemeralOptions(opts: EphemeralKeyOptions | undefined): void {
  const raw = opts as DeriveSessionKeyOptions | undefined;
  if (raw?.useLocalVaultKey || raw?.localVaultPath || raw?.persistVaultKey) {
    throw new Error(
      "ephemeralKey() forbids disk-persisting options (useLocalVaultKey, localVaultPath, persistVaultKey)",
    );
  }
}

function requestsVaultKey(opts: DeriveSessionKeyOptions | undefined): boolean {
  if (!opts) return false;
  return Boolean(
    opts.vaultKey ||
      opts.useLocalVaultKey ||
      opts.localVaultPath ||
      opts.syncStorage ||
      opts.vaultPassphrase,
  );
}

// Memory-only: derive once per process per wallet address, cache, drop on clear().
// Enforces zero local disk writes at both the type and runtime layers.
export function ephemeralKey(opts?: EphemeralKeyOptions): KeyPolicy {
  assertEphemeralOptions(opts);
  let key: SessionKey | undefined;
  let cachedAddress: string | undefined;
  return {
    async getKey(wallet) {
      assertEphemeralOptions(opts);
      if (!key || cachedAddress !== wallet.address) {
        key = await deriveSessionKey(wallet, opts);
        cachedAddress = wallet.address;
      }
      return key;
    },
    clear() {
      key = undefined;
      cachedAddress = undefined;
    },
  };
}

// A device secure store for the persisted policy. A surface implements this over its
// platform keystore (Android Keystore, macOS Keychain, …). Stores the whole SessionKey
// (priv + pubHex + optional PQ vaultKey) under the wallet address, so reading it back
// needs no re-derivation. NO browser/localStorage implementation — that wouldn't be safe.
export interface KeyVault {
  read(address: string): Promise<SessionKey | null>;
  write(address: string, key: SessionKey): Promise<void>;
  remove(address: string): Promise<void>;
}

// Persisted: reuse the stored key if present (no signature prompt), else derive and
// save. Automatically upgrades pre-PQ cached SessionKeys (missing `vaultKey`) when
// `opts` requests a PQ vault key, and binds the in-memory cache to `wallet.address`.
export function persistedKey(vault: KeyVault, opts?: DeriveSessionKeyOptions): KeyPolicy {
  let key: SessionKey | undefined;
  let cachedAddress: string | undefined;
  return {
    async getKey(wallet) {
      if (key && cachedAddress === wallet.address) return key;
      const stored = (await vault.read(wallet.address)) ?? undefined;
      if (stored && (stored.vaultKey || !requestsVaultKey(opts))) {
        key = stored;
        cachedAddress = wallet.address;
        return key;
      }
      key = await deriveSessionKey(wallet, opts);
      cachedAddress = wallet.address;
      await vault.write(wallet.address, key);
      return key;
    },
    clear() {
      key = undefined;
      cachedAddress = undefined;
    },
  };
}
