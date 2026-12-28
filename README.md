# zcash-sdk-kmp

Kotlin Multiplatform Zcash SDK, built on zkool's Rust core (`rlz`).

## Why not the ECC SDK

Two things pcash needs cannot be expressed in the ECC API:

- **Source-pool selection on send.** `proposeTransfer(account, recipient, amount, memo)`
  has nowhere to put it; the Rust side hardcodes `zip317_helper(None)`. `rlz` takes a pool
  bitmask as a first-class parameter.
- **One account for every address type.** ECC's alias model gives unified, sapling and
  transparent wallets separate databases and separate chain scans. In `rlz` one account
  holds them all, and `synchronize` takes a *list* of accounts and walks the chain once.

The API here is therefore modelled on what the wallet needs, not on `Synchronizer`. pcash's
ZEC layer is rewritten against it; its own adapter interfaces stay put.

## Targets

`android` and `jvm("desktop")` — no iOS anywhere in pcash. Both are JVM, so **one JNI
binding serves both** and no C ABI or second wrapper is needed. That is why `jvmSharedMain`
exists between `commonMain` and the two platform source sets.

Rust triples: `aarch64-linux-android` + `armv7-linux-androideabi` (matching pcash's
`abiFilters`), plus one host triple per desktop OS we ship.

## Layout

    zcash-sdk/src/commonMain      pure API — pools, balances, addresses, sync state
    zcash-sdk/src/jvmSharedMain   the single JNI binding + native library loading
    zcash-sdk/src/androidMain     System.loadLibrary
    zcash-sdk/src/desktopMain     unpack the binary from the jar, then System.load; or load it from
                                  the directory in ZcashNativeLibrary.NATIVE_DIR_PROPERTY
    rust/rlz                      vendored fork of zkool's Rust core
    rust/zcash-jni                the JNI bridge, built into libzcash_sdk_kmp.so
    sample-shared                 the demo app — one Compose Multiplatform UI
    sample-android                Android entry point for the demo
    sample-desktop                desktop entry point for the demo

## Status

The Kotlin surface is in place: opening a wallet, restoring and deleting accounts, per-pool
balances, addresses, transaction history, a sync flow over `rlz`'s one-shot calls, and the
PCZT send path (prepare → plan → sign → broadcast(package, height, summary)). Sapling
parameters are downloaded and verified by the Rust side on demand.

Broadcast the signed package, not extracted bytes: a payment to a TEX address from a shielded
pool is two transactions (ZIP 320, `TransactionPlan.steps == 2`), and `extract` refuses it. With
a `SendSummary` the wallet keeps the send and resends it until it is mined or proven never mined;
`BroadcastStatus.QUEUED` means sent, not failed.

The demo app below exercises all of it on Android and desktop. What is left is rewriting
pcash's own ZEC layer against this SDK.

## Private lookup

Compact blocks do not say what the wallet's transparent and post-quantum addresses received, nor
the recipient, memo and fee of its transactions, so a server is asked. `PrivateLookupMode` picks how:

| Mode | Addresses | Transaction details |
|---|---|---|
| `OFF` (default) | the wallet's server, by address | the wallet's server, by txid |
| `WHEN_POSSIBLE` | the search server, privately | privately; by txid when only that can get them |
| `ALWAYS` | the search server, privately | privately or not at all |

The search server (`PrivateLookupConfig.url`) answers through private information retrieval (PIR):

- **It sees** the wallet's IP address (Tor's or the proxy's when the wallet's `Transport` is one),
  when and how much the wallet asks, and which ranges of blocks it reads.
- **It does not see** the addresses, the txids, the amounts, or whether it had an answer.
- **It is trusted**, as the wallet's server is, not to leave anything out and to tell the amounts and
  recipients of transparent transactions right. Shielded details are checked against the wallet's
  keys, and the blocks against the chain of the wallet's own server.

A failed private lookup is never replaced by a public one. The sync ends with
`ZcashException.privateLookupFailure`; in `WHEN_POSSIBLE` the user can agree to public lookups for
one sync, see `ZcashWallet.publicLookupConsent`. `Transaction.missingDetails` says why a transaction
has no details, and `fetchDetailsPublicly` asks for those of one transaction in public.

Private modes are for Mainnet only. What was looked up is kept, encrypted, in the directory
`<database>.pir`: delete it together with the database.

## Demo app

`:sample-shared` is a demo wallet built on this SDK — see
[sample-shared/README.md](sample-shared/README.md) for the full description.

It never asks for a seed phrase and never stores one: the phrase is read from
`local.properties` in the project root at build time, under the key **`zcash.words`**. Create
the file (it is git-ignored) and add:

```properties
zcash.words=twelve or twenty four words of the demo seed
zcash.birthday=2800000
# required whenever zcash.words is set — see below
zcash.dbKey=64 hex characters, e.g. from: openssl rand -hex 32
# optional, defaults to https://zec.rocks:443
zcash.serverUrl=https://zec.rocks:443
```

Without `zcash.words` the build still succeeds; the app just starts on a screen telling you
to add it.

**`zcash.dbKey` is mandatory whenever `zcash.words` is set.** The wallet database is
encrypted with SQLCipher, and the SDK takes the raw key verbatim — it derives nothing and
stores nothing — so a missing key would mean an unencrypted wallet. The build fails with an
explicit message instead of silently falling back. It must be exactly 64 hex characters
(a raw 32-byte key, not a passphrase); generate one with `openssl rand -hex 32`.

Changing or losing the key makes the existing database unopenable — there is no recovery
path. Delete `demo.db` (see the demo README) and let the app rescan from the birthday
height. A database created before encryption was introduced is plaintext and must be
deleted the same way.

Run it with:

```bash
./gradlew :sample-desktop:run
./gradlew :sample-android:installDebug -PzcashSdk.androidAbis=arm64-v8a
```

## Build

Requires JDK 21.

    JAVA_HOME=$(/usr/libexec/java_home -v 21) ./gradlew :zcash-sdk:build
