//! JNI bridge for `cash.p.zcash.ZcashJni`.
//!
//! Kept as a separate crate so `rlz` carries no bridge code of its own and can be re-vendored
//! by replacing the directory rather than merging a diff.

mod dto;
mod mempool;
mod progress;
mod registry;
mod sqlite_log;

use dto::{
    AccountDto, AddressesDto, BroadcastResultDto, DatabaseStatsDto, MaxSendableDto,
    MigrationStatusDto, MigrationStepDto, NetworkStatsDto, RecipientDto, SendSummaryDto,
    ServerProbeDto, TxDto, TxPlanDto,
};
use jni::errors::ErrorPolicy;
use jni::objects::{JByteArray, JIntArray, JLongArray, JObject, JObjectArray, JString};
use jni::refs::Reference;
use jni::sys::{jboolean, jbyte, jint, jlong};
use jni::{Env, EnvUnowned};
use rlz::api::account::{
    address_kind, address_receivers, addresses_from_key, balance_and_transparent_groups,
    delete_account, derive_post_quantum_address, derive_unified_address,
    generate_next_receive_address, get_account_pools, get_account_ufvk,
    highest_stored_receive_index, highest_used_receive_index, list_accounts, list_tx_history,
    new_account, next_unused_receive_address, orchard_only_address, post_quantum_address,
    receivers_from_ua, receivers_of, register_post_quantum_key, reserve_receive_addresses_through,
    sapling_only_address, transparent_address_balance, transparent_address_of_tex,
    transparent_coverage, transparent_receive_index, ua_from_ufvk, unified_address, AddressKind,
    NewAccount,
};
use rlz::api::coin::{database_stats, init_datadir, release_pool, Coin};
use rlz::api::key::{
    derive_sapling_viewing_key, derive_seed, derive_spending_key, derive_transparent_account_key,
    derive_ufvk, generate_seed, get_key_pools, import_spending_key, is_spending_key,
};
use rlz::api::migrate::{migration_status, migration_step};
use rlz::api::network::{get_current_height, is_sapling_closed_for_coin, probe_server};
use rlz::api::pay::{
    apply_external_signatures, apply_transparent_signatures, broadcast, broadcast_package,
    external_signing_view, extract_transaction, fee_per_action, max_sendable, pack_transaction,
    prepare, prove_transaction, remember_sent_addresses, reserve_for_broadcast,
    reserve_package_for_broadcast, sign_transaction_with_key, to_plan, transaction_id,
    transparent_signing_request, unpack_transaction, PaymentOptions, PcztPackage,
};
use rlz::api::sapling::set_legacy_params_dir;
use rlz::api::sqlite_log::{describe, record};
use rlz::api::sweep::{discover_transparent_address_range, discover_transparent_addresses};
use rlz::api::sync::{cancel_sync, max_spendable_from_pools};
use rlz::details::fetch_publicly;
use rlz::net::{
    network_stats,
    pir::{check_server_url, PirMode, PublicLookupConsent},
};
use rlz::pay::delivery::SendSummary;
use rlz::pay::fee::MAX_RELAY_TX_SIZE;
use rlz::pay::pool::{ALL_POOLS, PQ_SOURCE};
use rlz::pay::reserve::OwnInputs;
use rlz::pay::Recipient;
use rlz::sync::fetch::BlockDownload;
use rlz::sync::synchronize_with;
use serde::Serialize;
use std::any::Any;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Duration;
use tokio::runtime::Runtime;
use zeroize::Zeroizing;

static RUNTIME: OnceLock<Runtime> = OnceLock::new();

/// jni's error policy requires `std::error::Error`, which `anyhow::Error` does not implement.
#[derive(Debug)]
struct BridgeError(String);

impl std::fmt::Display for BridgeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for BridgeError {}

impl From<anyhow::Error> for BridgeError {
    fn from(e: anyhow::Error) -> Self {
        BridgeError(describe(&e))
    }
}

impl From<jni::errors::Error> for BridgeError {
    fn from(e: jni::errors::Error) -> Self {
        BridgeError(e.to_string())
    }
}

impl From<serde_json::Error> for BridgeError {
    fn from(e: serde_json::Error) -> Self {
        BridgeError(e.to_string())
    }
}

/// `with_env` already turns a panic into an outcome instead of unwinding into the JVM; this policy
/// decides what reaches Java. jni's own `ThrowRuntimeExAndDefault` reports a `String` payload as
/// "non-string panic payload", and every `expect`/`unwrap` in rlz produces exactly that — so the
/// one thing that would explain the crash is the one thing it drops.
struct ThrowNativeError;

impl<T: Default, E: std::error::Error> ErrorPolicy<T, E> for ThrowNativeError {
    type Captures<'unowned_env_local: 'native_method, 'native_method> = ();

    fn on_error<'unowned_env_local: 'native_method, 'native_method>(
        env: &mut Env<'unowned_env_local>,
        _captures: &mut Self::Captures<'unowned_env_local, 'native_method>,
        err: E,
    ) -> jni::errors::Result<T> {
        throw(env, err.to_string());
        Ok(T::default())
    }

    fn on_panic<'unowned_env_local: 'native_method, 'native_method>(
        env: &mut Env<'unowned_env_local>,
        _captures: &mut Self::Captures<'unowned_env_local, 'native_method>,
        payload: Box<dyn Any + Send + 'static>,
    ) -> jni::errors::Result<T> {
        throw(env, format!("native panic: {}", panic_message(&payload)));
        Ok(T::default())
    }
}

fn throw(env: &mut Env<'_>, message: String) {
    if !env.exception_check() {
        let _ = env.throw(message);
    }
}

fn panic_message(payload: &Box<dyn Any + Send + 'static>) -> String {
    payload
        .downcast_ref::<&'static str>()
        .map(|s| (*s).to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "no message".to_string())
}

fn runtime() -> &'static Runtime {
    RUNTIME.get_or_init(|| Runtime::new().expect("tokio runtime"))
}

fn with_server(
    coin: Coin,
    url: String,
    server_type: jbyte,
    transport: jbyte,
    proxy: String,
) -> anyhow::Result<Coin> {
    coin.set_lwd(server_type as u8, url)?
        .set_transport(transport as u8)?
        .set_proxy(proxy)
}

/// The ids of Kotlin's `PrivateLookupMode`.
fn pir_mode(id: jbyte) -> anyhow::Result<PirMode> {
    Ok(match id {
        0 => PirMode::Off,
        1 => PirMode::WhenPossible,
        2 => PirMode::Always,
        _ => anyhow::bail!("unknown private lookup mode {id}"),
    })
}

/// 0, which no setting has, stands for no consent.
fn consent_arg(setting: jlong) -> Option<PublicLookupConsent> {
    (setting != 0).then_some(PublicLookupConsent(setting as u64))
}

fn closed_wallet() -> BridgeError {
    BridgeError("wallet is closed".to_string())
}

fn wallet(handle: jlong) -> Result<Coin, BridgeError> {
    registry::get(handle).ok_or_else(closed_wallet)
}

/// A wallet's own account is per call, so the registry entry is never mutated to read a balance.
fn wallet_account(handle: jlong, account: jint) -> Result<Coin, BridgeError> {
    Ok(Coin {
        account: account as u32,
        ..wallet(handle)?
    })
}

/// The account's unified full viewing key, over every pool it holds keys for.
async fn account_ufvk(account: u32, coin: &Coin) -> anyhow::Result<String> {
    let pools = get_account_pools(account, coin).await?;
    get_account_ufvk(account, pools, coin).await
}

fn to_json<'local, T: Serialize>(
    env: &mut Env<'local>,
    value: &T,
) -> Result<JString<'local>, BridgeError> {
    Ok(env.new_string(serde_json::to_string(value)?)?)
}

fn account_ids(accounts: &JIntArray<'_>, env: &Env<'_>) -> Result<Vec<u32>, BridgeError> {
    let mut ids = vec![0i32; accounts.len(env)?];
    accounts.get_region(env, 0, &mut ids)?;
    Ok(ids.into_iter().map(|id| id as u32).collect())
}

fn byte_arrays(
    arrays: &JObjectArray<'_, JByteArray<'_>>,
    env: &mut Env<'_>,
) -> Result<Vec<Vec<u8>>, BridgeError> {
    let count = arrays.len(env)?;
    let mut bytes = Vec::with_capacity(count);
    for i in 0..count {
        let element = arrays.get_element(env, i)?;
        bytes.push(env.convert_byte_array(&element)?);
    }
    Ok(bytes)
}

/// `indices[i]` is the input or action `sigs[i]` signs.
fn indexed_signatures(
    indices: &JIntArray<'_>,
    sigs: &JObjectArray<'_, JByteArray<'_>>,
    env: &mut Env<'_>,
) -> Result<Vec<(u32, Vec<u8>)>, BridgeError> {
    let indices = account_ids(indices, env)?;
    let sigs = byte_arrays(sigs, env)?;
    if indices.len() != sigs.len() {
        return Err(BridgeError(format!(
            "indices and signatures have different lengths: {} vs {}",
            indices.len(),
            sigs.len()
        )));
    }
    Ok(indices.into_iter().zip(sigs).collect())
}

fn spend_auth_signatures(
    signatures: Vec<(u32, Vec<u8>)>,
) -> Result<Vec<(u32, [u8; 64])>, BridgeError> {
    signatures
        .into_iter()
        .map(|(index, sig)| {
            let len = sig.len();
            let sig = sig.try_into().map_err(|_| {
                BridgeError(format!(
                    "spend authorization signature for action {index} is {len} bytes, expected 64"
                ))
            })?;
            Ok((index, sig))
        })
        .collect()
}

fn optional_bytes(value: &JByteArray<'_>, env: &Env<'_>) -> Result<Option<Vec<u8>>, BridgeError> {
    if value.is_null() {
        Ok(None)
    } else {
        Ok(Some(env.convert_byte_array(value)?))
    }
}

fn optional_string(value: &JString<'_>, env: &Env<'_>) -> Result<Option<String>, BridgeError> {
    if value.is_null() {
        Ok(None)
    } else {
        Ok(Some(value.try_to_string(env)?))
    }
}

fn build_new_account(
    name: String,
    key: String,
    passphrase: Option<String>,
    birth_height: jint,
    pools: jint,
    aindex: jint,
) -> NewAccount {
    NewAccount {
        icon: None,
        name,
        // rlz never reads this flag: a non-empty key restores, an empty one generates.
        restore: !key.is_empty(),
        key,
        passphrase,
        fingerprint: None,
        aindex: aindex as u32,
        birth: (birth_height > 0).then_some(birth_height as u32),
        folder: String::new(),
        pools: Some(pools as u8),
        // Standard ZIP-32 wallets keep change on the Internal scope; scanning it is what makes
        // a seed restored from one of them show its change.
        use_internal: true,
        internal: false,
        ledger: false,
    }
}

fn parse_recipients(json: &str) -> Result<Vec<Recipient>, BridgeError> {
    let recipients: Vec<RecipientDto> = serde_json::from_str(json)?;
    Ok(recipients.into_iter().map(Recipient::from).collect())
}

fn payment_options(
    src_pools: jbyte,
    confirmations: jint,
    hardware_signing: bool,
    external_pczt_signing: bool,
) -> Result<PaymentOptions, BridgeError> {
    if confirmations < 0 {
        return Err(BridgeError(
            "Confirmations must not be negative".to_string(),
        ));
    }
    Ok(PaymentOptions {
        src_pools: src_pools as u8,
        recipient_pays_fee: false,
        smart_transparent: false,
        confirmations: confirmations as u32,
        category: None,
        hardware_signing,
        external_pczt_signing,
    })
}

fn unpack_package(env: &Env<'_>, pkg: &JByteArray<'_>) -> Result<PcztPackage, BridgeError> {
    let bytes = env.convert_byte_array(pkg)?;
    Ok(unpack_transaction(&bytes)?)
}

fn pack_package<'local>(
    env: &mut Env<'local>,
    package: &PcztPackage,
) -> Result<JByteArray<'local>, BridgeError> {
    let bytes = pack_transaction(package)?;
    Ok(env.byte_array_from_slice(&bytes)?)
}

#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_initDataDir<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    directory: JString<'local>,
) {
    unowned_env
        .with_env(|env| -> Result<(), BridgeError> {
            let directory = directory.try_to_string(env)?;

            // Before any open, so SQLite's own log covers the very first one.
            let rc = sqlite_log::install();
            if rc != libsqlite3_sys::SQLITE_OK {
                record(rc, "sqlite log not installed");
            }

            // rustls picks no provider by itself; without this any TLS call to lightwalletd panics.
            let _ = rustls::crypto::ring::default_provider().install_default();

            runtime().block_on(init_datadir(&directory))?;
            Ok(())
        })
        .resolve::<ThrowNativeError>()
}

#[allow(clippy::too_many_arguments)]
#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_open<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    db_path: JString<'local>,
    db_key: JByteArray<'local>,
    coin: jbyte,
    url: JString<'local>,
    server_type: jbyte,
    transport: jbyte,
    proxy: JString<'local>,
    private_lookup_mode: jbyte,
    private_lookup_url: JString<'local>,
) -> jlong {
    unowned_env
        .with_env(|env| -> Result<jlong, BridgeError> {
            let db_path = db_path.try_to_string(env)?;
            let db_key = optional_bytes(&db_key, env)?;
            let url = url.try_to_string(env)?;
            let proxy = proxy.try_to_string(env)?;
            let private_lookup_url = private_lookup_url.try_to_string(env)?;

            let opened = runtime().block_on(async {
                let coin = Coin::new(Some(coin as u8))
                    .open_database_with_key(db_path, db_key)
                    .await?;
                with_server(coin, url, server_type, transport, proxy)?
                    .set_private_lookup(pir_mode(private_lookup_mode)?, private_lookup_url)
            })?;
            Ok(registry::insert(opened))
        })
        .resolve::<ThrowNativeError>()
}

/// Process-wide: needs no open wallet, and reads only in-memory counters.
#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_databaseStats<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
) -> JString<'local> {
    unowned_env
        .with_env(|env| -> Result<JString<'local>, BridgeError> {
            to_json(env, &DatabaseStatsDto::from(database_stats()))
        })
        .resolve::<ThrowNativeError>()
}

/// The largest serialized transaction a node relays: the SDK refuses to reserve or send more.
#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_maxRelayTxSize<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
) -> jint {
    unowned_env
        .with_env(|_env| -> Result<jint, BridgeError> {
            Ok(jint::try_from(MAX_RELAY_TX_SIZE).map_err(anyhow::Error::from)?)
        })
        .resolve::<ThrowNativeError>()
}

/// Process-wide: needs no open wallet, and reads only in-memory counters.
#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_networkStats<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
) -> JString<'local> {
    unowned_env
        .with_env(|env| -> Result<JString<'local>, BridgeError> {
            to_json(env, &NetworkStatsDto::from(network_stats()))
        })
        .resolve::<ThrowNativeError>()
}

/// Returns by `timeout_ms` even when the server never answers.
#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_probeServer<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    url: JString<'local>,
    transport: jbyte,
    proxy: JString<'local>,
    range_blocks: jint,
    timeout_ms: jlong,
) -> JString<'local> {
    unowned_env
        .with_env(|env| -> Result<JString<'local>, BridgeError> {
            let url = url.try_to_string(env)?;
            let proxy = proxy.try_to_string(env)?;
            let probe = runtime().block_on(probe_server(
                &url,
                transport as u8,
                &proxy,
                range_blocks as u32,
                Duration::from_millis(timeout_ms as u64),
            ))?;
            to_json(env, &ServerProbeDto::from(probe))
        })
        .resolve::<ThrowNativeError>()
}

/// Idempotent, and leaves the pool open: a later open of the same path reuses it. Erasing the files
/// takes [Java_cash_p_zcash_ZcashJni_releaseDatabase] afterwards.
#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_close<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    handle: jlong,
) {
    unowned_env
        .with_env(|_env| -> Result<(), BridgeError> {
            registry::remove(handle);
            Ok(())
        })
        .resolve::<ThrowNativeError>()
}

/// Needs no open wallet, and refuses while one on `db_path` is still open: closing the pool under it
/// would leave that wallet failing every call.
#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_releaseDatabase<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    db_path: JString<'local>,
    timeout_ms: jlong,
) -> jboolean {
    unowned_env
        .with_env(|env| -> Result<jboolean, BridgeError> {
            let db_path = db_path.try_to_string(env)?;
            if registry::holds_path(&db_path) {
                return Ok(false);
            }
            let timeout = Duration::from_millis(timeout_ms.max(0) as u64);
            Ok(runtime().block_on(release_pool(&db_path, timeout)))
        })
        .resolve::<ThrowNativeError>()
}

#[allow(clippy::too_many_arguments)]
#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_generateSeedPhrase<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
) -> JString<'local> {
    unowned_env
        .with_env(|env| -> Result<JString<'local>, BridgeError> {
            Ok(env.new_string(generate_seed()?)?)
        })
        .resolve::<ThrowNativeError>()
}

#[allow(clippy::too_many_arguments)]
#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_newAccount<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    handle: jlong,
    name: JString<'local>,
    key: JString<'local>,
    passphrase: JString<'local>,
    birth_height: jint,
    pools: jint,
    aindex: jint,
) -> jint {
    unowned_env
        .with_env(|env| -> Result<jint, BridgeError> {
            let account = build_new_account(
                name.try_to_string(env)?,
                key.try_to_string(env)?,
                optional_string(&passphrase, env)?,
                birth_height,
                pools,
                aindex,
            );
            let id = runtime().block_on(new_account(&account, &wallet(handle)?))?;
            Ok(id as jint)
        })
        .resolve::<ThrowNativeError>()
}

#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_listAccounts<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    handle: jlong,
) -> JString<'local> {
    unowned_env
        .with_env(|env| -> Result<JString<'local>, BridgeError> {
            let accounts = runtime().block_on(list_accounts(&wallet(handle)?))?;
            let accounts = accounts.iter().map(AccountDto::from).collect::<Vec<_>>();
            to_json(env, &accounts)
        })
        .resolve::<ThrowNativeError>()
}

#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_deleteAccount<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    handle: jlong,
    account: jint,
) {
    unowned_env
        .with_env(|_env| -> Result<(), BridgeError> {
            runtime().block_on(delete_account(account as u32, &wallet(handle)?))?;
            Ok(())
        })
        .resolve::<ThrowNativeError>()
}

/// Persists the wallet's current account, so the choice survives a reopen.
#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_setAccount<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    handle: jlong,
    account: jint,
) {
    unowned_env
        .with_env(|_env| -> Result<(), BridgeError> {
            runtime().block_on(wallet(handle)?.set_account(account as u32))?;
            registry::update(handle, |coin| coin.account = account as u32);
            Ok(())
        })
        .resolve::<ThrowNativeError>()
}

/// Validated before anything is stored. A sync or mempool stream already running keeps the
/// server it started on.
#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_setServer<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    handle: jlong,
    url: JString<'local>,
    server_type: jbyte,
    transport: jbyte,
    proxy: JString<'local>,
) {
    unowned_env
        .with_env(|env| -> Result<(), BridgeError> {
            let url = url.try_to_string(env)?;
            let proxy = proxy.try_to_string(env)?;
            let server = with_server(wallet(handle)?, url, server_type, transport, proxy)?;
            server.check_server()?;
            rlz::pq::reset_server(&server.url);
            registry::update(handle, |coin| {
                coin.url = server.url;
                coin.server_type = server.server_type;
                coin.transport = server.transport;
                coin.proxy = server.proxy;
            });
            Ok(())
        })
        .resolve::<ThrowNativeError>()
}

/// Validated before anything is stored. Lookups running under the old setting end.
#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_setPrivateLookup<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    handle: jlong,
    mode: jbyte,
    url: JString<'local>,
) {
    unowned_env
        .with_env(|env| -> Result<(), BridgeError> {
            let mode = pir_mode(mode)?;
            let url = url.try_to_string(env)?;
            // Under the lock: of two changes at once, the last must also be the one left stored.
            registry::update(handle, |coin| -> anyhow::Result<()> {
                *coin = coin.clone().set_private_lookup(mode, url)?;
                Ok(())
            })
            .ok_or_else(closed_wallet)??;
            Ok(())
        })
        .resolve::<ThrowNativeError>()
}

/// 0 when there is nothing for the user to agree to.
#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_publicLookupConsent<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    handle: jlong,
) -> jlong {
    unowned_env
        .with_env(|_env| -> Result<jlong, BridgeError> {
            let consent = wallet(handle)?.private_lookup.consent();
            Ok(consent.map_or(0, |PublicLookupConsent(setting)| setting as jlong))
        })
        .resolve::<ThrowNativeError>()
}

#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_isPrivateLookupUrl<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    url: JString<'local>,
) -> jboolean {
    unowned_env
        .with_env(|env| -> Result<jboolean, BridgeError> {
            Ok(check_server_url(&url.try_to_string(env)?).is_ok())
        })
        .resolve::<ThrowNativeError>()
}

/// Asks the wallet's server for that one transaction, whatever the private lookup setting.
#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_fetchDetailsPublicly<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    handle: jlong,
    account: jint,
    txid: JString<'local>,
) {
    unowned_env
        .with_env(|env| -> Result<(), BridgeError> {
            let coin = wallet(handle)?;
            let txid = txid.try_to_string(env)?;
            runtime().block_on(fetch_publicly(&coin, account as u32, &txid))?;
            Ok(())
        })
        .resolve::<ThrowNativeError>()
}

/// False once a sync found the wallet's server refusing post-quantum lookups; `setServer` clears it.
/// A private lookup finds such payments whatever that server supports.
#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_postQuantumHistoryAvailable<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    handle: jlong,
) -> jboolean {
    unowned_env
        .with_env(|_env| -> Result<jboolean, BridgeError> {
            let coin = wallet(handle)?;
            let private = coin.private_lookup.mode() != PirMode::Off;
            Ok(private || rlz::pq::history_available(&coin.url))
        })
        .resolve::<ThrowNativeError>()
}

#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_accountAddresses<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    handle: jlong,
    account: jint,
) -> JString<'local> {
    unowned_env
        .with_env(|env| -> Result<JString<'local>, BridgeError> {
            let coin = wallet(handle)?;
            let account = account as u32;

            let (ufvk, dindex, post_quantum) = runtime().block_on(async {
                let ufvk = account_ufvk(account, &coin).await?;
                let dindex = list_accounts(&coin)
                    .await?
                    .into_iter()
                    .find(|a| a.id == account)
                    .map(|a| a.dindex);
                let post_quantum = post_quantum_address(account, &coin).await?;
                anyhow::Ok((ufvk, dindex, post_quantum))
            })?;

            let unified = ua_from_ufvk(&ufvk, dindex, &coin)?;
            let receivers = receivers_from_ua(&unified, &coin)?;
            to_json(
                env,
                &AddressesDto {
                    post_quantum,
                    ..AddressesDto::new(unified, receivers, dindex.unwrap_or(0))
                },
            )
        })
        .resolve::<ThrowNativeError>()
}

/// The account's unified full viewing key, over every pool the account holds keys for.
#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_accountUfvk<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    handle: jlong,
    account: jint,
) -> JString<'local> {
    unowned_env
        .with_env(|env| -> Result<JString<'local>, BridgeError> {
            let coin = wallet(handle)?;
            let account = account as u32;

            let ufvk = runtime().block_on(account_ufvk(account, &coin))?;

            Ok(env.new_string(ufvk)?)
        })
        .resolve::<ThrowNativeError>()
}

/// A fresh receive-scope transparent address, or `null` when the account has no transparent key.
///
/// The account's own address stays where it is, so the receive screen is unaffected.
#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_nextTransparentAddress<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    handle: jlong,
    account: jint,
) -> JString<'local> {
    unowned_env
        .with_env(|env| -> Result<JString<'local>, BridgeError> {
            let coin = wallet_account(handle, account)?;
            match runtime().block_on(generate_next_receive_address(&coin))? {
                Some(address) => Ok(env.new_string(&address)?),
                None => Ok(JString::default()),
            }
        })
        .resolve::<ThrowNativeError>()
}

/// The lowest receive-scope transparent address above `min_index_exclusive` (none when negative)
/// that is neither used nor excluded, as `"{address}\n{certified}\n{gap}"`; `null` when the
/// account has no transparent key.
///
/// `excluded` crosses as one newline-joined string: which addresses have already been handed out
/// and not yet seen used is knowledge only the caller has.
#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_nextUnusedTransparentAddress<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    handle: jlong,
    account: jint,
    excluded: JString<'local>,
    min_index_exclusive: jint,
) -> JString<'local> {
    unowned_env
        .with_env(|env| -> Result<JString<'local>, BridgeError> {
            let coin = wallet_account(handle, account)?;
            let excluded = excluded
                .try_to_string(env)?
                .split('\n')
                .filter(|address| !address.is_empty())
                .map(str::to_owned)
                .collect();

            let floor = u32::try_from(min_index_exclusive).ok();

            match runtime().block_on(next_unused_receive_address(excluded, floor, &coin))? {
                Some(answer) => Ok(env.new_string(&format!(
                    "{}\n{}\n{}",
                    answer.address, answer.certified, answer.gap
                ))?),
                None => Ok(JString::default()),
            }
        })
        .resolve::<ThrowNativeError>()
}

/// How far the account's transparent address space has been swept, as
/// `"{certified}\n{gap}\n{trim}"`. Allocates nothing, unlike the selector.
#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_transparentCoverage<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    handle: jlong,
    account: jint,
) -> JString<'local> {
    unowned_env
        .with_env(|env| -> Result<JString<'local>, BridgeError> {
            let coin = wallet_account(handle, account)?;
            let coverage = runtime().block_on(transparent_coverage(&coin))?;

            Ok(env.new_string(&format!(
                "{}\n{}\n{}",
                coverage.certified, coverage.gap, coverage.trim
            ))?)
        })
        .resolve::<ThrowNativeError>()
}

/// Unspent value at `address` in zatoshi, as of the last sync.
#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_transparentBalance<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    handle: jlong,
    account: jint,
    address: JString<'local>,
) -> jlong {
    unowned_env
        .with_env(|env| -> Result<jlong, BridgeError> {
            let coin = wallet_account(handle, account)?;
            let address = address.try_to_string(env)?;
            let balance = runtime().block_on(transparent_address_balance(&coin, &address))?;
            Ok(balance as jlong)
        })
        .resolve::<ThrowNativeError>()
}

/// Receive-scope derivation index of `address` among the account's own addresses; -1 when it is not one.
#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_transparentAddressIndex<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    handle: jlong,
    account: jint,
    address: JString<'local>,
) -> jint {
    unowned_env
        .with_env(|env| -> Result<jint, BridgeError> {
            let coin = wallet_account(handle, account)?;
            let address = address.try_to_string(env)?;
            let index = runtime().block_on(transparent_receive_index(&coin, &address))?;
            Ok(index_or_minus_one(index))
        })
        .resolve::<ThrowNativeError>()
}

fn index_or_minus_one(index: Option<u32>) -> jint {
    index.and_then(|i| jint::try_from(i).ok()).unwrap_or(-1)
}

/// Highest receive-scope index stored for the account, used or not; -1 when none is.
#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_highestStoredTransparentAddressIndex<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    handle: jlong,
    account: jint,
) -> jint {
    unowned_env
        .with_env(|_env| -> Result<jint, BridgeError> {
            let coin = wallet_account(handle, account)?;
            let index = runtime().block_on(highest_stored_receive_index(&coin))?;
            Ok(index_or_minus_one(index))
        })
        .resolve::<ThrowNativeError>()
}

/// Highest receive-scope index of the account with history in the database; -1 when none has any.
#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_highestUsedTransparentAddressIndex<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    handle: jlong,
    account: jint,
) -> jint {
    unowned_env
        .with_env(|_env| -> Result<jint, BridgeError> {
            let coin = wallet_account(handle, account)?;
            let index = runtime().block_on(highest_used_receive_index(&coin))?;
            Ok(index_or_minus_one(index))
        })
        .resolve::<ThrowNativeError>()
}

/// Stores every receive-scope address above the highest stored one through `index`. Returns how
/// many it created.
#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_reserveTransparentAddressesThrough<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    handle: jlong,
    account: jint,
    index: jint,
) -> jint {
    unowned_env
        .with_env(|_env| -> Result<jint, BridgeError> {
            let coin = wallet_account(handle, account)?;
            let created =
                runtime().block_on(reserve_receive_addresses_through(index as u32, &coin))?;
            Ok(created as jint)
        })
        .resolve::<ThrowNativeError>()
}

/// A negative width would wrap to a huge `u32`; zero is what the walk clamps up to one.
fn concurrency_arg(value: jint) -> u32 {
    u32::try_from(value).unwrap_or(0)
}

/// A negative `jint` must not wrap to a huge `u32`; rlz clamps what is left.
fn block_download(max_streams: jint, buffer_megabytes: jint) -> BlockDownload {
    BlockDownload {
        max_streams: concurrency_arg(max_streams),
        buffer_bytes: u64::from(concurrency_arg(buffer_megabytes)) << 20,
    }
}

/// Re-derives transparent addresses this account handed out before it was restored, storing the
/// ones the server knows a transaction for. Returns how many were added.
#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_discoverTransparentAddresses<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    handle: jlong,
    account: jint,
    end_height: jint,
    gap_limit: jint,
    concurrency: jint,
    public_lookup: jlong,
) -> jint {
    unowned_env
        .with_env(|_env| -> Result<jint, BridgeError> {
            let coin = wallet_account(handle, account)?;
            let added = runtime().block_on(discover_transparent_addresses(
                end_height as u32,
                gap_limit as u32,
                concurrency_arg(concurrency),
                &coin,
                consent_arg(public_lookup),
            ))?;
            Ok(added as jint)
        })
        .resolve::<ThrowNativeError>()
}

/// Probes every index in `[from_index, to_index)` of both scopes, storing the addresses the server
/// knows a transaction for. Returns how many stored addresses in that range have history.
#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_discoverTransparentAddressRange<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    handle: jlong,
    account: jint,
    end_height: jint,
    from_index: jint,
    to_index: jint,
    concurrency: jint,
    public_lookup: jlong,
) -> jint {
    unowned_env
        .with_env(|_env| -> Result<jint, BridgeError> {
            let coin = wallet_account(handle, account)?;
            let found = runtime().block_on(discover_transparent_address_range(
                end_height as u32,
                from_index as u32,
                to_index as u32,
                concurrency_arg(concurrency),
                &coin,
                consent_arg(public_lookup),
            ))?;
            Ok(found as jint)
        })
        .resolve::<ThrowNativeError>()
}

#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_deriveAddresses<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    coin: jbyte,
    phrase: JString<'local>,
    passphrase: JString<'local>,
    account_index: jint,
) -> JString<'local> {
    unowned_env
        .with_env(|env| -> Result<JString<'local>, BridgeError> {
            let coin = coin as u8;
            let phrase = phrase.try_to_string(env)?;
            let passphrase = optional_string(&passphrase, env)?;
            let (unified, dindex) =
                derive_unified_address(coin, &phrase, passphrase.as_deref(), account_index as u32)?;
            let post_quantum = derive_post_quantum_address(
                coin,
                &phrase,
                passphrase.as_deref(),
                account_index as u32,
            )?;
            let receivers = receivers_of(coin, &unified)?;
            to_json(
                env,
                &AddressesDto {
                    post_quantum,
                    ..AddressesDto::new(unified, receivers, dindex)
                },
            )
        })
        .resolve::<ThrowNativeError>()
}

#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_addressKind<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    coin: jbyte,
    address: JString<'local>,
) -> JString<'local> {
    unowned_env
        .with_env(|env| -> Result<JString<'local>, BridgeError> {
            let address = address.try_to_string(env)?;
            let kind = match address_kind(coin as u8, &address) {
                Some(AddressKind::Transparent) => "transparent",
                Some(AddressKind::Sapling) => "sapling",
                Some(AddressKind::Unified) => "unified",
                Some(AddressKind::Tex) => "tex",
                Some(AddressKind::PostQuantum) => "post_quantum",
                None => "invalid",
            };
            Ok(env.new_string(kind)?)
        })
        .resolve::<ThrowNativeError>()
}

/// Stateless: needs no open wallet. Which receiver kinds `address` carries.
#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_addressReceivers<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    coin: jbyte,
    address: JString<'local>,
) -> JString<'local> {
    unowned_env
        .with_env(|env| -> Result<JString<'local>, BridgeError> {
            let address = address.try_to_string(env)?;
            let json = address_receivers(coin as u8, &address)?;
            Ok(env.new_string(json)?)
        })
        .resolve::<ThrowNativeError>()
}

fn optional_ua_component<'local>(
    env: &mut Env<'local>,
    coin: jbyte,
    address: JString<'local>,
    extract: fn(u8, &str) -> Option<String>,
) -> Result<JString<'local>, BridgeError> {
    let address = address.try_to_string(env)?;
    match extract(coin as u8, &address) {
        Some(component) => Ok(env.new_string(&component)?),
        None => Ok(JString::default()),
    }
}

/// Stateless: needs no open wallet. The Orchard receiver of a unified `address` alone; `null` otherwise.
#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_orchardOnlyAddress<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    coin: jbyte,
    address: JString<'local>,
) -> JString<'local> {
    unowned_env
        .with_env(|env| optional_ua_component(env, coin, address, orchard_only_address))
        .resolve::<ThrowNativeError>()
}

/// Stateless: needs no open wallet. The Sapling receiver of a unified `address` alone; `null` otherwise.
#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_saplingOnlyAddress<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    coin: jbyte,
    address: JString<'local>,
) -> JString<'local> {
    unowned_env
        .with_env(|env| optional_ua_component(env, coin, address, sapling_only_address))
        .resolve::<ThrowNativeError>()
}

/// Stateless: needs no open wallet. The `t1…` address a TEX `address` encodes; `null` otherwise.
#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_transparentAddressOfTex<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    coin: jbyte,
    address: JString<'local>,
) -> JString<'local> {
    unowned_env
        .with_env(|env| -> Result<JString<'local>, BridgeError> {
            let address = address.try_to_string(env)?;
            match transparent_address_of_tex(coin as u8, &address) {
                Some(transparent) => Ok(env.new_string(&transparent)?),
                None => Ok(JString::default()),
            }
        })
        .resolve::<ThrowNativeError>()
}

#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_addressesFromViewingKey<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    coin: jbyte,
    viewing_key: JString<'local>,
) -> JString<'local> {
    unowned_env
        .with_env(|env| -> Result<JString<'local>, BridgeError> {
            let coin = coin as u8;
            let viewing_key = viewing_key.try_to_string(env)?;
            let (unified, dindex) = unified_address(coin, &viewing_key, None)?;
            let receivers = receivers_of(coin, &unified)?;
            to_json(env, &AddressesDto::new(unified, receivers, dindex))
        })
        .resolve::<ThrowNativeError>()
}

/// The component mask `key` encodes (t/s/o), not the set of pools it can spend from. Stateless:
/// needs no open wallet.
#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_keyPools<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    coin: jbyte,
    key: JString<'local>,
) -> jint {
    unowned_env
        .with_env(|env| -> Result<jint, BridgeError> {
            let key = Zeroizing::new(key.try_to_string(env)?);
            Ok(get_key_pools(&key, &Coin::new(Some(coin as u8)))? as jint)
        })
        .resolve::<ThrowNativeError>()
}

/// Stateless: needs no open wallet and no account, unlike [`addressesFromViewingKey`].
#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_addressesFromKey<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    coin: jbyte,
    key: JString<'local>,
) -> JString<'local> {
    unowned_env
        .with_env(|env| -> Result<JString<'local>, BridgeError> {
            let key = Zeroizing::new(key.try_to_string(env)?);
            to_json(
                env,
                &AddressesDto::from(addresses_from_key(coin as u8, &key)?),
            )
        })
        .resolve::<ThrowNativeError>()
}

/// Whether `newAccount` would import `key` as a spending key, as opposed to watch-only. Stateless:
/// needs no open wallet.
#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_isSpendingKey<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    coin: jbyte,
    key: JString<'local>,
) -> jboolean {
    unowned_env
        .with_env(|env| -> Result<jboolean, BridgeError> {
            let key = Zeroizing::new(key.try_to_string(env)?);
            Ok(is_spending_key(&key, &Coin::new(Some(coin as u8)))?)
        })
        .resolve::<ThrowNativeError>()
}

/// Stateless: needs no open wallet. Whether ZIP 219 has closed Sapling pool deposits at `height`.
#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_isSaplingClosed<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    height: jint,
    coin: jbyte,
) -> jboolean {
    unowned_env
        .with_env(|_env| -> Result<jboolean, BridgeError> {
            let height = u32::try_from(height)
                .map_err(|_| anyhow::anyhow!("Height must not be negative: {height}"))?;
            Ok(is_sapling_closed_for_coin(coin as u8, height))
        })
        .resolve::<ThrowNativeError>()
}

/// Stateless: no database is opened, nothing is stored. The caller owns the returned envelope.
#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_importSpendingKey<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    coin: jbyte,
    key: JString<'local>,
) -> JByteArray<'local> {
    unowned_env
        .with_env(|env| -> Result<JByteArray<'local>, BridgeError> {
            let key = Zeroizing::new(key.try_to_string(env)?);
            let envelope = Zeroizing::new(import_spending_key(&key, &Coin::new(Some(coin as u8)))?);
            Ok(env.byte_array_from_slice(&envelope)?)
        })
        .resolve::<ThrowNativeError>()
}

/// Four longs per pool — available, locked, change pending, value pending — then the count of
/// transparent linkability groups with funds, from a single snapshot, so the split can never be
/// read across two different sync states.
#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_balance<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    handle: jlong,
    account: jint,
    confirmations: jint,
) -> JLongArray<'local> {
    unowned_env
        .with_env(|env| -> Result<JLongArray<'local>, BridgeError> {
            let coin = wallet_account(handle, account)?;
            let confirmations = confirmations.max(0) as u32;
            let (pools, groups) =
                runtime().block_on(balance_and_transparent_groups(confirmations, &coin))?;
            let mut pools: Vec<i64> = pools
                .0
                .into_iter()
                .flat_map(|b| {
                    [
                        b.available as i64,
                        b.locked as i64,
                        b.change_pending as i64,
                        b.value_pending as i64,
                    ]
                })
                .collect();
            pools.push(groups.into());

            let array = env.new_long_array(pools.len())?;
            array.set_region(env, 0, &pools)?;
            Ok(array)
        })
        .resolve::<ThrowNativeError>()
}

/// A conservative lower bound on what is spendable using only the pools in `pool_mask`,
/// fundable for any single recipient pool. A same-pool send can afford more.
#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_maxSpendable<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    handle: jlong,
    account: jint,
    confirmations: jint,
    pool_mask: jint,
) -> jlong {
    unowned_env
        .with_env(|_env| -> Result<jlong, BridgeError> {
            let coin = wallet_account(handle, account)?;
            let confirmations = confirmations.max(0) as u32;
            let pool_mask = (pool_mask.max(0) as u32 & (ALL_POOLS | 1 << PQ_SOURCE) as u32) as u8;
            let max =
                runtime().block_on(max_spendable_from_pools(confirmations, pool_mask, &coin))?;
            Ok(max as jlong)
        })
        .resolve::<ThrowNativeError>()
}

#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_listTransactions<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    handle: jlong,
    account: jint,
) -> JString<'local> {
    unowned_env
        .with_env(|env| -> Result<JString<'local>, BridgeError> {
            let coin = wallet_account(handle, account)?;
            let txs = runtime().block_on(list_tx_history(&coin))?;
            let txs = txs.iter().map(TxDto::from).collect::<Vec<_>>();
            to_json(env, &txs)
        })
        .resolve::<ThrowNativeError>()
}

/// Blocks until the sync finishes and returns the height it went to. Failures — cancellation
/// included — arrive through the sink, so the error slot, not that height, decides whether this
/// throws.
#[allow(clippy::too_many_arguments)]
#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_synchronize<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    handle: jlong,
    accounts: JIntArray<'local>,
    current_height: jint,
    actions_per_sync: jint,
    transparent_limit: jint,
    checkpoint_age: jint,
    noskip_details: jboolean,
    max_streams: jint,
    buffer_megabytes: jint,
    public_lookup: jlong,
) -> jint {
    unowned_env
        .with_env(|env| -> Result<jint, BridgeError> {
            let coin = wallet(handle)?;
            let accounts = account_ids(&accounts, env)?;
            let sink = progress::sink();
            sink.reset();

            let reached = runtime().block_on(synchronize_with(
                sink.clone(),
                accounts,
                current_height as u32,
                actions_per_sync as u32,
                transparent_limit as u32,
                checkpoint_age as u32,
                noskip_details,
                &coin,
                block_download(max_streams, buffer_megabytes),
                consent_arg(public_lookup),
            ))?;

            sink.outcome().map_err(BridgeError)?;
            Ok(reached as jint)
        })
        .resolve::<ThrowNativeError>()
}

/// Cancels whatever is syncing: rlz keeps a single process-wide cancellation channel.
#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_cancelSync<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
) {
    unowned_env
        .with_env(|_env| -> Result<(), BridgeError> {
            // rlz fails the send when no sync is listening; a cancel nobody hears is a no-op.
            let _ = runtime().block_on(cancel_sync());
            Ok(())
        })
        .resolve::<ThrowNativeError>()
}

/// Packed `(height, time)` of the last reported block, `0` before the first one.
#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_syncProgress<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
) -> jlong {
    unowned_env
        .with_env(|_env| -> Result<jlong, BridgeError> { Ok(progress::sink().packed() as jlong) })
        .resolve::<ThrowNativeError>()
}

/// Starts the process-wide mempool subscription. It writes nothing to the database.
#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_mempoolStart<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    handle: jlong,
) {
    unowned_env
        .with_env(|_env| -> Result<(), BridgeError> {
            mempool::start(wallet(handle)?).map_err(BridgeError)
        })
        .resolve::<ThrowNativeError>()
}

/// The next mempool event as JSON, or `null` when none arrived within `timeout_ms`.
#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_mempoolNext<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    timeout_ms: jlong,
) -> JString<'local> {
    unowned_env
        .with_env(|env| -> Result<JString<'local>, BridgeError> {
            let timeout = Duration::from_millis(timeout_ms.max(0) as u64);
            match mempool::next(timeout) {
                Some(event) => to_json(env, &event),
                None => Ok(JString::default()),
            }
        })
        .resolve::<ThrowNativeError>()
}

/// Cancels the subscription and returns once the native reader has actually stopped.
#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_mempoolStop<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
) {
    unowned_env
        .with_env(|_env| -> Result<(), BridgeError> {
            mempool::stop();
            Ok(())
        })
        .resolve::<ThrowNativeError>()
}

#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_latestHeight<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    handle: jlong,
) -> jint {
    unowned_env
        .with_env(|_env| -> Result<jint, BridgeError> {
            let height = runtime().block_on(get_current_height(&wallet(handle)?))?;
            Ok(height as jint)
        })
        .resolve::<ThrowNativeError>()
}

/// Registers a read-only fallback directory (e.g. a legacy ECC SDK install) that Sapling
/// param lookup checks before downloading.
#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_setLegacyParamsDir<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    directory: JString<'local>,
) {
    unowned_env
        .with_env(|env| -> Result<(), BridgeError> {
            set_legacy_params_dir(PathBuf::from(directory.try_to_string(env)?));
            Ok(())
        })
        .resolve::<ThrowNativeError>()
}

#[allow(clippy::too_many_arguments)]
#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_prepare<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    handle: jlong,
    account: jint,
    recipients_json: JString<'local>,
    src_pools: jbyte,
    recipient_pays_fee: jboolean,
    smart_transparent: jboolean,
    confirmations: jint,
    hardware_signing: jboolean,
    external_pczt_signing: jboolean,
) -> JByteArray<'local> {
    unowned_env
        .with_env(|env| -> Result<JByteArray<'local>, BridgeError> {
            let recipients = parse_recipients(&recipients_json.try_to_string(env)?)?;
            let mut options = payment_options(
                src_pools,
                confirmations,
                hardware_signing,
                external_pczt_signing,
            )?;
            options.recipient_pays_fee = recipient_pays_fee;
            options.smart_transparent = smart_transparent;
            let coin = wallet_account(handle, account)?;
            let package = runtime().block_on(prepare(&recipients, options, &coin))?;
            pack_package(env, &package)
        })
        .resolve::<ThrowNativeError>()
}

#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_maxSendable<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    handle: jlong,
    account: jint,
    recipient_json: JString<'local>,
    src_pools: jbyte,
    confirmations: jint,
    hardware_signing: jboolean,
    external_pczt_signing: jboolean,
) -> JString<'local> {
    unowned_env
        .with_env(|env| -> Result<JString<'local>, BridgeError> {
            let recipients = parse_recipients(&recipient_json.try_to_string(env)?)?;
            let [recipient] = recipients.as_slice() else {
                return Err(BridgeError("Expected one recipient".to_string()));
            };
            let options = payment_options(
                src_pools,
                confirmations,
                hardware_signing,
                external_pczt_signing,
            )?;
            let coin = wallet_account(handle, account)?;
            let max = runtime().block_on(max_sendable(recipient, options, &coin))?;
            to_json(env, &MaxSendableDto::from(max))
        })
        .resolve::<ThrowNativeError>()
}

#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_feePerAction<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    handle: jlong,
    target_height: jint,
) -> jlong {
    unowned_env
        .with_env(|_env| -> Result<jlong, BridgeError> {
            let coin = wallet(handle)?;
            Ok(fee_per_action(target_height.max(0) as u32, &coin) as jlong)
        })
        .resolve::<ThrowNativeError>()
}

#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_transactionPlan<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    handle: jlong,
    pkg: JByteArray<'local>,
) -> JString<'local> {
    unowned_env
        .with_env(|env| -> Result<JString<'local>, BridgeError> {
            let package = unpack_package(env, &pkg)?;
            let plan = to_plan(&package, &wallet(handle)?)?;
            to_json(env, &TxPlanDto::from(plan))
        })
        .resolve::<ThrowNativeError>()
}

/// Stateless: no open wallet, no account. The JSON payload an external signer (e.g. Trezor)
/// needs to review and sign the PCZT's transparent bundle.
#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_transparentSigningRequest<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    coin: jbyte,
    pkg: JByteArray<'local>,
) -> JString<'local> {
    unowned_env
        .with_env(|env| -> Result<JString<'local>, BridgeError> {
            let package = unpack_package(env, &pkg)?;
            let json = transparent_signing_request(coin as u8, &package)?;
            Ok(env.new_string(json)?)
        })
        .resolve::<ThrowNativeError>()
}

/// Stateless: no open wallet, no account. Applies device-produced ECDSA signatures
/// (`indices`/`sigs` parallel arrays) to the PCZT's transparent inputs and finalizes them.
#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_applyTransparentSignatures<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    pkg: JByteArray<'local>,
    indices: JIntArray<'local>,
    sigs: JObjectArray<'local, JByteArray<'local>>,
) -> JByteArray<'local> {
    unowned_env
        .with_env(|env| -> Result<JByteArray<'local>, BridgeError> {
            let package = unpack_package(env, &pkg)?;
            let indices = account_ids(&indices, env)?;
            let sig_bytes = byte_arrays(&sigs, env)?;
            let updated = apply_transparent_signatures(&package, &indices, &sig_bytes)?;
            pack_package(env, &updated)
        })
        .resolve::<ThrowNativeError>()
}

/// Stateless: adds the proofs to a package an external device will sign.
#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_proveTransaction<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    pkg: JByteArray<'local>,
) -> JByteArray<'local> {
    unowned_env
        .with_env(|env| -> Result<JByteArray<'local>, BridgeError> {
            let package = unpack_package(env, &pkg)?;
            let proved = runtime().block_on(prove_transaction(&package))?;
            pack_package(env, &proved)
        })
        .resolve::<ThrowNativeError>()
}

/// Stateless: the JSON field view an external device signs from.
#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_externalSigningView<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    coin: jbyte,
    pkg: JByteArray<'local>,
    account_index: jint,
) -> JString<'local> {
    unowned_env
        .with_env(|env| -> Result<JString<'local>, BridgeError> {
            let account_index = u32::try_from(account_index)
                .map_err(|_| BridgeError("Account index must not be negative".to_string()))?;
            let package = unpack_package(env, &pkg)?;
            let json = external_signing_view(coin as u8, &package, account_index)?;
            Ok(env.new_string(json)?)
        })
        .resolve::<ThrowNativeError>()
}

/// Stateless: applies an external device's signatures and finalizes the spends.
#[allow(clippy::too_many_arguments)]
#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_applyExternalSignatures<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    pkg: JByteArray<'local>,
    orchard_indices: JIntArray<'local>,
    orchard_sigs: JObjectArray<'local, JByteArray<'local>>,
    ironwood_indices: JIntArray<'local>,
    ironwood_sigs: JObjectArray<'local, JByteArray<'local>>,
    transparent_indices: JIntArray<'local>,
    transparent_sigs: JObjectArray<'local, JByteArray<'local>>,
) -> JByteArray<'local> {
    unowned_env
        .with_env(|env| -> Result<JByteArray<'local>, BridgeError> {
            let package = unpack_package(env, &pkg)?;
            let orchard =
                spend_auth_signatures(indexed_signatures(&orchard_indices, &orchard_sigs, env)?)?;
            let ironwood =
                spend_auth_signatures(indexed_signatures(&ironwood_indices, &ironwood_sigs, env)?)?;
            let transparent = indexed_signatures(&transparent_indices, &transparent_sigs, env)?;
            let signed = apply_external_signatures(&package, &orchard, &ironwood, &transparent)?;
            pack_package(env, &signed)
        })
        .resolve::<ThrowNativeError>()
}

#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_signTransaction<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    handle: jlong,
    account: jint,
    pkg: JByteArray<'local>,
    spending_key: JByteArray<'local>,
    pq_seed: JByteArray<'local>,
) -> JByteArray<'local> {
    unowned_env
        .with_env(|env| -> Result<JByteArray<'local>, BridgeError> {
            let package = unpack_package(env, &pkg)?;
            let coin = wallet_account(handle, account)?;
            let usk = Zeroizing::new(env.convert_byte_array(&spending_key)?);
            let pq_seed = optional_bytes(&pq_seed, env)?.map(Zeroizing::new);
            let signed = runtime().block_on(sign_transaction_with_key(
                &package,
                &coin,
                &usk,
                pq_seed.as_deref().map(Vec::as_slice),
            ))?;
            pack_package(env, &signed)
        })
        .resolve::<ThrowNativeError>()
}

/// The account's post-quantum address, or null for an account without a seed or a network
/// without NU8. The seed is erased here; only the address is stored.
#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_registerPostQuantumKey<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    handle: jlong,
    account: jint,
    seed: JByteArray<'local>,
) -> JString<'local> {
    unowned_env
        .with_env(|env| -> Result<JString<'local>, BridgeError> {
            let seed = Zeroizing::new(env.convert_byte_array(&seed)?);
            let address = runtime().block_on(register_post_quantum_key(
                account as u32,
                &seed,
                &wallet(handle)?,
            ))?;
            match address {
                Some(address) => Ok(env.new_string(address)?),
                None => Ok(JString::default()),
            }
        })
        .resolve::<ThrowNativeError>()
}

/// Stateless: no database is opened, nothing is stored. The caller owns the key.
#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_deriveSpendingKey<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    coin: jbyte,
    phrase: JString<'local>,
    passphrase: JString<'local>,
    account_index: jint,
) -> JByteArray<'local> {
    unowned_env
        .with_env(|env| -> Result<JByteArray<'local>, BridgeError> {
            let phrase = Zeroizing::new(phrase.try_to_string(env)?);
            let passphrase = Zeroizing::new(optional_string(&passphrase, env)?);
            let key = Zeroizing::new(derive_spending_key(
                coin as u8,
                &phrase,
                passphrase.as_deref(),
                account_index as u32,
            )?);
            Ok(env.byte_array_from_slice(&key)?)
        })
        .resolve::<ThrowNativeError>()
}

/// Stateless: no database is opened, nothing is stored. The caller owns the seed.
#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_deriveSeed<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    phrase: JString<'local>,
    passphrase: JString<'local>,
) -> JByteArray<'local> {
    unowned_env
        .with_env(|env| -> Result<JByteArray<'local>, BridgeError> {
            let phrase = Zeroizing::new(phrase.try_to_string(env)?);
            let passphrase = Zeroizing::new(optional_string(&passphrase, env)?);
            let seed = derive_seed(&phrase, passphrase.as_deref())?;
            Ok(env.byte_array_from_slice(seed.as_slice())?)
        })
        .resolve::<ThrowNativeError>()
}

/// Stateless: no database is opened, nothing is stored. The caller owns the key.
#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_deriveTransparentAccountKey<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    coin: jbyte,
    phrase: JString<'local>,
    passphrase: JString<'local>,
) -> JString<'local> {
    unowned_env
        .with_env(|env| -> Result<JString<'local>, BridgeError> {
            let phrase = Zeroizing::new(phrase.try_to_string(env)?);
            let passphrase = Zeroizing::new(optional_string(&passphrase, env)?);
            let key = Zeroizing::new(derive_transparent_account_key(
                coin as u8,
                &phrase,
                passphrase.as_deref(),
            )?);
            Ok(env.new_string(key.as_str())?)
        })
        .resolve::<ThrowNativeError>()
}

/// Stateless: no database is opened, nothing is stored. The caller owns the key.
#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_deriveUfvk<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    coin: jbyte,
    phrase: JString<'local>,
    passphrase: JString<'local>,
) -> JString<'local> {
    unowned_env
        .with_env(|env| -> Result<JString<'local>, BridgeError> {
            let phrase = Zeroizing::new(phrase.try_to_string(env)?);
            let passphrase = Zeroizing::new(optional_string(&passphrase, env)?);
            let key = Zeroizing::new(derive_ufvk(coin as u8, &phrase, passphrase.as_deref())?);
            Ok(env.new_string(key.as_str())?)
        })
        .resolve::<ThrowNativeError>()
}

/// Stateless: needs no open wallet.
#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_deriveSaplingViewingKey<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    coin: jbyte,
    key: JString<'local>,
) -> JString<'local> {
    unowned_env
        .with_env(|env| -> Result<JString<'local>, BridgeError> {
            let key = Zeroizing::new(key.try_to_string(env)?);
            match derive_sapling_viewing_key(coin as u8, &key) {
                Some(viewing_key) => Ok(env.new_string(viewing_key)?),
                None => Ok(JString::default()),
            }
        })
        .resolve::<ThrowNativeError>()
}

#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_extractTransaction<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    pkg: JByteArray<'local>,
) -> JByteArray<'local> {
    unowned_env
        .with_env(|env| -> Result<JByteArray<'local>, BridgeError> {
            let package = unpack_package(env, &pkg)?;
            let raw = runtime().block_on(extract_transaction(&package))?;
            Ok(env.byte_array_from_slice(&raw)?)
        })
        .resolve::<ThrowNativeError>()
}

#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_transactionId<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    tx: JByteArray<'local>,
) -> JString<'local> {
    unowned_env
        .with_env(|env| -> Result<JString<'local>, BridgeError> {
            let raw = env.convert_byte_array(&tx)?;
            let txid = transaction_id(&raw)?;
            Ok(env.new_string(txid)?)
        })
        .resolve::<ThrowNativeError>()
}

/// `false` means the caller cannot vouch for the transaction's origin, so unowned inputs are fine.
fn own_inputs(require_own_inputs: jboolean) -> OwnInputs {
    if require_own_inputs {
        OwnInputs::Required
    } else {
        OwnInputs::Optional
    }
}

#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_broadcastTransaction<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    handle: jlong,
    account: jint,
    height: jint,
    tx: JByteArray<'local>,
    require_own_inputs: jboolean,
) -> JString<'local> {
    unowned_env
        .with_env(|env| -> Result<JString<'local>, BridgeError> {
            let raw = env.convert_byte_array(&tx)?;
            let coin = wallet_account(handle, account)?;
            let outcome = runtime().block_on(broadcast(
                height as u32,
                &raw,
                &coin,
                own_inputs(require_own_inputs),
            ))?;
            to_json(env, &BroadcastResultDto::from(outcome))
        })
        .resolve::<ThrowNativeError>()
}

#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_reserveForBroadcast<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    handle: jlong,
    account: jint,
    tx: JByteArray<'local>,
    require_own_inputs: jboolean,
) {
    unowned_env
        .with_env(|env| -> Result<(), BridgeError> {
            let raw = env.convert_byte_array(&tx)?;
            let coin = wallet_account(handle, account)?;
            runtime().block_on(reserve_for_broadcast(
                &raw,
                &coin,
                own_inputs(require_own_inputs),
            ))?;
            Ok(())
        })
        .resolve::<ThrowNativeError>()
}

/// `null` means the host gives no summary: the send is not kept for delivery.
fn optional_summary(
    summary_json: &JString<'_>,
    env: &Env<'_>,
) -> Result<Option<SendSummary>, BridgeError> {
    let Some(json) = optional_string(summary_json, env)? else {
        return Ok(None);
    };
    let dto: SendSummaryDto = serde_json::from_str(&json)?;
    Ok(Some(dto.into()))
}

/// Returns the txid; a payment to a TEX address is identified by its second transaction.
#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_reservePackageForBroadcast<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    handle: jlong,
    account: jint,
    pkg: JByteArray<'local>,
    summary_json: JString<'local>,
) -> JString<'local> {
    unowned_env
        .with_env(|env| -> Result<JString<'local>, BridgeError> {
            let package = unpack_package(env, &pkg)?;
            let summary = optional_summary(&summary_json, env)?;
            let coin = wallet_account(handle, account)?;
            let txid =
                runtime().block_on(reserve_package_for_broadcast(&package, summary, &coin))?;
            Ok(env.new_string(txid)?)
        })
        .resolve::<ThrowNativeError>()
}

#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_broadcastPackage<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    handle: jlong,
    account: jint,
    height: jint,
    pkg: JByteArray<'local>,
    summary_json: JString<'local>,
) -> JString<'local> {
    unowned_env
        .with_env(|env| -> Result<JString<'local>, BridgeError> {
            let package = unpack_package(env, &pkg)?;
            let summary = optional_summary(&summary_json, env)?;
            let coin = wallet_account(handle, account)?;
            let outcome =
                runtime().block_on(broadcast_package(height as u32, &package, summary, &coin))?;
            to_json(env, &BroadcastResultDto::from(outcome))
        })
        .resolve::<ThrowNativeError>()
}

#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_rememberSentAddresses<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    handle: jlong,
    account: jint,
    tx: JByteArray<'local>,
    addresses_json: JString<'local>,
) {
    unowned_env
        .with_env(|env| -> Result<(), BridgeError> {
            let raw = env.convert_byte_array(&tx)?;
            let addresses: Vec<String> = serde_json::from_str(&addresses_json.try_to_string(env)?)?;
            let coin = wallet_account(handle, account)?;
            runtime().block_on(remember_sent_addresses(&raw, &addresses, &coin))?;
            Ok(())
        })
        .resolve::<ThrowNativeError>()
}

#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_migrationStatus<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    handle: jlong,
    account: jint,
) -> JString<'local> {
    unowned_env
        .with_env(|env| -> Result<JString<'local>, BridgeError> {
            let coin = wallet_account(handle, account)?;
            let status = runtime().block_on(migration_status(&coin))?;
            to_json(env, &MigrationStatusDto::from(status))
        })
        .resolve::<ThrowNativeError>()
}

/// One step of the Orchard → Ironwood migration. The step signs and broadcasts on its own, so
/// the caller repeats it until the reported phase is `complete`.
#[no_mangle]
pub extern "system" fn Java_cash_p_zcash_ZcashJni_migrationStep<'local>(
    mut unowned_env: EnvUnowned<'local>,
    _this: JObject<'local>,
    handle: jlong,
    account: jint,
    spending_key: JByteArray<'local>,
) -> JString<'local> {
    unowned_env
        .with_env(|env| -> Result<JString<'local>, BridgeError> {
            let coin = wallet_account(handle, account)?;
            let usk = Zeroizing::new(env.convert_byte_array(&spending_key)?);
            let (event, status) = runtime().block_on(migration_step(&coin, &usk))?;
            to_json(env, &MigrationStepDto::new(event, status))
        })
        .resolve::<ThrowNativeError>()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rlz::sync::fetch::fetch_config;

    fn account(key: &str, birth_height: jint) -> NewAccount {
        build_new_account(
            "wallet".into(),
            key.into(),
            Some("pp".into()),
            birth_height,
            3,
            2,
        )
    }

    #[test]
    fn bridge_error_from_database_error_carries_sqlite_tail() {
        let error = sqlite_log::cantopen_error();
        rlz::api::sqlite_log::record(14, "bridge-error-marker");

        let BridgeError(message) = BridgeError::from(error);

        assert!(message.contains(" [sqlite: "), "{message}");
        assert!(message.contains("bridge-error-marker"), "{message}");
    }

    #[test]
    fn private_lookup_args_map_every_mode_and_a_missing_consent() {
        let modes = [0, 1, 2].map(|id| pir_mode(id).unwrap());
        assert_eq!(
            modes,
            [PirMode::Off, PirMode::WhenPossible, PirMode::Always]
        );
        assert!(pir_mode(3).is_err());
        assert_eq!(consent_arg(0), None);
        assert_eq!(consent_arg(7), Some(PublicLookupConsent(7)));
    }

    #[test]
    fn concurrency_arg_negative_becomes_zero() {
        assert_eq!(0, concurrency_arg(-1));
        assert_eq!(0, concurrency_arg(jint::MIN));
    }

    #[test]
    fn concurrency_arg_positive_passes_through() {
        assert_eq!(8, concurrency_arg(8));
        assert_eq!(0, concurrency_arg(0));
    }

    #[test]
    fn block_download_jni_values_map_to_streams_and_bytes() {
        assert_eq!(
            BlockDownload {
                max_streams: 2,
                buffer_bytes: 8 << 20,
            },
            block_download(2, 8)
        );
    }

    #[test]
    fn block_download_zero_and_negative_values_are_clamped() {
        for (streams, megabytes) in [(0, 0), (-1, -1), (jint::MIN, jint::MIN)] {
            let config = fetch_config(&block_download(streams, megabytes));

            assert_eq!(1, config.max_streams, "{streams}");
            assert_eq!(1 << 20, config.mem_cap, "{megabytes}");
        }
    }

    #[test]
    fn own_inputs_maps_the_bridge_flag() {
        assert_eq!(OwnInputs::Required, own_inputs(true));
        assert_eq!(OwnInputs::Optional, own_inputs(false));
    }

    #[test]
    fn build_new_account_uses_the_internal_scope() {
        assert!(account("key", 100).use_internal);
    }

    /// Pins the guard that keeps `rlz::recover::recover_ledger_seed` off every bridge path.
    #[test]
    fn build_new_account_never_requests_ledger() {
        assert!(!account("key", 100).ledger);
    }

    #[test]
    fn build_new_account_maps_the_bridge_arguments() {
        let account = account("key", 100);

        assert_eq!("wallet", account.name);
        assert_eq!("key", account.key);
        assert_eq!(Some("pp".to_string()), account.passphrase);
        assert_eq!(Some(100), account.birth);
        assert_eq!(Some(3), account.pools);
        assert_eq!(2, account.aindex);
    }

    #[test]
    fn build_new_account_restores_only_when_a_key_is_given() {
        assert!(account("key", 100).restore);
        assert!(!account("", 100).restore);
    }

    #[test]
    fn build_new_account_without_a_positive_birth_height_has_no_birth() {
        assert_eq!(None, account("key", 0).birth);
    }
}
