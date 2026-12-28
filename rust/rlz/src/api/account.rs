use std::collections::HashMap;
use std::path::Path;
use std::str::FromStr;

use crate::keys::{SaplingAddressDerivation, ScopeExt};
use crate::pay::pool::PoolMask;
use anyhow::{anyhow, Result};
use bip32::{ExtendedPrivateKey, ExtendedPublicKey};
use bip39::Mnemonic;
use csv_async::AsyncWriter;
#[cfg(feature = "flutter")]
use flutter_rust_bridge::frb;
use sapling_crypto::zip32::sapling_derive_internal_fvk;
use secp256k1::{PublicKey, SecretKey};
use sqlx::{sqlite::SqliteRow, Connection, Row, SqliteConnection};
use zcash_address::{unified::Encoding, ZcashAddress};
use zcash_keys::{
    address::{Address, TransparentReceiver, UnifiedAddress},
    encoding::{decode_extended_full_viewing_key, decode_extended_spending_key, AddressCodec},
    keys::{
        transparent::{AccountPrivKey, AccountPubKey},
        UnifiedAddressRequest, UnifiedSpendingKey,
    },
};
use zcash_protocol::consensus::Parameters as ZkParams;
use zcash_transparent::address::TransparentAddress;
use zip32::AccountId;

use crate::{
    account::NextUnusedAddress,
    api::{
        coin::{network_from_coin, Coin},
        pay::SigningEvent,
        sync::{locked_connection, PoolBalanceBreakdown},
    },
    db::{
        calculate_balance_breakdown, clear_transparent_coverage, get_account_dindex,
        get_account_hw, read_transparent_coverage, transparent_groups, TransparentCoverage,
    },
    details::{missing_reasons, MissingReason},
    io::{decrypt, encrypt},
    ledger::HWAPI,
    net::transparent_pir::remove_store,
};
#[cfg(feature = "flutter")]
use crate::{api::pay::PcztPackage, frb_generated::StreamSink};

#[cfg_attr(feature = "flutter", frb)]
pub async fn get_account_pools(account: u32, c: &Coin) -> Result<u8> {
    let mut connection = c.get_connection().await?;

    let dindex = get_account_dindex(&mut connection, account).await?;
    let tkeys = crate::db::select_account_transparent(&mut connection, account, dindex).await?;
    let skeys = crate::db::select_account_sapling(&c.network(), &mut connection, account).await?;
    let okeys = crate::db::select_account_orchard(&mut connection, account).await?;

    let mut pools = 0;
    if tkeys.xvk.is_some() || tkeys.address.is_some() {
        pools |= 1;
    }
    if skeys.xvk.is_some() {
        pools |= 2;
    }
    if okeys.xvk.is_some() {
        pools |= 4;
        // Ironwood uses the same keys as Orchard
        pools |= 8;
    }
    Ok(pools)
}

#[cfg_attr(feature = "flutter", frb)]
pub async fn get_account_ufvk(account: u32, pools: u8, c: &Coin) -> Result<String> {
    let network = c.network();
    let mut connection = c.get_connection().await?;

    let ufvk = crate::key::get_account_ufvk(&network, &mut connection, account, pools).await?;
    Ok(ufvk)
}

pub async fn get_account_seed(account: u32, c: &Coin) -> Result<Option<Seed>> {
    let mut connection = c.get_connection().await?;
    crate::account::get_account_seed(&mut connection, account).await
}

#[cfg_attr(feature = "flutter", frb)]
#[cfg_attr(feature = "flutter", frb(dart_metadata = ("freezed")))]
pub struct Seed {
    pub mnemonic: String,
    pub phrase: String,
    pub aindex: u32,
}

#[cfg_attr(feature = "flutter", frb)]
pub async fn get_account_fingerprint(account: u32, c: &Coin) -> Result<Option<String>> {
    let mut connection = c.get_connection().await?;

    let fingerprint = crate::db::get_account_fingerprint(&mut connection, account).await?;
    let fingerprint = fingerprint.as_ref().map(|fp| hex::encode(&fp[..4]));
    Ok(fingerprint)
}

#[cfg_attr(feature = "flutter", frb(sync))]
pub fn ua_from_ufvk(ufvk: &str, di: Option<u32>, c: &Coin) -> Result<String> {
    Ok(unified_address(c.coin, ufvk, di)?.0)
}

/// [`ua_from_ufvk`] without a [`Coin`], reporting the diversifier index it used.
///
/// Opens no database: a receive screen has to show an address before the wallet is open.
/// `di` of `None` takes the account's default address.
pub fn unified_address(coin: u8, ufvk: &str, di: Option<u32>) -> Result<(String, u32)> {
    let network = network_from_coin(coin);

    let ufvk =
        crate::key::decode_supported_ufvk(&network, ufvk).ok_or_else(|| anyhow!("Invalid Key"))?;
    let (ua, di) = match di {
        Some(di) => (
            ufvk.address(di.into(), UnifiedAddressRequest::AllAvailableKeys)?,
            di,
        ),
        None => {
            let (ua, di) = ufvk.default_address(UnifiedAddressRequest::AllAvailableKeys)?;
            (ua, u32::try_from(di)?)
        }
    };

    Ok((ua.encode(&network), di))
}

/// Unified address of `aindex` for the wallet `phrase` describes, derived without a database.
pub fn derive_unified_address(
    coin: u8,
    phrase: &str,
    passphrase: Option<&str>,
    aindex: u32,
) -> Result<(String, u32)> {
    let ufvk = crate::account::derive_ufvk(&network_from_coin(coin), phrase, passphrase, aindex)?;

    unified_address(coin, &ufvk, None)
}

/// The ZIP 333 post-quantum address of `aindex` for the wallet `phrase` describes, derived
/// without a database; `None` on a network without NU8.
pub fn derive_post_quantum_address(
    coin: u8,
    phrase: &str,
    passphrase: Option<&str>,
    aindex: u32,
) -> Result<Option<String>> {
    let seed = crate::account::seed_from_phrase(phrase, passphrase.unwrap_or_default())?;
    crate::pq::derive_address(&network_from_coin(coin), seed.as_slice(), aindex)
}

/// The account's stored post-quantum address, if it has one.
pub async fn post_quantum_address(account: u32, c: &Coin) -> Result<Option<String>> {
    let mut connection = c.get_connection().await?;
    crate::pq::stored_address(&mut connection, account).await
}

/// Stores the post-quantum address of an account made from `seed`; see [`crate::pq::register_pq_key`].
pub async fn register_post_quantum_key(
    account: u32,
    seed: &[u8],
    c: &Coin,
) -> Result<Option<String>> {
    let mut connection = c.get_connection().await?;
    crate::pq::register_pq_key(&mut connection, &c.network(), account, seed).await
}

#[cfg_attr(feature = "flutter", frb(sync))]
pub fn receivers_from_ua(ua: &str, c: &Coin) -> Result<Receivers> {
    receivers_of(c.coin, ua)
}

pub(crate) enum ValidatedUaKind {
    PostQuantumOnly,
    Unified,
}

pub(crate) fn validate_unified_address(ua: &UnifiedAddress) -> Result<ValidatedUaKind> {
    if ua.expiry_height().is_some() || ua.expiry_time().is_some() {
        anyhow::bail!("Expiring unified addresses are not supported");
    }
    if !ua.has_orchard() && !ua.has_sapling() {
        if crate::pq::payable_receiver(ua)?.is_some() {
            return Ok(ValidatedUaKind::PostQuantumOnly);
        }
        anyhow::bail!("Unified address has no shielded receivers");
    }
    Ok(ValidatedUaKind::Unified)
}

/// [`receivers_from_ua`] without a [`Coin`]; opens no database.
pub fn receivers_of(coin: u8, ua: &str) -> Result<Receivers> {
    let network = network_from_coin(coin);

    let (net, _revision, ua) = zcash_address::unified::Address::decode(ua.trim())?;
    if net != network.network_type() {
        anyhow::bail!("Invalid Network");
    }
    let parsed = UnifiedAddress::try_from(ua).map_err(|e| anyhow!(e))?;
    if matches!(
        validate_unified_address(&parsed)?,
        ValidatedUaKind::PostQuantumOnly
    ) {
        return Ok(Receivers::default());
    }

    let mut receivers = Receivers::default();
    if let Some(TransparentReceiver::Legacy(taddr)) = parsed.transparent() {
        receivers.taddr = Some(taddr.encode(&network));
    }
    if let Some(saddr) = parsed.sapling() {
        receivers.saddr = Some(saddr.encode(&network));
    }
    if let Some(oaddr) = parsed.orchard() {
        let oaddr = UnifiedAddress::from_receivers(Some(*oaddr), None, None, None, None)
            .ok_or_else(|| anyhow!("failed to wrap Orchard receiver"))?;
        receivers.oaddr = Some(oaddr.encode(&network));
    }

    Ok(receivers)
}

/// Kind of an address that decodes cleanly on a given network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddressKind {
    Transparent,
    Sapling,
    Unified,
    Tex,
    PostQuantum,
}

/// The kind of `address`, or `None` when it is not a valid address of `coin`'s network.
///
/// Opens no database and makes no network call: decoding is what checks the checksum, and
/// the conversion is what rejects an address of another network.
pub fn address_kind(coin: u8, address: &str) -> Option<AddressKind> {
    let network_type = network_from_coin(coin).network_type();

    match ZcashAddress::try_from_encoded(address)
        .ok()?
        .convert_if_network(network_type)
        .ok()?
    {
        Address::Transparent(_) => Some(AddressKind::Transparent),
        Address::Sapling(_) => Some(AddressKind::Sapling),
        Address::Unified(ua) => match validate_unified_address(&ua).ok()? {
            ValidatedUaKind::PostQuantumOnly => Some(AddressKind::PostQuantum),
            ValidatedUaKind::Unified => Some(AddressKind::Unified),
        },
        Address::Tex(_) => Some(AddressKind::Tex),
    }
}

#[derive(Default)]
pub struct Receivers {
    pub taddr: Option<String>,
    pub saddr: Option<String>,
    pub oaddr: Option<String>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct AddressReceiversDto {
    has_transparent: bool,
    has_sapling: bool,
    has_orchard: bool,
}

/// JSON summary of which receivers `address` carries. Needed because [`address_kind`]
/// deliberately reports `Unified` regardless of what a unified address contains, so a
/// caller who must distinguish a unified address with a transparent receiver from a
/// shielded-only one has no other way to ask.
pub fn address_receivers(coin: u8, address: &str) -> Result<String> {
    let receivers = receivers_of(coin, address)?;
    let dto = AddressReceiversDto {
        has_transparent: receivers.taddr.is_some(),
        has_sapling: receivers.saddr.is_some(),
        has_orchard: receivers.oaddr.is_some(),
    };
    Ok(serde_json::to_string(&dto)?)
}

/// The Orchard receiver of the unified `address` alone, encoded the way the Ledger Zcash app shows
/// an Orchard or Ironwood recipient; `None` for any other address.
pub fn orchard_only_address(coin: u8, address: &str) -> Option<String> {
    receivers_of(coin, address).ok()?.oaddr
}

/// Standalone Sapling address encoded from the Sapling receiver of `address` if it is a
/// unified address carrying a Sapling receiver; `None` for any other address or network.
pub fn sapling_only_address(coin: u8, address: &str) -> Option<String> {
    receivers_of(coin, address).ok()?.saddr
}

/// The `t1…` address a ZIP-320 TEX `address` encodes, which is what the Ledger Zcash app shows
/// for it; `None` for any other address or another network.
pub fn transparent_address_of_tex(coin: u8, address: &str) -> Option<String> {
    let network = network_from_coin(coin);
    match ZcashAddress::try_from_encoded(address)
        .ok()?
        .convert_if_network(network.network_type())
        .ok()?
    {
        Address::Tex(data) => Some(TransparentAddress::PublicKeyHash(data).encode(&network)),
        _ => None,
    }
}

#[cfg_attr(feature = "flutter", frb)]
pub async fn list_accounts(c: &Coin) -> Result<Vec<Account>> {
    let mut connection = c.get_connection().await?;
    let accounts = crate::db::list_accounts(&mut connection, c.coin).await?;

    Ok(accounts)
}

#[cfg_attr(feature = "flutter", frb)]
pub async fn update_account(update: &AccountUpdate, c: &Coin) -> Result<()> {
    let (_guard, mut connection) = locked_connection(c).await?;

    if let Some(ref name) = update.name {
        sqlx::query("UPDATE accounts SET name = ? WHERE id_account = ?")
            .bind(name)
            .bind(update.id)
            .execute(&mut *connection)
            .await?;
    }
    if let Some(icon) = update.icon.as_ref() {
        let icon = if icon.is_empty() { None } else { Some(icon) };
        sqlx::query("UPDATE accounts SET icon = ? WHERE id_account = ?")
            .bind(icon)
            .bind(update.id)
            .execute(&mut *connection)
            .await?;
    }
    if let Some(ref birth) = update.birth {
        // Markers and the coverage record certify history scanned from the old birthday, so they
        // fall with it in the same transaction: a walk that read them afterwards would skip every
        // stored address and certify the account with the newly exposed prefix never requested.
        let mut db_tx = connection.begin().await?;
        sqlx::query("UPDATE accounts SET birth = ? WHERE id_account = ?")
            .bind(birth)
            .bind(update.id)
            .execute(&mut *db_tx)
            .await?;
        sqlx::query(
            "UPDATE transparent_address_accounts SET backfilled_height = NULL WHERE account = ?",
        )
        .bind(update.id)
        .execute(&mut *db_tx)
        .await?;
        clear_transparent_coverage(&mut db_tx, update.id).await?;
        db_tx.commit().await?;
    }
    if let Some(ref enabled) = update.enabled {
        sqlx::query("UPDATE accounts SET enabled = ? WHERE id_account = ?")
            .bind(enabled)
            .bind(update.id)
            .execute(&mut *connection)
            .await?;
    }
    if let Some(ref hidden) = update.hidden {
        sqlx::query("UPDATE accounts SET hidden = ? WHERE id_account = ?")
            .bind(hidden)
            .bind(update.id)
            .execute(&mut *connection)
            .await?;
    }
    match update.folder {
        0 => {
            sqlx::query("UPDATE accounts SET folder = NULL WHERE id_account = ?")
                .bind(update.id)
                .execute(&mut *connection)
                .await?;
        }
        folder => {
            sqlx::query("UPDATE accounts SET folder = ? WHERE id_account = ?")
                .bind(folder)
                .bind(update.id)
                .execute(&mut *connection)
                .await?;
        }
    }

    Ok(())
}

#[cfg_attr(feature = "flutter", frb)]
pub async fn delete_account(account: u32, c: &Coin) -> Result<()> {
    let (_guard, mut connection) = locked_connection(c).await?;

    remove_store(Path::new(&c.db_filepath)).await?;
    crate::db::delete_account(&mut connection, account).await?;

    Ok(())
}

#[cfg_attr(feature = "flutter", frb)]
pub async fn reorder_account(old_position: u32, new_position: u32, c: &Coin) -> Result<()> {
    let mut connection = c.get_connection().await?;

    crate::db::reorder_account(&mut connection, old_position, new_position).await
}

#[cfg_attr(feature = "flutter", frb)]
pub async fn new_account(na: &NewAccount, c: &Coin) -> Result<u32> {
    let mut connection = c.get_connection().await?;
    crate::account::new_account(&c.network(), &mut connection, na).await
}

#[cfg_attr(feature = "flutter", frb)]
pub async fn has_transparent_pub_key(c: &Coin) -> Result<bool> {
    let mut connection = c.get_connection().await?;
    let r = crate::account::has_transparent_pub_key(&mut connection, c.account).await?;
    Ok(r)
}

#[cfg_attr(feature = "flutter", frb)]
pub async fn generate_next_dindex(c: &Coin) -> Result<u32> {
    let (_guard, mut connection) = locked_connection(c).await?;

    crate::account::generate_next_dindex(&c.network(), &mut connection, c.account).await
}

/// Next receive-scope transparent address; `None` when the account has no transparent key.
///
/// The account's default address is left where it is, unlike [`generate_next_dindex`].
pub async fn generate_next_receive_address(c: &Coin) -> Result<Option<String>> {
    let (_guard, mut connection) = locked_connection(c).await?;

    crate::account::generate_next_receive_address(&c.network(), &mut connection, c.account).await
}

/// The lowest receive-scope address above `min_index_exclusive` that is neither used nor in
/// `excluded`, with the coverage statement describing the same instant; `None` when the account
/// has no transparent key.
///
/// `excluded` is a caller contract: every address handed out and not yet seen used belongs in it.
pub async fn next_unused_receive_address(
    excluded: Vec<String>,
    min_index_exclusive: Option<u32>,
    c: &Coin,
) -> Result<Option<NextUnusedAddress>> {
    let (_guard, mut connection) = locked_connection(c).await?;

    crate::account::next_unused_receive_address(
        &c.network(),
        &mut connection,
        c.account,
        &excluded,
        min_index_exclusive,
    )
    .await
}

/// Stores every receive-scope address above the highest stored index through `through`, in one
/// transaction. Returns how many rows it created.
pub async fn reserve_receive_addresses_through(through: u32, c: &Coin) -> Result<u32> {
    let (_guard, mut connection) = locked_connection(c).await?;

    crate::account::reserve_receive_addresses_through(
        &c.network(),
        &mut connection,
        c.account,
        through,
    )
    .await
}

/// The highest receive-scope index stored for the account, used or not.
pub async fn highest_stored_receive_index(c: &Coin) -> Result<Option<u32>> {
    let mut connection = c.get_connection().await?;

    crate::db::highest_stored_dindex(&mut connection, c.account, 0).await
}

/// The highest receive-scope index of the account with history in this database.
pub async fn highest_used_receive_index(c: &Coin) -> Result<Option<u32>> {
    let mut connection = c.get_connection().await?;

    crate::db::highest_used_receive_dindex(&mut connection, c.account).await
}

/// How far the account's transparent address space has been swept, allocating nothing.
pub async fn transparent_coverage(c: &Coin) -> Result<TransparentCoverage> {
    let (_guard, mut connection) = locked_connection(c).await?;

    read_transparent_coverage(&mut connection, c.account).await
}

/// Unspent value at `address`, in zatoshi. Nothing is fetched: this is the last sync's view.
pub async fn transparent_address_balance(c: &Coin, address: &str) -> Result<u64> {
    let mut connection = c.get_connection().await?;

    crate::db::transparent_address_balance(&mut connection, c.account, address).await
}

/// The per-pool balance and how many transparent linkability groups hold available ZEC, read
/// from one snapshot.
pub async fn balance_and_transparent_groups(
    confirmations: u32,
    c: &Coin,
) -> Result<(PoolBalanceBreakdown, u32)> {
    let mut connection = c.get_connection().await?;
    let mut transaction = connection.begin().await?;
    let balance = calculate_balance_breakdown(&mut transaction, c.account, confirmations).await?;
    let groups = transparent_groups(&mut transaction, c.account, confirmations).await?;
    transaction.commit().await?;
    Ok((balance, groups))
}

/// Receive-scope derivation index of `address` when it is one of the account's own addresses.
pub async fn transparent_receive_index(c: &Coin, address: &str) -> Result<Option<u32>> {
    let mut connection = c.get_connection().await?;

    crate::db::transparent_receive_index(&mut connection, c.account, address).await
}

/// Reuses a change address nothing has paid yet. Name kept for the generated bridge.
#[cfg_attr(feature = "flutter", frb)]
pub async fn generate_next_change_address(c: &Coin) -> Result<Option<String>> {
    let mut connection = c.get_connection().await?;

    crate::account::unused_change_address(&c.network(), &mut connection, c.account).await
}

#[cfg_attr(feature = "flutter", frb)]
pub async fn reset_sync(id: u32, c: &Coin) -> Result<()> {
    let (_guard, mut connection) = locked_connection(c).await?;

    remove_store(Path::new(&c.db_filepath)).await?;
    crate::account::reset_sync(&c.network(), &mut connection, id).await
}

#[cfg_attr(feature = "flutter", frb(dart_metadata = ("freezed")))]
pub struct Account {
    pub coin: u8,
    pub id: u32,
    pub name: String,
    pub seed: Option<String>,
    pub passphrase: Option<String>,
    pub aindex: u32,
    pub dindex: u32,
    pub icon: Option<Vec<u8>>,
    pub use_internal: bool,
    pub birth: u32,
    pub folder: Folder,
    pub position: u8,
    pub hidden: bool,
    pub saved: bool,
    pub enabled: bool,
    pub internal: bool,
    pub hw: u8,
    pub height: u32,
    pub time: u32,
    pub balance: u64,
}

#[cfg_attr(feature = "flutter", frb(dart_metadata = ("freezed")))]
pub struct AccountUpdate {
    pub coin: u8,
    pub id: u32,
    pub name: Option<String>,
    pub icon: Option<Vec<u8>>,
    pub birth: Option<u32>,
    pub folder: u32,
    pub hidden: Option<bool>,
    pub enabled: Option<bool>,
}

#[cfg_attr(feature = "flutter", frb(dart_metadata = ("freezed")))]
pub struct NewAccount {
    pub icon: Option<Vec<u8>>,
    pub name: String,
    pub restore: bool,
    pub key: String,
    pub passphrase: Option<String>,
    pub fingerprint: Option<Vec<u8>>,
    pub aindex: u32,
    pub birth: Option<u32>,
    pub folder: String,
    pub pools: Option<u8>,
    pub use_internal: bool,
    pub internal: bool,
    pub ledger: bool,
}

#[cfg_attr(feature = "flutter", frb(dart_metadata = ("freezed")))]
pub struct Tx {
    pub id: u32,
    pub txid: Vec<u8>,
    pub height: u32,
    pub time: u32,
    pub value: i64,
    pub tpe: Option<u8>,
    pub category: Option<String>,
    pub zsa_value: i64,
    pub asset_id: Option<i32>,
    pub asset_display: String,
    pub price: Option<f64>,
    pub memo: Option<String>,
    pub is_user_memo: bool,
    pub contact_name: Option<String>,
    pub fee: u64,
    pub total_received: u64,
    /// True when every note this account received here is change coming back.
    pub is_change: bool,
    /// The first output that is not ours; absent until transaction details are fetched.
    pub recipient: Option<String>,
    /// Net ZEC per pool this account touched here, ordered by pool; sums to `value`.
    pub pool_values: Vec<(u8, i64)>,
    /// A kept send proven never mined: nothing left the wallet.
    pub failed: bool,
    /// Set only with a private lookup: without one the next sync fetches the details itself.
    pub missing_details: Option<MissingReason>,
}

pub struct TAddressTxCount {
    pub pool: u8,
    pub address: String,
    pub scope: u8,
    pub dindex: u32,
    pub amount: u64,
    pub tx_count: u32,
    pub time: u32,
}

pub async fn remove_account(account_id: u32, c: &Coin) -> Result<()> {
    let (_guard, mut connection) = locked_connection(c).await?;
    crate::db::delete_account(&mut connection, account_id).await?;
    Ok(())
}

pub async fn list_tx_history(c: &Coin) -> Result<Vec<Tx>> {
    tracing::debug!("list_tx_history: start for account {}", c.account);
    let mut connection = c.get_connection().await?;
    let mut txs = crate::db::fetch_txs(&mut connection, c.account).await?;
    let mode = c.private_lookup.mode();
    let missing = missing_reasons(&mut connection, mode, c.account).await?;
    for tx in txs.iter_mut() {
        tx.missing_details = missing.get(&tx.id).copied();
    }
    tracing::debug!("list_tx_history: got {} transactions", txs.len());
    Ok(txs)
}

#[cfg_attr(feature = "flutter", frb(dart_metadata = ("freezed")))]
pub struct Memo {
    pub id: u32,
    pub id_tx: u32,
    pub id_note: Option<u32>,
    pub pool: u8,
    pub height: u32,
    pub vout: u32,
    pub time: u32,
    pub memo_bytes: Vec<u8>,
    pub memo: Option<String>,
    pub is_user_memo: bool,
}

#[cfg_attr(feature = "flutter", frb)]
pub async fn list_memos(c: &Coin) -> Result<Vec<Memo>> {
    let mut connection = c.get_connection().await?;
    let memos = crate::db::get_memos(&mut connection, c.account).await?;
    Ok(memos)
}

#[cfg_attr(feature = "flutter", frb)]
pub async fn get_addresses(ua_pools: u8, c: &Coin) -> Result<Addresses> {
    let mut connection = c.get_connection().await?;
    crate::account::get_addresses(&c.network(), &mut connection, c.account, ua_pools).await
}

#[cfg_attr(feature = "flutter", frb)]
pub async fn get_account_addresses(account: u32, ua_pools: u8, c: &Coin) -> Result<Addresses> {
    let mut connection = c.get_connection().await?;
    crate::account::get_addresses(&c.network(), &mut connection, account, ua_pools).await
}

pub struct Addresses {
    pub taddr: Option<String>,
    pub saddr: Option<String>,
    pub oaddr: Option<String>,
    pub ua: Option<String>,
    pub diversifier_index: u32,
}

/// Best-effort derivation directly from a key string, with no account and no database: only the
/// pools `key` itself carries are populated, the rest of [`Addresses`] stays `None`.
#[cfg_attr(feature = "flutter", frb(sync))]
pub fn addresses_from_key(coin: u8, key: &str) -> Result<Addresses> {
    let network = network_from_coin(coin);

    if crate::key::is_valid_phrase(key) {
        let (ua, diversifier_index) = derive_unified_address(coin, key, None, 0)?;
        return unified_addresses(coin, ua, diversifier_index);
    }

    if crate::key::is_account_xprv(&network, key) {
        let xsk =
            ExtendedPrivateKey::<SecretKey>::from_str(key).map_err(|_| anyhow!("Invalid Key"))?;
        let xvk = AccountPrivKey::from_extended_privkey(xsk).to_account_pubkey();
        let (_, address) = crate::account::derive_transparent_address(&xvk, 0, 0, false)?;
        return Ok(Addresses {
            taddr: Some(address.encode(&network)),
            saddr: None,
            oaddr: None,
            ua: None,
            diversifier_index: 0,
        });
    }

    if crate::key::is_account_xpub(&network, key) {
        let xvk =
            ExtendedPublicKey::<PublicKey>::from_str(key).map_err(|_| anyhow!("Invalid Key"))?;
        // No AccountPubKey::from_extended_pubkey, we need to use the bytes.
        let mut buf = xvk.attrs().chain_code.to_vec();
        buf.extend_from_slice(&xvk.to_bytes());
        let buf: [u8; 65] = buf.try_into().map_err(|_| anyhow!("Invalid Key"))?;
        let xvk = AccountPubKey::deserialize(&buf).map_err(|_| anyhow!("Invalid Key"))?;
        let (_, address) = crate::account::derive_transparent_address(&xvk, 0, 0, false)?;
        return Ok(Addresses {
            taddr: Some(address.encode(&network)),
            saddr: None,
            oaddr: None,
            ua: None,
            diversifier_index: 0,
        });
    }

    if crate::key::is_sapling_esk(&network, key) {
        let xsk = decode_extended_spending_key(
            zcash_keys::constants::hrp_sapling_extended_spending_key(network.network_type()),
            key,
        )
        .map_err(|_| anyhow!("Invalid Key"))?;
        let dfvk = xsk.to_diversifiable_full_viewing_key();
        let (di, _) = dfvk.default_address();
        let diversifier_index: u32 = di.try_into()?;
        return Ok(Addresses {
            taddr: None,
            saddr: Some(crate::account::derive_sapling_address(
                &network,
                &dfvk,
                diversifier_index,
            )),
            oaddr: None,
            ua: None,
            diversifier_index,
        });
    }

    if crate::key::is_sapling_efvk(&network, key) {
        let xvk = decode_extended_full_viewing_key(
            zcash_keys::constants::hrp_sapling_extended_full_viewing_key(network.network_type()),
            key,
        )
        .map_err(|_| anyhow!("Invalid Key"))?;
        let dfvk = xvk.to_diversifiable_full_viewing_key();
        let (di, _) = dfvk.default_address();
        let diversifier_index: u32 = di.try_into()?;
        return Ok(Addresses {
            taddr: None,
            saddr: Some(crate::account::derive_sapling_address(
                &network,
                &dfvk,
                diversifier_index,
            )),
            oaddr: None,
            ua: None,
            diversifier_index,
        });
    }

    if crate::key::is_valid_ufvk(&network, key) {
        let (ua, diversifier_index) = unified_address(coin, key, None)?;
        return unified_addresses(coin, ua, diversifier_index);
    }

    Err(anyhow!("Unsupported key"))
}

/// Splits a unified address back into its per-pool receivers, so a key covering several pools
/// reports an address for each of them.
fn unified_addresses(coin: u8, ua: String, diversifier_index: u32) -> Result<Addresses> {
    let receivers = receivers_of(coin, &ua)?;
    Ok(Addresses {
        taddr: receivers.taddr,
        saddr: receivers.saddr,
        oaddr: receivers.oaddr,
        ua: Some(ua),
        diversifier_index,
    })
}

#[cfg_attr(feature = "flutter", frb)]
pub async fn get_tx_details(id_tx: u32, c: &Coin) -> Result<TxAccount> {
    let mut connection = c.get_connection().await?;
    let tx = crate::account::get_tx_details(&mut connection, c.account, id_tx).await?;
    Ok(tx)
}

#[cfg_attr(feature = "flutter", frb)]
pub async fn list_notes(c: &Coin) -> Result<Vec<TxNote>> {
    let mut connection = c.get_connection().await?;
    let notes = crate::db::get_notes(&mut connection, c.account).await?;
    Ok(notes)
}

#[cfg_attr(feature = "flutter", frb)]
pub async fn lock_note(id: u32, locked: bool, c: &Coin) -> Result<()> {
    let mut connection = c.get_connection().await?;
    crate::db::lock_note(&mut connection, c.account, id, locked).await?;
    Ok(())
}

#[cfg_attr(feature = "flutter", frb)]
pub async fn fetch_transparent_address_tx_count(c: &Coin) -> Result<Vec<TAddressTxCount>> {
    let mut connection = c.get_connection().await?;
    crate::db::fetch_transparent_address_tx_count(&mut connection, c.account).await
}

#[cfg_attr(feature = "flutter", frb)]
pub async fn fetch_address_tx_count(
    c: &Coin,
    aggregate: bool,
    pool_filter: u8,
) -> Result<Vec<TAddressTxCount>> {
    let mut connection = c.get_connection().await?;
    let network = c.network();

    let dindex = get_account_dindex(&mut connection, c.account).await?;

    let t_pool = crate::db::select_account_transparent(&mut connection, c.account, dindex).await;
    let s_pool = crate::db::select_account_sapling(&network, &mut connection, c.account).await;
    let o_pool = crate::db::select_account_orchard(&mut connection, c.account).await;

    let enabled_pools = (if t_pool
        .as_ref()
        .map(|t| t.xvk.is_some() || t.address.is_some())
        .unwrap_or(false)
    {
        1u8
    } else {
        0u8
    }) | (if s_pool.as_ref().map(|s| s.xvk.is_some()).unwrap_or(false) {
        2u8
    } else {
        0u8
    }) | (if o_pool.as_ref().map(|o| o.xvk.is_some()).unwrap_or(false) {
        4u8
    } else {
        0u8
    });

    // Only derive addresses for pools that are both selected and enabled
    let selected = PoolMask(pool_filter).intersect(&PoolMask(enabled_pools));

    let tkeys = t_pool?;
    let skeys = s_pool?;
    let okeys = o_pool?;

    // Fetch per-slot stats for transparent and shielded pools
    let transparent_stats =
        crate::db::fetch_transparent_slot_stats(&mut connection, c.account).await?;
    let shielded_stats = crate::db::fetch_shielded_slot_stats(&mut connection, c.account).await?;

    // Per-pool stats lookups (kept separate, not merged)
    let t_stats: HashMap<(u8, u32), (u64, u32, u32)> = transparent_stats
        .iter()
        .map(|s| ((s.scope, s.dindex), (s.amount, s.tx_count, s.time)))
        .collect();
    let s_stats: HashMap<(u8, u8, u32), (u64, u32, u32)> = shielded_stats
        .iter()
        .map(|s| ((s.pool, s.scope, s.dindex), (s.amount, s.tx_count, s.time)))
        .collect();

    // Pre-compute internal Sapling IVK
    let internal_sap_ivk: Option<sapling_crypto::zip32::IncomingViewingKey> =
        skeys.xvk.as_ref().and_then(|dfvk| {
            let dfvk_bytes = dfvk.to_bytes();
            let dk_bytes: [u8; 32] = dfvk_bytes[96..128].try_into().ok()?;
            let dk = sapling_crypto::zip32::DiversifierKey::from_bytes(dk_bytes);
            let (int_fvk, int_dk) = sapling_derive_internal_fvk(dfvk.fvk(), &dk)?;
            let mut ivk_bytes = [0u8; 64];
            ivk_bytes[..32].copy_from_slice(int_dk.as_bytes());
            ivk_bytes[32..].copy_from_slice(&int_fvk.vk.ivk().to_repr());
            sapling_crypto::zip32::IncomingViewingKey::from_bytes(&ivk_bytes).into_option()
        });

    let mut results = Vec::new();

    for scope in [0u8, 1u8] {
        for d in 0..=dindex {
            // Determine if this (scope, d) slot is valid.
            // Sapling diversifier validity gates the entire slot — if the
            // account has sapling keys and the address at this diversifier
            // index is invalid, only the transparent fallback at d=0 applies.
            let mut valid_dindex = true;
            if skeys.xvk.is_some() {
                let dfvk = skeys.xvk.as_ref().unwrap();
                if !dfvk.has_sapling_address(scope, d as u64, internal_sap_ivk.as_ref()) {
                    valid_dindex = false;
                }
            }

            if valid_dindex {
                // Per-pool stats
                let t_st = t_stats.get(&(scope, d)).copied().unwrap_or((0, 0, 0));
                let s_st = s_stats.get(&(1, scope, d)).copied().unwrap_or((0, 0, 0));
                let o_st = s_stats.get(&(2, scope, d)).copied().unwrap_or((0, 0, 0));

                // Derive addresses for selected pools
                let mut t_addr_raw: Option<TransparentAddress> = None;
                let t_str = if selected.has_pool(0) {
                    if let Some(tvk) = &tkeys.xvk {
                        let (_, taddr) = crate::account::derive_transparent_address(
                            tvk,
                            scope as u32,
                            d,
                            false,
                        )?;
                        t_addr_raw = Some(taddr);
                        Some(taddr.encode(&network))
                    } else {
                        None
                    }
                } else {
                    None
                };

                let mut s_addr_raw: Option<sapling_crypto::PaymentAddress> = None;
                let s_str = if selected.has_pool(1) {
                    if let Some(dfvk) = &skeys.xvk {
                        s_addr_raw =
                            dfvk.sapling_address_at(scope, d as u64, internal_sap_ivk.as_ref());
                        s_addr_raw.as_ref().map(|pa| pa.encode(&network))
                    } else {
                        None
                    }
                } else {
                    None
                };

                let mut o_addr_raw: Option<orchard::Address> = None;
                let o_str = if selected.has_pool(2) {
                    if let Some(fvk) = &okeys.xvk {
                        let s = scope.orchard_scope();
                        let addr = fvk.address_at(d as u64, s);
                        o_addr_raw = Some(addr);
                        Some(
                            UnifiedAddress::from_receivers(Some(addr), None, None, None, None)
                                .unwrap()
                                .encode(&network),
                        )
                    } else {
                        None
                    }
                } else {
                    None
                };

                if aggregate {
                    if o_addr_raw.is_some() || s_addr_raw.is_some() {
                        if let Some(ua) = UnifiedAddress::from_receivers(
                            o_addr_raw, s_addr_raw, t_addr_raw, None, None,
                        ) {
                            results.push(TAddressTxCount {
                                pool: 0,
                                address: ua.encode(&network),
                                scope,
                                dindex: d,
                                amount: t_st.0.wrapping_add(s_st.0).wrapping_add(o_st.0),
                                tx_count: t_st.1.wrapping_add(s_st.1).wrapping_add(o_st.1),
                                time: t_st.2.max(s_st.2).max(o_st.2),
                            });
                        }
                    }
                } else {
                    if let Some(addr) = t_str {
                        results.push(TAddressTxCount {
                            pool: 0,
                            address: addr,
                            scope,
                            dindex: d,
                            amount: t_st.0,
                            tx_count: t_st.1,
                            time: t_st.2,
                        });
                    }
                    if let Some(addr) = s_str {
                        results.push(TAddressTxCount {
                            pool: 1,
                            address: addr,
                            scope,
                            dindex: d,
                            amount: s_st.0,
                            tx_count: s_st.1,
                            time: s_st.2,
                        });
                    }
                    if let Some(addr) = o_str {
                        results.push(TAddressTxCount {
                            pool: 2,
                            address: addr,
                            scope,
                            dindex: d,
                            amount: o_st.0,
                            tx_count: o_st.1,
                            time: o_st.2,
                        });
                    }
                }
            } else if d == 0 && selected.has_pool(0) {
                // Fallback: sapling address invalid at this slot, but d=0
                // always produces a valid transparent address.
                let t_st = t_stats.get(&(scope, 0)).copied().unwrap_or((0, 0, 0));

                let t_str = if let Some(tvk) = &tkeys.xvk {
                    let (_, taddr) =
                        crate::account::derive_transparent_address(tvk, scope as u32, 0, false)?;
                    Some(taddr.encode(&network))
                } else {
                    None
                };

                // Aggregate of 1 taddr is the taddr itself.
                if let Some(addr) = t_str {
                    results.push(TAddressTxCount {
                        pool: 0,
                        address: addr,
                        scope,
                        dindex: 0,
                        amount: t_st.0,
                        tx_count: t_st.1,
                        time: t_st.2,
                    });
                }
            }
        }
    }

    results.sort_by(|a, b| {
        a.scope
            .cmp(&b.scope)
            .then(a.dindex.cmp(&b.dindex))
            .then(a.pool.cmp(&b.pool))
    });
    Ok(results)
}

#[cfg_attr(feature = "flutter", frb)]
pub async fn export_account(id: u32, passphrase: &str, c: &Coin) -> Result<Vec<u8>> {
    let mut connection = c.get_connection().await?;

    let data = crate::io::export_account(&mut connection, id).await?;
    let encrypted = encrypt(passphrase, &data)?;
    Ok(encrypted)
}

#[cfg_attr(feature = "flutter", frb)]
pub async fn import_account(passphrase: &str, data: &[u8], c: &Coin) -> Result<()> {
    let mut connection = c.get_connection().await?;

    let decrypted = decrypt(passphrase, data)?;
    crate::io::import_account(&mut connection, &decrypted).await?;
    Ok(())
}

#[cfg_attr(feature = "flutter", frb)]
pub async fn print_keys(id: u32, c: &Coin) -> Result<()> {
    let network = c.network();
    let mut connection = c.get_connection().await?;

    let (seed, aindex) = sqlx::query(
        "SELECT name, seed, seed_fingerprint, aindex, dindex,
        def_dindex, birth FROM accounts WHERE id_account = ?",
    )
    .bind(id)
    .map(|row: SqliteRow| {
        let _name: String = row.get(0);
        let seed: Option<String> = row.get(1);
        let _seed_fingerprint: Vec<u8> = row.get(2);
        let aindex: u32 = row.get(3);
        let _dindex: u32 = row.get(4);
        let _def_dindex: u32 = row.get(5);
        let _birth: u32 = row.get(6);

        (seed, aindex)
    })
    .fetch_one(&mut *connection)
    .await?;

    let seed = seed.unwrap();
    let memo = Mnemonic::from_str(&seed).unwrap();
    let seed = memo.to_seed("");

    let usk = UnifiedSpendingKey::from_seed(&network, &seed, AccountId::try_from(aindex).unwrap())?;
    let uvk = usk.to_unified_full_viewing_key();
    if uvk.sapling().is_some() {
        println!("Has Sapling");
    }
    if uvk.orchard().is_some() {
        println!("Has Orchard");
    }
    let uvk = uvk.encode(&network)?;
    println!("Unified Full Viewing Key: {}", uvk);

    Ok(())
}

#[cfg_attr(feature = "flutter", frb)]
pub async fn get_account_frost_params(c: &Coin) -> Result<Option<FrostParams>> {
    let mut connection = c.get_connection().await?;

    crate::account::get_account_frost_params(&mut connection, c.account).await
}

#[cfg_attr(feature = "flutter", frb(dart_metadata = ("freezed")))]
pub struct FrostParams {
    pub id: u8,
    pub n: u8,
    pub t: u8,
}

#[cfg_attr(feature = "flutter", frb)]
pub async fn list_folders(c: &Coin) -> Result<Vec<Folder>> {
    let mut connection = c.get_connection().await?;

    crate::account::list_folders(&mut connection).await
}

#[cfg_attr(feature = "flutter", frb)]
pub async fn create_new_folder(name: &str, c: &Coin) -> Result<Folder> {
    let mut connection = c.get_connection().await?;

    crate::account::create_new_folder(&mut connection, name).await
}

#[cfg_attr(feature = "flutter", frb)]
pub async fn rename_folder(id: u32, name: &str, c: &Coin) -> Result<()> {
    let mut connection = c.get_connection().await?;

    crate::account::rename_folder(&mut connection, id, name).await
}

#[cfg_attr(feature = "flutter", frb)]
pub async fn delete_folders(ids: &[u32], c: &Coin) -> Result<()> {
    let mut connection = c.get_connection().await?;

    crate::account::delete_folders(&mut connection, ids).await
}

#[cfg_attr(feature = "flutter", frb(dart_metadata = ("freezed")))]
pub struct Folder {
    pub id: u32,
    pub name: String,
}

#[cfg_attr(feature = "flutter", frb)]
pub async fn list_categories(c: &Coin) -> Result<Vec<Category>> {
    let mut connection = c.get_connection().await?;

    crate::account::list_categories(&mut connection).await
}

#[cfg_attr(feature = "flutter", frb)]
pub async fn create_new_category(category: &Category, c: &Coin) -> Result<u32> {
    let mut connection = c.get_connection().await?;

    crate::account::create_new_category(&mut connection, category).await
}

#[cfg_attr(feature = "flutter", frb)]
pub async fn rename_category(category: &Category, c: &Coin) -> Result<()> {
    let mut connection = c.get_connection().await?;

    crate::account::rename_category(&mut connection, category).await
}

#[cfg_attr(feature = "flutter", frb)]
pub async fn delete_categories(ids: &[u32], c: &Coin) -> Result<()> {
    let mut connection = c.get_connection().await?;

    crate::account::delete_categories(&mut connection, ids).await
}

#[cfg_attr(feature = "flutter", frb(dart_metadata = ("freezed")))]
pub struct Category {
    pub id: u32,
    pub name: String,
    pub is_income: bool,
}

#[cfg_attr(feature = "flutter", frb)]
pub async fn get_exported_data(r#type: u8, c: &Coin) -> Result<String> {
    let buffer = vec![];
    let mut writer = AsyncWriter::from_writer(buffer);

    let mut connection = c.get_connection().await?;
    crate::db::export_data(&mut connection, c.account, r#type, &mut writer).await?;
    let buffer = writer.into_inner().await?;
    let res = String::from_utf8(buffer).unwrap();
    Ok(res)
}

#[cfg_attr(feature = "flutter", frb)]
pub async fn lock_recent_notes(height: u32, threshold: u32, c: &Coin) -> Result<()> {
    let mut connection = c.get_connection().await?;
    crate::db::lock_recent_notes(&mut connection, c.account, height, threshold).await
}

#[cfg_attr(feature = "flutter", frb)]
pub async fn unlock_all_notes(c: &Coin) -> Result<()> {
    let mut connection = c.get_connection().await?;
    crate::db::unlock_all_notes(&mut connection, c.account).await
}

#[cfg_attr(feature = "flutter", frb)]
pub async fn toggle_all_notes(c: &Coin) -> Result<()> {
    let mut connection = c.get_connection().await?;
    crate::db::toggle_all_notes(&mut connection, c.account).await
}

#[cfg_attr(feature = "flutter", frb)]
pub async fn max_spendable(c: &Coin) -> Result<u64> {
    let mut connection = c.get_connection().await?;
    crate::db::max_spendable(&mut connection, c.account).await
}

#[cfg_attr(feature = "flutter", frb)]
pub async fn show_ledger_sapling_address(c: &Coin) -> Result<String> {
    let mut connection = c.get_connection().await?;
    let ledger = get_ledger(&mut connection, c.account).await?;
    let r = ledger
        .show_sapling_address(&c.network(), &mut connection, c.account)
        .await?;
    Ok(r)
}

#[cfg_attr(feature = "flutter", frb)]
pub async fn show_ledger_transparent_address(c: &Coin) -> Result<String> {
    let mut connection = c.get_connection().await?;
    let ledger = get_ledger(&mut connection, c.account).await?;
    let r = ledger
        .show_transparent_address(&c.network(), &mut connection, c.account)
        .await?;
    Ok(r)
}

#[cfg(feature = "flutter")]
#[cfg_attr(feature = "flutter", frb)]
pub async fn sign_ledger_transaction(
    sink: StreamSink<SigningEvent>,
    package: PcztPackage,
    c: &Coin,
) -> Result<()> {
    let mut connection = c.get_connection().await?;
    let ledger = get_ledger(&mut connection, c.account).await?;
    ledger.sign_ledger_transaction(sink, package, c).await?;
    Ok(())
}

#[derive(Default, Debug)]
pub struct TxAccount {
    pub id: u32,
    pub account: u32,
    pub txid: Vec<u8>,
    pub height: u32,
    pub time: u32,
    pub price: Option<f64>,
    pub category: Option<u32>,
    pub notes: Vec<TxNote>,
    pub spends: Vec<TxSpend>,
    pub outputs: Vec<TxOutput>,
    pub memos: Vec<TxMemo>,
    pub user_memo: Option<String>,
}

#[derive(Default, Debug)]
pub struct TxNote {
    pub id: u32,
    pub pool: u8,
    pub height: u32,
    pub tx: u32,
    pub scope: u8,
    pub diversifier: Option<Vec<u8>>,
    pub diversifier_index: Option<i64>,
    pub value: u64,
    pub locked: bool,
    pub memo: Option<String>,
    pub id_asset: Option<u32>,
    pub asset_display: String,
}

#[derive(Default, Debug)]
pub struct TxSpend {
    pub id: u32,
    pub pool: u8,
    pub height: u32,
    pub value: u64,
    pub id_asset: Option<u32>,
    pub asset_display: String,
}

#[derive(Default, Debug)]
pub struct TxOutput {
    pub id: u32,
    pub pool: u8,
    pub height: u32,
    pub value: u64,
    pub address: String,
    pub contact_name: Option<String>,
}

#[derive(Default, Debug)]
pub struct TxMemo {
    pub note: Option<u32>,
    pub output: Option<u32>,
    pub pool: u8,
    pub memo: Option<String>,
    pub memo_bytes: Vec<u8>,
}

pub(crate) async fn get_ledger(
    connection: &mut SqliteConnection,
    account: u32,
) -> Result<Box<dyn HWAPI + Send + Sync>> {
    let hw = get_account_hw(connection, account).await?;
    let r: Box<dyn HWAPI + Send + Sync> = if hw == 1 {
        #[cfg(feature = "ledger")]
        let d = Box::new(crate::ledger::nano::NanoLedger {});

        #[cfg(not(feature = "ledger"))]
        let d = Box::new(());

        d
    } else {
        Box::new(())
    };
    Ok(r)
}

#[cfg_attr(feature = "flutter", frb)]
pub fn dummy_export(_a: SigningEvent) {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account::tests::{
        account_efvk, account_xpub, restore, watch_only_keys, TEST_PHRASE,
    };
    use crate::api::coin::Network;
    use crate::api::sync::{file_backed_coin, LOCK_TEST_SERIAL, SYNCING};
    use crate::db::tests::memory_db;
    use crate::net::transparent_pir::store_dir;
    use std::path::PathBuf;
    use std::time::Duration;
    use zcash_address::unified::Container as _;
    use zcash_address::unified::{Revision, Uitem};
    use zcash_address::ToAddress;

    const MAIN: u8 = 0;
    const TEST: u8 = 1;

    fn watch_only_key(label: &str) -> String {
        watch_only_keys()
            .into_iter()
            .find(|k| k.label == label)
            .unwrap_or_else(|| panic!("no fixture for {label}"))
            .key
    }

    async fn coin_with_a_private_lookup_store() -> (Coin, u32, PathBuf) {
        let coin = file_backed_coin().await;
        let mut connection = coin.get_connection().await.expect("connection");
        let account = restore(&mut connection, TEST_PHRASE, 0, None)
            .await
            .expect("restore");
        let dir = store_dir(Path::new(&coin.db_filepath));
        std::fs::create_dir_all(&dir).expect("store");
        std::fs::write(dir.join("store.db"), "history").expect("store file");
        (coin, account, dir)
    }

    #[tokio::test]
    async fn delete_account_deletes_the_private_lookup_store() {
        let _serial = LOCK_TEST_SERIAL.lock().await;
        let (coin, account, dir) = coin_with_a_private_lookup_store().await;

        delete_account(account, &coin).await.expect("delete");

        assert!(!dir.exists());
    }

    #[tokio::test]
    async fn reset_sync_deletes_the_private_lookup_store() {
        let _serial = LOCK_TEST_SERIAL.lock().await;
        let (coin, account, dir) = coin_with_a_private_lookup_store().await;

        reset_sync(account, &coin).await.expect("reset");

        assert!(!dir.exists());
    }

    fn main_addresses() -> (String, Receivers) {
        let (ua, _) = derive_unified_address(MAIN, TEST_PHRASE, None, 0).expect("derive");
        let receivers = receivers_of(MAIN, &ua).expect("receivers");

        (ua, receivers)
    }

    /// A unified address carrying only the Sapling receiver of the fixture account —
    /// a real, decodable receiver, but no transparent one.
    fn shielded_only_ua() -> String {
        let (ua, _) = main_addresses();
        let (_, _, decoded) = zcash_address::unified::Address::decode(&ua).expect("decode");
        let sapling_item = decoded
            .items()
            .into_iter()
            .find(|item| matches!(item, zcash_address::unified::Receiver::Sapling(_)))
            .expect("fixture account has a sapling receiver");

        let shielded = zcash_address::unified::Address::try_from_items(
            Revision::R0,
            vec![Uitem::Data(sapling_item)],
        )
        .expect("a single shielded item is a valid unified address");
        shielded.encode(&network_from_coin(MAIN).network_type())
    }

    /// A structurally valid unified address whose single receiver has the right
    /// byte length for its typecode but is not a valid point — never encountered
    /// from real key derivation, only from a crafted string.
    fn ua_with_invalid_receiver(receiver: zcash_address::unified::Receiver) -> String {
        let address = zcash_address::unified::Address::try_from_items(
            Revision::R0,
            vec![Uitem::Data(receiver)],
        )
        .expect("a single shielded item is a valid unified address");
        address.encode(&network_from_coin(MAIN).network_type())
    }

    #[test]
    fn receivers_of_rejects_a_sapling_receiver_with_invalid_bytes() {
        let ua = ua_with_invalid_receiver(zcash_address::unified::Receiver::Sapling([0xffu8; 43]));

        assert!(receivers_of(MAIN, &ua).is_err());
    }

    #[test]
    fn receivers_of_rejects_an_orchard_receiver_with_invalid_bytes() {
        let ua = ua_with_invalid_receiver(zcash_address::unified::Receiver::Orchard([0xffu8; 43]));

        assert!(receivers_of(MAIN, &ua).is_err());
    }

    #[test]
    fn address_receivers_reports_transparent_for_a_ua_with_a_transparent_receiver() {
        let (unified, _) = main_addresses();

        let dto: AddressReceiversDto =
            serde_json::from_str(&address_receivers(MAIN, &unified).expect("address_receivers"))
                .expect("valid json");

        assert!(dto.has_transparent);
    }

    #[test]
    fn address_receivers_reports_no_transparent_for_a_shielded_only_ua() {
        let shielded = shielded_only_ua();

        let dto: AddressReceiversDto =
            serde_json::from_str(&address_receivers(MAIN, &shielded).expect("address_receivers"))
                .expect("valid json");

        assert!(!dto.has_transparent);
    }

    #[test]
    fn address_receivers_errors_on_a_malformed_address() {
        assert!(address_receivers(MAIN, "not an address").is_err());
    }

    #[test]
    fn orchard_only_address_of_a_ua_without_orchard_is_none() {
        let (ua, _) = main_addresses();
        let (_, _, decoded) = zcash_address::unified::Address::decode(&ua).expect("decode");
        let without_orchard = decoded
            .items()
            .into_iter()
            .filter(|item| !matches!(item, zcash_address::unified::Receiver::Orchard(_)))
            .map(Uitem::Data)
            .collect();
        let transparent_and_sapling =
            zcash_address::unified::Address::try_from_items(Revision::R0, without_orchard)
                .expect("ua")
                .encode(&network_from_coin(MAIN).network_type());

        assert_eq!(orchard_only_address(MAIN, &shielded_only_ua()), None);
        assert_eq!(orchard_only_address(MAIN, &transparent_and_sapling), None);
    }

    #[test]
    fn orchard_only_address_of_a_transparent_or_sapling_address_is_none() {
        let (ua, receivers) = main_addresses();

        assert!(orchard_only_address(MAIN, &ua).is_some());
        assert_eq!(
            orchard_only_address(MAIN, &receivers.taddr.expect("taddr")),
            None
        );
        assert_eq!(
            orchard_only_address(MAIN, &receivers.saddr.expect("saddr")),
            None
        );
        assert_eq!(orchard_only_address(TEST, &ua), None);
    }

    /// ZIP-320, and the `tex` test of zcash_address `encoding.rs`.
    const ZIP320_TEX: &str = "tex1s2rt77ggv6q989lr49rkgzmh5slsksa9khdgte";
    const ZIP320_P2PKH: &str = "t1VmmGiyjVNeCjxDZzg7vZmd99WyzVby9yC";

    #[test]
    fn transparent_address_of_tex_is_the_p2pkh_address_it_encodes() {
        assert_eq!(
            transparent_address_of_tex(MAIN, ZIP320_TEX).as_deref(),
            Some(ZIP320_P2PKH)
        );
    }

    #[test]
    fn transparent_address_of_tex_of_anything_else_is_none() {
        let (ua, receivers) = main_addresses();

        assert_eq!(transparent_address_of_tex(MAIN, ZIP320_P2PKH), None);
        assert_eq!(
            transparent_address_of_tex(MAIN, &receivers.saddr.expect("saddr")),
            None
        );
        assert_eq!(transparent_address_of_tex(MAIN, &ua), None);
        assert_eq!(transparent_address_of_tex(TEST, ZIP320_TEX), None);
    }

    #[test]
    fn address_receivers_errors_on_a_non_ua_address() {
        let (_, receivers) = main_addresses();

        assert!(address_receivers(MAIN, &receivers.taddr.expect("taddr")).is_err());
    }

    #[test]
    fn address_receivers_errors_on_a_wrong_network_ua() {
        let (unified, _) = main_addresses();

        assert!(address_receivers(TEST, &unified).is_err());
    }

    #[test]
    fn address_receivers_errors_on_a_ua_with_an_invalid_receiver() {
        let invalid_sapling =
            ua_with_invalid_receiver(zcash_address::unified::Receiver::Sapling([0xffu8; 43]));
        let invalid_orchard =
            ua_with_invalid_receiver(zcash_address::unified::Receiver::Orchard([0xffu8; 43]));

        assert!(address_receivers(MAIN, &invalid_sapling).is_err());
        assert!(address_receivers(MAIN, &invalid_orchard).is_err());
    }

    #[test]
    fn address_kind_and_address_receivers_agree_on_every_fixture() {
        let (unified, _) = main_addresses();
        let shielded = shielded_only_ua();
        let invalid_sapling =
            ua_with_invalid_receiver(zcash_address::unified::Receiver::Sapling([0xffu8; 43]));
        let invalid_orchard =
            ua_with_invalid_receiver(zcash_address::unified::Receiver::Orchard([0xffu8; 43]));

        for address in [&unified, &shielded] {
            assert_eq!(
                Some(AddressKind::Unified),
                address_kind(MAIN, address),
                "{address}"
            );
            assert!(address_receivers(MAIN, address).is_ok(), "{address}");
        }
        for address in [&invalid_sapling, &invalid_orchard] {
            assert_eq!(None, address_kind(MAIN, address), "{address}");
            assert!(address_receivers(MAIN, address).is_err(), "{address}");
        }
    }

    #[test]
    fn address_kind_recognizes_every_receiver_of_a_derived_account() {
        let (unified, receivers) = main_addresses();

        assert_eq!(Some(AddressKind::Unified), address_kind(MAIN, &unified));
        assert_eq!(
            Some(AddressKind::Transparent),
            address_kind(MAIN, &receivers.taddr.expect("taddr"))
        );
        assert_eq!(
            Some(AddressKind::Sapling),
            address_kind(MAIN, &receivers.saddr.expect("saddr"))
        );
    }

    #[test]
    fn address_kind_recognizes_a_tex_address() {
        let (_, receivers) = main_addresses();
        let network = network_from_coin(MAIN);
        let TransparentAddress::PublicKeyHash(hash) =
            TransparentAddress::decode(&network, &receivers.taddr.expect("taddr")).expect("decode")
        else {
            panic!("derived transparent receiver is a p2pkh address")
        };
        let tex = ZcashAddress::from_tex(network.network_type(), hash).to_string();

        assert_eq!(Some(AddressKind::Tex), address_kind(MAIN, &tex), "{tex}");
        assert_eq!(None, address_kind(TEST, &tex));
    }

    #[test]
    fn address_kind_rejects_a_broken_checksum() {
        let (unified, receivers) = main_addresses();
        let transparent = receivers.taddr.expect("taddr");

        for address in [&unified, &transparent] {
            let mut corrupted = address.clone();
            let last = corrupted.pop().expect("non-empty");
            corrupted.push(if last == 'q' { 'p' } else { 'q' });

            assert_eq!(None, address_kind(MAIN, &corrupted), "{address}");
        }
    }

    #[test]
    fn address_kind_rejects_an_address_of_another_network() {
        let (unified, receivers) = main_addresses();

        assert_eq!(None, address_kind(TEST, &unified));
        assert_eq!(None, address_kind(TEST, &receivers.taddr.expect("taddr")));
    }

    #[test]
    fn address_kind_rejects_text_that_is_not_an_address() {
        assert_eq!(None, address_kind(MAIN, ""));
        assert_eq!(None, address_kind(MAIN, TEST_PHRASE));
    }

    #[tokio::test]
    async fn addresses_from_key_phrase_matches_the_restored_account_ua() {
        let mut connection = memory_db().await;
        let account = restore(&mut connection, TEST_PHRASE, 0, None)
            .await
            .expect("restore");
        let expected = crate::account::get_addresses(&Network::Main, &mut connection, account, 7)
            .await
            .expect("get_addresses");

        let actual = addresses_from_key(MAIN, TEST_PHRASE).expect("addresses_from_key");

        assert_eq!(actual.ua, expected.ua);
        assert_eq!(actual.taddr, expected.taddr);
        assert_eq!(actual.saddr, expected.saddr);
        assert_eq!(actual.oaddr, expected.oaddr);
        assert_eq!(actual.diversifier_index, expected.diversifier_index);
    }

    #[tokio::test]
    async fn addresses_from_key_account_xprv_matches_the_restored_account_taddr() {
        let key = watch_only_key("tprv");
        let mut connection = memory_db().await;
        let account = restore(&mut connection, &key, 0, None)
            .await
            .expect("restore");
        let expected = crate::account::get_addresses(&Network::Main, &mut connection, account, 7)
            .await
            .expect("get_addresses");

        let actual = addresses_from_key(MAIN, &key).expect("addresses_from_key");

        assert_eq!(actual.taddr, expected.taddr);
    }

    #[tokio::test]
    async fn addresses_from_key_account_xpub_matches_the_restored_account_taddr() {
        let key = account_xpub();
        let mut connection = memory_db().await;
        let account = restore(&mut connection, &key, 0, None)
            .await
            .expect("restore");
        let expected = crate::account::get_addresses(&Network::Main, &mut connection, account, 7)
            .await
            .expect("get_addresses");

        let actual = addresses_from_key(MAIN, &key).expect("addresses_from_key");

        assert_eq!(actual.taddr, expected.taddr);
    }

    #[tokio::test]
    async fn addresses_from_key_sapling_esk_matches_the_restored_account_saddr() {
        let key = watch_only_key("sapling xsk");
        let mut connection = memory_db().await;
        let account = restore(&mut connection, &key, 0, None)
            .await
            .expect("restore");
        let expected = crate::account::get_addresses(&Network::Main, &mut connection, account, 7)
            .await
            .expect("get_addresses");

        let actual = addresses_from_key(MAIN, &key).expect("addresses_from_key");

        assert_eq!(actual.saddr, expected.saddr);
    }

    #[tokio::test]
    async fn addresses_from_key_sapling_efvk_matches_the_restored_account_saddr() {
        let key = account_efvk();
        let mut connection = memory_db().await;
        let account = restore(&mut connection, &key, 0, None)
            .await
            .expect("restore");
        let expected = crate::account::get_addresses(&Network::Main, &mut connection, account, 7)
            .await
            .expect("get_addresses");

        let actual = addresses_from_key(MAIN, &key).expect("addresses_from_key");

        assert_eq!(actual.saddr, expected.saddr);
    }

    #[tokio::test]
    async fn addresses_from_key_ufvk_matches_the_restored_account_ua() {
        let key = watch_only_key("ufvk");
        let mut connection = memory_db().await;
        let account = restore(&mut connection, &key, 0, None)
            .await
            .expect("restore");
        let expected = crate::account::get_addresses(&Network::Main, &mut connection, account, 7)
            .await
            .expect("get_addresses");

        let actual = addresses_from_key(MAIN, &key).expect("addresses_from_key");

        assert_eq!(actual.ua, expected.ua);
        assert_eq!(actual.taddr, expected.taddr);
        assert_eq!(actual.saddr, expected.saddr);
        assert_eq!(actual.oaddr, expected.oaddr);
        assert_eq!(actual.diversifier_index, expected.diversifier_index);
    }

    #[test]
    fn addresses_from_key_rejects_garbage() {
        assert!(addresses_from_key(MAIN, "not a key").is_err());
    }

    /// The lock's whole claim: no allocator can store a row between the walk's `MAX(stored
    /// dindex)` snapshot and its evaluation of the resulting range. Disjointness itself stays a
    /// caller contract.
    #[tokio::test]
    async fn next_unused_receive_address_does_not_observe_a_half_written_legacy_allocation() {
        let _serial = LOCK_TEST_SERIAL.lock().await;
        let coin = file_backed_coin().await;
        let mut connection = coin
            .get_connection()
            .await
            .expect("acquire pooled connection");
        let account = restore(&mut connection, TEST_PHRASE, 0, None)
            .await
            .expect("restore test account");
        drop(connection);
        let coin = Coin { account, ..coin };

        let guard = SYNCING.lock().await;

        let mut call = tokio::spawn({
            let coin = coin.clone();
            async move { next_unused_receive_address(vec![], None, &coin).await }
        });

        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut call)
                .await
                .is_err(),
            "the selector must not run while a legacy allocation holds SYNCING mid-write"
        );

        drop(guard);
        let joined = tokio::time::timeout(Duration::from_secs(5), &mut call)
            .await
            .expect("selection did not complete once SYNCING was released");
        joined
            .expect("task panicked")
            .expect("selection failed")
            .expect("an account with a transparent key has an unused receive address");
    }

    fn birth_update(id: u32, birth: u32) -> AccountUpdate {
        AccountUpdate {
            coin: MAIN,
            id,
            name: None,
            icon: None,
            birth: Some(birth),
            folder: 0,
            hidden: None,
            enabled: None,
        }
    }

    /// Markers and the coverage record certify history scanned from the birthday they were
    /// earned under. Lowering it exposes a prefix nothing has ever requested, so leaving them
    /// standing would let the next walk skip every stored address and certify the account with
    /// that prefix still unscanned — funds in it stay invisible and unspendable.
    #[tokio::test]
    async fn update_account_lowering_the_birthday_drops_the_coverage_it_certified() {
        let _serial = LOCK_TEST_SERIAL.lock().await;
        let coin = file_backed_coin().await;
        let mut connection = coin
            .get_connection()
            .await
            .expect("acquire pooled connection");
        let account = restore(&mut connection, TEST_PHRASE, 0, None)
            .await
            .expect("restore test account");
        crate::db::advance_backfilled_height(
            &mut connection,
            account,
            2_000_000,
            0,
            0,
            2_000_000,
            2_000_100,
        )
        .await
        .expect("mark the account's address as covered");
        crate::db::write_transparent_coverage(&mut connection, account, 20)
            .await
            .expect("certify the walk");
        let (id, _) = crate::db::transparent_address_row(&mut connection, account, 0, 0)
            .await
            .expect("row lookup")
            .expect("the account has a stored address");
        assert_eq!(
            crate::db::transparent_backfilled_height(&mut connection, id)
                .await
                .expect("marker"),
            Some(2_000_100),
            "precondition: the address starts out covered"
        );
        drop(connection);
        let coin = Coin { account, ..coin };

        update_account(&birth_update(account, 1_900_000), &coin)
            .await
            .expect("update the birthday");

        let mut connection = coin
            .get_connection()
            .await
            .expect("acquire pooled connection");
        assert_eq!(
            crate::db::transparent_backfilled_height(&mut connection, id)
                .await
                .expect("marker"),
            None,
            "a marker earned under the old birthday must not certify the prefix below the new one"
        );
        assert!(
            !read_transparent_coverage(&mut connection, account)
                .await
                .expect("coverage read")
                .certified,
            "the walk that earned the record never requested the newly exposed prefix"
        );
    }

    /// The invalidation and the walk that reads it must not interleave: an update landing between
    /// a walk's skip decision and its certification would leave the record standing anyway.
    #[tokio::test]
    async fn update_account_waits_for_the_sync_guard() {
        let _serial = LOCK_TEST_SERIAL.lock().await;
        let coin = file_backed_coin().await;
        let mut connection = coin
            .get_connection()
            .await
            .expect("acquire pooled connection");
        let account = restore(&mut connection, TEST_PHRASE, 0, None)
            .await
            .expect("restore test account");
        drop(connection);
        let coin = Coin { account, ..coin };

        let guard = SYNCING.lock().await;

        let mut call = tokio::spawn({
            let coin = coin.clone();
            async move { update_account(&birth_update(account, 1_900_000), &coin).await }
        });

        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut call)
                .await
                .is_err(),
            "an update must not rewrite coverage while a walk holds SYNCING"
        );

        drop(guard);
        tokio::time::timeout(Duration::from_secs(5), &mut call)
            .await
            .expect("the update did not complete once SYNCING was released")
            .expect("task panicked")
            .expect("update failed");
    }

    fn main_orchard_address() -> orchard::Address {
        let (ua, _) = main_addresses();
        UnifiedAddress::decode(&network_from_coin(MAIN), &ua)
            .expect("decode ua")
            .orchard()
            .copied()
            .expect("orchard")
    }

    fn main_transparent_address() -> TransparentAddress {
        let (_, receivers) = main_addresses();
        TransparentAddress::decode(&network_from_coin(MAIN), &receivers.taddr.expect("taddr"))
            .expect("taddr")
    }

    fn pq_only_ua() -> String {
        let pq = zcash_address::unified::PqP2shReceiver::from_parts(
            zcash_address::unified::PqScheme::BONSAI,
            [0x42; 32],
        );
        UnifiedAddress::from_pq_p2sh_receiver(None, pq, None, None).encode(&network_from_coin(MAIN))
    }

    fn orchard_pq_ua() -> String {
        let pq = zcash_address::unified::PqP2shReceiver::from_parts(
            zcash_address::unified::PqScheme::BONSAI,
            [0x42; 32],
        );
        UnifiedAddress::from_pq_p2sh_receiver(Some(main_orchard_address()), pq, None, None)
            .encode(&network_from_coin(MAIN))
    }

    fn expiring_height_ua() -> String {
        UnifiedAddress::from_receivers(
            Some(main_orchard_address()),
            None,
            Some(main_transparent_address()),
            Some(zcash_protocol::consensus::BlockHeight::from_u32(4_000_000)),
            None,
        )
        .expect("ua")
        .encode(&network_from_coin(MAIN))
    }

    fn expiring_time_ua() -> String {
        UnifiedAddress::from_receivers(
            Some(main_orchard_address()),
            None,
            None,
            None,
            Some(1_800_000_000),
        )
        .expect("ua")
        .encode(&network_from_coin(MAIN))
    }

    fn transparent_only_r2_ua() -> String {
        UnifiedAddress::from_receivers(None, None, Some(main_transparent_address()), None, None)
            .expect("ua")
            .encode(&network_from_coin(MAIN))
    }

    #[test]
    fn address_kind_handles_pq_only_combined_expiring_transparent_r2_and_whitespace() {
        let (unified, _) = main_addresses();
        let pq_only = pq_only_ua();
        let combined = orchard_pq_ua();

        assert_eq!(Some(AddressKind::PostQuantum), address_kind(MAIN, &pq_only));
        assert_eq!(None, address_kind(TEST, &pq_only));
        assert_eq!(Some(AddressKind::Unified), address_kind(MAIN, &combined));
        assert_eq!(None, address_kind(MAIN, &expiring_height_ua()));
        assert_eq!(None, address_kind(MAIN, &expiring_time_ua()));
        assert_eq!(None, address_kind(MAIN, &transparent_only_r2_ua()));
        assert_eq!(
            Some(AddressKind::Unified),
            address_kind(MAIN, &format!("  {unified}\n"))
        );
    }

    #[test]
    fn address_receivers_and_only_addresses_report_all_pools_and_trim_whitespace() {
        let (unified, receivers) = main_addresses();
        let shielded = shielded_only_ua();
        let combined = orchard_pq_ua();
        let pq_only = pq_only_ua();
        let padded = format!("  {unified}\n");

        let full_dto: AddressReceiversDto =
            serde_json::from_str(&address_receivers(MAIN, &unified).expect("full"))
                .expect("valid json");
        assert!(full_dto.has_transparent);
        assert!(full_dto.has_sapling);
        assert!(full_dto.has_orchard);

        let shielded_dto: AddressReceiversDto =
            serde_json::from_str(&address_receivers(MAIN, &shielded).expect("shielded"))
                .expect("valid json");
        assert!(!shielded_dto.has_transparent);
        assert!(shielded_dto.has_sapling);
        assert!(!shielded_dto.has_orchard);

        let combined_dto: AddressReceiversDto =
            serde_json::from_str(&address_receivers(MAIN, &combined).expect("combined"))
                .expect("valid json");
        assert!(!combined_dto.has_transparent);
        assert!(!combined_dto.has_sapling);
        assert!(combined_dto.has_orchard);

        let pq_dto: AddressReceiversDto =
            serde_json::from_str(&address_receivers(MAIN, &pq_only).expect("pq_only"))
                .expect("valid json");
        assert!(!pq_dto.has_transparent);
        assert!(!pq_dto.has_sapling);
        assert!(!pq_dto.has_orchard);

        assert_eq!(sapling_only_address(MAIN, &unified), receivers.saddr);
        assert_eq!(sapling_only_address(MAIN, &combined), None);
        assert_eq!(
            sapling_only_address(MAIN, &receivers.taddr.expect("taddr")),
            None
        );
        assert_eq!(
            sapling_only_address(MAIN, receivers.saddr.as_deref().expect("saddr")),
            None
        );
        assert_eq!(sapling_only_address(TEST, &unified), None);

        assert!(receivers_of(MAIN, &padded).is_ok());
        assert!(address_receivers(MAIN, &padded).is_ok());
        assert!(orchard_only_address(MAIN, &padded).is_some());
        assert_eq!(sapling_only_address(MAIN, &padded), receivers.saddr);

        let pq_receivers = receivers_of(MAIN, &pq_only).expect("pq_only receivers");
        assert!(pq_receivers.taddr.is_none());
        assert!(pq_receivers.saddr.is_none());
        assert!(pq_receivers.oaddr.is_none());

        for rejected in [
            transparent_only_r2_ua(),
            expiring_height_ua(),
            expiring_time_ua(),
        ] {
            assert!(
                receivers_of(MAIN, &rejected).is_err(),
                "receivers_of must reject {rejected}"
            );
            assert!(
                address_receivers(MAIN, &rejected).is_err(),
                "address_receivers must reject {rejected}"
            );
            assert_eq!(orchard_only_address(MAIN, &rejected), None);
            assert_eq!(sapling_only_address(MAIN, &rejected), None);
        }
    }
}
