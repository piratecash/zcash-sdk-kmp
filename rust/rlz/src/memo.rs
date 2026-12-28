use std::{collections::HashMap, fmt::Display};

use anyhow::{anyhow, ensure, Context as _, Result};
use orchard::{
    keys::Scope,
    note::ExtractedNoteCommitment,
    note_encryption::{IronwoodDomain, OrchardDomain},
    zsa::OrchardZSADomain,
};
use sapling_crypto::{keys::PreparedIncomingViewingKey, note_encryption::SaplingDomain};
use sqlx::{sqlite::SqliteRow, Connection as _, Row, SqliteConnection};
use tracing::debug;
use zcash_address::unified::{self, Encoding};
use zcash_address::ZcashAddress;
use zcash_keys::{address::UnifiedAddress, encoding::AddressCodec};
use zcash_note_encryption::note_bytes::NoteBytesData;
use zcash_note_encryption::{try_note_decryption, try_output_recovery_with_ovk};
use zcash_primitives::transaction::{
    components::sapling::zip212_enforcement, Authorized, Transaction, TransactionData,
};
use zcash_protocol::{
    consensus::Parameters,
    memo::Memo,
    value::{BalanceError, Zatoshis},
    PoolType, ShieldedPool,
};
use zcash_transparent::{address::TransparentAddress, bundle::OutPoint};

use crate::{
    account::{get_orchard_vk, get_sapling_vk},
    api::coin::Network,
    net::pir::PublicTxQuery,
    pay::{delivery::error_kind, fee::FeeManager},
    Client,
};

const TX_TYPE_MIGRATION: u8 = 16;

/// Without `query` the summaries are still redone from what the wallet knows itself.
pub(crate) async fn fetch_tx_details(
    network: &Network,
    connection: &mut SqliteConnection,
    client: &mut Client,
    account: u32,
    query: Option<&PublicTxQuery>,
) -> Result<()> {
    debug!("fetch_tx_details");
    let txs: Vec<(u32, Vec<u8>)> = sqlx::query_as(
        "SELECT id_tx, txid FROM transactions WHERE account = ? AND details = FALSE",
    )
    .bind(account)
    .fetch_all(&mut *connection)
    .await?;

    if let Some(query) = query {
        return fetch_each(network, connection, client, account, query, &txs).await;
    }
    for (id_tx, _) in txs {
        store_summary(connection, id_tx, false).await?;
    }
    Ok(())
}

/// Stores the details of `txs`, row id and txid.
pub(crate) async fn fetch_each(
    network: &Network,
    connection: &mut SqliteConnection,
    client: &mut Client,
    account: u32,
    query: &PublicTxQuery,
    txs: &[(u32, Vec<u8>)],
) -> Result<()> {
    // A failed transaction stays pending for the next pass; only a pass where
    // nothing succeeded reports an error, so a dead server is still noticed.
    let mut succeeded = false;
    let mut failure = None;
    for (id_tx, txid) in txs {
        query.check()?;
        match store_tx_details(network, connection, client, account, query, *id_tx, txid).await {
            Ok(()) => succeeded = true,
            Err(e) if server_stopped_answering(&e) => return Err(e),
            Err(e) => {
                tracing::warn!(account, kind = %error_kind(&e), "Details not fetched");
                failure = Some(e);
            }
        }
    }
    match failure {
        Some(e) if !succeeded => Err(e.context("no transaction's details could be fetched")),
        _ => Ok(()),
    }
}

/// Every further request would wait out its own deadline, holding back the sync and server failover.
pub(crate) fn server_stopped_answering(error: &anyhow::Error) -> bool {
    matches!(
        error
            .downcast_ref::<tonic::Status>()
            .map(tonic::Status::code),
        Some(tonic::Code::DeadlineExceeded | tonic::Code::Unavailable)
    )
}

async fn store_tx_details(
    network: &Network,
    connection: &mut SqliteConnection,
    client: &mut Client,
    account: u32,
    query: &PublicTxQuery,
    id_tx: u32,
    txid: &[u8],
) -> Result<()> {
    let stored = async {
        let fetched = fetch_transaction(network, client, query, txid).await?;
        let mut db_tx = connection.begin_with("BEGIN IMMEDIATE").await?;
        store_transaction(network, &mut db_tx, account, id_tx, txid, fetched).await?;
        db_tx.commit().await?;
        anyhow::Ok(())
    }
    .await;
    if let Err(error) = &stored {
        store_summary(connection, id_tx, false).await?;
        record_failure(connection, id_tx, error).await?;
    }
    stored
}

/// Everything `fetched`, the transaction and its height, tells the account.
pub(crate) async fn store_transaction(
    network: &Network,
    connection: &mut SqliteConnection,
    account: u32,
    id_tx: u32,
    txid: &[u8],
    fetched: (u32, Transaction),
) -> Result<()> {
    // The search server may have named them, and only by its word.
    sqlx::query("DELETE FROM outputs WHERE tx = ? AND pool = 0")
        .bind(id_tx)
        .execute(&mut *connection)
        .await?;
    decrypt_memo(network, connection, account, txid, fetched).await?;
    store_summary(connection, id_tx, true).await
}

pub(crate) async fn record_failure(
    connection: &mut SqliteConnection,
    id_tx: u32,
    error: &impl Display,
) -> Result<()> {
    sqlx::query("UPDATE transactions SET details_error = ? WHERE id_tx = ?")
        .bind(format!("{error:#}"))
        .bind(id_tx)
        .execute(connection)
        .await?;
    Ok(())
}

/// Summarized from local notes and spends, so history stays right while details are pending. With
/// `details` nothing of the transaction waits for a lookup any more.
pub(crate) async fn store_summary(
    connection: &mut SqliteConnection,
    id_tx: u32,
    details: bool,
) -> Result<()> {
    let (tpe, value, asset_id, zsa_value) = summarize_tx(connection, id_tx).await?;
    sqlx::query(
        "UPDATE transactions SET details = ?1, tpe = ?2, value = ?3, zsa_value = ?4, asset_id = ?5,
            details_error = CASE WHEN ?1 THEN NULL ELSE details_error END
        WHERE id_tx = ?6",
    )
    .bind(details)
    .bind(tpe)
    .bind(value)
    .bind(zsa_value)
    .bind(asset_id)
    .bind(id_tx)
    .execute(&mut *connection)
    .await?;
    if details {
        sqlx::query("DELETE FROM pending_outputs WHERE tx = ?")
            .bind(id_tx)
            .execute(&mut *connection)
            .await?;
    }
    Ok(())
}

async fn summarize_tx(
    connection: &mut SqliteConnection,
    tx: u32,
) -> Result<(u8, i64, Option<i32>, i64)> {
    let (value, fee) = sqlx::query(
        "WITH n AS (SELECT value, tx FROM notes WHERE id_asset IS NULL
                    UNION ALL
                    SELECT s.value, s.tx FROM spends s
                    JOIN notes n ON s.id_note = n.id_note WHERE n.id_asset IS NULL)
        SELECT SUM(n.value), t.fee FROM n JOIN transactions t ON t.id_tx = n.tx WHERE n.tx = ?",
    )
    .bind(tx)
    .map(|row: SqliteRow| {
        let value = row.get::<Option<i64>, _>(0).unwrap_or_default();
        let fee = row.get::<Option<i64>, _>(1).unwrap_or_default();
        (value, fee)
    })
    .fetch_one(&mut *connection)
    .await?;

    // Compute ZSA summary: pick the first asset's net transfer amount
    let (asset_id, zsa_value) = sqlx::query(
        "WITH n AS (
            SELECT value, id_asset, tx FROM notes WHERE id_asset IS NOT NULL
            UNION ALL
            SELECT s.value, n.id_asset, s.tx FROM spends s
            JOIN notes n ON s.id_note = n.id_note WHERE n.id_asset IS NOT NULL
        )
        SELECT id_asset, SUM(value) FROM n WHERE tx = ? GROUP BY id_asset LIMIT 1",
    )
    .bind(tx)
    .map(|row: SqliteRow| {
        let id_asset: Option<i32> = row.get(0);
        let zsa_value: Option<i64> = row.get(1);
        (id_asset, zsa_value.unwrap_or_default())
    })
    .fetch_optional(&mut *connection)
    .await?
    .unwrap_or((None, 0));

    if value > 0 || zsa_value > 0 {
        // receiving
        Ok((1, value, asset_id, zsa_value))
    } else if value < -fee || zsa_value < 0 {
        // sending
        Ok((2, value, asset_id, zsa_value))
    } else {
        // self transfer
        let (has_tspend, has_tnote, has_ospend, has_inote) = sqlx::query(
            "SELECT
                EXISTS(SELECT 1 FROM spends WHERE tx = ? AND pool = 0),
                EXISTS(SELECT 1 FROM notes WHERE tx = ? AND pool = 0),
                EXISTS(SELECT 1 FROM spends WHERE tx = ? AND pool = 2),
                EXISTS(SELECT 1 FROM notes WHERE tx = ? AND pool = 3)",
        )
        .bind(tx)
        .bind(tx)
        .bind(tx)
        .bind(tx)
        .map(|row: SqliteRow| {
            (
                row.get::<bool, _>(0),
                row.get::<bool, _>(1),
                row.get::<bool, _>(2),
                row.get::<bool, _>(3),
            )
        })
        .fetch_one(&mut *connection)
        .await?;
        let tpe = self_transfer_type(value, fee, has_tspend, has_tnote, has_ospend, has_inote);
        Ok((tpe, value, asset_id, zsa_value))
    }
}

fn self_transfer_type(
    value: i64,
    fee: i64,
    has_tspend: bool,
    has_tnote: bool,
    has_ospend: bool,
    has_inote: bool,
) -> u8 {
    if has_ospend && has_inote && value == -fee {
        TX_TYPE_MIGRATION
    } else {
        (if has_tspend { 8 } else { 0 }) | (if has_tnote { 4 } else { 0 })
    }
}

/// Try ZSA decryption using the raw 612-byte enc_ciphertext with OrchardZSADomain.
/// Called when vanilla OrchardDomain decryption fails and raw ZSA ciphertext is available.
fn zsa_action_from_raw(
    action: &orchard::Action<
        <orchard::bundle::Authorized as orchard::bundle::Authorization>::SpendAuth,
    >,
    raw_enc: &[u8],
) -> Option<(
    orchard::zsa::OrchardZSADomain,
    orchard::Action<(), orchard::zsa::OrchardZSADomain>,
)> {
    use orchard::note::TransmittedNoteCiphertext;

    if raw_enc.len() != 612 {
        return None;
    }

    let vanilla_nc = action.encrypted_note();

    // Reconstruct the ZSA TransmittedNoteCiphertext from raw bytes
    let mut enc = NoteBytesData([0u8; 612]);
    enc.0.copy_from_slice(raw_enc);

    let zsa_nc = TransmittedNoteCiphertext::<OrchardZSADomain> {
        epk_bytes: vanilla_nc.epk_bytes,
        enc_ciphertext: enc,
        out_ciphertext: vanilla_nc.out_ciphertext,
    };

    let zsa_action = orchard::Action::from_parts(
        *action.nullifier(),
        action.rk().clone(),
        orchard::note::ExtractedNoteCommitment::from_bytes(&action.cmx().to_bytes()).unwrap(),
        zsa_nc,
        action.cv_net().clone(),
        (),
    )
    .ok()?;

    let zsa_domain = OrchardZSADomain {
        rho: zsa_action.rho(),
    };
    Some((zsa_domain, zsa_action))
}

/// Try incoming-only ZSA note decryption using the raw 612-byte enc_ciphertext.
pub(crate) fn try_zsa_incoming_decrypt(
    action: &orchard::Action<
        <orchard::bundle::Authorized as orchard::bundle::Authorization>::SpendAuth,
    >,
    raw_enc: &[u8],
    pivk: &orchard::keys::PreparedIncomingViewingKey,
) -> Option<(orchard::Note, orchard::Address, [u8; 512])> {
    let (zsa_domain, zsa_action) = zsa_action_from_raw(action, raw_enc)?;
    zcash_note_encryption::try_note_decryption(&zsa_domain, pivk, &zsa_action)
}

/// Try ZSA decryption using the raw 612-byte enc_ciphertext with OrchardZSADomain.
/// Called when vanilla OrchardDomain decryption fails and raw ZSA ciphertext is available.
fn try_zsa_decrypt(
    action: &orchard::Action<
        <orchard::bundle::Authorized as orchard::bundle::Authorization>::SpendAuth,
    >,
    raw_enc: &[u8],
    pivk: &orchard::keys::PreparedIncomingViewingKey,
    ovk: &orchard::keys::OutgoingViewingKey,
) -> Option<(orchard::Note, orchard::Address, [u8; 512])> {
    use zcash_note_encryption::{try_note_decryption, try_output_recovery_with_ovk};

    let (zsa_domain, zsa_action) = zsa_action_from_raw(action, raw_enc)?;

    if let Some((note, _address, memo_bytes)) = try_note_decryption(&zsa_domain, pivk, &zsa_action)
    {
        Some((note, _address, memo_bytes))
    } else if let Some((note, address, memo_bytes)) = try_output_recovery_with_ovk(
        &zsa_domain,
        ovk,
        &zsa_action,
        zsa_action.cv_net(),
        &zsa_action.encrypted_note().out_ciphertext,
    ) {
        Some((note, address, memo_bytes))
    } else {
        None
    }
}

/// The transaction `txid` and its height as the server answers; a body of another one is refused.
pub(crate) async fn fetch_transaction(
    network: &Network,
    client: &mut Client,
    query: &PublicTxQuery,
    txid: &[u8],
) -> Result<(u32, Transaction)> {
    query.check()?;
    let (height, transaction) = client.transaction(network, txid).await?;
    ensure!(
        transaction.txid().as_ref() == txid,
        "the server answered with another transaction"
    );
    Ok((height, transaction))
}

async fn decrypt_memo(
    network: &Network,
    connection: &mut SqliteConnection,
    account: u32,
    txid: &[u8],
    (height, tx): (u32, Transaction),
) -> Result<()> {
    debug!("decrypt_memo {account} {}", hex::encode(txid));

    // Extract raw ZSA enc_ciphertexts before consuming tx with into_data()
    let zsa_raw_ciphertexts = tx.zsa_action_enc_ciphertexts().to_vec();

    let tx_data = tx.into_data();

    let (id_tx,): (u32,) =
        sqlx::query_as("SELECT id_tx FROM transactions WHERE account = ? AND txid = ?")
            .bind(account)
            .bind(txid)
            .fetch_one(&mut *connection)
            .await
            .context("Failed to find transaction")?;

    let mut fee_manager = FeeManager::at(network, height);
    let svk = get_sapling_vk(connection, account).await?;

    let zip212_enforcement = zip212_enforcement(network, height.into());
    let domain = SaplingDomain::new(zip212_enforcement);

    if let Some(bundle) = tx_data.transparent_bundle() {
        for _vin in bundle.vin().iter() {
            fee_manager.add_input(0);
        }
        for (vout, output) in bundle.vout().iter().enumerate() {
            fee_manager.add_output(0);
            let address = output
                .recipient_address()
                .map(|addr| addr.encode(network))
                .unwrap_or_default();
            store_output(
                connection,
                account,
                height,
                id_tx,
                0, // Transparent pool
                vout as u32,
                output.value().into_u64(),
                &address,
            )
            .await?;
        }
        for (vout, value, receiver) in crate::pq::transparent_outputs(bundle) {
            if let zcash_keys::address::TransparentReceiver::PqP2sh(receiver) = receiver {
                let address = crate::pq::receiver_address(network, receiver);
                store_output(connection, account, height, id_tx, 0, vout, value, &address).await?;
            }
        }
    }

    if let Some(bundle) = tx_data.sapling_bundle() {
        for _spend in bundle.shielded_spends().iter() {
            fee_manager.add_input(1);
        }
        for _output in bundle.shielded_outputs().iter() {
            fee_manager.add_output(1);
        }

        if let Some(svk) = svk.as_ref() {
            let pivk = PreparedIncomingViewingKey::new(&svk.fvk().vk.ivk());
            let ovk = &svk.fvk().ovk;
            for (vout, sout) in bundle.shielded_outputs().iter().enumerate() {
                if let Some((note, _address, memo_bytes)) =
                    try_note_decryption(&domain, &pivk, sout)
                {
                    let cmx = &note.cmu().to_bytes();
                    let id_note =
                        sqlx::query("SELECT id_note FROM notes WHERE account = ? AND cmx = ?")
                            .bind(account)
                            .bind(cmx.as_slice())
                            .map(|row: SqliteRow| row.get::<u32, _>(0))
                            .fetch_optional(&mut *connection)
                            .await?;

                    process_memo(
                        connection,
                        account,
                        height,
                        id_tx,
                        id_note,
                        None,
                        1,
                        vout as u32,
                        &memo_bytes,
                    )
                    .await?;
                } else if let Some((note, address, memo_bytes)) = try_output_recovery_with_ovk(
                    &domain,
                    ovk,
                    sout,
                    sout.cv(),
                    sout.out_ciphertext(),
                ) {
                    let address = address.encode(network);
                    let id_output = store_output(
                        connection,
                        account,
                        height,
                        id_tx,
                        1, // Sapling pool
                        vout as u32,
                        note.value().inner(),
                        &address,
                    )
                    .await?;

                    process_memo(
                        connection,
                        account,
                        height,
                        id_tx,
                        None,
                        Some(id_output),
                        1,
                        vout as u32,
                        &memo_bytes,
                    )
                    .await?;
                }
            }
        }
    }

    let ovk = get_orchard_vk(connection, account).await?;

    macro_rules! process_orchard_memo {
        ($bundle:expr, $pool:expr, $domain:ident) => {{
            let bundle = $bundle;
            let pool: u8 = $pool;
            for _action in bundle.actions().iter() {
                fee_manager.add_input(pool);
                fee_manager.add_output(pool);
            }

            if let Some(ovk) = ovk.as_ref() {
                let pivk = orchard::keys::PreparedIncomingViewingKey::new(&ovk.to_ivk(Scope::External));
                let ovk = ovk.to_ovk(Scope::External);
                for (vout, action) in bundle.actions().iter().enumerate() {
                    let domain = $domain::for_action(action);

                    if let Some((note, _address, memo_bytes)) =
                        try_note_decryption(&domain, &pivk, action)
                    {
                        debug!("decrypt_memo: ivk decrypt ok for vout={vout} pool={pool}");
                        let cmx: ExtractedNoteCommitment = note.commitment().into();
                        let id_note =
                            sqlx::query("SELECT id_note FROM notes WHERE account = ? AND cmx = ?")
                                .bind(account)
                                .bind(&cmx.to_bytes()[..])
                                .map(|row: SqliteRow| row.get::<u32, _>(0))
                                .fetch_one(&mut *connection)
                                .await
                                .context("Failed to find note")?;

                        process_memo(
                            connection,
                            account,
                            height,
                            id_tx,
                            Some(id_note),
                            None,
                            pool,
                            vout as u32,
                            &memo_bytes,
                        )
                        .await?;
                    } else if let Some((note, address, memo_bytes)) = try_output_recovery_with_ovk(
                        &domain,
                        &ovk,
                        action,
                        action.cv_net(),
                        &action.encrypted_note().out_ciphertext,
                    ) {
                        let address =
                            UnifiedAddress::from_receivers(Some(address), None, None, None, None).unwrap();
                        let id_output = store_output(
                            connection,
                            account,
                            height,
                            id_tx,
                            pool,
                            vout as u32,
                            note.value().inner(),
                            &address.encode(network),
                        )
                        .await?;

                        process_memo(
                            connection,
                            account,
                            height,
                            id_tx,
                            None,
                            Some(id_output),
                            pool,
                            vout as u32,
                            &memo_bytes,
                        )
                        .await?;
                    } else if pool == 2 && vout < zsa_raw_ciphertexts.len() {
                        // Try ZSA decryption with the original 612-byte enc_ciphertext
                        if let Some(zsa_action) = try_zsa_decrypt(
                            action,
                            &zsa_raw_ciphertexts[vout],
                            &pivk,
                            &ovk,
                        ) {
                            let (note, address, memo_bytes) = zsa_action;
                            let cmx: ExtractedNoteCommitment = note.commitment().into();
                            if let Ok(Some(id_note)) = sqlx::query(
                                "SELECT id_note FROM notes WHERE account = ? AND cmx = ?",
                            )
                            .bind(account)
                            .bind(&cmx.to_bytes()[..])
                            .map(|row: SqliteRow| row.get::<u32, _>(0))
                            .fetch_optional(&mut *connection)
                            .await
                            {
                                process_memo(
                                    connection, account, height, id_tx,
                                    Some(id_note), None, pool, vout as u32, &memo_bytes,
                                )
                                .await?;
                            } else {
                                let address = UnifiedAddress::from_receivers(
                                    Some(address), None, None, None, None,
                                )
                                .unwrap();
                                let id_output = store_output(
                                    connection, account, height, id_tx, pool,
                                    vout as u32,
                                    note.value().inner(),
                                    &address.encode(network),
                                )
                                .await?;
                                process_memo(
                                    connection, account, height, id_tx,
                                    None, Some(id_output), pool, vout as u32, &memo_bytes,
                                )
                                .await?;
                            }
                        }
                    } else {
                        debug!(
                            "decrypt_memo: both ivk and ovk decrypt failed for vout={vout} pool={pool}"
                        );
                    }
                }
            }
        }};
    }

    if let Some(b) = tx_data.orchard_bundle() {
        process_orchard_memo!(b, 2, OrchardDomain);
    }
    if let Some(bundle) = tx_data.ironwood_bundle() {
        debug!(
            "decrypt_memo: ironwood bundle with {} actions",
            bundle.actions().len()
        );
        process_orchard_memo!(bundle, 3, IronwoodDomain);
    } else {
        debug!(
            "decrypt_memo: no ironwood bundle in tx {}",
            hex::encode(txid)
        );
    }
    let prevouts = own_prevout_values(connection, account, &tx_data).await?;
    let fee = fee_actually_paid(&tx_data, &prevouts).unwrap_or_else(|| fee_manager.fee());
    sqlx::query("UPDATE transactions SET fee = ?, expiry_height = ? WHERE id_tx = ?")
        .bind(fee as i64)
        .bind(u32::from(tx_data.expiry_height()))
        .bind(id_tx)
        .execute(&mut *connection)
        .await?;

    Ok(())
}

async fn own_prevout_values(
    connection: &mut SqliteConnection,
    account: u32,
    tx: &TransactionData<Authorized>,
) -> Result<HashMap<OutPoint, Zatoshis>> {
    let mut values = HashMap::new();
    let Some(bundle) = tx.transparent_bundle() else {
        return Ok(values);
    };
    for input in bundle.vin() {
        // The "nullifier" of a transparent note is the outpoint that spends it.
        let nullifier = crate::keys::outpoint_bytes(input.prevout());
        let value: Option<i64> = sqlx::query_scalar(
            "SELECT value FROM notes WHERE account = ? AND pool = 0 AND nullifier = ?",
        )
        .bind(account)
        .bind(&nullifier)
        .fetch_optional(&mut *connection)
        .await?;
        if let Some(value) = value {
            values.insert(
                input.prevout().clone(),
                Zatoshis::from_nonnegative_i64(value)?,
            );
        }
    }
    Ok(values)
}

/// `None` when a foreign transparent input hides the value, or the stored values do not add up.
fn fee_actually_paid(
    tx: &TransactionData<Authorized>,
    prevouts: &HashMap<OutPoint, Zatoshis>,
) -> Option<u64> {
    tx.fee_paid::<BalanceError, _>(|outpoint| Ok(prevouts.get(outpoint).copied()))
        .ok()
        .flatten()
        .map(Zatoshis::into_u64)
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn process_memo(
    connection: &mut SqliteConnection,
    account: u32,
    height: u32,
    id_tx: u32,
    id_note: Option<u32>,
    id_output: Option<u32>,
    pool: u8,
    vout: u32,
    memo_bytes: &[u8],
) -> Result<()> {
    debug!("memo bytes: {} bytes", memo_bytes.len());
    if let Ok(memo) = Memo::from_bytes(memo_bytes) {
        match memo {
            Memo::Empty => {}
            Memo::Text(text_memo) => {
                let text = &*text_memo;
                sqlx::query(
                    "INSERT INTO memos
                (account, height, tx, pool, vout, note, output, memo_text, memo_bytes)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
                )
                .bind(account)
                .bind(height)
                .bind(id_tx)
                .bind(pool)
                .bind(vout)
                .bind(id_note)
                .bind(id_output)
                .bind(text)
                .bind(memo_bytes)
                .execute(&mut *connection)
                .await?;
            }
            Memo::Future(_) | Memo::Arbitrary(_) => {
                sqlx::query(
                    "INSERT INTO memos
                (account, height, tx, pool, vout, note, output, memo_bytes)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
                )
                .bind(account)
                .bind(height)
                .bind(id_tx)
                .bind(pool)
                .bind(vout)
                .bind(id_note)
                .bind(id_output)
                .bind(memo_bytes)
                .execute(&mut *connection)
                .await?;
            }
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
/// Expand an address to a list of (receiver, pool) pairs.
/// Pool: 0 = transparent, 1 = sapling, 2 = orchard.
///
/// If the address is a unified address, it is decomposed into individual
/// receivers (one per pool), each assigned the appropriate pool id.
/// If it's a single-pool address, it is returned as-is with its pool.
pub fn expand_address_to_receivers_with_pool(
    addr: &str,
    network: &Network,
) -> Result<Vec<(String, u8)>> {
    let addr = addr.trim();
    // Try to parse as a unified address first
    if let Ok((net, _revision, ua)) = unified::Address::decode(addr) {
        if net != network.network_type() {
            anyhow::bail!("Invalid network for address");
        }
        let parsed = UnifiedAddress::try_from(ua).map_err(|e| anyhow!(e))?;
        crate::api::account::validate_unified_address(&parsed)?;
        let mut results = Vec::new();
        if let Some(zcash_keys::address::TransparentReceiver::Legacy(taddr)) = parsed.transparent()
        {
            results.push((taddr.encode(network), 0u8));
        }
        if let Some(saddr) = parsed.sapling() {
            results.push((saddr.encode(network), 1u8));
        }
        if let Some(oaddr) = parsed.orchard() {
            let oaddr_ua = UnifiedAddress::from_receivers(Some(*oaddr), None, None, None, None)
                .ok_or_else(|| anyhow!("failed to wrap Orchard receiver"))?;
            results.push((oaddr_ua.encode(network), 2u8));
        }
        // A post-quantum-only address is stored as itself, the address its output is stored under.
        if let Some(pq) = parsed.pq_p2sh().filter(|_| results.is_empty()) {
            results.push((crate::pq::receiver_address(network, *pq), 0u8));
        }
        if results.is_empty() {
            anyhow::bail!("Address has no recognizable receivers");
        }
        return Ok(results);
    }

    // Fallback: single-pool address (transparent, sapling)
    let zaddr =
        ZcashAddress::try_from_encoded(addr).map_err(|e| anyhow!("Invalid address: {e}"))?;
    // A TEX address is paid, and its output stored, as the plain P2PKH address it wraps.
    if let Ok(zcash_keys::address::Address::Tex(data)) =
        zaddr.clone().convert_if_network(network.network_type())
    {
        return Ok(vec![(
            TransparentAddress::PublicKeyHash(data).encode(network),
            0u8,
        )]);
    }
    let pool = if zaddr.can_receive_as(PoolType::Transparent) {
        0u8
    } else if zaddr.can_receive_as(PoolType::Shielded(ShieldedPool::Sapling)) {
        1u8
    } else if zaddr.can_receive_as(PoolType::Shielded(ShieldedPool::Orchard)) {
        2u8
    } else {
        anyhow::bail!("Unrecognized address pool");
    };
    Ok(vec![(addr.to_string(), pool)])
}

pub(crate) async fn store_output(
    connection: &mut SqliteConnection,
    account: u32,
    height: u32,
    id_tx: u32,
    pool: u8,
    vout: u32,
    value: u64,
    address: &str,
) -> Result<u32> {
    sqlx::query(
        "INSERT INTO outputs
        (account, height, tx, pool, vout, value, address)
        VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
    )
    .bind(account)
    .bind(height)
    .bind(id_tx)
    .bind(pool) // Sapling pool
    .bind(vout)
    .bind(value as i64)
    .bind(address)
    .execute(&mut *connection)
    .await?;
    let id_output =
        sqlx::query("SELECT id_output FROM outputs WHERE tx = ? AND pool = ? AND vout = ?")
            .bind(id_tx)
            .bind(pool) // Sapling pool
            .bind(vout)
            .map(|row: SqliteRow| row.get::<u32, _>(0))
            .fetch_one(&mut *connection)
            .await
            .context("Failed to find output")?;

    Ok(id_output)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn off() -> Option<PublicTxQuery> {
        crate::net::pir::PrivateLookup::default().tx_query()
    }

    use crate::db::tests::memory_db;
    use crate::lwd::CompactBlock;
    use crate::net::{BroadcastOutcome, LwdServer};
    use std::sync::{Arc, Mutex};
    use tokio_stream::wrappers::ReceiverStream;
    use tonic::async_trait;
    use zcash_primitives::transaction::Transaction;
    use zcash_protocol::consensus::BranchId;
    use zcash_transparent::{
        address::{Script, TransparentAddress},
        bundle::{Authorized as TransparentAuthorized, Bundle, OutPoint, TxIn, TxOut},
    };

    const ACCOUNT: u32 = 1;
    /// Pending transactions come back in txid order: this sorts before any served txid.
    const FAILING_TXID: u8 = 0;
    const SERVED_TXID: u8 = 8;
    /// These sort after the served txid, and `LAST_TXID` after them.
    const TIMED_OUT_TXID: u8 = 0xfc;
    const UNAVAILABLE_TXID: u8 = 0xfd;
    const LAST_TXID: u8 = 0xfe;

    /// Serves one transaction, if it has one, under the txid `SERVED_TXID` stands for: its own,
    /// unless the server lies. Records every txid asked for, the served one as `SERVED_TXID`.
    #[derive(Clone)]
    struct OneTransactionServer {
        served: Option<Vec<u8>>,
        served_txid: Vec<u8>,
        served_height: u32,
        asked: Arc<Mutex<Vec<u8>>>,
    }

    impl OneTransactionServer {
        fn new(served: Option<Vec<u8>>, served_height: u32) -> Self {
            let served_txid = served.as_deref().map_or(vec![SERVED_TXID], |raw| {
                read_served(raw).expect("served").txid().as_ref().to_vec()
            });
            Self {
                served,
                served_txid,
                served_height,
                asked: Arc::default(),
            }
        }

        /// Serves `served` under a txid that is not its own.
        fn lying(served: Vec<u8>, served_height: u32) -> Self {
            Self {
                served_txid: vec![SERVED_TXID],
                ..Self::new(Some(served), served_height)
            }
        }

        fn client(&self) -> Client {
            Box::new(self.clone())
        }

        /// The txid a pending row with this id is stored under.
        fn txid(&self, id: u8) -> Vec<u8> {
            if id == SERVED_TXID {
                self.served_txid.clone()
            } else {
                vec![id]
            }
        }
    }

    fn read_served(raw: &[u8]) -> Result<Transaction> {
        Ok(Transaction::read(raw, BranchId::Nu6_3)?)
    }

    #[async_trait]
    impl LwdServer for OneTransactionServer {
        fn duplicate(&self) -> Client {
            Box::new(self.clone())
        }

        async fn latest_height(&mut self) -> Result<u32> {
            unimplemented!()
        }

        async fn block(&mut self, _network: &Network, _height: u32) -> Result<CompactBlock> {
            unimplemented!()
        }

        type CompactBlockStream = ReceiverStream<Result<CompactBlock>>;
        async fn block_range(
            &mut self,
            _network: &Network,
            _start: u32,
            _end: u32,
        ) -> Result<Self::CompactBlockStream> {
            unimplemented!()
        }

        async fn transaction(
            &mut self,
            _network: &Network,
            txid: &[u8],
        ) -> Result<(u32, Transaction)> {
            let id = if txid == self.served_txid {
                SERVED_TXID
            } else {
                txid[0]
            };
            self.asked.lock().unwrap().push(id);
            match (id, &self.served) {
                (TIMED_OUT_TXID, _) => Err(tonic::Status::deadline_exceeded("timed out").into()),
                (UNAVAILABLE_TXID, _) => Err(tonic::Status::unavailable("gone").into()),
                (SERVED_TXID, Some(raw)) => Ok((self.served_height, read_served(raw)?)),
                _ => anyhow::bail!("not found"),
            }
        }

        async fn post_transaction(&mut self, _height: u32, _tx: &[u8]) -> Result<BroadcastOutcome> {
            unimplemented!()
        }

        type TransactionStream = ReceiverStream<Result<(u32, Transaction, usize)>>;
        async fn taddress_txs(
            &mut self,
            _network: &Network,
            _taddress: &str,
            _start: u32,
            _end: u32,
        ) -> Result<Self::TransactionStream> {
            unimplemented!()
        }

        type MempoolStream = ReceiverStream<Result<(u32, Transaction, usize)>>;
        async fn mempool_stream(&mut self, _network: &Network) -> Result<Self::MempoolStream> {
            unimplemented!()
        }

        async fn tree_state(&mut self, _height: u32) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
            unimplemented!()
        }

        async fn chain_anchor(&mut self, _height: u32) -> Result<Vec<u8>> {
            unimplemented!()
        }
    }

    async fn db_with_pending_transactions(server: &OneTransactionServer) -> SqliteConnection {
        db_with_pending(server, &[FAILING_TXID, SERVED_TXID]).await
    }

    async fn db_with_pending(server: &OneTransactionServer, ids: &[u8]) -> SqliteConnection {
        let mut connection = memory_db().await;
        for id in ids.iter().copied() {
            sqlx::query("INSERT INTO transactions(txid, height, account) VALUES (?, 100, ?)")
                .bind(server.txid(id))
                .bind(ACCOUNT)
                .execute(&mut connection)
                .await
                .expect("insert transaction");
        }
        connection
    }

    async fn details_done(
        connection: &mut SqliteConnection,
        server: &OneTransactionServer,
        id: u8,
    ) -> bool {
        sqlx::query_scalar("SELECT details FROM transactions WHERE txid = ?")
            .bind(server.txid(id))
            .fetch_one(connection)
            .await
            .expect("details")
    }

    #[tokio::test]
    async fn fetch_tx_details_nothing_succeeds_asks_for_every_transaction_and_returns_error() {
        let server = OneTransactionServer::new(None, 100);
        let mut connection = db_with_pending_transactions(&server).await;
        let asked = server.asked.clone();
        let mut client = server.client();

        let result = fetch_tx_details(
            &Network::Main,
            &mut connection,
            &mut client,
            ACCOUNT,
            off().as_ref(),
        )
        .await;

        let error = format!("{:#}", result.expect_err("nothing succeeded"));
        assert!(
            error.contains("no transaction's details could be fetched"),
            "{error}"
        );
        assert_eq!(*asked.lock().unwrap(), vec![FAILING_TXID, SERVED_TXID]);
    }

    #[tokio::test]
    async fn fetch_tx_details_server_stops_answering_returns_error_and_asks_no_further() {
        for unanswered in [TIMED_OUT_TXID, UNAVAILABLE_TXID] {
            let (raw, _) = crate::pay::reserve::tests::transparent_transaction();
            let server = OneTransactionServer::new(Some(raw), 100);
            let mut connection =
                db_with_pending(&server, &[SERVED_TXID, unanswered, LAST_TXID]).await;
            let asked = server.asked.clone();
            let mut client = server.client();

            let result = fetch_tx_details(
                &Network::Main,
                &mut connection,
                &mut client,
                ACCOUNT,
                off().as_ref(),
            )
            .await;

            assert!(result.is_err(), "txid {unanswered}");
            assert!(details_done(&mut connection, &server, SERVED_TXID).await);
            assert_eq!(*asked.lock().unwrap(), vec![SERVED_TXID, unanswered]);
        }
    }

    #[tokio::test]
    async fn fetch_tx_details_one_transaction_fails_stores_the_next_and_retries_only_the_failed() {
        let (raw, _) = crate::pay::reserve::tests::transparent_transaction();
        let server = OneTransactionServer::new(Some(raw), 100);
        let mut connection = db_with_pending_transactions(&server).await;
        let asked = server.asked.clone();
        let mut client = server.client();

        fetch_tx_details(
            &Network::Main,
            &mut connection,
            &mut client,
            ACCOUNT,
            off().as_ref(),
        )
        .await
        .expect("one transaction succeeded");

        assert!(!details_done(&mut connection, &server, FAILING_TXID).await);
        assert!(details_done(&mut connection, &server, SERVED_TXID).await);
        assert_eq!(*asked.lock().unwrap(), vec![FAILING_TXID, SERVED_TXID]);

        asked.lock().unwrap().clear();
        let retry = fetch_tx_details(
            &Network::Main,
            &mut connection,
            &mut client,
            ACCOUNT,
            off().as_ref(),
        )
        .await;

        assert!(retry.is_err());
        assert_eq!(*asked.lock().unwrap(), vec![FAILING_TXID]);
    }

    #[tokio::test]
    async fn fetch_tx_details_transaction_fails_summarizes_it_from_local_notes_and_keeps_it_pending(
    ) {
        let (raw, _) = crate::pay::reserve::tests::transparent_transaction();
        let server = OneTransactionServer::new(Some(raw), 100);
        let mut connection = db_with_pending_transactions(&server).await;
        let id_tx: u32 = sqlx::query_scalar("SELECT id_tx FROM transactions WHERE txid = ?")
            .bind(vec![FAILING_TXID])
            .fetch_one(&mut connection)
            .await
            .expect("id_tx");
        for (note, tx, value) in [(1, 999, 100_000), (2, id_tx, 30_000)] {
            sqlx::query(
                "INSERT INTO notes(id_note, height, account, pool, nullifier, tx, value)
                VALUES (?, 100, ?, 2, ?, ?, ?)",
            )
            .bind(note)
            .bind(ACCOUNT)
            .bind(vec![note as u8])
            .bind(tx)
            .bind(value)
            .execute(&mut connection)
            .await
            .expect("insert note");
        }
        sqlx::query(
            "INSERT INTO spends(id_note, height, account, pool, tx, value)
            VALUES (1, 100, ?, 2, ?, -100000)",
        )
        .bind(ACCOUNT)
        .bind(id_tx)
        .execute(&mut connection)
        .await
        .expect("insert spend");
        let mut client = server.client();

        fetch_tx_details(
            &Network::Main,
            &mut connection,
            &mut client,
            ACCOUNT,
            off().as_ref(),
        )
        .await
        .expect("one transaction succeeded");

        let (value, tpe): (i64, Option<u8>) =
            sqlx::query_as("SELECT value, tpe FROM transactions WHERE id_tx = ?")
                .bind(id_tx)
                .fetch_one(&mut connection)
                .await
                .expect("summary");
        assert_eq!((value, tpe), (-70_000, Some(2)));
        assert!(!details_done(&mut connection, &server, FAILING_TXID).await);
    }

    const SPENT_OUTPOINT_HASH: [u8; 32] = [1; 32];
    const INPUT_VALUE: i64 = 30_000;
    const OUTPUT_VALUE: u64 = 20_000;

    fn spent_outpoint() -> Vec<u8> {
        let mut outpoint = SPENT_OUTPOINT_HASH.to_vec();
        outpoint.extend_from_slice(&0u32.to_le_bytes());
        outpoint
    }

    /// One transparent input and one output: two logical actions.
    fn transparent_transfer() -> Vec<u8> {
        transparent_transfer_expiring(0)
    }

    fn transparent_transfer_expiring(expiry_height: u32) -> Vec<u8> {
        let bundle = Bundle::<_, Zatoshis>::from_legacy_parts(
            vec![TxIn::from_parts(
                OutPoint::new(SPENT_OUTPOINT_HASH, 0),
                Script::default(),
                u32::MAX,
            )],
            vec![TxOut::new(
                Zatoshis::const_from_u64(OUTPUT_VALUE),
                TransparentAddress::PublicKeyHash([7; 20]).script().into(),
            )],
            TransparentAuthorized,
        );
        let tx = TransactionData::<Authorized>::from_parts_v6(
            BranchId::Nu6_3,
            0,
            expiry_height.into(),
            Some(bundle),
            None,
            None,
            None,
        )
        .freeze()
        .expect("freeze");
        let mut raw = vec![];
        tx.write(&mut raw).expect("serialize");
        raw
    }

    /// Stores the details of `transparent_transfer` mined at `height`; `input_value` is what
    /// the account knows of the spent output, `None` when it is not this account's.
    async fn stored_fee_and_type(height: u32, input_value: Option<i64>) -> (i64, Option<u8>) {
        let server = OneTransactionServer::new(Some(transparent_transfer()), height);
        let mut connection = db_with_pending(&server, &[SERVED_TXID]).await;
        let id_tx: u32 = sqlx::query_scalar("SELECT id_tx FROM transactions WHERE txid = ?")
            .bind(server.txid(SERVED_TXID))
            .fetch_one(&mut connection)
            .await
            .expect("id_tx");
        if let Some(value) = input_value {
            sqlx::query(
                "INSERT INTO notes(id_note, height, account, pool, nullifier, tx, value)
                VALUES (1, 90, ?, 0, ?, 999, ?)",
            )
            .bind(ACCOUNT)
            .bind(spent_outpoint())
            .bind(value)
            .execute(&mut connection)
            .await
            .expect("spent note");
            sqlx::query(
                "INSERT INTO spends(id_note, height, account, pool, tx, value)
                VALUES (1, ?, ?, 0, ?, ?)",
            )
            .bind(height)
            .bind(ACCOUNT)
            .bind(id_tx)
            .bind(-value)
            .execute(&mut connection)
            .await
            .expect("spend");
        }
        sqlx::query(
            "INSERT INTO notes(id_note, height, account, pool, nullifier, tx, value)
            VALUES (2, ?, ?, 0, ?, ?, ?)",
        )
        .bind(height)
        .bind(ACCOUNT)
        .bind(vec![2u8; 36])
        .bind(id_tx)
        .bind(OUTPUT_VALUE as i64)
        .execute(&mut connection)
        .await
        .expect("received note");
        let mut client = server.client();

        fetch_tx_details(
            &Network::Main,
            &mut connection,
            &mut client,
            ACCOUNT,
            off().as_ref(),
        )
        .await
        .expect("details");

        sqlx::query_as("SELECT fee, tpe FROM transactions WHERE id_tx = ?")
            .bind(id_tx)
            .fetch_one(&mut connection)
            .await
            .expect("stored summary")
    }

    #[tokio::test]
    async fn fetch_tx_details_served_transaction_stores_its_expiry_height() {
        let server =
            OneTransactionServer::new(Some(transparent_transfer_expiring(3_590_040)), 3_590_000);
        let mut connection = db_with_pending(&server, &[SERVED_TXID]).await;
        let mut client = server.client();

        fetch_tx_details(
            &Network::Main,
            &mut connection,
            &mut client,
            ACCOUNT,
            off().as_ref(),
        )
        .await
        .expect("details");

        let expiry: Option<u32> =
            sqlx::query_scalar("SELECT expiry_height FROM transactions WHERE txid = ?")
                .bind(server.txid(SERVED_TXID))
                .fetch_one(&mut connection)
                .await
                .expect("expiry");
        assert_eq!(expiry, Some(3_590_040));
    }

    #[tokio::test]
    async fn fetch_tx_details_post_quantum_output_is_stored_as_a_transparent_output() {
        use zcash_address::unified::{PqP2shReceiver, PqScheme};
        let pq_address = crate::pq::receiver_address(
            &Network::Main,
            PqP2shReceiver::from_parts(PqScheme::BONSAI, [0x42; 32]),
        );
        let mut raw = vec![];
        crate::sync::tests::transaction_paying_pq(&pq_address, 50_000)
            .write(&mut raw)
            .expect("write");
        let server = OneTransactionServer::new(Some(raw), 3_700_000);
        let mut connection = db_with_pending(&server, &[SERVED_TXID]).await;
        let mut client = server.client();

        fetch_tx_details(
            &Network::Main,
            &mut connection,
            &mut client,
            ACCOUNT,
            off().as_ref(),
        )
        .await
        .expect("details");

        let outputs: Vec<(u8, u32, i64, String)> =
            sqlx::query_as("SELECT pool, vout, value, address FROM outputs ORDER BY vout")
                .fetch_all(&mut connection)
                .await
                .expect("outputs");
        assert_eq!(outputs.len(), 2);
        assert_eq!(outputs[1], (0, 1, 50_000, pq_address));
    }

    #[tokio::test]
    async fn fetch_tx_details_body_of_another_transaction_stores_nothing_and_keeps_it_pending() {
        let server = OneTransactionServer::lying(transparent_transfer(), 3_590_000);
        let mut connection = db_with_pending(&server, &[SERVED_TXID]).await;
        let mut client = server.client();

        let result = fetch_tx_details(
            &Network::Main,
            &mut connection,
            &mut client,
            ACCOUNT,
            off().as_ref(),
        )
        .await;

        assert!(result.is_err());
        assert!(!details_done(&mut connection, &server, SERVED_TXID).await);
        let outputs: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM outputs")
            .fetch_one(&mut connection)
            .await
            .expect("outputs");
        assert_eq!(outputs, 0);
    }

    #[tokio::test]
    async fn fetch_tx_details_old_rate_mined_after_the_boundary_stores_the_fee_it_paid() {
        let (fee, tpe) = stored_fee_and_type(3_590_000, Some(INPUT_VALUE)).await;

        assert_eq!(fee, 10_000);
        assert_eq!(tpe, Some(12), "a transfer to self stays one");
    }

    #[tokio::test]
    async fn fetch_tx_details_foreign_transparent_input_estimates_at_the_block_rate() {
        assert_eq!(stored_fee_and_type(3_590_000, None).await.0, 2_000);
        assert_eq!(stored_fee_and_type(3_589_999, None).await.0, 10_000);
    }

    #[tokio::test]
    async fn fetch_tx_details_input_worth_less_than_the_outputs_estimates_at_the_block_rate() {
        let (fee, _) = stored_fee_and_type(3_590_000, Some(OUTPUT_VALUE as i64 - 1)).await;

        assert_eq!(fee, 2_000);
    }

    #[test]
    fn orchard_to_ironwood_fee_only_transfer_is_migration() {
        assert_eq!(
            self_transfer_type(-10_000, 10_000, false, false, true, true),
            TX_TYPE_MIGRATION
        );
    }

    #[test]
    fn migration_requires_exact_fee_value_and_both_pools() {
        assert_eq!(
            self_transfer_type(-9_999, 10_000, false, false, true, true),
            0
        );
        assert_eq!(
            self_transfer_type(-10_000, 10_000, false, false, true, false),
            0
        );
        assert_eq!(
            self_transfer_type(-10_000, 10_000, false, false, false, true),
            0
        );
    }

    #[test]
    fn existing_transparent_self_transfer_types_are_preserved() {
        assert_eq!(
            self_transfer_type(-10_000, 10_000, true, true, false, false),
            12
        );
    }

    #[test]
    fn expand_address_to_receivers_with_pool_trims_combined_orchard_pq_ua() {
        use zcash_address::unified::{PqP2shReceiver, PqScheme};
        use zcash_keys::address::UnifiedAddress;

        let network = Network::Main;
        let usk = crate::account::tests::test_usk(0);
        let oaddr = orchard::keys::FullViewingKey::from(usk.orchard().expect("orchard"))
            .address_at(0u32, orchard::keys::Scope::External);
        let pq = PqP2shReceiver::from_parts(PqScheme::BONSAI, [0x42; 32]);
        let combined =
            UnifiedAddress::from_pq_p2sh_receiver(Some(oaddr), pq, None, None).encode(&network);
        let canonical_orchard = UnifiedAddress::from_receivers(Some(oaddr), None, None, None, None)
            .expect("orchard ua")
            .encode(&network);
        let padded = format!("  {combined}\n");

        let expanded =
            expand_address_to_receivers_with_pool(&padded, &network).expect("trimmed UA");
        assert_eq!(expanded, vec![(canonical_orchard, 2u8)]);
    }

    #[test]
    fn expand_address_to_receivers_with_pool_pq_only_ua_is_its_own_transparent_receiver() {
        use zcash_address::unified::{PqP2shReceiver, PqScheme};

        let network = Network::Main;
        let pq = PqP2shReceiver::from_parts(PqScheme::BONSAI, [0x42; 32]);
        let pq_only = crate::pq::receiver_address(&network, pq);

        let expanded = expand_address_to_receivers_with_pool(&pq_only, &network).expect("PQ-only");

        assert_eq!(expanded, vec![(pq_only, 0u8)]);
    }

    #[test]
    fn expand_address_to_receivers_with_pool_rejects_malformed_and_unsupported_uas() {
        use zcash_address::unified::{Receiver, Revision, Uitem};
        use zcash_keys::address::UnifiedAddress;
        use zcash_protocol::consensus::NetworkType;

        let network = Network::Main;
        let usk = crate::account::tests::test_usk(0);
        let oaddr = orchard::keys::FullViewingKey::from(usk.orchard().expect("orchard"))
            .address_at(0u32, orchard::keys::Scope::External);
        let taddr = TransparentAddress::PublicKeyHash([0x11; 20]);

        let t_only_ua = UnifiedAddress::from_receivers(None, None, Some(taddr), None, None)
            .expect("t-only")
            .encode(&network);
        let expiring_ua = UnifiedAddress::from_receivers(
            Some(oaddr),
            None,
            None,
            Some(zcash_protocol::consensus::BlockHeight::from_u32(4_000_000)),
            None,
        )
        .expect("expiring")
        .encode(&network);
        let corrupt_orchard = unified::Address::try_from_items(
            Revision::R0,
            vec![Uitem::Data(Receiver::Orchard([0xff; 43]))],
        )
        .expect("corrupt orchard container")
        .encode(&NetworkType::Main);
        let corrupt_sapling = unified::Address::try_from_items(
            Revision::R0,
            vec![Uitem::Data(Receiver::Sapling([0xff; 43]))],
        )
        .expect("corrupt sapling container")
        .encode(&NetworkType::Main);

        for invalid in [t_only_ua, expiring_ua, corrupt_orchard, corrupt_sapling] {
            assert!(
                expand_address_to_receivers_with_pool(&invalid, &network).is_err(),
                "must return Err without panicking for {invalid}"
            );
        }
    }
}
