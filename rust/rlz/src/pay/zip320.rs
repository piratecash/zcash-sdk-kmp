//! ZIP 320 payments to TEX addresses: a shielded source pays an ephemeral address first.
use std::collections::{BTreeMap, HashSet};

use anyhow::{anyhow, ensure, Result};
use bincode::{Decode, Encode};
use pczt::{
    roles::{
        creator::Creator, io_finalizer::IoFinalizer, signer::Signer,
        spend_finalizer::SpendFinalizer, updater::Updater,
    },
    Pczt,
};
use rand::rngs::SysRng;
use rand_core::UnwrapErr;
use secp256k1::PublicKey;
use sqlx::{Connection as _, SqliteConnection};
use zcash_address::{ToAddress as _, ZcashAddress};
use zcash_keys::{address::Address, encoding::AddressCodec as _};
use zcash_primitives::transaction::{
    builder::{BuildConfig, Builder, BundlePadding},
    Transaction,
};
use zcash_protocol::{
    consensus::{BlockHeight, BranchId, NetworkType},
    value::Zatoshis,
};
use zcash_transparent::{
    address::TransparentAddress,
    builder::{SpendInfo, TransparentInputInfo},
    bundle::{OutPoint, TxOut},
};

use crate::{
    account::{derive_transparent_address, has_pool, refresh_ephemeral_addresses},
    api::{
        account::Tx,
        coin::Network,
        pay::{PcztPackage, DEFAULT_CONFIRMATIONS},
    },
    db::{
        ephemeral_gap_end, ephemeral_high_water, get_sync_height, store_sent_addresses,
        EPHEMERAL_SCOPE,
    },
    memo::{fetch_transaction, fetch_tx_details, store_output, store_summary},
    net::{pir::PublicTxQuery, transparent_pir::PrivateHistory},
    pay::{
        delivery::{error_kind, SendSummary},
        error::Error,
        fee::{fee_rule, FeeManager},
        plan::{
            extract_pczt, get_transparent_address, is_tex, is_zec, label_transparent_inputs,
            require_transparent_key, sign_transparent_inputs, transaction_id,
        },
        pool::NUM_POOLS,
        reserve::{
            keep_for_delivery, parse_transaction, read_transaction, record_send_returns,
            release_reservation, reserve_for_delivery, MAX_RESERVATION_BLOCKS,
        },
        signing_key::SigningKey,
        Recipient, TxPlan,
    },
    pq::stored_receiver,
    sync::{
        date_from_headers, fill_missing_block_times, write_ephemeral_rows, AddressSource,
        BackfillError, Lookups, WindowRows,
    },
    Client,
};

/// Why a payment to a TEX address cannot be prepared now. The bracketed code in the message is
/// the stable part a host maps to its own error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TexRefusal {
    #[error("[tex:ephemeral-not-ready] the wallet is still syncing its transactions; try again when the sync finishes")]
    EphemeralNotReady,
    #[error("[tex:too-many-pending] too many payments to TEX addresses are waiting to be mined")]
    TooManyPending,
    #[error("[tex:single-recipient] a payment to a TEX address from a shielded pool must have no other recipient")]
    PaymentSingleRecipient,
    #[error("[tex:software-signing] a payment to a TEX address from a shielded pool cannot be signed on a device; send it from the transparent pool")]
    RequiresSoftwareSigning,
    #[error(
        "[tex:transparent-key] this account has no transparent key to pay a TEX address through"
    )]
    RequiresTransparentKey,
    #[error("[tex:address-taken] the payment's ephemeral address is already in use; prepare the payment again")]
    AddressTaken,
    #[error("[tex:zec-only] a TEX address can only be paid in ZEC")]
    RequiresZec,
}

/// Why a signed two-step package cannot be reserved: it is not the payment the SDK planned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum InvalidTexPackage {
    #[error("the package carries no signed child transaction")]
    UnsignedChild,
    #[error("the child must spend only the parent's output to the ephemeral address")]
    ChildInput,
    #[error("the child must pay only the TEX address, from the transparent pool")]
    ChildOutput,
    #[error("the parent must not pay the TEX address itself")]
    ParentPaysTex,
    #[error("the child must expire with the parent")]
    ChildExpiry,
    #[error("this parent is already reserved with another child")]
    OtherChild,
    #[error("the package's amount or fee is not what its signed transactions pay")]
    EnvelopeMismatch,
}

/// Reserves both steps of a signed payment for delivery in one database transaction and returns
/// the child's txid. Makes no network call. Reserving the same pair again changes nothing, unless
/// it failed: its exposed address then refuses it.
pub(crate) async fn reserve_payment(
    network: &Network,
    connection: &mut SqliteConnection,
    account: u32,
    parent_raw: &[u8],
    follow_up: &FollowUp,
    time: u32,
) -> Result<String> {
    let pair = validate_pair(network, parent_raw, follow_up)?;
    let child_raw = pair.child;
    let parent = parse_transaction(parent_raw)?;
    let child = parse_transaction(child_raw)?;
    let mut transaction = connection.begin().await?;
    let reserved_child: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT child_txid FROM zip320_payments
        WHERE account = ? AND parent_txid = ? AND state <> 'failed'",
    )
    .bind(account)
    .bind(&parent.txid)
    .fetch_optional(&mut *transaction)
    .await?;
    match reserved_child {
        Some(txid) if txid == child.txid => return transaction_id(child_raw),
        Some(_) => return Err(InvalidTexPackage::OtherChild.into()),
        None => {}
    }
    claim_ephemeral_address(network, &mut transaction, account, follow_up).await?;
    reserve_for_delivery(
        network,
        &mut transaction,
        account,
        parent_raw,
        &parent,
        None,
        time,
    )
    .await?;
    let summary = SendSummary {
        recipients: vec![follow_up.tex.clone()],
        amount: pair.amount,
    };
    keep_for_delivery(
        &mut transaction,
        account,
        child_raw,
        &child,
        Some(&summary),
        time,
    )
    .await?;
    record_send_returns(
        &mut transaction,
        network,
        account,
        &parent.txid,
        &child.txid,
        child_raw,
        None,
    )
    .await?;
    // The child spends no note of the account: its payment is drawn from the parent's inputs.
    sqlx::query(
        "UPDATE pending_txs SET source_pool = (SELECT source_pool FROM pending_txs
            WHERE account = ?1 AND txid = ?2)
        WHERE account = ?1 AND txid = ?3",
    )
    .bind(account)
    .bind(&parent.txid)
    .bind(&child.txid)
    .execute(&mut *transaction)
    .await?;
    sqlx::query(
        "INSERT INTO zip320_payments(account, parent_txid, child_txid, vout, recipient,
            ephemeral_index, amount, fee, expiry, state)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending')",
    )
    .bind(account)
    .bind(&parent.txid)
    .bind(&child.txid)
    .bind(pair.vout)
    .bind(&follow_up.tex)
    .bind(follow_up.ephemeral_index)
    .bind(pair.amount as i64)
    .bind(pair.ephemeral_value.saturating_sub(pair.amount) as i64)
    .bind(parent.expiry_height)
    .execute(&mut *transaction)
    .await?;
    store_sent_addresses(
        &mut transaction,
        account,
        network,
        &child.txid,
        std::slice::from_ref(&follow_up.tex),
    )
    .await?;
    transaction.commit().await?;
    transaction_id(child_raw)
}

/// A signed pair as its transactions carry it.
struct SignedPair<'a> {
    child: &'a [u8],
    /// The parent's ephemeral output the child spends, and its value.
    vout: u32,
    ephemeral_value: u64,
    /// What the child forwards to the TEX address.
    amount: u64,
}

/// Refuses a pair that is not the planned payment: the child forwards the parent's ephemeral
/// output, and only it, to the TEX address alone, both expire together, the parent does not
/// pay that address itself, and the package's amount and fee are the signed ones.
fn validate_pair<'a>(
    network: &Network,
    parent_raw: &[u8],
    follow_up: &'a FollowUp,
) -> Result<SignedPair<'a>> {
    let parent = read_transaction(parent_raw)?;
    validate_pair_parts(
        network,
        *parent.txid().as_ref(),
        parent.expiry_height(),
        transparent_outputs(&parent),
        follow_up,
    )
}

/// Validates a planned or signed two-step TEX PCZT package against its `follow_up`
/// without extracting the parent PCZT into a serialized transaction.
pub(crate) fn validate_pczt_pair(
    network: &Network,
    pczt: &Pczt,
    follow_up: &FollowUp,
) -> Result<()> {
    let parent_txid = pczt
        .txid()
        .map_err(|error| anyhow!("Failed to derive parent PCZT txid: {error:?}"))?;
    let parent_effects = pczt
        .clone()
        .into_effects()
        .map_err(|error| anyhow!("Failed to extract parent PCZT effects: {error:?}"))?;
    let parent_outputs = parent_effects
        .transparent_bundle()
        .map_or(&[][..], |bundle| bundle.vout());
    validate_pair_parts(
        network,
        *parent_txid.as_ref(),
        parent_effects.expiry_height(),
        parent_outputs,
        follow_up,
    )?;
    Ok(())
}

fn validate_pair_parts<'a>(
    network: &Network,
    parent_txid: [u8; 32],
    parent_expiry_height: BlockHeight,
    parent_outputs: &[TxOut<Zatoshis>],
    follow_up: &'a FollowUp,
) -> Result<SignedPair<'a>> {
    let child_raw = follow_up
        .child
        .as_deref()
        .ok_or(InvalidTexPackage::UnsignedChild)?;
    let child = read_transaction(child_raw)?;
    let ephemeral = get_transparent_address(network, &follow_up.ephemeral_address)?;
    let tex = get_transparent_address(network, &follow_up.tex)?;
    ensure!(
        parent_outputs
            .iter()
            .all(|output| output.recipient_address() != Some(tex)),
        InvalidTexPackage::ParentPaysTex
    );
    let child_bundle = child.transparent_bundle();
    ensure!(
        child_bundle.is_none_or(|bundle| bundle.pq_inputs().is_empty()),
        InvalidTexPackage::ChildInput
    );
    ensure!(
        child_bundle.is_none_or(|bundle| bundle.pq_outputs().is_empty()),
        InvalidTexPackage::ChildOutput
    );
    let [input] = child_bundle.map_or(&[][..], |bundle| bundle.vin()) else {
        return Err(InvalidTexPackage::ChildInput.into());
    };
    let vout = input.prevout().n();
    let spent = parent_outputs
        .get(vout as usize)
        .filter(|output| output.recipient_address() == Some(ephemeral));
    let (true, Some(spent)) = (input.prevout().hash() == &parent_txid, spent) else {
        return Err(InvalidTexPackage::ChildInput.into());
    };
    let shielded = child.sapling_bundle().is_some()
        || child.orchard_bundle().is_some()
        || child.ironwood_bundle().is_some();
    let [output] = transparent_outputs(&child) else {
        return Err(InvalidTexPackage::ChildOutput.into());
    };
    ensure!(
        output.recipient_address() == Some(tex) && !shielded,
        InvalidTexPackage::ChildOutput
    );
    ensure!(
        child.expiry_height() == parent_expiry_height,
        InvalidTexPackage::ChildExpiry
    );
    ensure!(
        child.zip233_amount() == Zatoshis::ZERO,
        InvalidTexPackage::EnvelopeMismatch
    );
    if let Some(explicit_fee) = child.fee_amount() {
        ensure!(
            Some(explicit_fee.into_u64())
                == spent
                    .value()
                    .into_u64()
                    .checked_sub(output.value().into_u64()),
            InvalidTexPackage::EnvelopeMismatch
        );
    }
    let pair = SignedPair {
        child: child_raw,
        vout,
        ephemeral_value: spent.value().into_u64(),
        amount: output.value().into_u64(),
    };
    ensure!(
        follow_up.amount == pair.amount
            && Some(follow_up.fee) == pair.ephemeral_value.checked_sub(pair.amount),
        InvalidTexPackage::EnvelopeMismatch
    );
    Ok(pair)
}

fn transparent_outputs(transaction: &Transaction) -> &[TxOut<Zatoshis>] {
    transaction
        .transparent_bundle()
        .map_or(&[][..], |bundle| bundle.vout())
}

/// Exposes the package's ephemeral address, refusing one already exposed or used: another
/// payment may pay it.
async fn claim_ephemeral_address(
    network: &Network,
    connection: &mut SqliteConnection,
    account: u32,
    follow_up: &FollowUp,
) -> Result<()> {
    refresh_ephemeral_addresses(network, connection, account).await?;
    ensure_ephemeral_ready(connection, account).await?;
    let row: Option<(String, bool)> = sqlx::query_as(
        "SELECT address, seen_used OR exposed_height IS NOT NULL FROM transparent_address_accounts
        WHERE account = ? AND scope = 2 AND dindex = ?",
    )
    .bind(account)
    .bind(follow_up.ephemeral_index)
    .fetch_optional(&mut *connection)
    .await?;
    let Some((address, taken)) = row else {
        anyhow::bail!(
            "the account has no ephemeral address {}",
            follow_up.ephemeral_index
        );
    };
    ensure!(
        address == follow_up.ephemeral_address,
        "the package pays an ephemeral address of another account"
    );
    ensure!(!taken, TexRefusal::AddressTaken);
    let height = get_sync_height(&mut *connection, account)
        .await?
        .unwrap_or_default();
    sqlx::query(
        "UPDATE transparent_address_accounts SET exposed_height = ?
        WHERE account = ? AND scope = 2 AND dindex = ?",
    )
    .bind(height)
    .bind(account)
    .bind(follow_up.ephemeral_index)
    .execute(&mut *connection)
    .await?;
    Ok(())
}

/// Marks the payment `txid` is a step of failed and returns the txids to release with it: a
/// parent that can never be mined takes its child along. The ephemeral output, if the parent
/// mines, is the account's at once.
pub(crate) async fn fail_payment(
    connection: &mut SqliteConnection,
    account: u32,
    txid: &[u8],
) -> Result<Vec<Vec<u8>>> {
    let failed: Option<(Vec<u8>, u32)> = sqlx::query_as(
        "UPDATE zip320_payments SET state = 'failed'
        WHERE account = ?1 AND (parent_txid = ?2 OR child_txid = ?2) AND state = 'pending'
        RETURNING child_txid, ephemeral_index",
    )
    .bind(account)
    .bind(txid)
    .fetch_optional(&mut *connection)
    .await?;
    let mut txids = vec![txid.to_vec()];
    if let Some((child, ephemeral_index)) = failed {
        sqlx::query(
            "UPDATE transparent_address_accounts SET released = TRUE
            WHERE account = ? AND scope = 2 AND dindex = ?",
        )
        .bind(account)
        .bind(ephemeral_index)
        .execute(&mut *connection)
        .await?;
        if child != txid {
            txids.push(child);
        }
    }
    Ok(txids)
}

/// Runs after every sync pass, before the kept sends are resent. The child pays an external
/// address from an address no scan watches, so a lookup by txid is how its mining is learned.
pub(crate) async fn track_payments(
    network: &Network,
    connection: &mut SqliteConnection,
    client: &mut Client,
    account: u32,
    tip: u32,
    lookups: &Lookups,
) -> Result<()> {
    let query = lookups.transactions.as_ref();
    write_mined_parent_notes(connection, account).await?;
    let scanned = get_sync_height(&mut *connection, account)
        .await?
        .unwrap_or_default();
    let mut stored = false;
    for payment in unmined_children(connection, account).await? {
        let status = match payment.stored_height {
            Some(height) => ChildStatus::Mined(height),
            None => match (query, &lookups.addresses) {
                (Some(query), _) => child_status(network, client, query, &payment).await,
                (None, AddressSource::Private(history)) => {
                    private_child_status(network, history, &payment)?
                }
                (None, AddressSource::Public(_)) => ChildStatus::Unknown,
            },
        };
        match status {
            ChildStatus::Mined(height) if height <= scanned => {
                store_mined_child(connection, account, &payment, height).await?;
                stored = true;
            }
            ChildStatus::NotInMainChain if tip >= payment.expiry + DEFAULT_CONFIRMATIONS => {
                release_reservation(connection, account, &payment.child_txid, true).await;
            }
            _ => {}
        }
    }
    match query {
        Some(query) => date_children(network, connection, client, account, query).await?,
        None => describe_children(network, connection, account).await?,
    }
    if stored {
        // Pending details are fetched again by the next sync pass.
        if let Err(error) = fetch_tx_details(network, connection, client, account, query).await {
            tracing::debug!(
                account,
                kind = %error_kind(&error),
                "TEX child details not fetched yet"
            );
        }
    }
    sqlx::query(
        "UPDATE zip320_payments SET state = 'delivered'
        WHERE account = ?1 AND state = 'pending' AND EXISTS (SELECT 1 FROM transactions t
            WHERE t.account = ?1 AND t.txid = child_txid AND t.height + ?3 <= ?2 + 1)",
    )
    .bind(account)
    .bind(tip)
    .bind(DEFAULT_CONFIRMATIONS)
    .execute(connection)
    .await?;
    Ok(())
}

/// A pending payment whose parent is mined and whose child is not known to be, or was stored by
/// the scan (it pays an own address) before the parent's note it spends existed.
struct UnminedChild {
    child_txid: Vec<u8>,
    expiry: u32,
    address_row: (u32, String),
    parent_txid: Vec<u8>,
    parent_height: u32,
    vout: u32,
    stored_height: Option<u32>,
}

async fn unmined_children(
    connection: &mut SqliteConnection,
    account: u32,
) -> Result<Vec<UnminedChild>> {
    type Row = (Vec<u8>, u32, u32, String, Vec<u8>, u32, u32, Option<u32>);
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT p.child_txid, p.expiry, ta.id_taddress, ta.address, p.parent_txid, t.height,
            p.vout, c.height
        FROM zip320_payments p
        JOIN transparent_address_accounts ta
            ON ta.account = p.account AND ta.scope = 2 AND ta.dindex = p.ephemeral_index
        JOIN transactions t ON t.account = p.account AND t.txid = p.parent_txid
        LEFT JOIN transactions c ON c.account = p.account AND c.txid = p.child_txid
        WHERE p.account = ?1 AND p.state = 'pending'
            AND NOT EXISTS (SELECT 1 FROM spends s WHERE s.account = ?1 AND s.tx = c.id_tx)",
    )
    .bind(account)
    .fetch_all(connection)
    .await?;
    Ok(rows
        .into_iter()
        .map(
            |(
                child_txid,
                expiry,
                id_taddress,
                address,
                parent_txid,
                parent_height,
                vout,
                stored_height,
            )| {
                UnminedChild {
                    child_txid,
                    expiry,
                    address_row: (id_taddress, address),
                    parent_txid,
                    parent_height,
                    vout,
                    stored_height,
                }
            },
        )
        .collect())
}

/// What the node says of a child; only lightwalletd answers that it is not in the main chain.
enum ChildStatus {
    Mined(u32),
    NotInMainChain,
    Unknown,
}

/// A mining height outside the parent's height and the shared expiry is impossible: no decision.
async fn child_status(
    network: &Network,
    client: &mut Client,
    query: &PublicTxQuery,
    child: &UnminedChild,
) -> ChildStatus {
    match fetch_transaction(network, client, query, &child.child_txid).await {
        // lightwalletd: 0 in the mempool, u64::MAX (truncated) on a fork off the main chain.
        Ok((0 | u32::MAX, _)) => ChildStatus::NotInMainChain,
        Ok((height, _)) if (child.parent_height..=child.expiry).contains(&height) => {
            ChildStatus::Mined(height)
        }
        Ok(_) => ChildStatus::Unknown,
        Err(error)
            if error
                .downcast_ref::<tonic::Status>()
                .is_some_and(|status| status.code() == tonic::Code::NotFound) =>
        {
            ChildStatus::NotInMainChain
        }
        // Zebra answers an unknown txid with an error, as it does a failure.
        Err(_) => ChildStatus::Unknown,
    }
}

/// The same from the history of the ephemeral address. Nothing is decided before it is known
/// past the expiry.
fn private_child_status(
    network: &Network,
    history: &PrivateHistory,
    child: &UnminedChild,
) -> Result<ChildStatus> {
    let address = stored_receiver(network, &child.address_row.1)?;
    let Some(through) = history.through(&address)? else {
        return Ok(ChildStatus::Unknown);
    };
    let ephemeral = outpoint(&child.parent_txid, child.vout);
    let spends = history.rows(&address, child.parent_height, through)?.vins;
    let mined = spends
        .iter()
        .find(|(txid, _, spent)| *txid == child.child_txid && *spent == ephemeral);
    Ok(match mined {
        Some((_, height, _)) => ChildStatus::Mined(*height),
        None if through >= child.expiry + DEFAULT_CONFIRMATIONS => ChildStatus::NotInMainChain,
        None => ChildStatus::Unknown,
    })
}

/// What a request for a mined child would tell, from the payment itself.
pub(crate) async fn describe_children(
    network: &Network,
    connection: &mut SqliteConnection,
    account: u32,
) -> Result<()> {
    type Row = (u32, u32, String, i64, i64, u32);
    let children: Vec<Row> = sqlx::query_as(
        "SELECT t.id_tx, t.height, z.recipient, z.amount, z.fee, z.expiry
        FROM zip320_payments z
        JOIN transactions t ON t.account = z.account AND t.txid = z.child_txid
        WHERE z.account = ? AND NOT t.details",
    )
    .bind(account)
    .fetch_all(&mut *connection)
    .await?;
    for (id_tx, height, tex, amount, fee, expiry) in children {
        sqlx::query("UPDATE transactions SET fee = ?, expiry_height = ? WHERE id_tx = ?")
            .bind(fee)
            .bind(expiry)
            .bind(id_tx)
            .execute(&mut *connection)
            .await?;
        let paid = get_transparent_address(network, &tex)?.encode(network);
        store_output(
            connection,
            account,
            height,
            id_tx,
            0,
            0,
            amount as u64,
            &paid,
        )
        .await?;
        store_summary(connection, id_tx, true).await?;
    }
    Ok(())
}

/// The child as an own transaction spending the parent's ephemeral note, as the address's check
/// would record it.
async fn store_mined_child(
    connection: &mut SqliteConnection,
    account: u32,
    payment: &UnminedChild,
    height: u32,
) -> Result<()> {
    let rows = WindowRows {
        transactions: vec![(payment.child_txid.clone(), height)],
        vins: vec![(
            payment.child_txid.clone(),
            height,
            outpoint(&payment.parent_txid, payment.vout),
        )],
        ..WindowRows::default()
    };
    write_ephemeral_rows(connection, account, &payment.address_row, &rows).await?;
    date_from_headers(connection, account).await
}

/// The pass dates its blocks before tracking stores a child, so an undated child is dated here,
/// again on every pass until its block is fetched.
async fn date_children(
    network: &Network,
    connection: &mut SqliteConnection,
    client: &mut Client,
    account: u32,
    query: &PublicTxQuery,
) -> Result<()> {
    let heights: HashSet<u32> = sqlx::query_scalar(
        "SELECT DISTINCT t.height FROM transactions t
        JOIN zip320_payments z ON z.account = t.account AND z.child_txid = t.txid
        WHERE t.account = ? AND t.time = 0 AND t.height > 0",
    )
    .bind(account)
    .fetch_all(&mut *connection)
    .await?
    .into_iter()
    .collect();
    match fill_missing_block_times(connection, client, network, query, heights).await {
        Err(BackfillError::Db(error)) => return Err(error),
        Err(_) => tracing::debug!(account, "TEX child block not fetched yet"),
        Ok(()) => {}
    }
    Ok(())
}

/// Writes the ephemeral note of every mined parent from its payment, so the proof that its child
/// failed and the release of its funds need no address check to find it first.
pub(crate) async fn write_mined_parent_notes(
    connection: &mut SqliteConnection,
    account: u32,
) -> Result<()> {
    // The pair is told by the expiry it shares, which no details may ever supply.
    sqlx::query(
        "UPDATE transactions SET expiry_height = z.expiry FROM zip320_payments z
        WHERE z.account = transactions.account AND z.parent_txid = transactions.txid
            AND transactions.account = ? AND expiry_height IS NULL",
    )
    .bind(account)
    .execute(&mut *connection)
    .await?;
    let rows: Vec<(u32, String, Vec<u8>, u32, u32, i64)> = sqlx::query_as(
        "SELECT ta.id_taddress, ta.address, p.parent_txid, t.height, p.vout, p.amount + p.fee
        FROM zip320_payments p
        JOIN transactions t ON t.account = p.account AND t.txid = p.parent_txid
        JOIN transparent_address_accounts ta
            ON ta.account = p.account AND ta.scope = 2 AND ta.dindex = p.ephemeral_index
        WHERE p.account = ?1
            AND NOT EXISTS (SELECT 1 FROM notes n WHERE n.account = ?1 AND n.tx = t.id_tx
                AND n.taddress = ta.id_taddress)",
    )
    .bind(account)
    .fetch_all(&mut *connection)
    .await?;
    for (id_taddress, address, parent_txid, height, vout, value) in rows {
        let rows = WindowRows {
            transactions: vec![(parent_txid.clone(), height)],
            notes: vec![(
                parent_txid.clone(),
                height,
                outpoint(&parent_txid, vout),
                value,
                false,
            )],
            ..WindowRows::default()
        };
        write_ephemeral_rows(connection, account, &(id_taddress, address), &rows).await?;
    }
    Ok(())
}

/// A transparent note's nullifier: the outpoint that creates it.
fn outpoint(txid: &[u8], vout: u32) -> Vec<u8> {
    [txid, &vout.to_le_bytes()].concat()
}

/// The second step of a payment to a TEX address: the parent pays `amount + fee` to the ephemeral
/// address, the child forwards `amount` from there to `tex`.
#[derive(Clone, Debug, PartialEq, Eq, Encode, Decode)]
pub struct FollowUp {
    pub ephemeral_index: u32,
    pub ephemeral_address: String,
    pub tex: String,
    pub amount: u64,
    pub fee: u64,
    /// The parent's target height: the child shares its branch, fee rate and expiry.
    pub target_height: u32,
    /// The signed child transaction, once the package is signed.
    pub child: Option<Vec<u8>>,
}

/// The ephemeral index the next two-step payment pays through. Nothing is stored: fee quotes
/// call this repeatedly, and the index is claimed only when the payment is reserved.
pub async fn next_ephemeral_index(connection: &mut SqliteConnection, account: u32) -> Result<u32> {
    let (last_used, last_exposed) = ephemeral_high_water(connection, account).await?;
    let index = last_exposed.map_or(0, |dindex| dindex + 1);
    if index > ephemeral_gap_end(last_used) {
        return Err(TexRefusal::TooManyPending.into());
    }
    Ok(index)
}

/// Blocks a check of an ephemeral address may be behind the wallet, so that a quote does not
/// fail while a pass is running.
const CHECK_LAG: u32 = 10;

/// The parents that expose ephemeral indices spend shielded notes and become known through their
/// details. So an index is only chosen once no own transaction still waits for them, or once
/// every address that could be chosen has been looked up itself, as private passes do.
pub async fn ensure_ephemeral_ready(connection: &mut SqliteConnection, account: u32) -> Result<()> {
    let (last_used, _) = ephemeral_high_water(connection, account).await?;
    let waiting: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM transactions WHERE account = ?1 AND NOT details)
            AND (SELECT COUNT(*) FROM transparent_address_accounts
                WHERE account = ?1 AND scope = 2 AND dindex <= ?2
                    AND (seen_used OR exposed_height IS NOT NULL OR checked_height + ?3 >=
                        (SELECT MIN(height) FROM sync_heights WHERE account = ?1))) <= ?2",
    )
    .bind(account)
    .bind(ephemeral_gap_end(last_used))
    .bind(CHECK_LAG)
    .fetch_one(connection)
    .await?;
    if waiting {
        return Err(TexRefusal::EphemeralNotReady.into());
    }
    Ok(())
}

/// A payment whose TEX recipient is paid from a shielded source through an ephemeral address.
pub(crate) struct TwoSteps {
    follow_up: FollowUp,
    /// The parent's change never stays transparent.
    pub(crate) change_pools: u8,
}

/// `None` when the payment is one transaction: it pays no TEX address, or none of its source
/// pools is a shielded one the account has a key for. Stores only what the stored history already
/// implies of the ephemeral addresses.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn plan_two_steps(
    network: &Network,
    connection: &mut SqliteConnection,
    account: u32,
    src_pools: u8,
    usable_pools: u8,
    recipients: &[Recipient],
    device_signing: bool,
    target_height: u32,
) -> Result<Option<TwoSteps>> {
    let Some(tex) = recipients
        .iter()
        .find(|recipient| is_tex(network, &recipient.address).unwrap_or(false))
    else {
        return Ok(None);
    };
    if !is_zec(&tex.asset_base) {
        return Err(TexRefusal::RequiresZec.into());
    }
    let shielded = shielded_key_pools(connection, account).await? & usable_pools;
    if src_pools & shielded == 0 {
        return Ok(None);
    }
    if recipients.len() > 1 {
        return Err(TexRefusal::PaymentSingleRecipient.into());
    }
    if device_signing {
        return Err(TexRefusal::RequiresSoftwareSigning.into());
    }
    if !has_transparent_key(connection, account).await? {
        return Err(TexRefusal::RequiresTransparentKey.into());
    }
    refresh_ephemeral_addresses(network, connection, account).await?;
    ensure_ephemeral_ready(connection, account).await?;
    let ephemeral_index = next_ephemeral_index(connection, account).await?;
    let mut child_fee = FeeManager::at(network, target_height);
    child_fee.add_input(0);
    child_fee.add_output(0);
    Ok(Some(TwoSteps {
        follow_up: FollowUp {
            ephemeral_index,
            ephemeral_address: ephemeral_address(connection, account, ephemeral_index).await?,
            tex: tex.address.clone(),
            amount: tex.amount,
            fee: child_fee.fee(),
            target_height,
            child: None,
        },
        change_pools: shielded,
    }))
}

impl TwoSteps {
    /// The parent's only recipient. A recipient-paid fee comes off this output, so there the
    /// requested amount already covers the child's fee.
    pub(crate) fn parent_recipient(&self, recipient_pays_fee: bool) -> Recipient {
        let child_fee = if recipient_pays_fee {
            0
        } else {
            self.follow_up.fee
        };
        Recipient {
            address: self.follow_up.ephemeral_address.clone(),
            amount: self.follow_up.amount.saturating_add(child_fee),
            ..Recipient::default()
        }
    }

    /// `parent` carrying its child: the TEX address gets what the ephemeral output keeps after
    /// the child's fee, which must be something.
    pub(crate) fn attach(
        mut self,
        network: &Network,
        mut parent: PcztPackage,
    ) -> Result<PcztPackage> {
        let ephemeral = TxPlan::from_package(network, &parent)?
            .outputs
            .into_iter()
            .find(|output| output.pool == 0 && output.address == self.follow_up.ephemeral_address)
            .map_or(0, |output| output.amount);
        self.follow_up.amount = ephemeral
            .checked_sub(self.follow_up.fee)
            .filter(|amount| *amount > 0)
            .ok_or(Error::NoFeasibleSelection)?;
        parent.follow_up = Some(self.follow_up);
        Ok(parent)
    }
}

/// Refuses a two-step package where only one transaction can go: `remedy` says what to do instead.
pub(crate) fn ensure_one_step(package: &PcztPackage, remedy: &str) -> Result<()> {
    ensure!(
        package.follow_up.is_none(),
        "a payment to a TEX address is two transactions: {remedy}"
    );
    Ok(())
}

/// The signed child: it spends the ephemeral output of the signed `parent` to the TEX address.
pub(crate) async fn sign_child(
    network: &Network,
    parent: &[u8],
    follow_up: &FollowUp,
    key: &SigningKey,
) -> Result<Vec<u8>> {
    let target_height = BlockHeight::from_u32(follow_up.target_height);
    let parent = Transaction::read(
        extract_pczt(parent).await?.as_slice(),
        BranchId::for_height(network, target_height),
    )?;
    let ephemeral = get_transparent_address(network, &follow_up.ephemeral_address)?;
    let value = Zatoshis::from_u64(follow_up.amount + follow_up.fee)?;
    let vout = parent
        .transparent_bundle()
        .and_then(|bundle| {
            bundle.vout().iter().position(|output| {
                output.recipient_address() == Some(ephemeral) && output.value() == value
            })
        })
        .ok_or_else(|| anyhow!("the signed parent has no output to the ephemeral address"))?;
    let coin = parent
        .transparent_bundle()
        .map(|bundle| bundle.vout()[vout].clone())
        .ok_or_else(|| anyhow!("the signed parent has no transparent outputs"))?;

    let tsk = require_transparent_key(key)?;
    let (pk, address) = derive_transparent_address(
        &tsk.to_account_pubkey(),
        EPHEMERAL_SCOPE,
        follow_up.ephemeral_index,
        false,
    )?;
    ensure!(
        address == ephemeral,
        "the spending key does not derive the ephemeral address"
    );
    let pubkey = PublicKey::from_slice(&pk)?;

    let build_config = BuildConfig::Standard {
        sapling_anchor: None,
        orchard_anchor: None,
        ironwood_anchor: None,
        orchard_padding: BundlePadding::DEFAULT,
        ironwood_padding: BundlePadding::DEFAULT,
    };
    let mut builder = Builder::new(network, target_height, build_config)
        .with_expiry_height(parent.expiry_height());
    builder.add_transparent_input(
        TransparentInputInfo::from_parts(
            OutPoint::new(*parent.txid().as_ref(), vout as u32),
            coin,
            SpendInfo::P2pkh { pubkey },
        )
        .map_err(|error| anyhow!("{error}"))?,
    );
    builder
        .add_transparent_output(
            &get_transparent_address(network, &follow_up.tex)?,
            Zatoshis::from_u64(follow_up.amount)?,
        )
        .map_err(|error| anyhow!("{error:?}"))?;
    let built = builder
        .build_for_pczt(
            UnwrapErr(SysRng),
            &fee_rule(network, follow_up.target_height),
        )
        .map_err(|error| anyhow!("failed to build the child transaction: {error:?}"))?;

    let pczt = Creator::build_from_parts(built.pczt_parts)
        .map_err(|error| anyhow!("failed to create the child PCZT: {error:?}"))?;
    let input = (
        pubkey,
        EPHEMERAL_SCOPE,
        follow_up.ephemeral_index,
        follow_up.ephemeral_address.clone(),
        false,
    );
    let pczt = Updater::new(pczt)?
        .update_transparent_with(|mut u| label_transparent_inputs(&mut u, vec![input]))
        .map_err(|error| anyhow!("failed to label the child input: {error:?}"))?
        .finish();
    let pczt = IoFinalizer::new(pczt)
        .finalize_io(UnwrapErr(SysRng))
        .map_err(|error| anyhow!("failed to finalize the child PCZT: {error:?}"))?;
    let mut signer = Signer::new(pczt.clone())
        .map_err(|error| anyhow!("failed to start signing the child: {error:?}"))?;
    sign_transparent_inputs(&mut signer, &pczt, 1, key)?;
    let pczt = SpendFinalizer::new(signer.finish())
        .finalize_spends()
        .map_err(|error| anyhow!("failed to finalize the child spend: {error:?}"))?;
    let pczt = pczt
        .serialize()
        .map_err(|error| anyhow!("failed to serialize the child PCZT: {error:?}"))?;
    extract_pczt(&pczt).await
}

async fn shielded_key_pools(connection: &mut SqliteConnection, account: u32) -> Result<u8> {
    let mut pools = 0;
    for pool in 1..NUM_POOLS as u8 {
        if has_pool(connection, account, pool).await? {
            pools |= 1 << pool;
        }
    }
    Ok(pools)
}

async fn has_transparent_key(connection: &mut SqliteConnection, account: u32) -> Result<bool> {
    let has_key = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM transparent_accounts WHERE account = ? AND xvk IS NOT NULL)",
    )
    .bind(account)
    .fetch_one(connection)
    .await?;
    Ok(has_key)
}

async fn ephemeral_address(
    connection: &mut SqliteConnection,
    account: u32,
    dindex: u32,
) -> Result<String> {
    let address = sqlx::query_scalar(
        "SELECT address FROM transparent_address_accounts
        WHERE account = ? AND scope = 2 AND dindex = ?",
    )
    .bind(account)
    .bind(dindex)
    .fetch_one(connection)
    .await?;
    Ok(address)
}

/// History shows a payment to a TEX address as one record: the child, carrying its parent's
/// value and fee. A parent whose ephemeral output is still hidden waits for its child unlisted.
pub(crate) async fn merge_payments(
    connection: &mut SqliteConnection,
    account: u32,
    txs: &mut Vec<Tx>,
) -> Result<()> {
    for (child, parent, output) in paid_children(connection, account).await? {
        let tex = output.as_deref().map(tex_of);
        if tex == Some(None) {
            continue;
        }
        let Some(parent) = txs.iter().position(|tx| tx.id == parent) else {
            continue;
        };
        let parent = txs.remove(parent);
        if let Some(child) = txs.iter_mut().find(|tx| tx.id == child) {
            carry_parent(child, parent, tex.flatten());
        }
    }
    let in_flight: Vec<u32> = sqlx::query_scalar(
        "SELECT DISTINCT n.tx FROM hidden_ephemeral_notes h JOIN notes n ON n.id_note = h.id_note
        WHERE n.account = ?",
    )
    .bind(account)
    .fetch_all(connection)
    .await?;
    txs.retain(|tx| !in_flight.contains(&tx.id));
    Ok(())
}

/// `(child, parent, child's output address)`: P spends only a scope-2 note of own transaction H
/// and pays one transparent output, nothing shielded, with H's expiry (both steps share it; a later
/// spend of released funds does not). Inputs the wallet does not own are not stored, so not counted.
/// The output may be the account's own: a TEX address can encode one of its addresses. Without
/// details neither the output nor the expiry is known, and P need only be mined in time.
async fn paid_children(
    connection: &mut SqliteConnection,
    account: u32,
) -> Result<Vec<(u32, u32, Option<String>)>> {
    let pairs = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT p.id_tx, h.id_tx, o.address
        FROM transactions p
        JOIN spends s ON s.account = p.account AND s.tx = p.id_tx
        JOIN notes n ON n.id_note = s.id_note
        JOIN transparent_address_accounts ta ON ta.id_taddress = n.taddress AND ta.scope = 2
        JOIN transactions h ON h.account = p.account AND h.id_tx = n.tx AND h.id_tx <> p.id_tx
            AND COALESCE(h.expiry_height = p.expiry_height,
                p.height <= h.height + {MAX_RESERVATION_BLOCKS})
        LEFT JOIN outputs o ON o.account = p.account AND o.tx = p.id_tx AND o.pool = 0
        WHERE p.account = ?1
            AND (SELECT COUNT(*) FROM spends WHERE account = ?1 AND tx = p.id_tx) = 1
            AND (SELECT COUNT(*) FROM outputs WHERE account = ?1 AND tx = p.id_tx)
                = (o.tx IS NOT NULL)
            AND (o.tx IS NOT NULL OR NOT p.details)
            AND NOT EXISTS (SELECT 1 FROM notes WHERE account = ?1 AND tx = p.id_tx AND pool <> 0)
            AND NOT EXISTS (SELECT 1 FROM zip320_payments z
                WHERE z.account = ?1 AND z.parent_txid = h.txid AND z.child_txid <> p.txid)"
    )))
    .bind(account)
    .fetch_all(connection)
    .await?;
    Ok(pairs)
}

/// The TEX address of a P2PKH output; `None` for any other address.
fn tex_of(output: &str) -> Option<String> {
    let (network, address) = ZcashAddress::try_from_encoded(output)
        .ok()?
        .convert::<(NetworkType, Address)>()
        .ok()?;
    match address {
        Address::Transparent(TransparentAddress::PublicKeyHash(hash)) => {
            Some(ZcashAddress::from_tex(network, hash).encode())
        }
        _ => None,
    }
}

fn carry_parent(child: &mut Tx, parent: Tx, tex: Option<String>) {
    let mut pools: BTreeMap<u8, i64> = child.pool_values.drain(..).collect();
    for (pool, value) in parent.pool_values {
        *pools.entry(pool).or_default() += value;
    }
    child.pool_values = pools.into_iter().filter(|(_, value)| *value != 0).collect();
    child.value += parent.value;
    child.fee += parent.fee;
    child.recipient = tex;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::tests::{insert_scoped_taddress, memory_db, ACCOUNT};
    use crate::pay::reserve::tests::set_sync_height;

    /// Ephemeral rows `0..=highest`, `used` and `exposed` marking the indices that are so.
    async fn ephemeral_rows(
        connection: &mut SqliteConnection,
        highest: u32,
        used: &[u32],
        exposed: &[u32],
    ) {
        for dindex in 0..=highest {
            insert_scoped_taddress(connection, dindex + 1, 2, dindex, &format!("t{dindex}")).await;
            sqlx::query(
                "UPDATE transparent_address_accounts SET seen_used = ?, exposed_height = ?
                WHERE scope = 2 AND dindex = ?",
            )
            .bind(used.contains(&dindex))
            .bind(exposed.contains(&dindex).then_some(100))
            .bind(dindex)
            .execute(&mut *connection)
            .await
            .expect("mark");
        }
    }

    #[tokio::test]
    async fn shielded_key_pools_account_with_a_pq_address_lists_no_pq_source() {
        let mut connection = memory_db().await;
        let account = crate::account::tests::restore(
            &mut connection,
            crate::account::tests::TEST_PHRASE,
            0,
            None,
        )
        .await
        .expect("restore");

        let pools = shielded_key_pools(&mut connection, account)
            .await
            .expect("pools");

        assert_ne!(pools, 0);
        assert_eq!(pools & (1 << crate::pay::pool::PQ_SOURCE), 0);
    }

    fn refusal(error: anyhow::Error) -> TexRefusal {
        *error.downcast_ref::<TexRefusal>().expect("typed refusal")
    }

    #[tokio::test]
    async fn next_ephemeral_index_nothing_exposed_is_zero() {
        let mut connection = memory_db().await;
        ephemeral_rows(&mut connection, 9, &[], &[]).await;

        assert_eq!(
            next_ephemeral_index(&mut connection, ACCOUNT)
                .await
                .unwrap(),
            0
        );
    }

    #[tokio::test]
    async fn next_ephemeral_index_used_below_exposed_takes_the_next_above_both() {
        let mut connection = memory_db().await;
        ephemeral_rows(&mut connection, 13, &[3], &[5]).await;

        assert_eq!(
            next_ephemeral_index(&mut connection, ACCOUNT)
                .await
                .unwrap(),
            6
        );
    }

    #[tokio::test]
    async fn next_ephemeral_index_used_above_exposed_takes_the_next_above_used() {
        let mut connection = memory_db().await;
        ephemeral_rows(&mut connection, 17, &[7], &[2]).await;

        assert_eq!(
            next_ephemeral_index(&mut connection, ACCOUNT)
                .await
                .unwrap(),
            8
        );
    }

    #[tokio::test]
    async fn next_ephemeral_index_ten_unmined_exposed_refuses_too_many_pending() {
        let mut connection = memory_db().await;
        ephemeral_rows(&mut connection, 9, &[], &(0..=9).collect::<Vec<_>>()).await;

        let error = next_ephemeral_index(&mut connection, ACCOUNT)
            .await
            .expect_err("gap exhausted");

        assert_eq!(refusal(error), TexRefusal::TooManyPending);
    }

    #[tokio::test]
    async fn next_ephemeral_index_exposed_through_the_gap_past_last_used_refuses() {
        let mut connection = memory_db().await;
        ephemeral_rows(&mut connection, 13, &[3], &[13]).await;

        let error = next_ephemeral_index(&mut connection, ACCOUNT)
            .await
            .expect_err("gap exhausted");

        assert_eq!(refusal(error), TexRefusal::TooManyPending);
    }

    #[tokio::test]
    async fn next_ephemeral_index_last_gap_slot_is_still_offered() {
        let mut connection = memory_db().await;
        ephemeral_rows(&mut connection, 13, &[3], &[12]).await;

        assert_eq!(
            next_ephemeral_index(&mut connection, ACCOUNT)
                .await
                .unwrap(),
            13
        );
    }

    async fn transaction(connection: &mut SqliteConnection, txid: u8, details: bool) {
        sqlx::query(
            "INSERT INTO transactions(txid, height, account, details) VALUES (?, 100, ?, ?)",
        )
        .bind(vec![txid])
        .bind(ACCOUNT)
        .bind(details)
        .execute(connection)
        .await
        .expect("transaction");
    }

    #[tokio::test]
    async fn ensure_ephemeral_ready_transaction_waiting_for_details_refuses_not_ready() {
        let mut connection = memory_db().await;
        transaction(&mut connection, 1, true).await;
        transaction(&mut connection, 2, false).await;

        let error = ensure_ephemeral_ready(&mut connection, ACCOUNT)
            .await
            .expect_err("details pending");

        assert_eq!(refusal(error), TexRefusal::EphemeralNotReady);
    }

    #[tokio::test]
    async fn ensure_ephemeral_ready_without_details_needs_every_free_address_checked_lately() {
        let taken = 3;
        for (checked, missing, ready) in [
            (200, None, true),
            (190, None, true),
            (189, None, false),
            (200, Some(12), false),
            (200, Some(taken), true),
        ] {
            let mut connection = memory_db().await;
            transaction(&mut connection, 1, false).await;
            set_sync_height(&mut connection, ACCOUNT, 200).await;
            ephemeral_rows(&mut connection, 13, &[taken], &[taken]).await;
            sqlx::query(
                "UPDATE transparent_address_accounts SET checked_height = ? WHERE dindex IS NOT ?",
            )
            .bind(checked)
            .bind(missing)
            .execute(&mut connection)
            .await
            .expect("checked");

            let result = ensure_ephemeral_ready(&mut connection, ACCOUNT).await;

            assert_eq!(result.is_ok(), ready, "{checked}, {missing:?}");
        }
    }

    #[tokio::test]
    async fn ensure_ephemeral_ready_every_transaction_detailed_is_ready() {
        let mut connection = memory_db().await;
        transaction(&mut connection, 1, true).await;

        ensure_ephemeral_ready(&mut connection, ACCOUNT)
            .await
            .expect("ready");
    }
}

#[cfg(test)]
pub(crate) mod payment_tests {
    use super::*;
    use crate::api::pay::DEFAULT_CONFIRMATIONS;
    use crate::db::{
        calculate_balance_breakdown, delete_account, fetch_txs,
        tests::{insert_scoped_taddress, memory_db, ACCOUNT},
    };
    use crate::net::{BroadcastOutcome, BroadcastStatus};
    use crate::pay::delivery::{
        broadcast_package, reserve_package,
        tests::{
            failed, kept_raws, logged, pass, server, BUSY, DEFINITIVE, EXPIRY, NOW, PROOF, SCANNED,
            TIME,
        },
        FailedSend,
    };
    use crate::pay::plan_tests::{BroadcastReply, LookupReply, ScriptedServer};
    use crate::pay::reserve::{
        parse_transaction,
        tests::{
            insert_note_in_pool, nu6_3_transaction, pending_row_counts, set_sync_height,
            BRANCH_OVER_TIP,
        },
    };
    use crate::sync::tests::public;
    use crate::sync::trim_sync_data;
    use zcash_protocol::consensus::NetworkType;
    use zcash_protocol::value::{ZatBalance, Zatoshis};
    use zcash_transparent::{
        address::{Script, TransparentAddress},
        bundle::{pq, Authorized, Bundle, TxIn, TxOut},
    };

    const AMOUNT: u64 = 50_000;
    const CHILD_FEE: u64 = 10_000;
    const ACCEPTED: BroadcastReply = BroadcastReply::Verdict(0, "ok");

    fn ephemeral() -> TransparentAddress {
        TransparentAddress::PublicKeyHash([9; 20])
    }

    fn tex_receiver() -> TransparentAddress {
        TransparentAddress::PublicKeyHash([4; 20])
    }

    fn tex() -> String {
        ZcashAddress::from_tex(NetworkType::Main, [4; 20]).encode()
    }

    fn transaction(
        inputs: &[OutPoint],
        outputs: &[(TransparentAddress, u64)],
        shielded: bool,
    ) -> Vec<u8> {
        transaction_expiring(EXPIRY, inputs, outputs, shielded)
    }

    fn transaction_expiring(
        expiry: u32,
        inputs: &[OutPoint],
        outputs: &[(TransparentAddress, u64)],
        shielded: bool,
    ) -> Vec<u8> {
        let bundle = Bundle::from_legacy_parts(
            inputs
                .iter()
                .map(|input| TxIn::from_parts(input.clone(), Script::default(), u32::MAX))
                .collect(),
            outputs
                .iter()
                .map(|(address, value)| {
                    TxOut::new(
                        Zatoshis::from_u64(*value).expect("value"),
                        Script::from(address.script()),
                    )
                })
                .collect(),
            Authorized,
        );
        nu6_3_transaction(expiry, bundle, shielded)
    }

    fn txid(raw: &[u8]) -> Vec<u8> {
        parse_transaction(raw).expect("parse").txid
    }

    fn outpoint(raw: &[u8], vout: u32) -> OutPoint {
        OutPoint::new(txid(raw).try_into().expect("txid"), vout)
    }

    fn serialized(outpoint: &OutPoint) -> Vec<u8> {
        crate::keys::outpoint_bytes(outpoint)
    }

    /// A parent and the follow-up carrying its signed child.
    struct Pair {
        parent: Vec<u8>,
        follow_up: FollowUp,
    }

    impl Pair {
        fn child(&self) -> &[u8] {
            self.follow_up.child.as_deref().expect("child")
        }

        fn with_child(self, child: Option<Vec<u8>>) -> Self {
            Pair {
                follow_up: FollowUp {
                    child,
                    ..self.follow_up
                },
                ..self
            }
        }
    }

    fn follow_up(child: Vec<u8>) -> FollowUp {
        FollowUp {
            ephemeral_index: 0,
            ephemeral_address: ephemeral().encode(&Network::Main),
            tex: tex(),
            amount: AMOUNT,
            fee: CHILD_FEE,
            target_height: SCANNED + 1,
            child: Some(child),
        }
    }

    /// A wallet synced to `SCANNED` whose ephemeral index 0 is free.
    async fn tex_wallet() -> SqliteConnection {
        let mut connection = memory_db().await;
        set_sync_height(&mut connection, ACCOUNT, SCANNED).await;
        insert_scoped_taddress(
            &mut connection,
            5,
            2,
            0,
            &ephemeral().encode(&Network::Main),
        )
        .await;
        connection
    }

    /// A signed payment of `AMOUNT` to the TEX address from an own note spent at `[prevout; 32]`.
    async fn pair(connection: &mut SqliteConnection, prevout: u8) -> Pair {
        let input = OutPoint::new([prevout; 32], 0);
        insert_note_in_pool(
            connection,
            ACCOUNT,
            &serialized(&input),
            100_000,
            SCANNED - 10,
            1,
        )
        .await;
        let parent = transaction(&[input], &[(ephemeral(), AMOUNT + CHILD_FEE)], false);
        let child = transaction(&[outpoint(&parent, 0)], &[(tex_receiver(), AMOUNT)], false);
        Pair {
            parent,
            follow_up: follow_up(child),
        }
    }

    async fn reserve(connection: &mut SqliteConnection, pair: &Pair) -> Result<String> {
        reserve_package(
            &Network::Main,
            connection,
            ACCOUNT,
            &pair.parent,
            Some(&pair.follow_up),
            None,
            TIME,
            async || anyhow::bail!("no network"),
        )
        .await
    }

    async fn broadcast(
        connection: &mut SqliteConnection,
        server: &ScriptedServer,
        pair: &Pair,
    ) -> BroadcastOutcome {
        broadcast_package(
            &Network::Main,
            connection,
            async || Ok(server.client()),
            ACCOUNT,
            SCANNED,
            &pair.parent,
            Some(&pair.follow_up),
            None,
            TIME,
        )
        .await
        .expect("an outcome")
    }

    /// `(state, ephemeral exposed, ephemeral released)` of the account's payments.
    async fn payments(connection: &mut SqliteConnection) -> Vec<(String, bool, bool)> {
        sqlx::query_as(
            "SELECT p.state, ta.exposed_height IS NOT NULL, ta.released FROM zip320_payments p
            JOIN transparent_address_accounts ta ON ta.account = p.account AND ta.scope = 2
                AND ta.dindex = p.ephemeral_index
            WHERE p.account = ? ORDER BY p.rowid",
        )
        .bind(ACCOUNT)
        .fetch_all(connection)
        .await
        .expect("payments")
    }

    fn failed_child(pair: &Pair, height: u32) -> FailedSend {
        FailedSend {
            txid: txid(pair.child()),
            height,
            time: TIME,
            recipients: vec![tex()],
            amount: AMOUNT,
            source_pool: 1,
        }
    }

    #[tokio::test]
    async fn reserve_payment_keeps_both_steps_claims_only_the_parent_and_exposes_the_index() {
        let mut connection = tex_wallet().await;
        let pair = pair(&mut connection, 1).await;

        let id = reserve(&mut connection, &pair).await.expect("reserve");

        assert_eq!(id, transaction_id(pair.child()).expect("child txid"));
        assert_eq!(
            kept_raws(&mut connection).await,
            vec![pair.parent.clone(), pair.child().to_vec()]
        );
        let claims: Vec<(Vec<u8>, u32)> =
            sqlx::query_as("SELECT owner_txid, expiry_height FROM pending_spend_inputs")
                .fetch_all(&mut connection)
                .await
                .expect("claims");
        assert_eq!(claims, vec![(txid(&pair.parent), EXPIRY)]);
        let summaries: Vec<(Option<String>, Option<i64>)> =
            sqlx::query_as("SELECT recipients, amount FROM pending_txs ORDER BY id_pending_tx")
                .fetch_all(&mut connection)
                .await
                .expect("summaries");
        assert_eq!(
            summaries,
            vec![
                (None, None),
                (Some(format!("[\"{}\"]", tex())), Some(AMOUNT as i64))
            ]
        );
        assert_eq!(
            payments(&mut connection).await,
            vec![("pending".to_string(), true, false)]
        );
        let amounts: (i64, i64) = sqlx::query_as("SELECT amount, fee FROM zip320_payments")
            .fetch_one(&mut connection)
            .await
            .expect("payment");
        assert_eq!(amounts, (AMOUNT as i64, CHILD_FEE as i64));
        let sent_to: Vec<String> =
            sqlx::query_scalar("SELECT address FROM sent_addresses WHERE txid = ?")
                .bind(txid(pair.child()))
                .fetch_all(&mut connection)
                .await
                .expect("sent addresses");
        assert_eq!(sent_to, vec![tex()]);
    }

    #[tokio::test]
    async fn reserve_payment_same_pair_again_changes_nothing() {
        let mut connection = tex_wallet().await;
        let pair = pair(&mut connection, 1).await;
        let first = reserve(&mut connection, &pair).await.expect("reserve");

        let again = reserve(&mut connection, &pair).await.expect("again");

        assert_eq!(again, first);
        assert_eq!(kept_raws(&mut connection).await.len(), 2);
        assert_eq!(payments(&mut connection).await.len(), 1);
    }

    #[tokio::test]
    async fn reserve_payment_same_parent_with_another_child_is_refused() {
        let mut connection = tex_wallet().await;
        let pair = pair(&mut connection, 1).await;
        reserve(&mut connection, &pair).await.expect("reserve");
        let other = transaction(
            &[outpoint(&pair.parent, 0)],
            &[(tex_receiver(), AMOUNT - 1)],
            false,
        );
        let mut pair = pair.with_child(Some(other));
        pair.follow_up.amount = AMOUNT - 1;
        pair.follow_up.fee = CHILD_FEE + 1;

        let error = reserve(&mut connection, &pair)
            .await
            .expect_err("other child");

        assert_eq!(
            error.downcast_ref::<InvalidTexPackage>(),
            Some(&InvalidTexPackage::OtherChild)
        );
        assert_eq!(kept_raws(&mut connection).await.len(), 2);
    }

    #[tokio::test]
    async fn reserve_payment_second_package_on_the_same_index_is_refused_and_reserves_nothing() {
        let mut connection = tex_wallet().await;
        let first = pair(&mut connection, 1).await;
        reserve(&mut connection, &first).await.expect("first");
        let second = pair(&mut connection, 2).await;

        let error = reserve(&mut connection, &second)
            .await
            .expect_err("index taken");

        assert_eq!(
            error.downcast_ref::<TexRefusal>(),
            Some(&TexRefusal::AddressTaken)
        );
        assert_eq!(pending_row_counts(&mut connection, ACCOUNT).await, (1, 2));
        assert_eq!(payments(&mut connection).await.len(), 1);
    }

    // Ref pool.rs `proposal_fails_if_not_all_ephemeral_outputs_consumed`: a child that does not
    // forward exactly the parent's ephemeral output is not the planned payment.
    #[tokio::test]
    async fn reserve_payment_pair_that_is_not_the_planned_payment_is_refused_and_reserves_nothing()
    {
        type Tamper = fn(&Pair) -> Pair;
        let cases: [(&str, Tamper, InvalidTexPackage); 12] = [
            (
                "unsigned child",
                |pair| pair_with(pair, None),
                InvalidTexPackage::UnsignedChild,
            ),
            (
                "child spends another output",
                |pair| {
                    child_of(
                        pair,
                        &[outpoint(&pair.parent, 1)],
                        &[(tex_receiver(), AMOUNT)],
                        false,
                    )
                },
                InvalidTexPackage::ChildInput,
            ),
            (
                "child spends another transaction",
                |pair| {
                    child_of(
                        pair,
                        &[OutPoint::new([7; 32], 0)],
                        &[(tex_receiver(), AMOUNT)],
                        false,
                    )
                },
                InvalidTexPackage::ChildInput,
            ),
            (
                "child spends one more input",
                |pair| {
                    child_of(
                        pair,
                        &[outpoint(&pair.parent, 0), OutPoint::new([7; 32], 0)],
                        &[(tex_receiver(), AMOUNT)],
                        false,
                    )
                },
                InvalidTexPackage::ChildInput,
            ),
            (
                "parent output is not the ephemeral address",
                |_| {
                    let input = OutPoint::new([1; 32], 0);
                    let parent = transaction(
                        &[input],
                        &[(
                            TransparentAddress::PublicKeyHash([8; 20]),
                            AMOUNT + CHILD_FEE,
                        )],
                        false,
                    );
                    let child =
                        transaction(&[outpoint(&parent, 0)], &[(tex_receiver(), AMOUNT)], false);
                    Pair {
                        parent,
                        follow_up: follow_up(child),
                    }
                },
                InvalidTexPackage::ChildInput,
            ),
            (
                "child pays two outputs",
                |pair| {
                    child_of(
                        pair,
                        &[outpoint(&pair.parent, 0)],
                        &[(tex_receiver(), AMOUNT - 1_000), (ephemeral(), 1_000)],
                        false,
                    )
                },
                InvalidTexPackage::ChildOutput,
            ),
            (
                "child pays another address",
                |pair| {
                    child_of(
                        pair,
                        &[outpoint(&pair.parent, 0)],
                        &[(TransparentAddress::PublicKeyHash([8; 20]), AMOUNT)],
                        false,
                    )
                },
                InvalidTexPackage::ChildOutput,
            ),
            (
                "child has shielded parts",
                |pair| {
                    child_of(
                        pair,
                        &[outpoint(&pair.parent, 0)],
                        &[(tex_receiver(), AMOUNT)],
                        true,
                    )
                },
                InvalidTexPackage::ChildOutput,
            ),
            (
                "child expires after the parent",
                |pair| {
                    let child = transaction_expiring(
                        EXPIRY + 30,
                        &[outpoint(&pair.parent, 0)],
                        &[(tex_receiver(), AMOUNT)],
                        false,
                    );
                    pair_with(pair, Some(child))
                },
                InvalidTexPackage::ChildExpiry,
            ),
            (
                "parent pays the TEX address",
                |_| {
                    let input = OutPoint::new([1; 32], 0);
                    let parent = transaction(
                        &[input],
                        &[(ephemeral(), AMOUNT + CHILD_FEE), (tex_receiver(), 1_000)],
                        false,
                    );
                    let child =
                        transaction(&[outpoint(&parent, 0)], &[(tex_receiver(), AMOUNT)], false);
                    Pair {
                        parent,
                        follow_up: follow_up(child),
                    }
                },
                InvalidTexPackage::ParentPaysTex,
            ),
            (
                "reviewed amount is not the signed one",
                |pair| {
                    let mut tampered = pair_with(pair, pair.follow_up.child.clone());
                    tampered.follow_up.amount += 1;
                    tampered
                },
                InvalidTexPackage::EnvelopeMismatch,
            ),
            (
                "reviewed fee is not the signed one",
                |pair| {
                    let mut tampered = pair_with(pair, pair.follow_up.child.clone());
                    tampered.follow_up.fee -= 1;
                    tampered
                },
                InvalidTexPackage::EnvelopeMismatch,
            ),
        ];
        for (case, tamper, expected) in cases {
            let mut connection = tex_wallet().await;
            let planned = pair(&mut connection, 1).await;
            let tampered = tamper(&planned);

            let error = reserve(&mut connection, &tampered).await.expect_err(case);

            assert_eq!(
                error.downcast_ref::<InvalidTexPackage>(),
                Some(&expected),
                "{case}: {error:#}"
            );
            assert_eq!(
                pending_row_counts(&mut connection, ACCOUNT).await,
                (0, 0),
                "{case}"
            );
            let exposed: bool = sqlx::query_scalar(
                "SELECT exposed_height IS NOT NULL FROM transparent_address_accounts WHERE scope = 2",
            )
            .fetch_one(&mut connection)
            .await
            .expect("ephemeral row");
            assert!(!exposed, "{case}");
        }
    }

    fn pair_with(pair: &Pair, child: Option<Vec<u8>>) -> Pair {
        Pair {
            parent: pair.parent.clone(),
            follow_up: pair.follow_up.clone(),
        }
        .with_child(child)
    }

    fn child_of(
        pair: &Pair,
        inputs: &[OutPoint],
        outputs: &[(TransparentAddress, u64)],
        shielded: bool,
    ) -> Pair {
        pair_with(pair, Some(transaction(inputs, outputs, shielded)))
    }

    #[tokio::test]
    async fn broadcast_package_definitive_parent_refusal_releases_both_without_a_record() {
        let mut connection = tex_wallet().await;
        let pair = pair(&mut connection, 1).await;
        let server = server(DEFINITIVE);

        let outcome = broadcast(&mut connection, &server, &pair).await;

        assert_eq!(outcome.status, BroadcastStatus::Rejected);
        assert!(outcome.inputs_released);
        assert_eq!(server.posted(), vec![pair.parent.clone()]);
        assert_eq!(pending_row_counts(&mut connection, ACCOUNT).await, (0, 0));
        assert!(failed(&mut connection).await.is_empty());
        assert_eq!(
            payments(&mut connection).await,
            vec![("failed".to_string(), true, true)]
        );
    }

    #[tokio::test]
    async fn broadcast_package_parent_answer_decides_and_the_child_follows_at_once() {
        for (case, server, status) in [
            ("accepted", server(ACCEPTED), BroadcastStatus::Accepted),
            ("refused", server(BUSY), BroadcastStatus::Queued),
            (
                "transport",
                server(BroadcastReply::TransportFailure),
                BroadcastStatus::Queued,
            ),
            (
                "child unsent",
                server(ACCEPTED).then_reply(BroadcastReply::TransportFailure),
                BroadcastStatus::Accepted,
            ),
        ] {
            let mut connection = tex_wallet().await;
            let pair = pair(&mut connection, 1).await;

            let outcome = broadcast(&mut connection, &server, &pair).await;
            let resend = ScriptedServer::new(&[SCANNED], BUSY);
            pass(&mut connection, &resend, SCANNED).await;

            assert_eq!(outcome.status, status, "{case}");
            assert_eq!(
                outcome.message,
                transaction_id(pair.child()).expect("child txid"),
                "{case}"
            );
            let both = vec![pair.parent.clone(), pair.child().to_vec()];
            assert_eq!(server.posted(), both, "{case}");
            assert_eq!(resend.posted(), both, "{case}");
            assert!(failed(&mut connection).await.is_empty(), "{case}");
        }
    }

    #[tokio::test]
    async fn broadcast_package_definitive_child_refusal_after_an_accepted_parent_records_it_failed()
    {
        let mut connection = tex_wallet().await;
        let pair = pair(&mut connection, 1).await;
        let server = server(ACCEPTED).then_reply(DEFINITIVE);

        let outcome = broadcast(&mut connection, &server, &pair).await;

        assert_eq!(outcome.status, BroadcastStatus::Accepted);
        assert_eq!(
            outcome.message,
            transaction_id(pair.child()).expect("child txid")
        );
        assert_eq!(kept_raws(&mut connection).await, vec![pair.parent.clone()]);
        assert_eq!(
            failed(&mut connection).await,
            vec![failed_child(&pair, SCANNED)]
        );
        assert_eq!(
            payments(&mut connection).await,
            vec![("failed".to_string(), true, true)]
        );
    }

    const PARENT_HEIGHT: u32 = SCANNED + 2;

    /// The parent as the regular scan finds it: mined at `height`, spending the own note.
    async fn mine_parent(connection: &mut SqliteConnection, pair: &Pair, height: u32) {
        let id_tx: u32 = sqlx::query_scalar(
            "INSERT INTO transactions(txid, height, account, expiry_height, details)
            VALUES (?, ?, ?, ?, TRUE) RETURNING id_tx",
        )
        .bind(txid(&pair.parent))
        .bind(height)
        .bind(ACCOUNT)
        .bind(EXPIRY)
        .fetch_one(&mut *connection)
        .await
        .expect("parent");
        sqlx::query(
            "INSERT INTO spends(id_note, height, account, pool, tx, value)
            SELECT id_note, ?, account, pool, ?, -value FROM notes WHERE taddress IS NULL",
        )
        .bind(height)
        .bind(id_tx)
        .execute(connection)
        .await
        .expect("spend of the own note");
    }

    /// `(note height, spending transaction)` of the ephemeral address's notes.
    async fn ephemeral_notes(
        connection: &mut SqliteConnection,
    ) -> Vec<(u32, i64, Option<Vec<u8>>)> {
        sqlx::query_as(
            "SELECT n.height, n.value, t.txid FROM notes n
            LEFT JOIN spends s ON s.id_note = n.id_note
            LEFT JOIN transactions t ON t.id_tx = s.tx
            WHERE n.taddress = 5",
        )
        .fetch_all(connection)
        .await
        .expect("ephemeral notes")
    }

    async fn transparent_available(connection: &mut SqliteConnection) -> u64 {
        calculate_balance_breakdown(connection, ACCOUNT, 0)
            .await
            .expect("balance")
            .0[0]
            .available
    }

    /// A reserved payment whose parent was mined at `PARENT_HEIGHT`, the wallet synced to `synced`.
    async fn mined_parent_payment(synced: u32) -> (SqliteConnection, Pair) {
        let mut connection = tex_wallet().await;
        let pair = pair(&mut connection, 1).await;
        reserve(&mut connection, &pair).await.expect("reserve");
        mine_parent(&mut connection, &pair, PARENT_HEIGHT).await;
        set_sync_height(&mut connection, ACCOUNT, synced).await;
        (connection, pair)
    }

    #[tokio::test]
    async fn deliver_kept_sends_child_found_in_the_main_chain_is_stored_and_merged_at_once() {
        let child_height = PARENT_HEIGHT + 1;
        let synced = SCANNED + 10;
        let (mut connection, pair, server) = mined_child(child_height, synced).await;
        sqlx::query("INSERT INTO headers(height, hash, time) VALUES (?, x'00', 12345)")
            .bind(child_height)
            .execute(&mut connection)
            .await
            .expect("header");

        pass(&mut connection, &server, synced).await;

        assert!(server.posted().is_empty());
        assert_eq!(
            ephemeral_notes(&mut connection).await,
            vec![(
                PARENT_HEIGHT,
                (AMOUNT + CHILD_FEE) as i64,
                Some(txid(pair.child()))
            )]
        );
        assert_eq!(
            child_row(&mut connection, &pair).await,
            Some((child_height, 12345))
        );
        assert_eq!(
            payments(&mut connection).await,
            vec![("pending".to_string(), true, false)]
        );
    }

    #[tokio::test]
    async fn deliver_kept_sends_child_in_a_block_without_header_is_dated_from_the_block() {
        let child_height = PARENT_HEIGHT + 1;
        let synced = SCANNED + 10;
        let (mut connection, pair, server) = mined_child(child_height, synced).await;
        server.answer_block(child_height, 54321);

        pass(&mut connection, &server, synced).await;

        assert_eq!(
            child_row(&mut connection, &pair).await,
            Some((child_height, 54321))
        );
    }

    #[tokio::test]
    async fn deliver_kept_sends_child_block_not_fetched_is_dated_by_a_later_pass() {
        let child_height = PARENT_HEIGHT + 1;
        let synced = SCANNED + 10;
        let (mut connection, pair, server) = mined_child(child_height, synced).await;

        pass(&mut connection, &server, synced).await;
        assert_eq!(
            child_row(&mut connection, &pair).await,
            Some((child_height, 0))
        );

        server.answer_block(child_height, 54321);
        pass(&mut connection, &server, synced).await;
        assert_eq!(
            child_row(&mut connection, &pair).await,
            Some((child_height, 54321))
        );
    }

    /// A payment whose parent was mined and whose child the node reports mined at `child_height`.
    async fn mined_child(
        child_height: u32,
        synced: u32,
    ) -> (SqliteConnection, Pair, ScriptedServer) {
        let (connection, pair) = mined_parent_payment(synced).await;
        let server = server(BUSY);
        server.answer_lookup(
            &txid(pair.child()),
            LookupReply::Found(child_height, pair.child().to_vec()),
        );
        (connection, pair, server)
    }

    async fn child_row(connection: &mut SqliteConnection, pair: &Pair) -> Option<(u32, u32)> {
        sqlx::query_as("SELECT height, time FROM transactions WHERE txid = ?")
            .bind(txid(pair.child()))
            .fetch_optional(connection)
            .await
            .expect("child row")
    }

    #[tokio::test]
    async fn fetch_txs_child_found_by_its_lookup_is_listed_as_one_payment_to_the_tex_address() {
        let synced = SCANNED + 10;
        let (mut connection, pair) = mined_parent_payment(synced).await;
        let server = server(BUSY);
        server.answer_lookup(
            &txid(pair.child()),
            LookupReply::Found(PARENT_HEIGHT + 1, pair.child().to_vec()),
        );

        pass(&mut connection, &server, synced).await;

        let listed: Vec<(Vec<u8>, Option<String>)> = fetch_txs(&mut connection, ACCOUNT)
            .await
            .expect("history")
            .into_iter()
            .map(|tx| (tx.txid, tx.recipient))
            .collect();
        assert_eq!(listed, vec![(txid(pair.child()), Some(tex()))]);
    }

    #[tokio::test]
    async fn deliver_kept_sends_both_mined_while_closed_is_delivered_at_depth() {
        let child_height = PARENT_HEIGHT + 1;
        let synced = child_height + DEFAULT_CONFIRMATIONS - 1;
        let (mut connection, pair) = mined_parent_payment(synced).await;
        let server = server(BUSY);
        server.answer_lookup(
            &txid(pair.child()),
            LookupReply::Found(child_height, pair.child().to_vec()),
        );

        pass(&mut connection, &server, synced).await;

        assert!(server.posted().is_empty());
        assert_eq!(
            payments(&mut connection).await,
            vec![("delivered".to_string(), true, false)]
        );
        assert!(failed(&mut connection).await.is_empty());
    }

    #[tokio::test]
    async fn finish_ingest_and_deliver_parent_details_fetched_by_tex_tracking_syncs() {
        let child_height = PARENT_HEIGHT + 1;
        let synced = SCANNED + 10;
        let (mut connection, pair) = mined_parent_payment(synced).await;
        sqlx::query("UPDATE transactions SET details = FALSE WHERE txid = ?")
            .bind(txid(&pair.parent))
            .execute(&mut connection)
            .await
            .expect("parent pending its details");
        let server = server(BUSY);
        server.answer_lookups(
            &txid(&pair.parent),
            [
                LookupReply::NotFound,
                LookupReply::Found(PARENT_HEIGHT, pair.parent.clone()),
            ],
        );
        server.answer_lookup(
            &txid(pair.child()),
            LookupReply::Found(child_height, pair.child().to_vec()),
        );
        let (_cancel, mut rx_cancel) = tokio::sync::broadcast::channel(1);

        crate::sync::finish_ingest_and_deliver(
            &Network::Main,
            &mut connection,
            &mut server.client(),
            "tex-tracking",
            &[ACCOUNT],
            synced,
            false,
            &mut public(),
            NOW,
            &mut rx_cancel,
        )
        .await
        .expect("tracking fetched the details the first pass missed");

        let pending: u32 =
            sqlx::query_scalar("SELECT COUNT(*) FROM transactions WHERE details = FALSE")
                .fetch_one(&mut connection)
                .await
                .expect("pending details");
        assert_eq!(pending, 0);
    }

    #[tokio::test]
    async fn deliver_kept_sends_child_not_in_the_main_chain_before_expiry_is_resent() {
        let synced = SCANNED + 10;
        for (case, reply) in child_answers_without_a_mined_height() {
            let (mut connection, pair) = mined_parent_payment(synced).await;
            let server = server(BUSY);
            if let Some(reply) = reply {
                server.answer_lookup(&txid(pair.child()), reply(&pair));
            }

            pass(&mut connection, &server, synced).await;

            assert_eq!(server.posted(), vec![pair.child().to_vec()], "{case}");
            assert!(failed(&mut connection).await.is_empty(), "{case}");
            assert_eq!(
                payments(&mut connection).await,
                vec![("pending".to_string(), true, false)],
                "{case}"
            );
        }
    }

    #[tokio::test]
    async fn deliver_kept_sends_child_found_outside_its_parent_and_expiry_heights_decides_nothing()
    {
        for (case, child_height, synced) in [
            ("before its parent", PARENT_HEIGHT - 1, SCANNED + 10),
            ("after its expiry", EXPIRY + 1, PROOF),
        ] {
            let (mut connection, pair) = mined_parent_payment(synced).await;
            let server = server(BUSY);
            server.answer_lookup(
                &txid(pair.child()),
                LookupReply::Found(child_height, pair.child().to_vec()),
            );

            pass(&mut connection, &server, synced).await;

            let stored: bool =
                sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM transactions WHERE txid = ?)")
                    .bind(txid(pair.child()))
                    .fetch_one(&mut connection)
                    .await
                    .expect("child row");
            assert!(!stored, "{case}");
            assert!(failed(&mut connection).await.is_empty(), "{case}");
            assert_eq!(
                payments(&mut connection).await,
                vec![("pending".to_string(), true, false)],
                "{case}"
            );
        }
    }

    type Answer = fn(&Pair) -> LookupReply;

    /// lightwalletd's mempool, inactive fork and unknown-txid answers, and Zebra's error (`None`).
    fn child_answers_without_a_mined_height() -> [(&'static str, Option<Answer>); 4] {
        [
            (
                "mempool",
                Some(|pair| LookupReply::Found(0, pair.child().to_vec())),
            ),
            (
                "inactive fork",
                Some(|pair| LookupReply::Found(u32::MAX, pair.child().to_vec())),
            ),
            ("absent", Some(|_| LookupReply::NotFound)),
            ("zebra error", None),
        ]
    }

    #[tokio::test]
    async fn deliver_kept_sends_definite_answer_after_expiry_fails_the_child_dated_by_its_parent() {
        for (case, reply) in child_answers_without_a_mined_height() {
            let (mut connection, pair) = mined_parent_payment(PROOF).await;
            let server = server(BUSY);
            if let Some(reply) = reply {
                server.answer_lookup(&txid(pair.child()), reply(&pair));
            }

            pass(&mut connection, &server, PROOF).await;

            let definite = reply.is_some();
            let expected = if definite {
                vec![failed_child(&pair, PARENT_HEIGHT)]
            } else {
                vec![]
            };
            assert_eq!(failed(&mut connection).await, expected, "{case}");
            assert!(server.posted().is_empty(), "{case}");
            let available = transparent_available(&mut connection).await;
            let shown = if definite { AMOUNT + CHILD_FEE } else { 0 };
            assert_eq!(available, shown, "{case}");
        }
    }

    #[tokio::test]
    async fn deliver_kept_sends_zebra_child_after_expiry_fails_once_a_check_saw_its_input_unspent()
    {
        let (mut connection, pair) = mined_parent_payment(PROOF).await;
        let server = server(BUSY);
        pass(&mut connection, &server, PROOF).await;
        let unchecked = failed(&mut connection).await;

        sqlx::query(
            "UPDATE transparent_address_accounts SET checked_height = ?, next_check_time = NULL
            WHERE id_taddress = 5",
        )
        .bind(PROOF)
        .execute(&mut connection)
        .await
        .expect("check");
        pass(&mut connection, &server, PROOF).await;

        assert!(unchecked.is_empty());
        assert_eq!(
            failed(&mut connection).await,
            vec![failed_child(&pair, PARENT_HEIGHT)]
        );
        assert_eq!(
            payments(&mut connection).await,
            vec![("failed".to_string(), true, true)]
        );
        assert_eq!(
            transparent_available(&mut connection).await,
            AMOUNT + CHILD_FEE
        );
    }

    #[tokio::test]
    async fn deliver_kept_sends_parent_proven_never_mined_fails_both_with_one_record() {
        let mut connection = tex_wallet().await;
        let pair = pair(&mut connection, 1).await;
        reserve(&mut connection, &pair).await.expect("reserve");
        set_sync_height(&mut connection, ACCOUNT, PROOF).await;

        pass(&mut connection, &server(BUSY), PROOF).await;

        assert_eq!(pending_row_counts(&mut connection, ACCOUNT).await, (0, 0));
        assert_eq!(
            failed(&mut connection).await,
            vec![failed_child(&pair, SCANNED)]
        );
        assert_eq!(
            payments(&mut connection).await,
            vec![("failed".to_string(), true, true)]
        );
    }

    #[tokio::test]
    async fn deliver_kept_sends_definitive_child_after_a_mined_parent_shows_its_output_at_once() {
        let (mut connection, pair) = mined_parent_payment(SCANNED + 10).await;
        let hidden = transparent_available(&mut connection).await;

        pass(&mut connection, &server(DEFINITIVE), BRANCH_OVER_TIP).await;

        assert_eq!(hidden, 0);
        assert_eq!(
            ephemeral_notes(&mut connection).await,
            vec![(PARENT_HEIGHT, (AMOUNT + CHILD_FEE) as i64, None)]
        );
        assert_eq!(
            transparent_available(&mut connection).await,
            AMOUNT + CHILD_FEE
        );
        assert_eq!(
            failed(&mut connection).await,
            vec![failed_child(&pair, PARENT_HEIGHT)]
        );
    }

    #[tokio::test]
    async fn deliver_kept_sends_parent_mined_after_a_refused_child_keeps_its_real_height() {
        let mut connection = tex_wallet().await;
        let pair = pair(&mut connection, 1).await;
        broadcast(
            &mut connection,
            &server(ACCEPTED).then_reply(DEFINITIVE),
            &pair,
        )
        .await;
        let at_refusal = failed(&mut connection).await;

        mine_parent(&mut connection, &pair, PARENT_HEIGHT).await;
        set_sync_height(&mut connection, ACCOUNT, SCANNED + 10).await;
        pass(&mut connection, &server(BUSY), SCANNED + 10).await;

        assert_eq!(at_refusal, vec![failed_child(&pair, SCANNED)]);
        let parent_height: u32 =
            sqlx::query_scalar("SELECT height FROM transactions WHERE txid = ?")
                .bind(txid(&pair.parent))
                .fetch_one(&mut connection)
                .await
                .expect("parent");
        assert_eq!(parent_height, PARENT_HEIGHT);
        assert_eq!(
            failed(&mut connection).await,
            vec![failed_child(&pair, PARENT_HEIGHT)]
        );
        assert_eq!(
            transparent_available(&mut connection).await,
            AMOUNT + CHILD_FEE
        );
    }

    #[tokio::test]
    async fn reserve_payment_index_an_own_stored_output_paid_is_refused_address_taken() {
        let mut connection = tex_wallet().await;
        let pair = pair(&mut connection, 1).await;
        let id_tx: u32 = sqlx::query_scalar(
            "INSERT INTO transactions(txid, height, account, details) VALUES (x'aa', ?, ?, TRUE)
            RETURNING id_tx",
        )
        .bind(SCANNED)
        .bind(ACCOUNT)
        .fetch_one(&mut connection)
        .await
        .expect("own transaction");
        sqlx::query(
            "INSERT INTO outputs(account, height, tx, pool, vout, value, address)
            VALUES (?, ?, ?, 0, 0, 1000, ?)",
        )
        .bind(ACCOUNT)
        .bind(SCANNED)
        .bind(id_tx)
        .bind(ephemeral().encode(&Network::Main))
        .execute(&mut connection)
        .await
        .expect("its output to the package's ephemeral address");

        let error = reserve(&mut connection, &pair)
            .await
            .expect_err("index taken");

        assert_eq!(
            error.downcast_ref::<TexRefusal>(),
            Some(&TexRefusal::AddressTaken)
        );
        assert_eq!(pending_row_counts(&mut connection, ACCOUNT).await, (0, 0));
    }

    #[tokio::test]
    async fn reserve_payment_own_transaction_waiting_for_details_is_refused_not_ready() {
        let mut connection = tex_wallet().await;
        let pair = pair(&mut connection, 1).await;
        sqlx::query("INSERT INTO transactions(txid, height, account) VALUES (x'aa', ?, ?)")
            .bind(SCANNED)
            .bind(ACCOUNT)
            .execute(&mut connection)
            .await
            .expect("an own transaction whose outputs are not stored yet");

        let error = reserve(&mut connection, &pair)
            .await
            .expect_err("not ready");

        assert_eq!(
            error.downcast_ref::<TexRefusal>(),
            Some(&TexRefusal::EphemeralNotReady)
        );
        assert_eq!(pending_row_counts(&mut connection, ACCOUNT).await, (0, 0));
    }

    #[tokio::test]
    async fn reserve_payment_pair_refused_for_good_is_refused_address_taken_again() {
        let mut connection = tex_wallet().await;
        let pair = pair(&mut connection, 1).await;
        broadcast(&mut connection, &server(DEFINITIVE), &pair).await;

        let error = reserve(&mut connection, &pair)
            .await
            .expect_err("a failed payment");

        assert_eq!(
            error.downcast_ref::<TexRefusal>(),
            Some(&TexRefusal::AddressTaken)
        );
        assert_eq!(pending_row_counts(&mut connection, ACCOUNT).await, (0, 0));
    }

    #[tokio::test]
    async fn deliver_kept_sends_definitive_parent_refusal_does_not_post_its_child() {
        let mut connection = tex_wallet().await;
        let pair = pair(&mut connection, 1).await;
        reserve(&mut connection, &pair).await.expect("reserve");
        let server = server(DEFINITIVE);

        pass(&mut connection, &server, BRANCH_OVER_TIP).await;

        assert_eq!(server.posted(), vec![pair.parent.clone()]);
    }

    #[tokio::test]
    async fn deliver_kept_sends_lookup_answering_another_transaction_stores_nothing_and_resends() {
        let synced = SCANNED + 10;
        let (mut connection, pair) = mined_parent_payment(synced).await;
        let server = server(BUSY);
        server.answer_lookup(
            &txid(pair.child()),
            LookupReply::Found(PARENT_HEIGHT + 1, pair.parent.clone()),
        );

        pass(&mut connection, &server, synced).await;

        assert_eq!(
            ephemeral_notes(&mut connection).await,
            vec![(PARENT_HEIGHT, (AMOUNT + CHILD_FEE) as i64, None)]
        );
        assert_eq!(server.posted(), vec![pair.child().to_vec()]);
    }

    #[tokio::test]
    async fn trim_sync_data_below_a_check_hides_the_ephemeral_output_again() {
        let (mut connection, _) = mined_parent_payment(PROOF).await;
        write_mined_parent_notes(&mut connection, ACCOUNT)
            .await
            .expect("ephemeral note");
        sqlx::query(
            "UPDATE transparent_address_accounts SET checked_height = ? WHERE id_taddress = 5",
        )
        .bind(PROOF)
        .execute(&mut connection)
        .await
        .expect("a check past the expiry found it unspent");
        let checked = transparent_available(&mut connection).await;

        trim_sync_data(&mut connection, ACCOUNT, PARENT_HEIGHT)
            .await
            .expect("rewind");

        assert_eq!(checked, AMOUNT + CHILD_FEE);
        assert_eq!(transparent_available(&mut connection).await, 0);
    }

    #[tokio::test]
    async fn trim_sync_data_below_a_delivered_child_looks_it_up_again() {
        let child_height = PARENT_HEIGHT + 1;
        let synced = child_height + DEFAULT_CONFIRMATIONS - 1;
        let (mut connection, pair) = mined_parent_payment(synced).await;
        let server = server(BUSY);
        server.answer_lookup(
            &txid(pair.child()),
            LookupReply::Found(child_height, pair.child().to_vec()),
        );
        pass(&mut connection, &server, synced).await;
        let delivered = payments(&mut connection).await;

        trim_sync_data(&mut connection, ACCOUNT, PARENT_HEIGHT)
            .await
            .expect("rewind");
        // Rescanning the same chain does not see the child: it pays an external address.
        set_sync_height(&mut connection, ACCOUNT, synced).await;
        pass(&mut connection, &server, synced).await;

        assert_eq!(delivered, vec![("delivered".to_string(), true, false)]);
        let listed: Vec<Vec<u8>> = fetch_txs(&mut connection, ACCOUNT)
            .await
            .expect("history")
            .into_iter()
            .map(|tx| tx.txid)
            .collect();
        assert_eq!(listed, vec![txid(pair.child())]);
    }

    #[tokio::test]
    async fn deliver_kept_sends_self_payment_child_the_scan_stored_first_is_listed_as_one_payment()
    {
        let child_height = PARENT_HEIGHT + 1;
        let synced = SCANNED + 10;
        let (mut connection, pair) = mined_parent_payment(synced).await;
        let id_tx: u32 = sqlx::query_scalar(
            "INSERT INTO transactions(txid, height, account, expiry_height, details)
            VALUES (?, ?, ?, ?, TRUE) RETURNING id_tx",
        )
        .bind(txid(pair.child()))
        .bind(child_height)
        .bind(ACCOUNT)
        .bind(EXPIRY)
        .fetch_one(&mut connection)
        .await
        .expect("the child, stored by the scan");
        sqlx::query(
            "INSERT INTO notes(height, account, pool, scope, nullifier, tx, value)
            VALUES (?, ?, 0, 0, x'aa', ?, ?)",
        )
        .bind(child_height)
        .bind(ACCOUNT)
        .bind(id_tx)
        .bind(AMOUNT as i64)
        .execute(&mut connection)
        .await
        .expect("its output to the account's own address, before the parent's note exists");
        let server = server(BUSY);
        server.answer_lookup(
            &txid(pair.child()),
            LookupReply::Found(child_height, pair.child().to_vec()),
        );

        pass(&mut connection, &server, synced).await;

        let listed: Vec<(Vec<u8>, Option<String>)> = fetch_txs(&mut connection, ACCOUNT)
            .await
            .expect("history")
            .into_iter()
            .map(|tx| (tx.txid, tx.recipient))
            .collect();
        assert_eq!(listed, vec![(txid(pair.child()), Some(tex()))]);
    }

    #[tokio::test]
    async fn fetch_txs_child_paying_the_accounts_own_address_is_listed_as_one_payment() {
        let synced = SCANNED + 10;
        let (mut connection, pair) = mined_parent_payment(synced).await;
        let server = server(BUSY);
        server.answer_lookup(
            &txid(pair.child()),
            LookupReply::Found(PARENT_HEIGHT + 1, pair.child().to_vec()),
        );
        pass(&mut connection, &server, synced).await;
        sqlx::query(
            "INSERT INTO notes(height, account, pool, scope, nullifier, tx, value)
            SELECT height, account, 0, 0, x'aa', id_tx, ? FROM transactions WHERE txid = ?",
        )
        .bind(AMOUNT as i64)
        .bind(txid(pair.child()))
        .execute(&mut connection)
        .await
        .expect("the child's output, received by the account itself");

        let listed: Vec<(Vec<u8>, Option<String>)> = fetch_txs(&mut connection, ACCOUNT)
            .await
            .expect("history")
            .into_iter()
            .map(|tx| (tx.txid, tx.recipient))
            .collect();

        assert_eq!(listed, vec![(txid(pair.child()), Some(tex()))]);
    }

    #[tokio::test]
    async fn failed_sends_tex_payment_after_a_mined_parent_is_dated_by_its_block() {
        let (mut connection, pair) = mined_parent_payment(SCANNED + 10).await;
        sqlx::query("UPDATE transactions SET time = 12345 WHERE txid = ?")
            .bind(txid(&pair.parent))
            .execute(&mut connection)
            .await
            .expect("parent block time");

        pass(&mut connection, &server(DEFINITIVE), BRANCH_OVER_TIP).await;

        assert_eq!(
            failed(&mut connection).await,
            vec![FailedSend {
                time: 12345,
                ..failed_child(&pair, PARENT_HEIGHT)
            }]
        );
    }

    #[tokio::test]
    async fn broadcast_package_child_send_failure_logs_no_error_text() {
        let mut connection = tex_wallet().await;
        let pair = pair(&mut connection, 1).await;
        let server = server(ACCEPTED).then_reply(BroadcastReply::TransportFailure);

        let log = logged(async || {
            broadcast(&mut connection, &server, &pair).await;
        })
        .await;

        assert!(log.contains("TEX child not sent yet"), "{log}");
        assert!(!log.contains("connection reset"), "{log}");
    }

    pub(crate) fn v7_child_with_pq_output(
        prevout: OutPoint,
        input_value: u64,
        tex_amount: u64,
        pq_amount: u64,
        fee: u64,
    ) -> Vec<u8> {
        let bundle = Bundle::from_parts(
            vec![TxIn::from_parts(prevout, Script::default(), u32::MAX)],
            vec![TxOut::new(
                Zatoshis::from_u64(tex_amount).expect("tex_amount"),
                Script::from(tex_receiver().script()),
            )],
            vec![],
            vec![pq::Output::new(
                Zatoshis::from_u64(pq_amount).expect("pq_amount"),
                pq::Scheme::BONSAI,
                pq::Commitment::from_bytes([9; 32]),
            )],
            Authorized,
        );
        let tvb = ZatBalance::from_i64(fee as i64).expect("tvb");
        let tx = zcash_primitives::transaction::TransactionData::<
            zcash_primitives::transaction::Authorized,
        >::from_parts_v7(
            BranchId::Nu8,
            0,
            EXPIRY.into(),
            tvb,
            |_| Some(Zatoshis::from_u64(input_value).expect("input_value")),
            Zatoshis::ZERO,
            Zatoshis::from_u64(fee).expect("fee"),
            Some(bundle),
            None,
            None,
            None,
        )
        .expect("v7 child")
        .freeze()
        .expect("freeze");
        let mut raw = vec![];
        tx.write(&mut raw).expect("write");
        raw
    }

    #[tokio::test]
    async fn reserve_payment_rejects_v7_child_with_typed_pq_output() {
        let mut connection = tex_wallet().await;
        let planned = pair(&mut connection, 1).await;
        let pq_child = v7_child_with_pq_output(
            outpoint(&planned.parent, 0),
            AMOUNT + CHILD_FEE,
            AMOUNT,
            5_000,
            CHILD_FEE - 5_000,
        );
        let tampered = pair_with(&planned, Some(pq_child));

        let error = reserve(&mut connection, &tampered)
            .await
            .expect_err("child carrying a typed PQ output must be rejected");

        assert_eq!(
            error.downcast_ref::<InvalidTexPackage>(),
            Some(&InvalidTexPackage::ChildOutput),
            "{error:#}"
        );
        assert_eq!(pending_row_counts(&mut connection, ACCOUNT).await, (0, 0));
    }

    #[tokio::test]
    async fn validate_pair_and_from_package_reject_v7_child_with_nonzero_zip233_burn() {
        use pczt::roles::io_finalizer::IoFinalizer;
        use ripemd::Ripemd160;
        use secp256k1::SecretKey;
        use sha2::{Digest as _, Sha256};
        use zcash_primitives::transaction::{fees::zip317::FeeRule, TransactionData, TxVersion};

        let mut connection = tex_wallet().await;
        let planned = pair(&mut connection, 1).await;

        let build_v7_burn_child = |prevout: OutPoint, expiry: BlockHeight| {
            let bundle = Bundle::from_legacy_parts(
                vec![TxIn::from_parts(prevout, Script::default(), u32::MAX)],
                vec![TxOut::new(
                    Zatoshis::from_u64(AMOUNT).expect("amount"),
                    Script::from(tex_receiver().script()),
                )],
                Authorized,
            );
            let burn = Zatoshis::from_u64(1_000).expect("burn");
            let fee = Zatoshis::from_u64(CHILD_FEE - 1_000).expect("fee");
            let tvb = ZatBalance::from_i64(CHILD_FEE as i64).expect("tvb");
            let tx = TransactionData::<zcash_primitives::transaction::Authorized>::from_parts_v7(
                BranchId::Nu8,
                0,
                expiry,
                tvb,
                |_| Some(Zatoshis::from_u64(AMOUNT + CHILD_FEE).expect("in")),
                burn,
                fee,
                Some(bundle),
                None,
                None,
                None,
            )
            .expect("v7 child")
            .freeze()
            .expect("freeze");
            let mut raw = vec![];
            tx.write(&mut raw).expect("write");
            raw
        };

        let burn_child = build_v7_burn_child(outpoint(&planned.parent, 0), EXPIRY.into());
        let tampered = pair_with(&planned, Some(burn_child));
        let error = reserve(&mut connection, &tampered)
            .await
            .expect_err("v7 TEX child carrying non-zero ZIP 233 burn must be rejected");
        assert_eq!(
            error.downcast_ref::<InvalidTexPackage>(),
            Some(&InvalidTexPackage::EnvelopeMismatch),
            "{error:#}"
        );

        // Also verify validate_pczt_pair & TxPlan::from_package reject the same v7 ZIP 233 burn.
        let sk = SecretKey::from_secret_bytes([7u8; 32]).expect("sk");
        let pubkey = PublicKey::from_secret_key(&sk);
        let pkh: [u8; 20] = Ripemd160::digest(Sha256::digest(pubkey.serialize())).into();
        let src_addr = TransparentAddress::PublicKeyHash(pkh);
        let mut builder = Builder::new(
            &Network::Main,
            BlockHeight::from_u32(3_685_000),
            BuildConfig::Standard {
                sapling_anchor: None,
                orchard_anchor: None,
                ironwood_anchor: None,
                orchard_padding: BundlePadding::DEFAULT,
                ironwood_padding: BundlePadding::DEFAULT,
            },
        );
        builder.propose_version::<()>(TxVersion::V6).expect("v6");
        let coin = TxOut::new(
            Zatoshis::const_from_u64(AMOUNT + CHILD_FEE + 2_000),
            src_addr.script().into(),
        );
        builder.add_transparent_input(
            TransparentInputInfo::from_parts(
                OutPoint::new([9u8; 32], 0),
                coin,
                SpendInfo::P2pkh { pubkey },
            )
            .expect("t_in"),
        );
        builder
            .add_transparent_output(&ephemeral(), Zatoshis::const_from_u64(AMOUNT + CHILD_FEE))
            .expect("ephem out");
        let parts = builder
            .build_for_pczt(UnwrapErr(SysRng), &FeeRule::standard())
            .expect("build");
        let pczt = Creator::build_from_parts(parts.pczt_parts).expect("creator");
        let pczt = IoFinalizer::new(pczt)
            .finalize_io(UnwrapErr(SysRng))
            .expect("io_finalize");
        let parent_txid = pczt.txid().expect("txid");
        let parent_expiry = pczt
            .clone()
            .into_effects()
            .expect("effects")
            .expiry_height();
        let pczt_burn_child =
            build_v7_burn_child(OutPoint::new(*parent_txid.as_ref(), 0), parent_expiry);
        let bad_fu = FollowUp {
            child: Some(pczt_burn_child),
            ..planned.follow_up.clone()
        };
        let pczt_err = validate_pczt_pair(&Network::Main, &pczt, &bad_fu)
            .expect_err("validate_pczt_pair must reject ZIP 233 burn");
        assert_eq!(
            pczt_err.downcast_ref::<InvalidTexPackage>(),
            Some(&InvalidTexPackage::EnvelopeMismatch),
            "{pczt_err:#}"
        );
        let pkg = PcztPackage {
            pczt: pczt.serialize().expect("serialize"),
            n_spends: [1, 0, 0, 0],
            sapling_indices: vec![],
            orchard_indices: vec![],
            ironwood_indices: vec![],
            can_sign: true,
            can_broadcast: true,
            price: None,
            category: None,
            is_issuance: false,
            follow_up: Some(bad_fu),
        };
        let plan = TxPlan::from_package(&Network::Main, &pkg).expect("plan");
        assert!(!plan.can_broadcast);
    }

    #[tokio::test]
    async fn delete_account_removes_the_payments() {
        let mut connection = tex_wallet().await;
        let pair = pair(&mut connection, 1).await;
        reserve(&mut connection, &pair).await.expect("reserve");

        delete_account(&mut connection, ACCOUNT)
            .await
            .expect("delete");

        let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM zip320_payments")
            .fetch_one(&mut connection)
            .await
            .expect("payments");
        assert_eq!(left, 0);
    }
}
