use std::collections::BTreeMap;

use anyhow::{ensure, Context as _, Result};
use sqlx::{Connection as _, Row, Sqlite, SqliteConnection, Transaction as SqliteTransaction};
use zcash_primitives::transaction::{
    builder::NU7_DEFAULT_TX_EXPIRY_DELTA, Authorized, Transaction, TransactionData, TxVersion,
};
use zcash_protocol::{consensus::BranchId, value::MAX_MONEY};

use crate::api::mempool::MempoolNote;
use crate::api::{coin::Network, pay::DEFAULT_CONFIRMATIONS};
use crate::db::get_sync_height;
use crate::mempool::{received_notes, viewing_keys};
use crate::pay::delivery::{self, SendSummary};
use crate::pay::{error::Error, fee::MAX_RELAY_TX_SIZE, zip320};
use crate::{net::BroadcastOutcome, Client};

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ParsedTransaction {
    pub txid: Vec<u8>,
    pub expiry_height: u32,
    pub inputs: Vec<Vec<u8>>,
    /// `None` before v5: an older format does not carry its branch.
    pub branch: Option<BranchId>,
}

pub(crate) fn parse_transaction(raw: &[u8]) -> Result<ParsedTransaction> {
    read_transaction(raw).map(parsed_transaction)
}

pub(crate) fn read_transaction(raw: &[u8]) -> Result<Transaction> {
    for branch in [
        BranchId::Nu8,
        BranchId::Zsa,
        BranchId::Nu7,
        BranchId::Nu6_3,
        BranchId::Nu6_2,
        BranchId::Nu6,
        BranchId::Nu5,
    ] {
        let mut remaining = raw;
        if let Ok(tx) = crate::net::read_transaction(&mut remaining, branch) {
            if remaining.is_empty() {
                return Ok(tx);
            }
        }
    }
    anyhow::bail!("Not a valid transaction")
}

fn parsed_transaction(tx: Transaction) -> ParsedTransaction {
    let txid = tx.txid().as_ref().to_vec();
    let expiry_height = u32::from(tx.expiry_height());
    let branch = matches!(tx.version(), TxVersion::V5 | TxVersion::V6 | TxVersion::V7)
        .then(|| tx.consensus_branch_id());
    let inputs = transaction_inputs(&tx.into_data());
    ParsedTransaction {
        txid,
        expiry_height,
        inputs,
        branch,
    }
}

pub(crate) fn transaction_inputs(tx: &TransactionData<Authorized>) -> Vec<Vec<u8>> {
    let mut inputs = Vec::new();
    if let Some(bundle) = tx.transparent_bundle() {
        inputs.extend(bundle.prevouts().map(crate::keys::outpoint_bytes));
    }
    if let Some(bundle) = tx.sapling_bundle() {
        inputs.extend(
            bundle
                .shielded_spends()
                .iter()
                .map(|spend| spend.nullifier().to_vec()),
        );
    }
    if let Some(bundle) = tx.orchard_bundle() {
        inputs.extend(
            bundle
                .actions()
                .iter()
                .map(|action| action.nullifier().to_bytes().to_vec()),
        );
    }
    if let Some(bundle) = tx.ironwood_bundle() {
        inputs.extend(
            bundle
                .actions()
                .iter()
                .map(|action| action.nullifier().to_bytes().to_vec()),
        );
    }
    inputs
}

/// Whether the caller guarantees the transaction spends this account's notes.
/// `Optional` is for a transaction of unknown origin — a foreign one reserves nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnInputs {
    Required,
    Optional,
}

pub async fn reserve_transaction(
    network: &Network,
    connection: &mut SqliteConnection,
    account: u32,
    raw: &[u8],
    own_inputs: OwnInputs,
    chain_tip: impl AsyncFnOnce() -> Result<u32>,
) -> Result<()> {
    let parsed = parse_transaction(raw)?;
    reserve_parsed_transaction(
        network, connection, account, raw, &parsed, own_inputs, chain_tip,
    )
    .await
}

pub async fn reserve_and_send(
    network: &Network,
    connection: &mut SqliteConnection,
    client: &mut Client,
    account: u32,
    height: u32,
    raw: &[u8],
    own_inputs: OwnInputs,
) -> Result<BroadcastOutcome> {
    let parsed = parse_transaction(raw)?;
    reserve_parsed_transaction(
        network,
        connection,
        account,
        raw,
        &parsed,
        own_inputs,
        async || client.latest_height().await,
    )
    .await?;
    send_reserved(network, connection, client, account, height, raw, true).await
}

/// Sends a reserved transaction; a definitive refusal releases its inputs. `record_failure` keeps a
/// delivered send as a failed record, for a refusal the user does not see at Send.
pub(crate) async fn send_reserved(
    network: &Network,
    connection: &mut SqliteConnection,
    client: &mut Client,
    account: u32,
    height: u32,
    raw: &[u8],
    record_failure: bool,
) -> Result<BroadcastOutcome> {
    let parsed = parse_transaction(raw)?;
    // An `Err` here is not a verdict: the bytes may have reached the node, so the inputs stay held.
    let mut outcome = crate::pay::send(client, height, raw).await?;
    if outcome.error_code != 0 && cannot_be_mined(network, client, &parsed, &outcome.message).await
    {
        outcome.inputs_released =
            release_reservation(connection, account, &parsed.txid, record_failure).await;
    }
    Ok(outcome)
}

pub(crate) async fn release_reservation(
    connection: &mut SqliteConnection,
    account: u32,
    txid: &[u8],
    record_failure: bool,
) -> bool {
    delete_reservation(connection, account, txid, record_failure)
        .await
        .unwrap_or_else(|error| {
            tracing::warn!(account, "Reserved inputs not released: {error:#}");
            false
        })
}

async fn delete_reservation(
    connection: &mut SqliteConnection,
    account: u32,
    txid: &[u8],
    record_failure: bool,
) -> Result<bool> {
    let mut transaction = connection.begin().await?;
    let mut released = 0;
    for txid in zip320::fail_payment(&mut transaction, account, txid).await? {
        if record_failure {
            delivery::record_failure(&mut transaction, account, &txid).await?;
        }
        released +=
            sqlx::query("DELETE FROM pending_spend_inputs WHERE account = ?1 AND owner_txid = ?2")
                .bind(account)
                .bind(&txid)
                .execute(&mut *transaction)
                .await?
                .rows_affected();
        sqlx::query("DELETE FROM pending_txs WHERE account = ?1 AND txid = ?2")
            .bind(account)
            .bind(&txid)
            .execute(&mut *transaction)
            .await?;
        sqlx::query(
            "DELETE FROM pending_send_returns
            WHERE account = ?1 AND (txid = ?2 OR owner_txid = ?2)",
        )
        .bind(account)
        .bind(&txid)
        .execute(&mut *transaction)
        .await?;
    }
    transaction.commit().await?;
    Ok(released > 0)
}

/// Drops the returns of sends no reservation holds within the reorg margin any more, and of sends
/// with a step mined past it: their real notes count instead, and kept rows slow every balance read.
pub(crate) async fn drop_settled_send_returns(
    connection: &mut SqliteConnection,
    account: u32,
    height: u32,
) -> Result<()> {
    sqlx::query(
        "DELETE FROM pending_send_returns WHERE account = ?1 AND (NOT EXISTS (
                SELECT 1 FROM pending_spend_inputs p
                WHERE p.account = ?1 AND p.owner_txid = pending_send_returns.owner_txid
                    AND (p.expiry_height = 0 OR p.expiry_height + ?2 > ?3
                        OR EXISTS (SELECT 1 FROM active_pending_spend_inputs a
                            WHERE a.account = ?1 AND a.owner_txid = p.owner_txid)))
            OR owner_txid IN (SELECT r.owner_txid FROM pending_send_returns r
                JOIN transactions t ON t.account = r.account
                    AND (t.txid = r.owner_txid OR t.txid = r.txid)
                WHERE r.account = ?1 AND t.height + ?2 <= ?3))",
    )
    .bind(account)
    .bind(REORG_MARGIN)
    .bind(height)
    .execute(connection)
    .await?;
    Ok(())
}

/// A fork from before the branch ended could still mine the transaction, and a deleted reservation
/// cannot come back: wait out the depth the wallet already trusts for confirmations.
const REORG_MARGIN: u32 = DEFAULT_CONFIRMATIONS;

/// Zebra retries what it refused, so a wrong-branch answer proves nothing until that branch is well
/// over for the next block. The tip is read here: the caller's `height` may be the expiry height.
async fn cannot_be_mined(
    network: &Network,
    client: &mut Client,
    parsed: &ParsedTransaction,
    message: &str,
) -> bool {
    if !message
        .to_lowercase()
        .contains("incorrect consensus branch id")
    {
        return false;
    }
    let Some((_, Some(end))) = parsed
        .branch
        .and_then(|branch| branch.height_bounds(network))
    else {
        return false;
    };
    let Ok(tip) = client.latest_height().await else {
        return false;
    };
    u32::from(end).saturating_add(REORG_MARGIN) <= tip.saturating_add(1)
}

/// The longest lifetime our builder gives a transaction; bytes from elsewhere cannot claim more.
pub(crate) const MAX_RESERVATION_BLOCKS: u32 = NU7_DEFAULT_TX_EXPIRY_DELTA;

/// A balanced server or a switch between planning and broadcast may report a slightly lower tip.
const TIP_SKEW_MARGIN: u32 = DEFAULT_CONFIRMATIONS;

/// The transaction's own expiry, never past what a transaction built at `reference` could reach.
fn hold_until(expiry_height: u32, reference: u32) -> u32 {
    let ceiling = reference.saturating_add(1 + MAX_RESERVATION_BLOCKS + TIP_SKEW_MARGIN);
    if expiry_height == 0 {
        ceiling
    } else {
        expiry_height.min(ceiling)
    }
}

/// The account's scanned height, refusing a transaction that has expired below it.
async fn unexpired_scanned_height(
    connection: &mut SqliteConnection,
    account: u32,
    parsed: &ParsedTransaction,
) -> Result<Option<u32>> {
    let scanned_height = get_sync_height(&mut *connection, account).await?;
    if let Some(height) = scanned_height {
        ensure!(
            parsed.expiry_height == 0 || parsed.expiry_height > height,
            "Transaction expired at height {}",
            parsed.expiry_height
        );
    }
    Ok(scanned_height)
}

/// A node relays nothing larger, so a bigger transaction must not hold inputs or be broadcast.
pub(crate) fn check_relay_size(raw: &[u8]) -> Result<()> {
    if raw.len() > MAX_RELAY_TX_SIZE {
        return Err(Error::TransactionTooLarge.into());
    }
    Ok(())
}

pub(crate) async fn reserve_parsed_transaction(
    network: &Network,
    connection: &mut SqliteConnection,
    account: u32,
    raw: &[u8],
    parsed: &ParsedTransaction,
    own_inputs: OwnInputs,
    chain_tip: impl AsyncFnOnce() -> Result<u32>,
) -> Result<()> {
    check_relay_size(raw)?;
    let scanned_height = unexpired_scanned_height(connection, account, parsed).await?;
    // A delivered send keeps the claim and hold it was reserved with.
    if delivery::is_delivered(connection, account, &parsed.txid).await? {
        return Ok(());
    }

    // The tip is read between the two transactions: a network round-trip must not hold one open.
    let mut probe = connection.begin().await?;
    let has_owned_inputs = owned_inputs_or_settle(&mut probe, account, parsed, own_inputs)
        .await?
        .is_some();
    probe.rollback().await?;
    if !has_owned_inputs {
        return Ok(());
    }
    let tip = chain_tip().await?;
    let hold = hold_until(
        parsed.expiry_height,
        scanned_height.unwrap_or_default().max(tip),
    );

    let mut transaction = connection.begin().await?;
    let Some(owned_inputs) =
        owned_inputs_or_settle(&mut transaction, account, parsed, own_inputs).await?
    else {
        return Ok(());
    };
    claim_inputs(&mut transaction, account, parsed, owned_inputs, hold).await?;
    record_pending_tx(&mut transaction, account, parsed, scanned_height).await?;
    record_send_returns(
        &mut transaction,
        network,
        account,
        &parsed.txid,
        &parsed.txid,
        raw,
        Some(tip),
    )
    .await?;
    transaction.commit().await?;
    tracing::debug!(
        account,
        txid = %hex::encode(&parsed.txid),
        expiry_height = parsed.expiry_height,
        hold_until = hold,
        inputs = parsed.inputs.len(),
        "Reserved transaction inputs"
    );
    Ok(())
}

/// Reserves a send to deliver: the inputs are held until the signed expiry, no tip is read, and
/// the raw and `summary` are kept in the same transaction. A delivered send is left as it is.
pub(crate) async fn reserve_for_delivery(
    network: &Network,
    connection: &mut SqliteConnection,
    account: u32,
    raw: &[u8],
    parsed: &ParsedTransaction,
    summary: Option<&SendSummary>,
    time: u32,
) -> Result<()> {
    check_relay_size(raw)?;
    let mut transaction = connection.begin().await?;
    if delivery::is_delivered(&mut transaction, account, &parsed.txid).await? {
        return Ok(());
    }
    let Some(owned_inputs) =
        owned_inputs_or_settle(&mut transaction, account, parsed, OwnInputs::Required).await?
    else {
        return Ok(());
    };
    claim_inputs(
        &mut transaction,
        account,
        parsed,
        owned_inputs,
        parsed.expiry_height,
    )
    .await?;
    keep_for_delivery(&mut transaction, account, raw, parsed, summary, time).await?;
    record_send_returns(
        &mut transaction,
        network,
        account,
        &parsed.txid,
        &parsed.txid,
        raw,
        None,
    )
    .await?;
    transaction.commit().await?;
    Ok(())
}

/// Keeps a send to deliver without claiming its inputs.
pub(crate) async fn keep_for_delivery(
    connection: &mut SqliteConnection,
    account: u32,
    raw: &[u8],
    parsed: &ParsedTransaction,
    summary: Option<&SendSummary>,
    time: u32,
) -> Result<()> {
    check_relay_size(raw)?;
    let scanned_height = unexpired_scanned_height(connection, account, parsed).await?;
    record_pending_tx(connection, account, parsed, scanned_height).await?;
    delivery::store(connection, account, &parsed.txid, raw, summary, time).await
}

/// Records what `raw` pays back to the account, per pool, held by `owner_txid`'s reservation.
/// Bytes or keys that cannot be read record nothing: the balance then shows the send as before.
pub(crate) async fn record_send_returns(
    connection: &mut SqliteConnection,
    network: &Network,
    account: u32,
    owner_txid: &[u8],
    txid: &[u8],
    raw: &[u8],
    tip: Option<u32>,
) -> Result<()> {
    let returns = match send_returns(connection, network, account, raw, tip).await {
        Ok(returns) => returns,
        Err(error) if error.downcast_ref::<sqlx::Error>().is_some() => return Err(error),
        Err(error) => {
            tracing::warn!(account, "Send returns not recorded: {error:#}");
            return Ok(());
        }
    };
    for (pool, value) in returns {
        sqlx::query(
            "INSERT INTO pending_send_returns(account, owner_txid, txid, pool, value)
            VALUES (?1, ?2, ?3, ?4, ?5)
            ON CONFLICT(account, txid, pool) DO UPDATE SET
                owner_txid = excluded.owner_txid,
                value = excluded.value",
        )
        .bind(account)
        .bind(owner_txid)
        .bind(txid)
        .bind(pool)
        .bind(value)
        .execute(&mut *connection)
        .await?;
    }
    Ok(())
}

/// What `raw` pays the account, per pool.
async fn send_returns(
    connection: &mut SqliteConnection,
    network: &Network,
    account: u32,
    raw: &[u8],
    tip: Option<u32>,
) -> Result<BTreeMap<u8, i64>> {
    let tx = read_transaction(raw)?;
    // The note plaintext version follows the height the transaction was built for, not the scan.
    let height = match u32::from(tx.expiry_height()) {
        0 => get_sync_height(&mut *connection, account)
            .await?
            .unwrap_or_default()
            .max(tip.unwrap_or_default()),
        expiry => expiry,
    };
    let keys = viewing_keys(network, connection, Some(account)).await?;
    returns_by_pool(received_notes(
        network,
        height,
        &keys.transparent,
        &keys.sapling,
        &keys.orchard,
        &tx.into_data(),
    ))
}

/// Bytes from elsewhere may carry any note values, so a total outside the money range fails the
/// whole transaction.
fn returns_by_pool(notes: Vec<MempoolNote>) -> Result<BTreeMap<u8, i64>> {
    let money = 0..=MAX_MONEY as i64;
    let mut total = 0;
    let mut returns = BTreeMap::new();
    for note in notes {
        ensure!(
            money.contains(&note.value),
            "Transaction output outside the money range"
        );
        total += note.value;
        ensure!(
            money.contains(&total),
            "Transaction returns outside the money range"
        );
        *returns.entry(note.pool).or_default() += note.value;
    }
    Ok(returns)
}

/// The account's inputs `parsed` spends, or `None` once a transaction spending none is settled.
async fn owned_inputs_or_settle(
    transaction: &mut SqliteTransaction<'_, Sqlite>,
    account: u32,
    parsed: &ParsedTransaction,
    own_inputs: OwnInputs,
) -> Result<Option<Vec<Vec<u8>>>> {
    let owned_inputs = validate_owned_inputs(transaction, account, parsed).await?;
    if !owned_inputs.is_empty() {
        return Ok(Some(owned_inputs));
    }
    ensure!(
        own_inputs == OwnInputs::Optional,
        "Transaction does not spend an input owned by account {account}"
    );
    ensure!(
        !reserved_by_another_transaction(transaction, account, parsed).await?,
        "Transaction input is reserved by another pending transaction"
    );
    Ok(None)
}

async fn validate_owned_inputs(
    transaction: &mut SqliteTransaction<'_, Sqlite>,
    account: u32,
    parsed: &ParsedTransaction,
) -> Result<Vec<Vec<u8>>> {
    let mut owned_inputs = Vec::new();
    for input in &parsed.inputs {
        let rows = sqlx::query(
            "SELECT n.account, n.locked, s.id_note IS NOT NULL, t.txid
            FROM notes n
            LEFT JOIN spends s ON s.id_note = n.id_note
            LEFT JOIN transactions t ON t.id_tx = s.tx AND t.account = s.account
            WHERE n.nullifier = ?1",
        )
        .bind(input)
        .fetch_all(&mut **transaction)
        .await?;

        for row in rows {
            let owner: u32 = row.get(0);
            ensure!(
                owner == account,
                "Transaction spends an input from another account"
            );
            ensure!(
                !row.get::<bool, _>(1),
                "Transaction input is manually locked"
            );
            let is_spent: bool = row.get(2);
            let spend_txid: Option<Vec<u8>> = row.get(3);
            ensure!(
                !is_spent || spend_txid.as_deref() == Some(parsed.txid.as_slice()),
                "Transaction input is already spent by another transaction"
            );
            if !owned_inputs.contains(input) {
                owned_inputs.push(input.clone());
            }
        }
    }
    Ok(owned_inputs)
}

/// A rewind can delete a note row while its reservation survives, leaving an input that
/// [`validate_owned_inputs`] no longer recognizes yet another pending transaction still holds.
async fn reserved_by_another_transaction(
    transaction: &mut SqliteTransaction<'_, Sqlite>,
    account: u32,
    parsed: &ParsedTransaction,
) -> Result<bool> {
    for input in &parsed.inputs {
        let owner: Option<Vec<u8>> = sqlx::query_scalar(
            "SELECT owner_txid FROM active_pending_spend_inputs
            WHERE account = ?1 AND nullifier = ?2",
        )
        .bind(account)
        .bind(input)
        .fetch_optional(&mut **transaction)
        .await?;
        if owner.is_some_and(|txid| txid != parsed.txid) {
            return Ok(true);
        }
    }
    Ok(false)
}

async fn claim_inputs(
    transaction: &mut SqliteTransaction<'_, Sqlite>,
    account: u32,
    parsed: &ParsedTransaction,
    owned_inputs: Vec<Vec<u8>>,
    hold_until: u32,
) -> Result<()> {
    for input in owned_inputs {
        // A send that loses an input to another send is no longer whole.
        sqlx::query(
            "DELETE FROM pending_send_returns WHERE account = ?1 AND owner_txid IN (
                SELECT owner_txid FROM pending_spend_inputs
                WHERE account = ?1 AND nullifier = ?2 AND owner_txid != ?3)",
        )
        .bind(account)
        .bind(&input)
        .bind(&parsed.txid)
        .execute(&mut **transaction)
        .await?;
        let result = sqlx::query(
            "INSERT INTO pending_spend_inputs(account, nullifier, owner_txid, expiry_height)
            VALUES (?1, ?2, ?3, ?4)
            ON CONFLICT(account, nullifier) DO UPDATE SET
                owner_txid = excluded.owner_txid,
                expiry_height = excluded.expiry_height
            WHERE pending_spend_inputs.owner_txid = excluded.owner_txid
                OR NOT EXISTS (
                    SELECT 1 FROM active_pending_spend_inputs active
                    WHERE active.account = pending_spend_inputs.account
                        AND active.nullifier = pending_spend_inputs.nullifier
                )",
        )
        .bind(account)
        .bind(input)
        .bind(&parsed.txid)
        .bind(hold_until)
        .execute(&mut **transaction)
        .await?;
        ensure!(
            result.rows_affected() == 1,
            "Transaction input is reserved by another pending transaction"
        );
    }
    Ok(())
}

async fn record_pending_tx(
    connection: &mut SqliteConnection,
    account: u32,
    parsed: &ParsedTransaction,
    scanned_height: Option<u32>,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO pending_txs(account, txid, height, expiry_height)
        VALUES (?1, ?2, ?3, ?4)
        ON CONFLICT(account, txid) DO UPDATE SET
            height = excluded.height,
            expiry_height = excluded.expiry_height",
    )
    .bind(account)
    .bind(&parsed.txid)
    .bind(scanned_height.unwrap_or_default())
    .bind(parsed.expiry_height)
    .execute(connection)
    .await
    .context("record pending transaction")?;
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{
        api::sync::Balance,
        budget::merge_pending_txs,
        db::{
            calculate_balance_breakdown, max_spendable, store_pending_tx,
            tests::{memory_db, set_pool_sync_height_for_account, ACCOUNT},
        },
        net::BroadcastStatus,
        pay::{
            plan::fetch_unspent_notes_by_pool,
            plan_tests::{BroadcastReply, ScriptedServer, NU7_ACTIVATION},
            pool::NUM_POOLS,
        },
    };
    use proptest::{
        strategy::{Strategy, ValueTree},
        test_runner::TestRunner,
    };
    use zcash_primitives::transaction::{
        components::{orchard::testing as orchard_testing, sapling::testing as sapling_testing},
        TxVersion,
    };
    use zcash_protocol::value::{ZatBalance, Zatoshis};
    use zcash_transparent::{
        address::Script,
        bundle::{Authorized as TransparentAuthorized, Bundle, OutPoint, TxIn},
    };

    const NOTE: [u8; 4] = [1, 2, 3, 4];
    /// The chain tip most tests reserve against: the height they sync the account to.
    const TIP: u32 = 100;

    pub(crate) fn at_tip(height: u32) -> impl AsyncFnOnce() -> Result<u32> {
        async move || Ok(height)
    }

    pub(crate) async fn set_sync_height(
        connection: &mut SqliteConnection,
        account: u32,
        height: u32,
    ) {
        for pool in 0..NUM_POOLS as u8 {
            set_pool_sync_height_for_account(connection, account, pool, height).await;
        }
    }

    async fn insert_note(
        connection: &mut SqliteConnection,
        account: u32,
        nullifier: &[u8],
        value: u64,
        height: u32,
    ) {
        insert_note_in_pool(connection, account, nullifier, value, height, 1).await;
    }

    pub(crate) async fn insert_note_in_pool(
        connection: &mut SqliteConnection,
        account: u32,
        nullifier: &[u8],
        value: u64,
        height: u32,
        pool: u8,
    ) {
        sqlx::query(
            "INSERT INTO notes(height, account, pool, scope, nullifier, tx, value)
            VALUES (?1, ?2, ?5, 0, ?3, 0, ?4)",
        )
        .bind(height)
        .bind(account)
        .bind(nullifier)
        .bind(value as i64)
        .bind(pool)
        .execute(connection)
        .await
        .expect("note");
    }

    /// What a rewind does to a reserved input: the note row goes, the reservation stays.
    async fn rewind_notes(connection: &mut SqliteConnection, account: u32) {
        sqlx::query("DELETE FROM notes WHERE account = ?1")
            .bind(account)
            .execute(connection)
            .await
            .expect("rewind");
    }

    pub(crate) async fn pending_row_counts(
        connection: &mut SqliteConnection,
        account: u32,
    ) -> (i64, i64) {
        let inputs =
            sqlx::query_scalar("SELECT COUNT(*) FROM pending_spend_inputs WHERE account = ?1")
                .bind(account)
                .fetch_one(&mut *connection)
                .await
                .expect("pending_spend_inputs");
        let txs = sqlx::query_scalar("SELECT COUNT(*) FROM pending_txs WHERE account = ?1")
            .bind(account)
            .fetch_one(&mut *connection)
            .await
            .expect("pending_txs");
        (inputs, txs)
    }

    /// One byte over what a node relays.
    fn oversized() -> Vec<u8> {
        vec![0; MAX_RELAY_TX_SIZE + 1]
    }

    async fn assert_refused_as_too_large_and_nothing_reserved(
        connection: &mut SqliteConnection,
        result: Result<()>,
    ) {
        let error = result.err().expect("refused");
        assert!(
            matches!(error.downcast_ref(), Some(Error::TransactionTooLarge)),
            "{error}"
        );
        assert_eq!(pending_row_counts(connection, ACCOUNT).await, (0, 0));
    }

    async fn owning_note() -> SqliteConnection {
        let mut connection = memory_db().await;
        set_sync_height(&mut connection, ACCOUNT, 100).await;
        insert_note(&mut connection, ACCOUNT, &NOTE, 50, 80).await;
        connection
    }

    #[tokio::test]
    async fn reserve_parsed_transaction_over_the_relay_size_reserves_nothing() {
        let mut connection = owning_note().await;

        let result = reserve_parsed_transaction(
            &Network::Main,
            &mut connection,
            ACCOUNT,
            &oversized(),
            &parsed(1, 120),
            OwnInputs::Required,
            at_tip(TIP),
        )
        .await;

        assert_refused_as_too_large_and_nothing_reserved(&mut connection, result).await;
    }

    #[tokio::test]
    async fn reserve_for_delivery_over_the_relay_size_is_refused_before_its_inputs_are_read() {
        // Without the note, any later check would fail with another error.
        let mut connection = memory_db().await;
        set_sync_height(&mut connection, ACCOUNT, 100).await;

        let result = reserve_for_delivery(
            &Network::Main,
            &mut connection,
            ACCOUNT,
            &oversized(),
            &parsed(1, 120),
            None,
            0,
        )
        .await;

        assert_refused_as_too_large_and_nothing_reserved(&mut connection, result).await;
    }

    #[tokio::test]
    async fn keep_for_delivery_over_the_relay_size_keeps_nothing() {
        let mut connection = owning_note().await;

        let result = keep_for_delivery(
            &mut connection,
            ACCOUNT,
            &oversized(),
            &parsed(1, 120),
            None,
            0,
        )
        .await;

        assert_refused_as_too_large_and_nothing_reserved(&mut connection, result).await;
    }

    #[test]
    fn check_relay_size_the_limit_itself_passes() {
        assert!(check_relay_size(&vec![0; MAX_RELAY_TX_SIZE]).is_ok());
    }

    fn parsed(txid: u8, expiry_height: u32) -> ParsedTransaction {
        ParsedTransaction {
            txid: vec![txid; 32],
            expiry_height,
            inputs: vec![NOTE.to_vec()],
            branch: Some(BranchId::Nu6_3),
        }
    }

    fn draw<S: Strategy>(strategy: &S, runner: &mut TestRunner) -> S::Value {
        strategy.new_tree(runner).expect("strategy value").current()
    }

    fn serialize(tx_data: TransactionData<Authorized>) -> Vec<u8> {
        let tx = tx_data.freeze().expect("freeze transaction");
        let mut bytes = Vec::new();
        tx.write(&mut bytes).expect("serialize transaction");
        bytes
    }

    /// Spends output 0 of transaction `[prevout; 32]` for each entry; returns the serialized outpoints.
    fn transparent_spend_of(
        prevouts: &[u8],
    ) -> (Bundle<TransparentAuthorized, Zatoshis>, Vec<Vec<u8>>) {
        let bundle = Bundle::from_legacy_parts(
            prevouts
                .iter()
                .map(|prevout| {
                    TxIn::from_parts(
                        OutPoint::new([*prevout; 32], 0),
                        Script::default(),
                        u32::MAX,
                    )
                })
                .collect(),
            vec![],
            TransparentAuthorized,
        );
        let inputs = bundle
            .vin()
            .iter()
            .map(|input| crate::keys::outpoint_bytes(input.prevout()))
            .collect();
        (bundle, inputs)
    }

    fn transparent_spend() -> (Bundle<TransparentAuthorized, Zatoshis>, Vec<u8>) {
        let (bundle, mut inputs) = transparent_spend_of(&[1]);
        (bundle, inputs.remove(0))
    }

    fn v6_transaction(
        branch: BranchId,
        expiry_height: u32,
        bundle: Bundle<TransparentAuthorized, Zatoshis>,
    ) -> Vec<u8> {
        v6_transaction_with_sapling(branch, expiry_height, bundle, None)
    }

    fn v6_transaction_with_sapling(
        branch: BranchId,
        expiry_height: u32,
        bundle: Bundle<TransparentAuthorized, Zatoshis>,
        sapling: Option<sapling_crypto::Bundle<sapling_crypto::bundle::Authorized, ZatBalance>>,
    ) -> Vec<u8> {
        serialize(TransactionData::<Authorized>::from_parts_v6(
            branch,
            0,
            expiry_height.into(),
            Some(bundle),
            sapling,
            None,
            None,
        ))
    }

    /// An NU6.3 transaction expiring at `expiry_height` carrying `bundle` and, with `shielded`,
    /// an arbitrary Sapling bundle.
    pub(crate) fn nu6_3_transaction(
        expiry_height: u32,
        bundle: Bundle<TransparentAuthorized, Zatoshis>,
        shielded: bool,
    ) -> Vec<u8> {
        let mut runner = TestRunner::deterministic();
        let strategy = sapling_testing::arb_bundle_for_version(TxVersion::V6);
        let sapling = shielded.then(|| loop {
            if let Some(bundle) = draw(&strategy, &mut runner) {
                break bundle;
            }
        });
        v6_transaction_with_sapling(BranchId::Nu6_3, expiry_height, bundle, sapling)
    }

    fn transparent_v6_transaction(branch: BranchId) -> (Vec<u8>, Vec<u8>) {
        let (bundle, input) = transparent_spend();
        (v6_transaction(branch, 0, bundle), input)
    }

    pub(crate) fn transparent_transaction() -> (Vec<u8>, Vec<u8>) {
        transparent_v6_transaction(BranchId::Nu6_3)
    }

    /// An NU6.3 transaction expiring at `expiry_height` spending outpoint `[prevout; 32]:0` and the
    /// notes of an Orchard bundle no wallet owns, as a padded bundle's dummy spends are.
    pub(crate) fn padded_spend_transaction(prevout: u8, expiry_height: u32) -> (Vec<u8>, Vec<u8>) {
        let (bundle, mut inputs) = transparent_spend_of(&[prevout]);
        let mut runner = TestRunner::deterministic();
        let strategy = orchard_testing::arb_bundle_for_version(TxVersion::V6);
        let orchard = loop {
            match draw(&strategy, &mut runner) {
                Some(bundle) if bundle.flags().spends_enabled() => {
                    break bundle;
                }
                _ => {}
            }
        };
        let raw = serialize(TransactionData::<Authorized>::from_parts_v6(
            BranchId::Nu6_3,
            0,
            expiry_height.into(),
            Some(bundle),
            None,
            Some(orchard),
            None,
        ));
        (raw, inputs.remove(0))
    }

    /// An NU6.3 transaction expiring at `expiry_height` that spends one outpoint per `prevouts` entry.
    pub(crate) fn spend_transaction(
        prevouts: &[u8],
        expiry_height: u32,
    ) -> (Vec<u8>, Vec<Vec<u8>>) {
        let (bundle, inputs) = transparent_spend_of(prevouts);
        (
            v6_transaction(BranchId::Nu6_3, expiry_height, bundle),
            inputs,
        )
    }

    #[test]
    fn parse_transaction_invalid_bytes_returns_error() {
        assert!(parse_transaction(&[0; 32]).is_err());
    }

    #[test]
    fn parse_transaction_transparent_spend_returns_serialized_outpoint() {
        let (raw, expected) = transparent_transaction();

        assert!(parse_transaction(&raw)
            .expect("parse")
            .inputs
            .contains(&expected));
    }

    #[tokio::test]
    async fn reserve_transaction_internal_txid_joins_mined_metadata() {
        let mut connection = memory_db().await;
        set_sync_height(&mut connection, ACCOUNT, 100).await;
        let (raw, input) = transparent_transaction();
        let parsed = parse_transaction(&raw).expect("parse");
        insert_note(&mut connection, ACCOUNT, &input, 50, 80).await;
        reserve_transaction(
            &Network::Main,
            &mut connection,
            ACCOUNT,
            &raw,
            OwnInputs::Required,
            at_tip(TIP),
        )
        .await
        .expect("reserve");
        let mut display_txid = parsed.txid.clone();
        display_txid.reverse();
        store_pending_tx(
            &mut connection,
            ACCOUNT,
            100,
            &display_txid,
            Some(2.5),
            Some(7),
        )
        .await
        .expect("metadata");
        sqlx::query(
            "INSERT INTO transactions(id_tx, txid, height, account, time, value, fee)
            VALUES (1, ?1, 101, ?2, 1, -1, 1)",
        )
        .bind(&parsed.txid)
        .bind(ACCOUNT)
        .execute(&mut connection)
        .await
        .expect("mined transaction");

        merge_pending_txs(&mut connection, ACCOUNT, 101)
            .await
            .expect("merge metadata");

        let metadata: (f64, u32) =
            sqlx::query_as("SELECT price, category FROM transactions WHERE id_tx = 1")
                .fetch_one(&mut connection)
                .await
                .expect("merged metadata");
        assert_eq!(metadata, (2.5, 7));
    }

    #[test]
    fn parse_transaction_nu7_transparent_spend_returns_serialized_outpoint() {
        let (raw, expected) = transparent_v6_transaction(BranchId::Nu7);

        assert!(parse_transaction(&raw)
            .expect("parse")
            .inputs
            .contains(&expected));
    }

    #[test]
    fn parse_transaction_zsa_transparent_spend_returns_serialized_outpoint() {
        let (bundle, expected) = transparent_spend();
        let raw = serialize(TransactionData::<Authorized>::from_parts_zsa(
            0,
            0u32.into(),
            Zatoshis::ZERO,
            Some(bundle),
            None,
            None,
            None,
        ));

        assert!(parse_transaction(&raw)
            .expect("parse")
            .inputs
            .contains(&expected));
    }

    #[test]
    fn parse_transaction_sapling_spend_returns_nullifier() {
        let mut runner = TestRunner::deterministic();
        let strategy = sapling_testing::arb_bundle_for_version(TxVersion::V6);
        let bundle = loop {
            if let Some(bundle) = draw(&strategy, &mut runner) {
                if !bundle.shielded_spends().is_empty() {
                    break bundle;
                }
            }
        };
        let expected = bundle.shielded_spends()[0].nullifier().to_vec();
        let raw = serialize(TransactionData::<Authorized>::from_parts_v6(
            BranchId::Nu6_3,
            0,
            0u32.into(),
            None,
            Some(bundle),
            None,
            None,
        ));

        assert!(parse_transaction(&raw)
            .expect("parse")
            .inputs
            .contains(&expected));
    }

    #[test]
    fn parse_transaction_orchard_spend_returns_nullifier() {
        let mut runner = TestRunner::deterministic();
        let strategy = orchard_testing::arb_bundle_for_version(TxVersion::V6);
        let bundle = loop {
            match draw(&strategy, &mut runner) {
                Some(bundle) if bundle.flags().spends_enabled() => {
                    break bundle;
                }
                _ => {}
            }
        };
        let expected = bundle.actions()[0].nullifier().to_bytes().to_vec();
        let raw = serialize(TransactionData::<Authorized>::from_parts_v6(
            BranchId::Nu6_3,
            0,
            0u32.into(),
            None,
            None,
            Some(bundle),
            None,
        ));

        assert!(parse_transaction(&raw)
            .expect("parse")
            .inputs
            .contains(&expected));
    }

    #[test]
    fn parse_transaction_ironwood_spend_returns_nullifier() {
        let mut runner = TestRunner::deterministic();
        let strategy = orchard_testing::arb_ironwood_bundle_for_version(TxVersion::V6);
        let bundle = loop {
            if let Some(bundle) = draw(&strategy, &mut runner) {
                if bundle.flags().spends_enabled() {
                    break bundle;
                }
            }
        };
        let expected = bundle.actions()[0].nullifier().to_bytes().to_vec();
        let raw = serialize(TransactionData::<Authorized>::from_parts_v6(
            BranchId::Nu6_3,
            0,
            0u32.into(),
            None,
            None,
            None,
            Some(bundle),
        ));

        assert!(parse_transaction(&raw)
            .expect("parse")
            .inputs
            .contains(&expected));
    }

    #[tokio::test]
    async fn reserve_transaction_owned_note_moves_available_to_locked() {
        let mut connection = memory_db().await;
        set_sync_height(&mut connection, ACCOUNT, 100).await;
        insert_note(&mut connection, ACCOUNT, &NOTE, 50, 80).await;

        reserve_parsed_transaction(
            &Network::Main,
            &mut connection,
            ACCOUNT,
            &[],
            &parsed(1, 120),
            OwnInputs::Required,
            at_tip(TIP),
        )
        .await
        .expect("reserve");
        let balance = calculate_balance_breakdown(&mut connection, ACCOUNT, 10)
            .await
            .expect("balance");

        assert_eq!(
            balance.0[1],
            Balance {
                available: 0,
                locked: 50,
                change_pending: 0,
                value_pending: 0,
            }
        );
        assert_eq!(balance.0[1].available + balance.0[1].locked, 50);
        assert_eq!(
            max_spendable(&mut connection, ACCOUNT).await.expect("max"),
            0
        );
        assert!(fetch_unspent_notes_by_pool(&mut connection, ACCOUNT)
            .await
            .expect("notes")[1]
            .is_empty());
    }

    #[tokio::test]
    async fn max_spendable_unconfirmed_note_excludes_value() {
        let mut connection = memory_db().await;
        set_sync_height(&mut connection, ACCOUNT, 100).await;
        insert_note(&mut connection, ACCOUNT, &NOTE, 50, 91).await;

        assert_eq!(
            max_spendable(&mut connection, ACCOUNT).await.expect("max"),
            0
        );
    }

    #[tokio::test]
    async fn reserve_transaction_same_owner_is_idempotent_foreign_owner_is_rejected() {
        let mut connection = memory_db().await;
        set_sync_height(&mut connection, ACCOUNT, 100).await;
        insert_note(&mut connection, ACCOUNT, &NOTE, 50, 80).await;

        reserve_parsed_transaction(
            &Network::Main,
            &mut connection,
            ACCOUNT,
            &[],
            &parsed(1, 120),
            OwnInputs::Required,
            at_tip(TIP),
        )
        .await
        .expect("first reserve");
        reserve_parsed_transaction(
            &Network::Main,
            &mut connection,
            ACCOUNT,
            &[],
            &parsed(1, 120),
            OwnInputs::Required,
            at_tip(TIP),
        )
        .await
        .expect("idempotent reserve");
        let error = reserve_parsed_transaction(
            &Network::Main,
            &mut connection,
            ACCOUNT,
            &[],
            &parsed(2, 120),
            OwnInputs::Required,
            at_tip(TIP),
        )
        .await
        .expect_err("foreign owner must fail");

        assert!(error.to_string().contains("reserved by another"));
        let owner: Vec<u8> = sqlx::query_scalar(
            "SELECT owner_txid FROM pending_spend_inputs WHERE account = ?1 AND nullifier = ?2",
        )
        .bind(ACCOUNT)
        .bind(&NOTE[..])
        .fetch_one(&mut connection)
        .await
        .expect("owner");
        assert_eq!(owner, vec![1; 32]);
    }

    #[tokio::test]
    async fn reserve_transaction_expiry_and_rewind_toggle_spendability() {
        let mut connection = memory_db().await;
        set_sync_height(&mut connection, ACCOUNT, 100).await;
        insert_note(&mut connection, ACCOUNT, &NOTE, 50, 80).await;
        reserve_parsed_transaction(
            &Network::Main,
            &mut connection,
            ACCOUNT,
            &[],
            &parsed(1, 101),
            OwnInputs::Required,
            at_tip(TIP),
        )
        .await
        .expect("reserve");

        let before_expiry = calculate_balance_breakdown(&mut connection, ACCOUNT, 0)
            .await
            .expect("before expiry");
        set_sync_height(&mut connection, ACCOUNT, 101).await;
        let at_expiry = calculate_balance_breakdown(&mut connection, ACCOUNT, 0)
            .await
            .expect("at expiry");
        set_sync_height(&mut connection, ACCOUNT, 100).await;
        let after_rewind = calculate_balance_breakdown(&mut connection, ACCOUNT, 0)
            .await
            .expect("after rewind");

        assert_eq!(before_expiry.0[1].locked, 50);
        assert_eq!(at_expiry.0[1].available, 50);
        assert_eq!(after_rewind.0[1].locked, 50);
    }

    #[tokio::test]
    async fn reserve_transaction_rescan_same_nullifier_restores_lock() {
        let mut connection = memory_db().await;
        set_sync_height(&mut connection, ACCOUNT, 100).await;
        insert_note(&mut connection, ACCOUNT, &NOTE, 50, 80).await;
        reserve_parsed_transaction(
            &Network::Main,
            &mut connection,
            ACCOUNT,
            &[],
            &parsed(1, 120),
            OwnInputs::Required,
            at_tip(TIP),
        )
        .await
        .expect("reserve");
        sqlx::query("DELETE FROM notes WHERE account = ?1")
            .bind(ACCOUNT)
            .execute(&mut connection)
            .await
            .expect("reset notes");
        insert_note(&mut connection, ACCOUNT, &NOTE, 50, 80).await;

        let balance = calculate_balance_breakdown(&mut connection, ACCOUNT, 0)
            .await
            .expect("balance after rescan");

        assert_eq!(balance.0[1].locked, 50);
        assert_eq!(balance.0[1].available, 0);
    }

    /// `TIP` + 1 + the longest default expiry delta + the tip-skew margin.
    const CEILING: u32 = TIP + 131;

    async fn reserved_until(connection: &mut SqliteConnection) -> u32 {
        sqlx::query_scalar(
            "SELECT expiry_height FROM pending_spend_inputs WHERE account = ?1 AND nullifier = ?2",
        )
        .bind(ACCOUNT)
        .bind(&NOTE[..])
        .fetch_one(connection)
        .await
        .expect("reservation")
    }

    async fn pending_tx_expiry(connection: &mut SqliteConnection, txid: u8) -> u32 {
        sqlx::query_scalar("SELECT expiry_height FROM pending_txs WHERE account = ?1 AND txid = ?2")
            .bind(ACCOUNT)
            .bind(vec![txid; 32])
            .fetch_one(connection)
            .await
            .expect("pending transaction")
    }

    /// The account synced to `TIP` with one confirmed note, `NOTE`.
    async fn wallet_with_note() -> SqliteConnection {
        let mut connection = memory_db().await;
        set_sync_height(&mut connection, ACCOUNT, TIP).await;
        insert_note(&mut connection, ACCOUNT, &NOTE, 50, 80).await;
        connection
    }

    async fn reserve_note_at(
        connection: &mut SqliteConnection,
        expiry_height: u32,
        own_inputs: OwnInputs,
        tip: u32,
    ) -> u32 {
        reserve_parsed_transaction(
            &Network::Main,
            connection,
            ACCOUNT,
            &[],
            &parsed(1, expiry_height),
            own_inputs,
            at_tip(tip),
        )
        .await
        .expect("reserve");
        reserved_until(connection).await
    }

    #[tokio::test]
    async fn reserve_transaction_zero_expiry_unlocks_after_the_ceiling() {
        let mut connection = wallet_with_note().await;
        reserve_note_at(&mut connection, 0, OwnInputs::Required, TIP).await;

        set_sync_height(&mut connection, ACCOUNT, CEILING - 1).await;
        let before = calculate_balance_breakdown(&mut connection, ACCOUNT, 0)
            .await
            .expect("before the ceiling");
        set_sync_height(&mut connection, ACCOUNT, CEILING).await;
        let at = calculate_balance_breakdown(&mut connection, ACCOUNT, 0)
            .await
            .expect("at the ceiling");

        assert_eq!(before.0[1].locked, 50);
        assert_eq!(at.0[1].available, 50);
    }

    #[tokio::test]
    async fn reserve_transaction_far_expiry_is_capped_at_the_ceiling() {
        let mut connection = wallet_with_note().await;

        let held = reserve_note_at(&mut connection, 499_999_999, OwnInputs::Required, TIP).await;

        assert_eq!(held, CEILING);
    }

    #[tokio::test]
    async fn reserve_transaction_optional_foreign_long_expiry_is_capped_at_the_ceiling() {
        let mut connection = wallet_with_note().await;

        let held = reserve_note_at(&mut connection, TIP + 500, OwnInputs::Optional, TIP).await;

        assert_eq!(held, CEILING);
        assert_eq!(pending_tx_expiry(&mut connection, 1).await, TIP + 500);
    }

    #[tokio::test]
    async fn reserve_transaction_planner_expiry_is_kept() {
        for expiry in [TIP + 1 + 40, TIP + 1 + 120] {
            let mut connection = wallet_with_note().await;

            let held = reserve_note_at(&mut connection, expiry, OwnInputs::Required, TIP).await;

            assert_eq!(held, expiry);
        }
    }

    /// Planned against tip 200 while the account still syncs at `TIP`; reserved against a server
    /// that reports 10 blocks less.
    #[tokio::test]
    async fn reserve_transaction_tip_up_to_margin_below_planning_keeps_planner_expiry() {
        let mut connection = wallet_with_note().await;
        let planning_tip = 200;

        let held = reserve_note_at(
            &mut connection,
            planning_tip + 1 + 120,
            OwnInputs::Required,
            planning_tip - 10,
        )
        .await;

        assert_eq!(held, planning_tip + 1 + 120);
    }

    #[tokio::test]
    async fn reserve_transaction_tip_below_scanned_uses_the_scanned_height() {
        let mut connection = wallet_with_note().await;

        let held = reserve_note_at(&mut connection, 0, OwnInputs::Required, TIP - 50).await;

        assert_eq!(held, CEILING);
    }

    #[tokio::test]
    async fn reserve_transaction_tip_unreadable_with_owned_inputs_fails_and_writes_nothing() {
        let mut connection = wallet_with_note().await;

        reserve_parsed_transaction(
            &Network::Main,
            &mut connection,
            ACCOUNT,
            &[],
            &parsed(1, 0),
            OwnInputs::Optional,
            async || -> Result<u32> { anyhow::bail!("tip unavailable") },
        )
        .await
        .expect_err("a reservation it cannot bound must fail");

        assert_eq!(pending_row_counts(&mut connection, ACCOUNT).await, (0, 0));
    }

    #[tokio::test]
    async fn reserve_transaction_without_owned_inputs_never_asks_for_the_tip() {
        let mut connection = memory_db().await;
        set_sync_height(&mut connection, ACCOUNT, TIP).await;
        let (raw, _) = transparent_transaction();
        let tip_reads = std::cell::Cell::new(0);
        let counted_tip = || {
            async || {
                tip_reads.set(tip_reads.get() + 1);
                Ok(TIP)
            }
        };

        reserve_transaction(
            &Network::Main,
            &mut connection,
            ACCOUNT,
            &raw,
            OwnInputs::Optional,
            counted_tip(),
        )
        .await
        .expect("nothing to reserve");
        reserve_transaction(
            &Network::Main,
            &mut connection,
            ACCOUNT,
            &raw,
            OwnInputs::Required,
            counted_tip(),
        )
        .await
        .expect_err("an own send must still spend an owned input");

        assert_eq!(tip_reads.get(), 0);
    }

    #[tokio::test]
    async fn reserve_transaction_pending_tx_keeps_the_real_expiry() {
        for expiry in [0, 499_999_999] {
            let mut connection = wallet_with_note().await;

            reserve_note_at(&mut connection, expiry, OwnInputs::Required, TIP).await;

            assert_eq!(pending_tx_expiry(&mut connection, 1).await, expiry);
        }
    }

    #[tokio::test]
    async fn reserve_transaction_wrong_account_is_rejected() {
        let mut connection = memory_db().await;
        set_sync_height(&mut connection, ACCOUNT, 100).await;
        insert_note(&mut connection, ACCOUNT + 1, &NOTE, 50, 80).await;

        let error = reserve_parsed_transaction(
            &Network::Main,
            &mut connection,
            ACCOUNT,
            &[],
            &parsed(1, 120),
            OwnInputs::Required,
            at_tip(TIP),
        )
        .await
        .expect_err("wrong account must fail");

        assert!(error.to_string().contains("another account"));
    }

    #[tokio::test]
    async fn reserve_transaction_no_owned_inputs_reserves_nothing_and_succeeds() {
        let mut connection = memory_db().await;
        set_sync_height(&mut connection, ACCOUNT, 100).await;
        let (raw, _) = transparent_transaction();

        reserve_transaction(
            &Network::Main,
            &mut connection,
            ACCOUNT,
            &raw,
            OwnInputs::Optional,
            at_tip(TIP),
        )
        .await
        .expect("a transaction of unknown origin reserves nothing and succeeds");

        assert_eq!(pending_row_counts(&mut connection, ACCOUNT).await, (0, 0));
    }

    #[tokio::test]
    async fn reserve_transaction_no_owned_inputs_required_is_rejected() {
        let mut connection = memory_db().await;
        set_sync_height(&mut connection, ACCOUNT, 100).await;
        let (raw, _) = transparent_transaction();

        let error = reserve_transaction(
            &Network::Main,
            &mut connection,
            ACCOUNT,
            &raw,
            OwnInputs::Required,
            at_tip(TIP),
        )
        .await
        .expect_err("an own send must still spend an owned input");

        assert!(error.to_string().contains("does not spend an input owned"));
    }

    #[tokio::test]
    async fn reserve_transaction_optional_other_account_input_is_rejected() {
        let mut connection = memory_db().await;
        set_sync_height(&mut connection, ACCOUNT, 100).await;
        insert_note(&mut connection, ACCOUNT + 1, &NOTE, 50, 80).await;

        let error = reserve_parsed_transaction(
            &Network::Main,
            &mut connection,
            ACCOUNT,
            &[],
            &parsed(1, 120),
            OwnInputs::Optional,
            at_tip(TIP),
        )
        .await
        .expect_err("another account's input must still fail");

        assert!(error.to_string().contains("another account"));
    }

    #[tokio::test]
    async fn reserve_transaction_optional_locked_input_is_rejected() {
        let mut connection = memory_db().await;
        set_sync_height(&mut connection, ACCOUNT, 100).await;
        insert_note(&mut connection, ACCOUNT, &NOTE, 50, 80).await;
        sqlx::query("UPDATE notes SET locked = TRUE WHERE account = ?1")
            .bind(ACCOUNT)
            .execute(&mut connection)
            .await
            .expect("lock note");

        let error = reserve_parsed_transaction(
            &Network::Main,
            &mut connection,
            ACCOUNT,
            &[],
            &parsed(1, 120),
            OwnInputs::Optional,
            at_tip(TIP),
        )
        .await
        .expect_err("a locked input must still fail");

        assert!(error.to_string().contains("manually locked"));
    }

    #[tokio::test]
    async fn reserve_transaction_optional_input_spent_by_another_transaction_is_rejected() {
        let mut connection = memory_db().await;
        set_sync_height(&mut connection, ACCOUNT, 100).await;
        insert_note(&mut connection, ACCOUNT, &NOTE, 50, 80).await;
        sqlx::query(
            "INSERT INTO transactions(id_tx, txid, height, account) VALUES (1, ?1, 90, ?2)",
        )
        .bind(vec![9u8; 32])
        .bind(ACCOUNT)
        .execute(&mut connection)
        .await
        .expect("mined transaction");
        sqlx::query(
            "INSERT INTO spends(id_note, height, account, pool, tx, value)
            SELECT id_note, 90, account, pool, 1, value FROM notes WHERE account = ?1",
        )
        .bind(ACCOUNT)
        .execute(&mut connection)
        .await
        .expect("spend");

        let error = reserve_parsed_transaction(
            &Network::Main,
            &mut connection,
            ACCOUNT,
            &[],
            &parsed(1, 120),
            OwnInputs::Optional,
            at_tip(TIP),
        )
        .await
        .expect_err("an input spent by another transaction must still fail");

        assert!(error.to_string().contains("already spent"));
    }

    #[tokio::test]
    async fn reserve_transaction_optional_input_reserved_by_another_pending_tx_is_rejected() {
        let mut connection = memory_db().await;
        set_sync_height(&mut connection, ACCOUNT, 100).await;
        insert_note(&mut connection, ACCOUNT, &NOTE, 50, 80).await;
        reserve_parsed_transaction(
            &Network::Main,
            &mut connection,
            ACCOUNT,
            &[],
            &parsed(1, 120),
            OwnInputs::Optional,
            at_tip(TIP),
        )
        .await
        .expect("first reserve");

        let error = reserve_parsed_transaction(
            &Network::Main,
            &mut connection,
            ACCOUNT,
            &[],
            &parsed(2, 120),
            OwnInputs::Optional,
            at_tip(TIP),
        )
        .await
        .expect_err("an input held by another pending transaction must still fail");

        assert!(error.to_string().contains("reserved by another"));
    }

    /// `trim_sync_data` drops the note row on a rewind but keeps its reservation, so the
    /// still-reserved input now looks unknown.
    #[tokio::test]
    async fn reserve_transaction_optional_orphaned_reservation_is_rejected() {
        let mut connection = memory_db().await;
        set_sync_height(&mut connection, ACCOUNT, 100).await;
        insert_note(&mut connection, ACCOUNT, &NOTE, 50, 80).await;
        reserve_parsed_transaction(
            &Network::Main,
            &mut connection,
            ACCOUNT,
            &[],
            &parsed(1, 120),
            OwnInputs::Optional,
            at_tip(TIP),
        )
        .await
        .expect("first reserve");
        rewind_notes(&mut connection, ACCOUNT).await;

        let error = reserve_parsed_transaction(
            &Network::Main,
            &mut connection,
            ACCOUNT,
            &[],
            &parsed(2, 120),
            OwnInputs::Optional,
            at_tip(TIP),
        )
        .await
        .expect_err("a reservation must outlive the note row a rewind removed");

        assert!(error.to_string().contains("reserved by another"));
    }

    #[tokio::test]
    async fn reserve_transaction_optional_orphaned_own_reservation_is_idempotent() {
        let mut connection = memory_db().await;
        set_sync_height(&mut connection, ACCOUNT, 100).await;
        insert_note(&mut connection, ACCOUNT, &NOTE, 50, 80).await;
        reserve_parsed_transaction(
            &Network::Main,
            &mut connection,
            ACCOUNT,
            &[],
            &parsed(1, 120),
            OwnInputs::Optional,
            at_tip(TIP),
        )
        .await
        .expect("first reserve");
        rewind_notes(&mut connection, ACCOUNT).await;

        reserve_parsed_transaction(
            &Network::Main,
            &mut connection,
            ACCOUNT,
            &[],
            &parsed(1, 120),
            OwnInputs::Optional,
            at_tip(TIP),
        )
        .await
        .expect("rebroadcasting the very same transaction must stay idempotent");
    }

    /// The reservation expires at 90 while the account syncs past it, so it no longer holds
    /// the input and must not refuse an unrelated transaction.
    #[tokio::test]
    async fn reserve_transaction_optional_expired_orphaned_reservation_does_not_block() {
        let mut connection = memory_db().await;
        set_sync_height(&mut connection, ACCOUNT, 50).await;
        insert_note(&mut connection, ACCOUNT, &NOTE, 50, 40).await;
        reserve_parsed_transaction(
            &Network::Main,
            &mut connection,
            ACCOUNT,
            &[],
            &parsed(1, 90),
            OwnInputs::Optional,
            at_tip(TIP),
        )
        .await
        .expect("first reserve");
        rewind_notes(&mut connection, ACCOUNT).await;
        set_sync_height(&mut connection, ACCOUNT, 100).await;

        reserve_parsed_transaction(
            &Network::Main,
            &mut connection,
            ACCOUNT,
            &[],
            &parsed(2, 120),
            OwnInputs::Optional,
            at_tip(TIP),
        )
        .await
        .expect("an expired reservation must not block a transaction of unknown origin");
    }

    /// No note is inserted: the expiry check sits above the ownership branch, so even a
    /// transaction whose inputs are unknown is refused once it has expired.
    #[tokio::test]
    async fn reserve_transaction_optional_expired_transaction_is_rejected() {
        let mut connection = memory_db().await;
        set_sync_height(&mut connection, ACCOUNT, 100).await;

        let error = reserve_parsed_transaction(
            &Network::Main,
            &mut connection,
            ACCOUNT,
            &[],
            &parsed(1, 100),
            OwnInputs::Optional,
            at_tip(TIP),
        )
        .await
        .expect_err("an expired transaction must still fail");

        assert!(error.to_string().contains("expired"));
    }

    /// `raw` spends this account's note, is reserved and sent with the chain at `tips`.
    async fn send_at_tips(
        connection: &mut SqliteConnection,
        (raw, input): (Vec<u8>, Vec<u8>),
        tips: &[Option<u32>],
        reply: BroadcastReply,
    ) -> Result<BroadcastOutcome> {
        set_sync_height(connection, ACCOUNT, 100).await;
        insert_note(connection, ACCOUNT, &input, 50_000, 80).await;
        let mut client = ScriptedServer::scripted(tips, reply).client();
        reserve_and_send(
            &Network::Main,
            connection,
            &mut client,
            ACCOUNT,
            100,
            &raw,
            OwnInputs::Required,
        )
        .await
    }

    /// The first tip at which NU6.3 is over by the whole reorg margin for the next block.
    pub(crate) const BRANCH_OVER_TIP: u32 = NU7_ACTIVATION + REORG_MARGIN - 1;

    /// An NU6.3 transaction with that branch over.
    async fn send_own_transaction(
        connection: &mut SqliteConnection,
        reply: BroadcastReply,
    ) -> Result<BroadcastOutcome> {
        send_at_tips(
            connection,
            transparent_transaction(),
            &[Some(BRANCH_OVER_TIP)],
            reply,
        )
        .await
    }

    async fn assert_branch_id_rejection_keeps_the_reservation(
        transaction: (Vec<u8>, Vec<u8>),
        tips: &[Option<u32>],
    ) {
        let mut connection = memory_db().await;

        let outcome = send_at_tips(
            &mut connection,
            transaction,
            tips,
            BroadcastReply::Verdict(-25, BRANCH_ID_REJECTION),
        )
        .await
        .expect("a verdict");

        assert!(!outcome.inputs_released, "tips {tips:?}");
        assert_eq!(
            pending_row_counts(&mut connection, ACCOUNT).await,
            (1, 1),
            "tips {tips:?}"
        );
    }

    #[tokio::test]
    async fn reserve_and_send_branch_still_current_keeps_the_reservation() {
        assert_branch_id_rejection_keeps_the_reservation(
            transparent_transaction(),
            &[Some(NU7_ACTIVATION - 2)],
        )
        .await;
        assert_branch_id_rejection_keeps_the_reservation(
            transparent_v6_transaction(BranchId::Nu7),
            &[Some(NU7_ACTIVATION + 10)],
        )
        .await;
    }

    // Reproduced on regtest: built ahead of the node, refused, then mined from Zebra's retry queue.
    #[tokio::test]
    async fn reserve_and_send_branch_ahead_of_the_node_keeps_the_reservation() {
        assert_branch_id_rejection_keeps_the_reservation(
            transparent_v6_transaction(BranchId::Nu7),
            &[Some(NU7_ACTIVATION - 2)],
        )
        .await;
    }

    #[tokio::test]
    async fn reserve_and_send_branch_ended_within_the_reorg_margin_keeps_the_reservation() {
        assert_branch_id_rejection_keeps_the_reservation(
            transparent_transaction(),
            &[Some(BRANCH_OVER_TIP - 1)],
        )
        .await;
    }

    #[tokio::test]
    async fn reserve_and_send_tip_unreadable_keeps_the_reservation() {
        assert_branch_id_rejection_keeps_the_reservation(
            transparent_transaction(),
            &[Some(BRANCH_OVER_TIP), None],
        )
        .await;
    }

    #[test]
    fn parse_transaction_records_the_branch_of_v5_and_v6_only() {
        let older_format = |version, branch| {
            let (bundle, _) = transparent_spend();
            serialize(
                TransactionData::<Authorized>::from_parts(
                    version,
                    branch,
                    0,
                    0u32.into(),
                    Some(bundle),
                    None,
                    None,
                    None,
                )
                .expect("from_parts"),
            )
        };
        let branch_of = |raw: &[u8]| parse_transaction(raw).expect("parse").branch;

        assert_eq!(
            branch_of(&older_format(TxVersion::V4, BranchId::Canopy)),
            None
        );
        assert_eq!(
            branch_of(&older_format(TxVersion::V5, BranchId::Nu6)),
            Some(BranchId::Nu6)
        );
        assert_eq!(
            branch_of(&transparent_v6_transaction(BranchId::Nu7).0),
            Some(BranchId::Nu7)
        );
    }

    pub(crate) const BRANCH_ID_REJECTION: &str =
        "failed to validate tx: WtxId(\"private\"), error: \
        transaction did not pass consensus validation: \
        transaction uses an incorrect consensus branch id";

    #[tokio::test]
    async fn reserve_and_send_incorrect_branch_id_releases_the_inputs_for_the_next_plan() {
        for message in [BRANCH_ID_REJECTION, "INCORRECT CONSENSUS BRANCH ID"] {
            let mut connection = memory_db().await;

            let outcome =
                send_own_transaction(&mut connection, BroadcastReply::Verdict(-25, message))
                    .await
                    .expect("a verdict");

            assert!(outcome.inputs_released, "{message}");
            assert_eq!(outcome.error_code, -25);
            assert_eq!(pending_row_counts(&mut connection, ACCOUNT).await, (0, 0));
            assert_eq!(
                fetch_unspent_notes_by_pool(&mut connection, ACCOUNT)
                    .await
                    .expect("notes")[1]
                    .len(),
                1
            );
        }
    }

    pub(crate) const SAPLING_FROZEN: &str = "failed to validate tx: WtxId(\"private\"), error: \
        transaction did not pass consensus validation: \
        transaction has Sapling components, but the Sapling pool is frozen from height 3800000";

    #[tokio::test]
    async fn reserve_and_send_sapling_frozen_refusal_is_rejected_with_the_reason() {
        for message in [SAPLING_FROZEN, "SAPLING POOL IS FROZEN"] {
            let mut connection = memory_db().await;

            let outcome =
                send_own_transaction(&mut connection, BroadcastReply::Verdict(-25, message))
                    .await
                    .expect("a verdict");

            assert!(outcome.sapling_frozen, "{message}");
            assert_eq!(outcome.status, BroadcastStatus::Rejected);
            assert_eq!(outcome.message, message);
            assert!(!outcome.inputs_released, "{message}");
            assert_eq!(pending_row_counts(&mut connection, ACCOUNT).await, (1, 1));
        }
    }

    async fn assert_nonzero_verdict_keeps_the_reservation(message: &'static str) {
        let mut connection = memory_db().await;

        let outcome = send_own_transaction(&mut connection, BroadcastReply::Verdict(-25, message))
            .await
            .expect("a verdict");

        assert!(!outcome.inputs_released, "{message}");
        assert_eq!(
            pending_row_counts(&mut connection, ACCOUNT).await,
            (1, 1),
            "{message}"
        );
    }

    #[tokio::test]
    async fn reserve_and_send_unknown_rejection_text_keeps_the_reservation() {
        for message in [
            "something this wallet has never seen",
            "failed to validate tx: bad anchor",
        ] {
            assert_nonzero_verdict_keeps_the_reservation(message).await;
        }
    }

    #[tokio::test]
    async fn reserve_and_send_mempool_disabled_keeps_the_reservation() {
        assert_nonzero_verdict_keeps_the_reservation(
            "mempool is disabled since synchronization is behind the chain tip",
        )
        .await;
    }

    #[tokio::test]
    async fn reserve_and_send_transaction_already_known_keeps_the_reservation() {
        for message in [
            "transaction dropped because it is already in the mempool",
            "18: txn-already-in-mempool",
            "transaction was committed to the best chain",
        ] {
            assert_nonzero_verdict_keeps_the_reservation(message).await;
        }
    }

    #[tokio::test]
    async fn reserve_and_send_transport_failure_keeps_the_reservation() {
        let mut connection = memory_db().await;

        send_own_transaction(&mut connection, BroadcastReply::TransportFailure)
            .await
            .expect_err("the bytes may have left");

        assert_eq!(pending_row_counts(&mut connection, ACCOUNT).await, (1, 1));
    }

    #[tokio::test]
    async fn reserve_and_send_accepted_keeps_the_reservation() {
        let mut connection = memory_db().await;

        let outcome = send_own_transaction(&mut connection, BroadcastReply::Verdict(0, "ok"))
            .await
            .expect("a verdict");

        assert!(!outcome.inputs_released);
        assert_eq!(pending_row_counts(&mut connection, ACCOUNT).await, (1, 1));
    }

    #[tokio::test]
    async fn reserve_and_send_optional_without_own_inputs_rejected_deletes_nothing() {
        let mut connection = memory_db().await;
        set_sync_height(&mut connection, ACCOUNT, 100).await;
        insert_note(&mut connection, ACCOUNT, &NOTE, 50, 80).await;
        reserve_parsed_transaction(
            &Network::Main,
            &mut connection,
            ACCOUNT,
            &[],
            &parsed(1, 120),
            OwnInputs::Required,
            at_tip(TIP),
        )
        .await
        .expect("another transaction's reservation");
        let (raw, _) = transparent_transaction();
        let mut client = ScriptedServer::new(
            &[BRANCH_OVER_TIP],
            BroadcastReply::Verdict(-25, BRANCH_ID_REJECTION),
        )
        .client();

        let outcome = reserve_and_send(
            &Network::Main,
            &mut connection,
            &mut client,
            ACCOUNT,
            100,
            &raw,
            OwnInputs::Optional,
        )
        .await
        .expect("a verdict");

        assert!(!outcome.inputs_released);
        assert_eq!(pending_row_counts(&mut connection, ACCOUNT).await, (1, 1));
    }

    #[test]
    fn parse_transaction_nu8_v7_and_rejects_uninterpreted_and_trailing_bytes() {
        let clean = crate::net::tests::v7_clean_bytes();
        let parsed = parse_transaction(&clean).expect("clean v7 NU8 tx parses");
        assert_eq!(parsed.branch, Some(BranchId::Nu8));

        let mut trailing = clean;
        trailing.push(0x00);
        assert!(
            parse_transaction(&trailing).is_err(),
            "trailing bytes must fail"
        );

        let opaque = crate::net::tests::v7_opaque_bytes();
        assert!(
            parse_transaction(&opaque).is_err(),
            "uninterpreted v7 bundle must fail closed"
        );
    }

    #[tokio::test]
    async fn reserve_transaction_optional_owned_input_reserves_and_records() {
        let mut connection = memory_db().await;
        set_sync_height(&mut connection, ACCOUNT, 100).await;
        insert_note(&mut connection, ACCOUNT, &NOTE, 50, 80).await;

        reserve_parsed_transaction(
            &Network::Main,
            &mut connection,
            ACCOUNT,
            &[],
            &parsed(1, 120),
            OwnInputs::Optional,
            at_tip(TIP),
        )
        .await
        .expect("an owned input reserves as usual");

        assert_eq!(pending_row_counts(&mut connection, ACCOUNT).await, (1, 1));
    }

    const A1: [u8; 4] = [0xa1; 4];
    const A2: [u8; 4] = [0xa2; 4];
    const C: [u8; 4] = [0xc0; 4];
    const D: [u8; 4] = [0xd0; 4];
    /// The sync height of the send scenarios below; a send expires at `EXPIRY`.
    const NOW: u32 = 100;
    const EXPIRY: u32 = 120;

    async fn reserve_send(
        connection: &mut SqliteConnection,
        txid: u8,
        inputs: &[[u8; 4]],
        expiry_height: u32,
    ) {
        let parsed = ParsedTransaction {
            inputs: inputs.iter().map(|input| input.to_vec()).collect(),
            ..parsed(txid, expiry_height)
        };
        reserve_parsed_transaction(
            &Network::Main,
            connection,
            ACCOUNT,
            &[],
            &parsed,
            OwnInputs::Required,
            at_tip(TIP),
        )
        .await
        .expect("reserve");
    }

    async fn insert_send_return(
        connection: &mut SqliteConnection,
        owner: u8,
        txid: u8,
        pool: u8,
        value: u64,
    ) {
        sqlx::query(
            "INSERT INTO pending_send_returns(account, owner_txid, txid, pool, value)
            VALUES (?1, ?2, ?3, ?4, ?5)",
        )
        .bind(ACCOUNT)
        .bind(vec![owner; 32])
        .bind(vec![txid; 32])
        .bind(pool)
        .bind(value as i64)
        .execute(connection)
        .await
        .expect("send return");
    }

    /// The change note a scan finds in a mined send.
    async fn insert_change_note(
        connection: &mut SqliteConnection,
        nullifier: &[u8],
        value: u64,
        height: u32,
    ) {
        sqlx::query(
            "INSERT INTO notes(height, account, pool, scope, nullifier, tx, value)
            VALUES (?1, ?2, 1, 1, ?3, 0, ?4)",
        )
        .bind(height)
        .bind(ACCOUNT)
        .bind(nullifier)
        .bind(value as i64)
        .execute(connection)
        .await
        .expect("change note");
    }

    /// What a scan of the block mining `txid` writes: the transaction and its spends of `inputs`.
    async fn mine(connection: &mut SqliteConnection, txid: u8, height: u32, inputs: &[[u8; 4]]) {
        let id_tx: i64 = sqlx::query_scalar(
            "INSERT INTO transactions(account, txid, height, time) VALUES (?1, ?2, ?3, 0)
            RETURNING id_tx",
        )
        .bind(ACCOUNT)
        .bind(vec![txid; 32])
        .bind(height)
        .fetch_one(&mut *connection)
        .await
        .expect("transaction");
        for input in inputs {
            sqlx::query(
                "INSERT INTO spends(id_note, height, account, pool, tx, value)
                SELECT id_note, ?2, account, pool, ?3, -value FROM notes
                WHERE account = ?1 AND nullifier = ?4",
            )
            .bind(ACCOUNT)
            .bind(height)
            .bind(id_tx)
            .bind(&input[..])
            .execute(&mut *connection)
            .await
            .expect("spend");
        }
    }

    /// A rewind to below `height`: whatever was scanned there goes, the reservations stay.
    async fn rewind_from(connection: &mut SqliteConnection, height: u32) {
        for table in ["spends", "transactions", "notes"] {
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "DELETE FROM {table} WHERE height >= ?1"
            )))
            .bind(height)
            .execute(&mut *connection)
            .await
            .expect("rewind");
        }
        set_sync_height(connection, ACCOUNT, height - 1).await;
    }

    async fn pool_balance(connection: &mut SqliteConnection, confirmations: u32) -> Balance {
        calculate_balance_breakdown(connection, ACCOUNT, confirmations)
            .await
            .expect("balance")
            .0[1]
    }

    fn balance(available: u64, locked: u64, change_pending: u64, value_pending: u64) -> Balance {
        Balance {
            available,
            locked,
            change_pending,
            value_pending,
        }
    }

    /// One confirmed note `A1` of 50 000 and a spare one of 7 000, synced to `NOW`.
    async fn sending_wallet() -> SqliteConnection {
        let mut connection = memory_db().await;
        set_sync_height(&mut connection, ACCOUNT, NOW).await;
        insert_note(&mut connection, ACCOUNT, &A1, 50_000, 80).await;
        insert_note(&mut connection, ACCOUNT, &[0x5e; 4], 7_000, 80).await;
        connection
    }

    #[tokio::test]
    async fn calculate_balance_breakdown_whole_send_shows_its_returns_instead_of_its_inputs() {
        let mut connection = sending_wallet().await;
        reserve_send(&mut connection, 1, &[A1], EXPIRY).await;
        insert_send_return(&mut connection, 1, 1, 1, 30_000).await;
        insert_send_return(&mut connection, 1, 1, 2, 5_000).await;

        let balances = calculate_balance_breakdown(&mut connection, ACCOUNT, 0)
            .await
            .expect("balance")
            .0;

        assert_eq!(balances[1], balance(7_000, 0, 30_000, 0));
        assert_eq!(balances[2], balance(0, 0, 5_000, 0));
    }

    #[tokio::test]
    async fn calculate_balance_breakdown_whole_send_of_a_young_input_counts_it_once() {
        let mut connection = memory_db().await;
        set_sync_height(&mut connection, ACCOUNT, NOW).await;
        insert_note(&mut connection, ACCOUNT, &A1, 50_000, NOW - 2).await;
        reserve_send(&mut connection, 1, &[A1], EXPIRY).await;
        insert_send_return(&mut connection, 1, 1, 1, 30_000).await;

        assert_eq!(
            pool_balance(&mut connection, 10).await,
            balance(0, 0, 30_000, 0)
        );
    }

    #[tokio::test]
    async fn calculate_balance_breakdown_send_without_returns_shows_its_inputs_as_before() {
        let mut connection = sending_wallet().await;
        insert_note(&mut connection, ACCOUNT, &A2, 20_000, NOW - 2).await;
        reserve_send(&mut connection, 1, &[A1, A2], EXPIRY).await;

        assert_eq!(
            pool_balance(&mut connection, 10).await,
            balance(7_000, 50_000, 0, 20_000)
        );
    }

    #[tokio::test]
    async fn calculate_balance_breakdown_mined_send_shows_its_change_note_once() {
        let mut connection = sending_wallet().await;
        reserve_send(&mut connection, 1, &[A1], EXPIRY).await;
        insert_send_return(&mut connection, 1, 1, 1, 30_000).await;

        mine(&mut connection, 1, NOW + 1, &[A1]).await;
        insert_change_note(&mut connection, &C, 30_000, NOW + 1).await;
        set_sync_height(&mut connection, ACCOUNT, NOW + 1).await;

        assert_eq!(
            pool_balance(&mut connection, 10).await,
            balance(7_000, 0, 30_000, 0)
        );
    }

    #[tokio::test]
    async fn calculate_balance_breakdown_send_in_a_block_before_its_spends_adds_nothing() {
        let mut connection = sending_wallet().await;
        reserve_send(&mut connection, 1, &[A1], EXPIRY).await;
        insert_send_return(&mut connection, 1, 1, 1, 30_000).await;

        mine(&mut connection, 1, NOW + 1, &[]).await;

        assert_eq!(
            pool_balance(&mut connection, 0).await,
            balance(7_000, 50_000, 0, 0)
        );
    }

    #[tokio::test]
    async fn calculate_balance_breakdown_mined_step_of_the_package_adds_nothing() {
        let mut connection = sending_wallet().await;
        reserve_send(&mut connection, 1, &[A1], EXPIRY).await;
        insert_send_return(&mut connection, 1, 2, 0, 30_000).await;

        mine(&mut connection, 2, NOW + 1, &[]).await;

        assert_eq!(
            pool_balance(&mut connection, 0).await,
            balance(7_000, 50_000, 0, 0)
        );
    }

    #[tokio::test]
    async fn calculate_balance_breakdown_rewound_send_shows_its_returns_pending_again() {
        let mut connection = sending_wallet().await;
        reserve_send(&mut connection, 1, &[A1], EXPIRY).await;
        insert_send_return(&mut connection, 1, 1, 1, 30_000).await;
        mine(&mut connection, 1, NOW + 1, &[A1]).await;
        insert_change_note(&mut connection, &C, 30_000, NOW + 1).await;
        set_sync_height(&mut connection, ACCOUNT, NOW + 1).await;

        rewind_from(&mut connection, NOW + 1).await;

        assert_eq!(
            pool_balance(&mut connection, 0).await,
            balance(7_000, 0, 30_000, 0)
        );
    }

    /// Send 1 spends `A1` for change `C`; once it is mined, send 2 spends `C` and `D` for 20 000.
    async fn chained_sends() -> SqliteConnection {
        let mut connection = sending_wallet().await;
        insert_note(&mut connection, ACCOUNT, &D, 40_000, 80).await;
        reserve_send(&mut connection, 1, &[A1], EXPIRY).await;
        insert_send_return(&mut connection, 1, 1, 1, 30_000).await;
        mine(&mut connection, 1, NOW + 1, &[A1]).await;
        insert_change_note(&mut connection, &C, 30_000, NOW + 1).await;
        set_sync_height(&mut connection, ACCOUNT, NOW + 1).await;
        reserve_send(&mut connection, 2, &[C, D], EXPIRY + 30).await;
        insert_send_return(&mut connection, 2, 2, 1, 20_000).await;
        connection
    }

    #[tokio::test]
    async fn calculate_balance_breakdown_chain_on_a_rewound_change_note_is_not_counted_twice() {
        let mut connection = chained_sends().await;
        let chained = pool_balance(&mut connection, 0).await;

        rewind_from(&mut connection, NOW + 1).await;

        assert_eq!(chained, balance(7_000, 0, 20_000, 0));
        assert_eq!(
            pool_balance(&mut connection, 0).await,
            balance(7_000, 40_000, 30_000, 0)
        );
    }

    #[tokio::test]
    async fn calculate_balance_breakdown_expired_first_send_of_a_chain_is_not_counted_twice() {
        let mut connection = chained_sends().await;
        rewind_from(&mut connection, NOW + 1).await;

        set_sync_height(&mut connection, ACCOUNT, EXPIRY).await;

        assert_eq!(
            pool_balance(&mut connection, 0).await,
            balance(57_000, 40_000, 0, 0)
        );
    }

    #[tokio::test]
    async fn calculate_balance_breakdown_input_spent_elsewhere_keeps_the_rest_locked_without_returns(
    ) {
        let mut connection = sending_wallet().await;
        insert_note(&mut connection, ACCOUNT, &A2, 20_000, 80).await;
        reserve_send(&mut connection, 1, &[A1, A2], EXPIRY).await;
        insert_send_return(&mut connection, 1, 1, 1, 30_000).await;

        mine(&mut connection, 9, NOW + 1, &[A1]).await;

        assert_eq!(
            pool_balance(&mut connection, 0).await,
            balance(7_000, 20_000, 0, 0)
        );
    }

    #[tokio::test]
    async fn calculate_balance_breakdown_returns_above_the_inputs_add_nothing() {
        let mut connection = sending_wallet().await;
        reserve_send(&mut connection, 1, &[A1], EXPIRY).await;
        insert_send_return(&mut connection, 1, 1, 1, 30_000).await;
        insert_send_return(&mut connection, 1, 2, 0, 20_001).await;

        assert_eq!(
            pool_balance(&mut connection, 0).await,
            balance(7_000, 50_000, 0, 0)
        );
    }

    #[tokio::test]
    async fn calculate_balance_breakdown_reservation_held_past_100_blocks_keeps_its_returns() {
        let mut connection = sending_wallet().await;
        reserve_send(&mut connection, 1, &[A1], 0).await;
        insert_send_return(&mut connection, 1, 1, 1, 30_000).await;
        let later = NOW + 101;
        let held_until: u32 = sqlx::query_scalar("SELECT expiry_height FROM pending_spend_inputs")
            .fetch_one(&mut connection)
            .await
            .expect("reservation");
        assert!(held_until > later);

        set_sync_height(&mut connection, ACCOUNT, later).await;
        merge_pending_txs(&mut connection, ACCOUNT, later)
            .await
            .expect("merge");

        assert_eq!(pending_row_counts(&mut connection, ACCOUNT).await, (1, 0));
        assert_eq!(
            pool_balance(&mut connection, 0).await,
            balance(7_000, 0, 30_000, 0)
        );
    }

    async fn send_return_owners(connection: &mut SqliteConnection) -> Vec<(Vec<u8>, Vec<u8>)> {
        sqlx::query_as(
            "SELECT owner_txid, txid FROM pending_send_returns ORDER BY owner_txid, txid",
        )
        .fetch_all(connection)
        .await
        .expect("send returns")
    }

    #[tokio::test]
    async fn release_reservation_drops_the_returns_of_the_send_and_of_the_steps_it_holds() {
        let mut connection = sending_wallet().await;
        insert_note(&mut connection, ACCOUNT, &A2, 20_000, 80).await;
        reserve_send(&mut connection, 1, &[A1], EXPIRY).await;
        insert_send_return(&mut connection, 1, 1, 1, 30_000).await;
        insert_send_return(&mut connection, 1, 2, 0, 10_000).await;
        reserve_send(&mut connection, 3, &[A2], EXPIRY).await;
        insert_send_return(&mut connection, 3, 3, 1, 5_000).await;

        assert!(release_reservation(&mut connection, ACCOUNT, &[1; 32], false).await);

        assert_eq!(
            send_return_owners(&mut connection).await,
            vec![(vec![3; 32], vec![3; 32])]
        );
    }

    #[tokio::test]
    async fn drop_settled_send_returns_keeps_the_rows_of_a_send_still_holding_inputs() {
        let mut connection = sending_wallet().await;
        reserve_send(&mut connection, 1, &[A1], EXPIRY).await;
        insert_send_return(&mut connection, 1, 1, 1, 30_000).await;
        insert_send_return(&mut connection, 5, 5, 1, 1_000).await;
        set_sync_height(&mut connection, ACCOUNT, EXPIRY + 1).await;

        drop_settled_send_returns(&mut connection, ACCOUNT, EXPIRY + 1)
            .await
            .expect("dropped");

        assert_eq!(
            send_return_owners(&mut connection).await,
            vec![(vec![1; 32], vec![1; 32])]
        );
    }

    #[tokio::test]
    async fn reserve_transaction_input_taken_from_an_expired_send_drops_its_returns() {
        let mut connection = sending_wallet().await;
        insert_note(&mut connection, ACCOUNT, &A2, 50_000, 80).await;
        reserve_send(&mut connection, 1, &[A1, A2], EXPIRY).await;
        insert_send_return(&mut connection, 1, 1, 1, 30_000).await;
        set_sync_height(&mut connection, ACCOUNT, EXPIRY + 1).await;

        reserve_send(&mut connection, 3, &[A1], EXPIRY + 30).await;

        assert_eq!(send_return_owners(&mut connection).await, vec![]);
    }

    #[tokio::test]
    async fn drop_settled_send_returns_reservation_expired_past_the_reorg_margin_drops_its_rows() {
        let mut connection = sending_wallet().await;
        reserve_send(&mut connection, 1, &[A1], EXPIRY).await;
        insert_send_return(&mut connection, 1, 1, 1, 30_000).await;

        let mut owners = vec![];
        for height in [EXPIRY + REORG_MARGIN - 1, EXPIRY + REORG_MARGIN] {
            set_sync_height(&mut connection, ACCOUNT, height).await;
            drop_settled_send_returns(&mut connection, ACCOUNT, height)
                .await
                .expect("dropped");
            owners.push(send_return_owners(&mut connection).await.len());
        }

        assert_eq!(owners, vec![1, 0]);
    }

    #[tokio::test]
    async fn drop_settled_send_returns_step_mined_past_the_reorg_margin_drops_the_whole_send() {
        let mut connection = sending_wallet().await;
        insert_note(&mut connection, ACCOUNT, &A2, 20_000, 80).await;
        reserve_send(&mut connection, 1, &[A1], EXPIRY).await;
        insert_send_return(&mut connection, 1, 1, 1, 30_000).await;
        insert_send_return(&mut connection, 1, 2, 0, 10_000).await;
        reserve_send(&mut connection, 3, &[A2], EXPIRY).await;
        insert_send_return(&mut connection, 3, 3, 1, 5_000).await;
        sqlx::query("INSERT INTO transactions(txid, height, account) VALUES (?1, 90, ?2)")
            .bind(vec![2u8; 32])
            .bind(ACCOUNT)
            .execute(&mut connection)
            .await
            .expect("mined");

        let mut owners = vec![];
        for height in [90 + REORG_MARGIN - 1, 90 + REORG_MARGIN] {
            drop_settled_send_returns(&mut connection, ACCOUNT, height)
                .await
                .expect("dropped");
            owners.push(send_return_owners(&mut connection).await);
        }

        assert_eq!(
            owners,
            vec![
                vec![
                    (vec![1; 32], vec![1; 32]),
                    (vec![1; 32], vec![2; 32]),
                    (vec![3; 32], vec![3; 32])
                ],
                vec![(vec![3; 32], vec![3; 32])]
            ]
        );
    }

    async fn restored_wallet() -> (SqliteConnection, u32) {
        let mut connection = memory_db().await;
        let account = crate::account::tests::restore(
            &mut connection,
            crate::account::tests::TEST_PHRASE,
            0,
            None,
        )
        .await
        .expect("restore");
        set_sync_height(&mut connection, account, NOW).await;
        (connection, account)
    }

    #[tokio::test]
    async fn record_send_returns_output_outside_the_money_range_records_nothing() {
        let (mut connection, account) = restored_wallet().await;
        let fvk = orchard::keys::FullViewingKey::from(
            crate::account::tests::test_usk(0)
                .orchard()
                .expect("orchard"),
        );
        let mut recorded = vec![];
        for value in [42_000, u64::MAX, zcash_protocol::value::MAX_MONEY + 1] {
            let (raw, _) = crate::net::tests::v6_zsa_tx_with_options(
                Some(&fvk),
                None,
                orchard::note::AssetBase::zatoshi(),
                value,
            );
            let txid = vec![value as u8; 32];
            record_send_returns(
                &mut connection,
                &Network::Main,
                account,
                &txid,
                &txid,
                &raw,
                None,
            )
            .await
            .expect("recorded");
            recorded.push(crate::pay::plan_tests::recorded_returns(&mut connection, account).await);
        }

        assert_eq!(recorded, vec![vec![(2, 42_000)]; 3]);
    }

    #[test]
    fn returns_by_pool_total_beyond_the_money_range_fails() {
        let note = |pool, value| MempoolNote {
            account: 0,
            name: String::new(),
            value,
            pool,
            scope: 1,
            diversifier: None,
            diversifier_index: None,
            address: None,
            memo: None,
        };
        let max = zcash_protocol::value::MAX_MONEY as i64;

        assert_eq!(
            returns_by_pool(vec![note(0, 3), note(2, 4), note(0, 5)]).expect("in range"),
            BTreeMap::from([(0, 8), (2, 4)])
        );
        assert!(returns_by_pool(vec![note(0, max), note(2, max)]).is_err());
    }

    #[tokio::test]
    async fn reserve_transaction_database_failure_reading_returns_fails() {
        let (mut connection, account) = restored_wallet().await;
        sqlx::query("DROP TABLE orchard_accounts")
            .execute(&mut connection)
            .await
            .expect("drop");
        let (raw, input) = transparent_transaction();
        insert_note(&mut connection, account, &input, 50, 80).await;

        let reserved = reserve_transaction(
            &Network::Main,
            &mut connection,
            account,
            &raw,
            OwnInputs::Required,
            at_tip(TIP),
        )
        .await;

        assert!(reserved.is_err());
        assert_eq!(pending_row_counts(&mut connection, account).await, (0, 0));
    }

    #[tokio::test]
    async fn reserve_transaction_undecodable_stored_key_reserves_without_returns() {
        for corrupt in [
            "UPDATE sapling_accounts SET xvk = x'010203' WHERE account = ?1",
            "UPDATE orchard_accounts SET xvk = zeroblob(96) WHERE account = ?1",
            "UPDATE transparent_address_accounts SET address = 'not an address' WHERE account = ?1",
        ] {
            let (mut connection, account) = restored_wallet().await;
            sqlx::query(sqlx::AssertSqlSafe(corrupt))
                .bind(account)
                .execute(&mut connection)
                .await
                .expect("corrupt");
            let (raw, input) = transparent_transaction();
            insert_note(&mut connection, account, &input, 50, 80).await;

            reserve_transaction(
                &Network::Main,
                &mut connection,
                account,
                &raw,
                OwnInputs::Required,
                at_tip(TIP),
            )
            .await
            .expect(corrupt);

            assert_eq!(
                pending_row_counts(&mut connection, account).await,
                (1, 1),
                "{corrupt}"
            );
            assert_eq!(
                crate::pay::plan_tests::recorded_returns(&mut connection, account).await,
                vec![],
                "{corrupt}"
            );
        }
    }
}
