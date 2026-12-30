//! Payments to others the app signs: kept and resent until they are mined or proven never mined.
use anyhow::Result;
use sqlx::SqliteConnection;

use crate::account::asset_display;
use crate::api::{account::Tx, coin::Network, pay::DEFAULT_CONFIRMATIONS};
use crate::db::{get_sync_height, logical_pool};
use crate::net::BroadcastOutcome;
use crate::pay::plan::transaction_id;
use crate::pay::reserve::{
    parse_transaction, release_reservation, reserve_and_send, reserve_for_delivery,
    reserve_parsed_transaction, send_reserved, OwnInputs, ParsedTransaction,
};
use crate::pay::zip320::{reserve_payment, track_payments, FollowUp};
use crate::sync::Lookups;
use crate::Client;

/// Who a send pays and the amount they receive as signed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SendSummary {
    pub recipients: Vec<String>,
    pub amount: u64,
}

/// A send that was proven never mined, as its summary recorded it at the reservation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FailedSend {
    pub txid: Vec<u8>,
    pub height: u32,
    pub time: u32,
    pub recipients: Vec<String>,
    pub amount: u64,
    pub source_pool: u8,
}

/// The history record `id` of a failed send: what it would have taken from its source pool.
impl From<(u32, FailedSend)> for Tx {
    fn from((id, send): (u32, FailedSend)) -> Self {
        let value = -(send.amount as i64);
        Tx {
            id,
            txid: send.txid,
            height: send.height,
            time: send.time,
            value,
            tpe: None,
            category: None,
            zsa_value: 0,
            asset_id: None,
            asset_display: asset_display(None, None, None),
            price: None,
            memo: None,
            is_user_memo: false,
            contact_name: None,
            fee: 0,
            total_received: 0,
            is_change: false,
            recipient: send.recipients.into_iter().next(),
            pool_values: vec![(send.source_pool, value)],
            failed: true,
            missing_details: None,
        }
    }
}

/// Reserves `raw` and returns its txid. With a summary and an expiry the send is kept for delivery
/// and the reservation reads no tip; otherwise it is reserved as raw bytes are. A TEX payment's
/// two steps are always kept, and its id is the child's txid.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn reserve_package(
    network: &Network,
    connection: &mut SqliteConnection,
    account: u32,
    raw: &[u8],
    follow_up: Option<&FollowUp>,
    summary: Option<SendSummary>,
    time: u32,
    chain_tip: impl AsyncFnOnce() -> Result<u32>,
) -> Result<String> {
    if let Some(follow_up) = follow_up {
        return reserve_payment(network, connection, account, raw, follow_up, time).await;
    }
    let parsed = parse_transaction(raw)?;
    match summary.filter(|_| parsed.expiry_height != 0) {
        Some(summary) => {
            reserve_for_delivery(
                network,
                connection,
                account,
                raw,
                &parsed,
                Some(&summary),
                time,
            )
            .await?
        }
        None => {
            reserve_parsed_transaction(
                network,
                connection,
                account,
                raw,
                &parsed,
                OwnInputs::Required,
                chain_tip,
            )
            .await?
        }
    }
    transaction_id(raw)
}

/// Reserves and sends `raw`, then a TEX payment's child at once. A kept send is reported `Queued`
/// unless the node accepted it or refused it for good, so an unanswered Send never invites the user
/// to pay twice. The child's answer never changes the result: the user is told about the parent.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn broadcast_package(
    network: &Network,
    connection: &mut SqliteConnection,
    connect: impl AsyncFnOnce() -> Result<Client>,
    account: u32,
    height: u32,
    raw: &[u8],
    follow_up: Option<&FollowUp>,
    summary: Option<SendSummary>,
    time: u32,
) -> Result<BroadcastOutcome> {
    let parsed = parse_transaction(raw)?;
    let txid = match (follow_up, summary.filter(|_| parsed.expiry_height != 0)) {
        (Some(follow_up), _) => {
            reserve_payment(network, connection, account, raw, follow_up, time).await?
        }
        (None, Some(summary)) => {
            reserve_for_delivery(
                network,
                connection,
                account,
                raw,
                &parsed,
                Some(&summary),
                time,
            )
            .await?;
            transaction_id(raw)?
        }
        (None, None) => {
            let mut client = connect().await?;
            return reserve_and_send(
                network,
                connection,
                &mut client,
                account,
                height,
                raw,
                OwnInputs::Required,
            )
            .await;
        }
    };
    let child = follow_up.and_then(|follow_up| follow_up.child.as_deref());
    let sent = async {
        let mut client = connect().await?;
        let sent = send_reserved(
            network,
            connection,
            &mut client,
            account,
            height,
            raw,
            false,
        )
        .await;
        let released = sent.as_ref().is_ok_and(|outcome| outcome.inputs_released);
        if let (Some(child), false) = (child, released) {
            if let Err(error) = send_reserved(
                network,
                connection,
                &mut client,
                account,
                height,
                child,
                true,
            )
            .await
            {
                tracing::debug!(account, kind = %error_kind(&error), "TEX child not sent yet");
            }
        }
        sent
    }
    .await;
    match sent {
        Ok(outcome) if outcome.inputs_released => Ok(outcome),
        Ok(outcome) if outcome.error_code == 0 => Ok(BroadcastOutcome {
            message: txid,
            ..outcome
        }),
        sent => Ok(BroadcastOutcome {
            sapling_frozen: sent.is_ok_and(|outcome| outcome.sapling_frozen),
            ..BroadcastOutcome::queued(txid)
        }),
    }
}

/// Runs after every sync pass: resends kept sends that can still be mined, and turns those proven
/// never mined into failed records.
pub(crate) async fn deliver_kept_sends(
    network: &Network,
    connection: &mut SqliteConnection,
    client: &mut Client,
    account: u32,
    tip: u32,
    lookups: &Lookups,
    now: i64,
) -> Result<()> {
    forget_failures_since_mined(connection, account).await?;
    track_payments(network, connection, client, account, tip, lookups).await?;
    let kept = unmined_kept_sends(connection, account).await?;
    let scanned = get_sync_height(&mut *connection, account)
        .await?
        .unwrap_or_default();
    for raw in kept {
        let parsed = parse_transaction(&raw)?;
        // A refusal earlier in this pass releases a TEX parent's child with it.
        if !is_delivered(connection, account, &parsed.txid).await? {
            continue;
        }
        if tip < parsed.expiry_height {
            if let Err(error) =
                send_reserved(network, connection, client, account, tip, &raw, true).await
            {
                tracing::debug!(account, kind = %error_kind(&error), "Kept send not resent");
            }
        } else if never_mined(connection, account, &parsed, scanned, now).await? {
            release_reservation(connection, account, &parsed.txid, true).await;
        }
    }
    Ok(())
}

/// What failed, for a log line: an error's text can carry what a server echoed back.
pub(crate) fn error_kind(error: &anyhow::Error) -> String {
    match error.downcast_ref::<tonic::Status>() {
        Some(status) => format!("{:?}", status.code()),
        None => "other".to_string(),
    }
}

/// The chain wins over a failed record: a deep reorg can still mine its transaction.
async fn forget_failures_since_mined(
    connection: &mut SqliteConnection,
    account: u32,
) -> Result<()> {
    sqlx::query(
        "DELETE FROM failed_sends
        WHERE account = ?1 AND txid IN (SELECT txid FROM transactions WHERE account = ?1)",
    )
    .bind(account)
    .execute(connection)
    .await?;
    Ok(())
}

/// Raw bytes of the kept sends not in the main chain, in reservation order.
async fn unmined_kept_sends(
    connection: &mut SqliteConnection,
    account: u32,
) -> Result<Vec<Vec<u8>>> {
    let kept = sqlx::query_scalar(
        "SELECT raw FROM pending_txs p
        WHERE account = ?1 AND deliver
            AND NOT EXISTS (SELECT 1 FROM transactions t WHERE t.account = ?1 AND t.txid = p.txid)
        ORDER BY id_pending_tx",
    )
    .bind(account)
    .fetch_all(connection)
    .await?;
    Ok(kept)
}

/// Every own input was observed by a scan `DEFAULT_CONFIRMATIONS` past the last block that could
/// mine the transaction. An ephemeral input is observed only by its own check, made due here.
async fn never_mined(
    connection: &mut SqliteConnection,
    account: u32,
    parsed: &ParsedTransaction,
    scanned: u32,
    now: i64,
) -> Result<bool> {
    let proof_height = parsed.expiry_height + DEFAULT_CONFIRMATIONS;
    if scanned < proof_height {
        return Ok(false);
    }
    let mut own = false;
    let mut observed = true;
    for input in &parsed.inputs {
        // A padded bundle's dummy spends are no note of the wallet.
        if !is_own_input(connection, account, &parsed.txid, input).await? {
            continue;
        }
        own = true;
        make_ephemeral_check_due(connection, account, input, proof_height, now).await?;
        observed &= observed_since(connection, account, input, proof_height).await?;
    }
    Ok(own && observed)
}

/// A note of the account, or an input the send claimed when it was reserved.
async fn is_own_input(
    connection: &mut SqliteConnection,
    account: u32,
    txid: &[u8],
    input: &[u8],
) -> Result<bool> {
    let own = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM notes WHERE account = ?1 AND nullifier = ?3)
            OR EXISTS (SELECT 1 FROM pending_spend_inputs
                WHERE account = ?1 AND owner_txid = ?2 AND nullifier = ?3)",
    )
    .bind(account)
    .bind(txid)
    .bind(input)
    .fetch_one(connection)
    .await?;
    Ok(own)
}

/// Schedules the check of an input's ephemeral address now, unless one already covers `height`.
async fn make_ephemeral_check_due(
    connection: &mut SqliteConnection,
    account: u32,
    input: &[u8],
    height: u32,
    now: i64,
) -> Result<()> {
    sqlx::query(
        "UPDATE transparent_address_accounts SET next_check_time = ?4
        WHERE scope = 2 AND COALESCE(checked_height, 0) < ?3
            AND id_taddress IN (SELECT taddress FROM notes WHERE account = ?1 AND nullifier = ?2)",
    )
    .bind(account)
    .bind(input)
    .bind(height)
    .bind(now)
    .execute(connection)
    .await?;
    Ok(())
}

/// Whether a scan at or past `height` saw the input's note: the sync for most notes, the
/// address's own check for an ephemeral one, the address's own history walk for a post-quantum one.
async fn observed_since(
    connection: &mut SqliteConnection,
    account: u32,
    input: &[u8],
    height: u32,
) -> Result<bool> {
    let unobserved: Option<bool> = sqlx::query_scalar(
        "SELECT COALESCE(ta.scope = 2 AND COALESCE(ta.checked_height, 0) < ?3
            OR ta.scope = 3 AND COALESCE(ta.backfilled_height, 0) < ?3, FALSE)
        FROM notes n LEFT JOIN transparent_address_accounts ta ON ta.id_taddress = n.taddress
        WHERE n.account = ?1 AND n.nullifier = ?2",
    )
    .bind(account)
    .bind(input)
    .bind(height)
    .fetch_optional(connection)
    .await?;
    Ok(unobserved == Some(false))
}

pub(crate) async fn is_delivered(
    connection: &mut SqliteConnection,
    account: u32,
    txid: &[u8],
) -> Result<bool> {
    let delivered = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pending_txs WHERE account = ? AND txid = ? AND deliver)",
    )
    .bind(account)
    .bind(txid)
    .fetch_one(connection)
    .await?;
    Ok(delivered)
}

/// Marks a just reserved send for delivery; its source pool is the one its inputs draw most from.
pub(crate) async fn store(
    connection: &mut SqliteConnection,
    account: u32,
    txid: &[u8],
    raw: &[u8],
    summary: Option<&SendSummary>,
    time: u32,
) -> Result<()> {
    let recipients = summary
        .map(|summary| serde_json::to_string(&summary.recipients))
        .transpose()?;
    let query = format!(
        "UPDATE pending_txs SET deliver = TRUE, raw = ?3, recipients = ?4, amount = ?5, time = ?6,
            source_pool = (SELECT {} AS logical FROM pending_spend_inputs p
                JOIN notes n ON n.account = p.account AND n.nullifier = p.nullifier
                WHERE p.account = ?1 AND p.owner_txid = ?2
                GROUP BY logical ORDER BY SUM(n.value) DESC, logical LIMIT 1)
        WHERE account = ?1 AND txid = ?2",
        logical_pool()
    );
    // Interpolates only the SQL constants above; values are bound. The alias must not be a
    // column name: SQLite resolves GROUP BY to the column first.
    sqlx::query(sqlx::AssertSqlSafe(query))
        .bind(account)
        .bind(txid)
        .bind(raw)
        .bind(recipients)
        .bind(summary.map(|summary| summary.amount as i64))
        .bind(time)
        .execute(connection)
        .await?;
    Ok(())
}

/// Keeps a delivered send that will never be mined as a failed record; any other send, and a TEX
/// parent (its child carries the payment), leaves none.
pub(crate) async fn record_failure(
    connection: &mut SqliteConnection,
    account: u32,
    txid: &[u8],
) -> Result<()> {
    sqlx::query(
        "INSERT INTO failed_sends(account, txid, height, time, recipients, amount, source_pool)
        SELECT account, txid, height, time, recipients, amount, source_pool FROM pending_txs
        WHERE account = ?1 AND txid = ?2 AND deliver AND recipients IS NOT NULL
        ON CONFLICT DO NOTHING",
    )
    .bind(account)
    .bind(txid)
    .execute(connection)
    .await?;
    Ok(())
}

/// The account's failed sends with their history ids, oldest first. A failed TEX payment whose
/// parent was mined is dated by the parent. Ids count down from the top of a JVM `Int`, away from
/// the ids of transactions.
pub async fn failed_sends(
    connection: &mut SqliteConnection,
    account: u32,
) -> Result<Vec<(u32, FailedSend)>> {
    let rows: Vec<(u32, Vec<u8>, u32, u32, String, i64, u8)> = sqlx::query_as(
        "SELECT ?2 - f.rowid, f.txid, COALESCE(t.height, f.height),
            COALESCE(NULLIF(t.time, 0), f.time), f.recipients,
            f.amount, f.source_pool
        FROM failed_sends f
        LEFT JOIN zip320_payments p ON p.account = f.account AND p.child_txid = f.txid
        LEFT JOIN transactions t ON t.account = f.account AND t.txid = p.parent_txid
        WHERE f.account = ?1 ORDER BY f.rowid",
    )
    .bind(account)
    .bind(i32::MAX)
    .fetch_all(connection)
    .await?;
    rows.into_iter()
        .map(
            |(id, txid, height, time, recipients, amount, source_pool)| {
                let send = FailedSend {
                    txid,
                    height,
                    time,
                    recipients: serde_json::from_str(&recipients)?,
                    amount: amount as u64,
                    source_pool,
                };
                Ok((id, send))
            },
        )
        .collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::budget::merge_pending_txs;
    use crate::db::{
        delete_account, fetch_txs,
        tests::{insert_scoped_taddress, memory_db, ACCOUNT},
    };
    use crate::net::BroadcastStatus;
    use crate::pay::plan_tests::{BroadcastReply, LookupReply, ScriptedServer};
    use crate::pay::pool::PQ_SOURCE;
    use crate::pay::reserve::{
        reserve_and_send, reserve_transaction,
        tests::{
            at_tip, insert_note_in_pool, padded_spend_transaction, pending_row_counts,
            set_sync_height, spend_transaction, BRANCH_ID_REJECTION, BRANCH_OVER_TIP,
            SAPLING_FROZEN,
        },
    };
    use crate::pq::PQ_SCOPE;
    use crate::sync::{tests::public, trim_sync_data};
    use std::sync::{Arc, Mutex};

    /// The account's scanned height: below the tip at which NU6.3, the branch of every test send,
    /// is over for good.
    pub(crate) const SCANNED: u32 = BRANCH_OVER_TIP - 30;
    /// Still mineable at `BRANCH_OVER_TIP`.
    pub(crate) const EXPIRY: u32 = BRANCH_OVER_TIP + 10;
    /// Past what a raw reservation at `SCANNED` would hold the inputs for.
    const FAR_EXPIRY: u32 = SCANNED + 200;
    /// The first height a scan proves a send expiring at `EXPIRY` never mined.
    pub(crate) const PROOF: u32 = EXPIRY + DEFAULT_CONFIRMATIONS;
    pub(crate) const TIME: u32 = 1_800_000_000;
    pub(crate) const NOW: i64 = 1_800_000_100;
    pub(crate) const DEFINITIVE: BroadcastReply = BroadcastReply::Verdict(-25, BRANCH_ID_REJECTION);
    pub(crate) const BUSY: BroadcastReply = BroadcastReply::Verdict(-26, "mempool full");

    fn summary() -> SendSummary {
        SendSummary {
            recipients: vec!["t1recipient".to_string()],
            amount: 40_000,
        }
    }

    pub(crate) async fn wallet() -> SqliteConnection {
        let mut connection = memory_db().await;
        set_sync_height(&mut connection, ACCOUNT, SCANNED).await;
        connection
    }

    /// A send spending own notes worth `values`, one per pool listed, from outpoints `[prevout..]`.
    async fn own_send(
        connection: &mut SqliteConnection,
        prevout: u8,
        expiry_height: u32,
        notes: &[(u8, u64)],
    ) -> Vec<u8> {
        let prevouts: Vec<u8> = (0..notes.len() as u8).map(|i| prevout + i).collect();
        let (raw, inputs) = spend_transaction(&prevouts, expiry_height);
        for (input, (pool, value)) in inputs.iter().zip(notes) {
            insert_note_in_pool(connection, ACCOUNT, input, *value, SCANNED - 10, *pool).await;
        }
        raw
    }

    async fn reserved_send(connection: &mut SqliteConnection, prevout: u8, expiry: u32) -> Vec<u8> {
        let raw = own_send(connection, prevout, expiry, &[(1, 50_000)]).await;
        reserve_kept(connection, &raw).await;
        raw
    }

    pub(crate) async fn reserve_kept(connection: &mut SqliteConnection, raw: &[u8]) -> String {
        reserve_package(
            &Network::Main,
            connection,
            ACCOUNT,
            raw,
            None,
            Some(summary()),
            TIME,
            async || anyhow::bail!("no network"),
        )
        .await
        .expect("reserve")
    }

    fn internal_txid(raw: &[u8]) -> Vec<u8> {
        parse_transaction(raw).expect("parse").txid
    }

    async fn held_until(connection: &mut SqliteConnection, raw: &[u8]) -> u32 {
        sqlx::query_scalar("SELECT expiry_height FROM pending_spend_inputs WHERE nullifier = ?")
            .bind(&parse_transaction(raw).expect("parse").inputs[0])
            .fetch_one(connection)
            .await
            .expect("claim")
    }

    pub(crate) async fn kept_raws(connection: &mut SqliteConnection) -> Vec<Vec<u8>> {
        sqlx::query_scalar("SELECT raw FROM pending_txs WHERE deliver ORDER BY id_pending_tx")
            .fetch_all(connection)
            .await
            .expect("kept sends")
    }

    pub(crate) async fn failed(connection: &mut SqliteConnection) -> Vec<FailedSend> {
        failed_sends(connection, ACCOUNT)
            .await
            .expect("failed sends")
            .into_iter()
            .map(|(_, send)| send)
            .collect()
    }

    fn failed_record(raw: &[u8], source_pool: u8) -> FailedSend {
        FailedSend {
            txid: internal_txid(raw),
            height: SCANNED,
            time: TIME,
            recipients: summary().recipients,
            amount: summary().amount,
            source_pool,
        }
    }

    async fn mine(connection: &mut SqliteConnection, raw: &[u8], height: u32) {
        sqlx::query("INSERT INTO transactions(txid, height, account) VALUES (?, ?, ?)")
            .bind(internal_txid(raw))
            .bind(height)
            .bind(ACCOUNT)
            .execute(connection)
            .await
            .expect("mined");
    }

    /// One sync pass's delivery step with the chain tip at `tip`.
    pub(crate) async fn pass(connection: &mut SqliteConnection, server: &ScriptedServer, tip: u32) {
        deliver_kept_sends(
            &Network::Main,
            connection,
            &mut server.client(),
            ACCOUNT,
            tip,
            &public(),
            NOW,
        )
        .await
        .expect("delivery pass");
    }

    pub(crate) fn server(reply: BroadcastReply) -> ScriptedServer {
        ScriptedServer::new(&[BRANCH_OVER_TIP], reply)
    }

    #[tokio::test]
    async fn reserve_package_with_summary_holds_until_the_signed_expiry_without_a_network_call() {
        let mut connection = wallet().await;
        let raw = own_send(&mut connection, 1, FAR_EXPIRY, &[(1, 50_000)]).await;

        let txid = reserve_kept(&mut connection, &raw).await;

        assert_eq!(txid, transaction_id(&raw).expect("txid"));
        assert_eq!(held_until(&mut connection, &raw).await, FAR_EXPIRY);
        assert_eq!(kept_raws(&mut connection).await, vec![raw]);
    }

    #[tokio::test]
    async fn reserve_package_without_summary_or_expiry_is_reserved_as_raw_bytes_and_never_resent() {
        for (expiry, summary) in [(0, Some(summary())), (FAR_EXPIRY, None)] {
            let mut connection = wallet().await;
            let raw = own_send(&mut connection, 1, expiry, &[(1, 50_000)]).await;

            reserve_package(
                &Network::Main,
                &mut connection,
                ACCOUNT,
                &raw,
                None,
                summary,
                TIME,
                at_tip(SCANNED),
            )
            .await
            .expect("reserve");
            let server = server(BUSY);
            pass(&mut connection, &server, SCANNED).await;

            let case = format!("expiry {expiry}");
            assert_eq!(
                held_until(&mut connection, &raw).await,
                SCANNED + 131,
                "{case}"
            );
            assert!(kept_raws(&mut connection).await.is_empty(), "{case}");
            assert!(server.posted().is_empty(), "{case}");
        }
    }

    #[tokio::test]
    async fn reserve_transaction_raw_bytes_of_a_kept_send_keep_its_claim_and_hold() {
        let mut connection = wallet().await;
        let raw = reserved_send(&mut connection, 1, FAR_EXPIRY).await;

        reserve_transaction(
            &Network::Main,
            &mut connection,
            ACCOUNT,
            &raw,
            OwnInputs::Required,
            at_tip(SCANNED),
        )
        .await
        .expect("raw retry");

        assert_eq!(held_until(&mut connection, &raw).await, FAR_EXPIRY);
        assert_eq!(kept_raws(&mut connection).await, vec![raw]);
    }

    #[tokio::test]
    async fn reserve_and_send_definitive_refusal_of_a_kept_send_records_it_failed() {
        let mut connection = wallet().await;
        let raw = reserved_send(&mut connection, 1, EXPIRY).await;

        let outcome = reserve_and_send(
            &Network::Main,
            &mut connection,
            &mut server(DEFINITIVE).client(),
            ACCOUNT,
            SCANNED,
            &raw,
            OwnInputs::Required,
        )
        .await
        .expect("a verdict");

        assert_eq!(outcome.status, BroadcastStatus::Rejected);
        assert!(outcome.inputs_released);
        assert_eq!(pending_row_counts(&mut connection, ACCOUNT).await, (0, 0));
        assert_eq!(failed(&mut connection).await, vec![failed_record(&raw, 1)]);
    }

    /// A kept send broadcast at Send; `connected` false when no client can be created.
    async fn send_now(
        connection: &mut SqliteConnection,
        server: ScriptedServer,
        connected: bool,
    ) -> (Vec<u8>, BroadcastOutcome) {
        let raw = own_send(connection, 1, EXPIRY, &[(1, 50_000)]).await;
        let outcome = broadcast_package(
            &Network::Main,
            connection,
            async || match connected {
                true => Ok(server.client()),
                false => anyhow::bail!("no connection"),
            },
            ACCOUNT,
            SCANNED,
            &raw,
            None,
            Some(summary()),
            TIME,
        )
        .await
        .expect("an outcome");
        (raw, outcome)
    }

    #[tokio::test]
    async fn broadcast_package_definitive_refusal_at_send_is_rejected_released_and_not_recorded() {
        let mut connection = wallet().await;

        let (_, outcome) = send_now(&mut connection, server(DEFINITIVE), true).await;

        assert_eq!(outcome.status, BroadcastStatus::Rejected);
        assert_eq!(outcome.message, BRANCH_ID_REJECTION);
        assert!(outcome.inputs_released);
        assert_eq!(pending_row_counts(&mut connection, ACCOUNT).await, (0, 0));
        assert!(failed(&mut connection).await.is_empty());
    }

    #[tokio::test]
    async fn broadcast_package_anything_but_a_definitive_refusal_keeps_the_send() {
        let unreadable_tip = ScriptedServer::scripted(&[None], DEFINITIVE);
        for (case, server, connected, status) in [
            (
                "accepted",
                server(BroadcastReply::Verdict(0, "ok")),
                true,
                BroadcastStatus::Accepted,
            ),
            ("refused", server(BUSY), true, BroadcastStatus::Queued),
            (
                "transport",
                server(BroadcastReply::TransportFailure),
                true,
                BroadcastStatus::Queued,
            ),
            (
                "tip unreadable",
                unreadable_tip,
                true,
                BroadcastStatus::Queued,
            ),
            ("no client", server(BUSY), false, BroadcastStatus::Queued),
        ] {
            let mut connection = wallet().await;

            let (raw, outcome) = send_now(&mut connection, server, connected).await;

            assert_eq!(outcome.status, status, "{case}");
            assert_eq!(
                outcome.message,
                transaction_id(&raw).expect("txid"),
                "{case}"
            );
            assert!(!outcome.inputs_released, "{case}");
            assert_eq!(kept_raws(&mut connection).await, vec![raw], "{case}");
        }
    }

    #[tokio::test]
    async fn broadcast_package_sapling_frozen_refusal_keeps_the_send_and_reports_the_reason() {
        let mut connection = wallet().await;
        let frozen = server(BroadcastReply::Verdict(-25, SAPLING_FROZEN));

        let (raw, outcome) = send_now(&mut connection, frozen, true).await;

        assert!(outcome.sapling_frozen);
        assert_eq!(outcome.status, BroadcastStatus::Queued);
        assert_eq!(outcome.message, transaction_id(&raw).expect("txid"));
        assert!(!outcome.inputs_released);
        assert_eq!(pending_row_counts(&mut connection, ACCOUNT).await, (1, 1));
        assert_eq!(kept_raws(&mut connection).await, vec![raw]);
    }

    #[tokio::test]
    async fn broadcast_package_any_other_answer_is_not_sapling_frozen() {
        let orchard_frozen =
            "transaction has Orchard components, but the Orchard pool is frozen from height 3800000";
        for (case, reply, connected) in [
            ("accepted", BroadcastReply::Verdict(0, "ok"), true),
            ("busy", BUSY, true),
            ("connection lost", BroadcastReply::TransportFailure, true),
            ("no client", BUSY, false),
            ("wrong branch id", DEFINITIVE, true),
            (
                "orchard frozen",
                BroadcastReply::Verdict(-25, orchard_frozen),
                true,
            ),
        ] {
            let mut connection = wallet().await;

            let (_, outcome) = send_now(&mut connection, server(reply), connected).await;

            assert!(!outcome.sapling_frozen, "{case}");
        }
    }

    #[tokio::test]
    async fn deliver_kept_sends_resends_each_unmined_send_once_in_reservation_order() {
        let mut connection = wallet().await;
        let first = reserved_send(&mut connection, 1, EXPIRY + 1).await;
        let second = reserved_send(&mut connection, 2, EXPIRY).await;
        let server = server(BUSY);

        pass(&mut connection, &server, BRANCH_OVER_TIP).await;

        assert_eq!(server.posted(), vec![first.clone(), second.clone()]);
        assert_eq!(kept_raws(&mut connection).await, vec![first, second]);
    }

    #[tokio::test]
    async fn finish_ingest_and_deliver_details_not_found_still_resends_at_an_unchanged_tip() {
        let mut connection = wallet().await;
        let raw = reserved_send(&mut connection, 1, EXPIRY).await;
        let stuck = [0xD7u8; 32];
        sqlx::query(
            "INSERT INTO transactions(account, txid, height, time, value, details)
            VALUES (?1, ?2, ?3, 0, 0, FALSE)",
        )
        .bind(ACCOUNT)
        .bind(stuck.to_vec())
        .bind(SCANNED)
        .execute(&mut connection)
        .await
        .expect("transaction pending its details");
        let server = server(BUSY);
        server.answer_lookup(&stuck, LookupReply::NotFound);
        let (_cancel, mut rx_cancel) = tokio::sync::broadcast::channel(1);

        let mut synced = vec![];
        for _ in 0..2 {
            let result = crate::sync::finish_ingest_and_deliver(
                &Network::Main,
                &mut connection,
                &mut server.client(),
                "details-not-found",
                &[ACCOUNT],
                BRANCH_OVER_TIP,
                false,
                &mut public(),
                NOW,
                &mut rx_cancel,
            )
            .await;
            synced.push(result.is_ok());
        }

        assert_eq!(synced, vec![false, false]);
        assert_eq!(server.posted(), vec![raw.clone(), raw.clone()]);
        assert_eq!(kept_raws(&mut connection).await, vec![raw]);
    }

    #[tokio::test]
    async fn deliver_kept_sends_tip_at_the_deadline_stops_resending() {
        let mut connection = wallet().await;
        let raw = reserved_send(&mut connection, 1, EXPIRY).await;
        let server = server(BUSY);

        pass(&mut connection, &server, EXPIRY).await;

        assert!(server.posted().is_empty());
        assert_eq!(kept_raws(&mut connection).await, vec![raw]);
    }

    #[tokio::test]
    async fn deliver_kept_sends_definitive_refusal_records_the_send_failed() {
        let mut connection = wallet().await;
        let raw = own_send(&mut connection, 1, EXPIRY, &[(1, 30_000), (2, 60_000)]).await;
        reserve_kept(&mut connection, &raw).await;

        pass(&mut connection, &server(DEFINITIVE), BRANCH_OVER_TIP).await;

        assert_eq!(pending_row_counts(&mut connection, ACCOUNT).await, (0, 0));
        assert_eq!(failed(&mut connection).await, vec![failed_record(&raw, 2)]);
    }

    #[tokio::test]
    async fn deliver_kept_sends_mined_send_is_resent_again_after_a_reorg_rolls_it_back() {
        let mut connection = wallet().await;
        let raw = reserved_send(&mut connection, 1, EXPIRY).await;
        mine(&mut connection, &raw, SCANNED + 1).await;
        let server = server(BUSY);

        pass(&mut connection, &server, BRANCH_OVER_TIP).await;
        let while_mined = server.posted();
        trim_sync_data(&mut connection, ACCOUNT, SCANNED)
            .await
            .expect("reorg");
        pass(&mut connection, &server, BRANCH_OVER_TIP).await;

        assert!(while_mined.is_empty());
        assert_eq!(server.posted(), vec![raw]);
    }

    async fn spend_by_another_transaction(connection: &mut SqliteConnection, raw: &[u8]) {
        let input = &parse_transaction(raw).expect("parse").inputs[0];
        sqlx::query(
            "INSERT INTO transactions(id_tx, txid, height, account) VALUES (77, x'77', ?, ?)",
        )
        .bind(EXPIRY + 1)
        .bind(ACCOUNT)
        .execute(&mut *connection)
        .await
        .expect("other transaction");
        sqlx::query(
            "INSERT INTO spends(id_note, height, account, pool, tx, value)
            SELECT id_note, ?, account, pool, 77, -value FROM notes WHERE nullifier = ?",
        )
        .bind(EXPIRY + 1)
        .bind(input)
        .execute(connection)
        .await
        .expect("spend");
    }

    #[tokio::test]
    async fn deliver_kept_sends_inputs_scanned_past_the_deadline_records_the_send_failed() {
        for spent_elsewhere in [false, true] {
            let mut connection = wallet().await;
            let raw = reserved_send(&mut connection, 1, EXPIRY).await;
            if spent_elsewhere {
                spend_by_another_transaction(&mut connection, &raw).await;
            }
            set_sync_height(&mut connection, ACCOUNT, PROOF).await;

            pass(&mut connection, &server(BUSY), PROOF).await;

            let case = format!("spent elsewhere {spent_elsewhere}");
            assert_eq!(
                failed(&mut connection).await,
                vec![failed_record(&raw, 1)],
                "{case}"
            );
            assert_eq!(
                pending_row_counts(&mut connection, ACCOUNT).await,
                (0, 0),
                "{case}"
            );
        }
    }

    #[tokio::test]
    async fn deliver_kept_sends_without_proof_waits() {
        for (case, scanned, input_known) in [
            ("scan short of the margin", PROOF - 1, true),
            ("input not observed", PROOF, false),
        ] {
            let mut connection = wallet().await;
            let raw = reserved_send(&mut connection, 1, EXPIRY).await;
            if !input_known {
                sqlx::query("DELETE FROM notes")
                    .execute(&mut connection)
                    .await
                    .expect("rewound note");
            }
            set_sync_height(&mut connection, ACCOUNT, scanned).await;

            pass(&mut connection, &server(BUSY), scanned).await;

            assert!(failed(&mut connection).await.is_empty(), "{case}");
            assert_eq!(kept_raws(&mut connection).await, vec![raw], "{case}");
        }
    }

    async fn ephemeral_check_state(
        connection: &mut SqliteConnection,
    ) -> (Option<i64>, Option<u32>) {
        sqlx::query_as(
            "SELECT next_check_time, checked_height FROM transparent_address_accounts
            WHERE id_taddress = 5",
        )
        .fetch_one(connection)
        .await
        .expect("ephemeral row")
    }

    #[tokio::test]
    async fn deliver_kept_sends_ephemeral_input_is_proven_by_a_check_due_past_the_deadline() {
        let mut connection = wallet().await;
        let raw = reserved_send(&mut connection, 1, EXPIRY).await;
        insert_scoped_taddress(&mut connection, 5, 2, 0, "t1ephemeral").await;
        sqlx::query("UPDATE notes SET taddress = 5")
            .execute(&mut connection)
            .await
            .expect("ephemeral note");

        set_sync_height(&mut connection, ACCOUNT, PROOF - 1).await;
        pass(&mut connection, &server(BUSY), PROOF - 1).await;
        let before_the_margin = ephemeral_check_state(&mut connection).await;
        set_sync_height(&mut connection, ACCOUNT, PROOF).await;
        pass(&mut connection, &server(BUSY), PROOF).await;
        let due = ephemeral_check_state(&mut connection).await;
        let unchecked = failed(&mut connection).await;
        sqlx::query(
            "UPDATE transparent_address_accounts SET checked_height = ?, next_check_time = NULL",
        )
        .bind(PROOF)
        .execute(&mut connection)
        .await
        .expect("check");
        pass(&mut connection, &server(BUSY), PROOF).await;

        assert_eq!(before_the_margin, (None, None));
        assert_eq!(due, (Some(NOW), None));
        assert!(unchecked.is_empty());
        assert_eq!(failed(&mut connection).await, vec![failed_record(&raw, 1)]);
    }

    async fn active_reservations(connection: &mut SqliteConnection) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM active_pending_spend_inputs")
            .fetch_one(connection)
            .await
            .expect("active reservations")
    }

    #[tokio::test]
    async fn deliver_kept_sends_pq_input_is_proven_only_by_pq_coverage_past_the_deadline() {
        let mut connection = wallet().await;
        let raw = own_send(&mut connection, 1, EXPIRY, &[(0, 50_000)]).await;
        insert_scoped_taddress(&mut connection, 5, PQ_SCOPE, 0, "pq").await;
        sqlx::query("UPDATE notes SET taddress = 5")
            .execute(&mut connection)
            .await
            .expect("pq note");
        reserve_kept(&mut connection, &raw).await;
        set_sync_height(&mut connection, ACCOUNT, PROOF).await;

        let mut waiting = vec![];
        for covered in [None, Some(PROOF - 1)] {
            sqlx::query("UPDATE transparent_address_accounts SET backfilled_height = ?")
                .bind(covered)
                .execute(&mut connection)
                .await
                .expect("coverage");
            pass(&mut connection, &server(BUSY), PROOF).await;
            waiting.push((
                failed(&mut connection).await.is_empty(),
                active_reservations(&mut connection).await,
            ));
        }
        let no_check_made_due = ephemeral_check_state(&mut connection).await;
        sqlx::query("UPDATE transparent_address_accounts SET backfilled_height = ?")
            .bind(PROOF)
            .execute(&mut connection)
            .await
            .expect("coverage");
        pass(&mut connection, &server(BUSY), PROOF).await;

        assert_eq!(waiting, vec![(true, 1), (true, 1)]);
        assert_eq!(no_check_made_due, (None, None));
        assert_eq!(
            failed(&mut connection).await,
            vec![failed_record(&raw, PQ_SOURCE)]
        );
    }

    #[tokio::test]
    async fn deliver_kept_sends_ephemeral_input_is_not_held_by_pq_coverage() {
        let mut connection = wallet().await;
        let raw = reserved_send(&mut connection, 1, EXPIRY).await;
        insert_scoped_taddress(&mut connection, 5, 2, 0, "t1ephemeral").await;
        sqlx::query("UPDATE notes SET taddress = 5")
            .execute(&mut connection)
            .await
            .expect("ephemeral note");
        sqlx::query("UPDATE transparent_address_accounts SET checked_height = ?")
            .bind(PROOF)
            .execute(&mut connection)
            .await
            .expect("checked");
        set_sync_height(&mut connection, ACCOUNT, PROOF).await;

        pass(&mut connection, &server(BUSY), PROOF).await;

        assert_eq!(failed(&mut connection).await, vec![failed_record(&raw, 1)]);
    }

    #[tokio::test]
    async fn deliver_kept_sends_overdue_check_of_an_ephemeral_input_is_made_due_now() {
        let mut connection = wallet().await;
        reserved_send(&mut connection, 1, EXPIRY).await;
        insert_scoped_taddress(&mut connection, 5, 2, 0, "t1ephemeral").await;
        sqlx::query("UPDATE notes SET taddress = 5")
            .execute(&mut connection)
            .await
            .expect("ephemeral note");
        sqlx::query("UPDATE transparent_address_accounts SET next_check_time = ?")
            .bind(NOW - 2 * 60 * 60)
            .execute(&mut connection)
            .await
            .expect("missed while the wallet was closed");
        set_sync_height(&mut connection, ACCOUNT, PROOF).await;

        pass(&mut connection, &server(BUSY), PROOF).await;

        assert_eq!(
            ephemeral_check_state(&mut connection).await,
            (Some(NOW), None)
        );
    }

    #[tokio::test]
    async fn deliver_kept_sends_padded_shielded_send_is_proven_by_its_own_inputs() {
        let mut connection = wallet().await;
        let (raw, input) = padded_spend_transaction(1, EXPIRY);
        insert_note_in_pool(&mut connection, ACCOUNT, &input, 50_000, SCANNED - 10, 1).await;
        reserve_kept(&mut connection, &raw).await;
        set_sync_height(&mut connection, ACCOUNT, PROOF).await;

        pass(&mut connection, &server(BUSY), PROOF).await;

        assert_eq!(failed(&mut connection).await, vec![failed_record(&raw, 1)]);
    }

    #[tokio::test]
    async fn fetch_txs_failed_send_of_a_pq_coin_is_under_the_pq_source() {
        let mut connection = wallet().await;
        let raw = own_send(&mut connection, 1, EXPIRY, &[(0, 50_000)]).await;
        insert_scoped_taddress(&mut connection, 5, PQ_SCOPE, 0, "pq").await;
        sqlx::query("UPDATE notes SET taddress = 5")
            .execute(&mut connection)
            .await
            .expect("pq note");
        reserve_kept(&mut connection, &raw).await;
        pass(&mut connection, &server(DEFINITIVE), BRANCH_OVER_TIP).await;

        let pool_values: Vec<_> = fetch_txs(&mut connection, ACCOUNT)
            .await
            .expect("history")
            .into_iter()
            .map(|tx| tx.pool_values)
            .collect();

        assert_eq!(
            failed(&mut connection).await,
            vec![failed_record(&raw, PQ_SOURCE)]
        );
        assert_eq!(pool_values, vec![vec![(PQ_SOURCE, -40_000)]]);
    }

    #[tokio::test]
    async fn deliver_kept_sends_failed_mixed_send_is_under_its_largest_logical_pool() {
        let mut connection = wallet().await;
        let notes = [(0, 21_000), (0, 22_000), (3, 30_000)];
        let raw = own_send(&mut connection, 1, EXPIRY, &notes).await;
        insert_scoped_taddress(&mut connection, 5, PQ_SCOPE, 0, "pq").await;
        sqlx::query("UPDATE notes SET taddress = 5 WHERE value = 22000")
            .execute(&mut connection)
            .await
            .expect("pq note");
        reserve_kept(&mut connection, &raw).await;

        pass(&mut connection, &server(DEFINITIVE), BRANCH_OVER_TIP).await;

        assert_eq!(failed(&mut connection).await, vec![failed_record(&raw, 3)]);
    }

    #[tokio::test]
    async fn fetch_txs_two_failed_sends_have_distinct_ids() {
        let mut connection = wallet().await;
        reserved_send(&mut connection, 1, EXPIRY).await;
        reserved_send(&mut connection, 2, EXPIRY).await;
        pass(&mut connection, &server(DEFINITIVE), BRANCH_OVER_TIP).await;

        let ids: Vec<u32> = fetch_txs(&mut connection, ACCOUNT)
            .await
            .expect("history")
            .into_iter()
            .map(|tx| tx.id)
            .collect();

        assert_eq!(ids.len(), 2);
        assert_ne!(ids[0], ids[1]);
    }

    /// Writes into a shared buffer what a test's subscriber logs.
    #[derive(Clone, Default)]
    pub(crate) struct LogBuffer(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for LogBuffer {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Everything logged at debug level and above while `run` runs on this thread.
    pub(crate) async fn logged(run: impl AsyncFnOnce()) -> String {
        let buffer = LogBuffer::default();
        let writer = buffer.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        run().await;
        let bytes = buffer.0.lock().unwrap().clone();
        String::from_utf8(bytes).expect("utf-8 log")
    }

    #[tokio::test]
    async fn deliver_kept_sends_resend_failure_logs_no_error_text() {
        let mut connection = wallet().await;
        reserved_send(&mut connection, 1, EXPIRY).await;
        let server = server(BroadcastReply::TransportFailure);

        let log = logged(async || pass(&mut connection, &server, BRANCH_OVER_TIP).await).await;

        assert!(log.contains("Kept send not resent"), "{log}");
        assert!(!log.contains("connection reset"), "{log}");
    }

    #[tokio::test]
    async fn deliver_kept_sends_failed_send_later_mined_is_dropped() {
        let mut connection = wallet().await;
        let raw = reserved_send(&mut connection, 1, EXPIRY).await;
        pass(&mut connection, &server(DEFINITIVE), BRANCH_OVER_TIP).await;
        let recorded = failed(&mut connection).await.len();

        mine(&mut connection, &raw, EXPIRY).await;
        pass(&mut connection, &server(BUSY), BRANCH_OVER_TIP).await;

        assert_eq!(recorded, 1);
        assert!(failed(&mut connection).await.is_empty());
    }

    #[tokio::test]
    async fn merge_pending_txs_kept_send_leaves_only_once_mined_at_depth() {
        let tip = SCANNED + 200;
        for (mined_at, kept) in [
            (None, true),
            (Some(tip + 2 - DEFAULT_CONFIRMATIONS), true),
            (Some(tip + 1 - DEFAULT_CONFIRMATIONS), false),
        ] {
            let mut connection = wallet().await;
            let raw = reserved_send(&mut connection, 1, EXPIRY).await;
            let other = own_send(&mut connection, 2, EXPIRY, &[(1, 50_000)]).await;
            reserve_transaction(
                &Network::Main,
                &mut connection,
                ACCOUNT,
                &other,
                OwnInputs::Required,
                at_tip(SCANNED),
            )
            .await
            .expect("raw reservation");
            if let Some(height) = mined_at {
                mine(&mut connection, &raw, height).await;
            }

            merge_pending_txs(&mut connection, ACCOUNT, tip)
                .await
                .expect("merge");

            let left: Vec<Vec<u8>> = sqlx::query_scalar("SELECT txid FROM pending_txs")
                .fetch_all(&mut connection)
                .await
                .expect("pending");
            let expected = if kept {
                vec![internal_txid(&raw)]
            } else {
                vec![]
            };
            assert_eq!(left, expected, "mined at {mined_at:?}");
        }
    }

    #[tokio::test]
    async fn delete_account_removes_kept_sends_and_failed_records() {
        let mut connection = wallet().await;
        reserved_send(&mut connection, 1, EXPIRY).await;
        pass(&mut connection, &server(DEFINITIVE), BRANCH_OVER_TIP).await;
        reserved_send(&mut connection, 2, EXPIRY).await;

        delete_account(&mut connection, ACCOUNT)
            .await
            .expect("delete");

        assert_eq!(pending_row_counts(&mut connection, ACCOUNT).await, (0, 0));
        assert!(failed(&mut connection).await.is_empty());
    }
}
