//! The memos, recipients and fees of the wallet's transactions while the private lookup is on.
//!
//! [`MissingTx::plan`] decides how each is found, from the setting and from what the wallet knows
//! itself. A private lookup that fails is never followed by a public one.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{ensure, Context as _, Result};
use orchard::{
    keys::{IncomingViewingKey, OutgoingViewingKey, Scope},
    Address,
};
use sqlx::{sqlite::SqliteRow, Connection as _, Row as _, SqliteConnection};
use tokio::time::Instant;
use zakura_pir_client::enhance::EnhanceRecord;
use zakura_pir_client::transparent::{AddressKind, DisplayEntry, TxidDisplayService};
use zcash_keys::{address::UnifiedAddress, encoding::AddressCodec as _};
use zcash_transparent::address::TransparentAddress;

use crate::{
    account::{get_orchard_vk, has_pool},
    api::coin::{Coin, Network},
    db::{get_prop, put_prop, read_transparent_coverage},
    memo::{
        fetch_each, fetch_transaction, process_memo, record_failure, store_output, store_summary,
        store_transaction,
    },
    net::pir::{
        compact_action, DetailsFailure, Line, PendingAction, PirAction, PirData, PirMode,
        PrivateLookup, PublicTxQuery, Records,
    },
    net::transparent_pir::{display_entry, Exchange},
    pay::fee::{FeeManager, LEGACY_COST_PER_ACTION, REDUCED_COST_PER_ACTION},
    sync::account_seam,
    Client,
};

/// Each lookup takes seconds: a long backlog is spread over passes, so that a restored wallet does
/// not stay "syncing" until the last memo.
const PASS_TIME: Duration = Duration::from_secs(60);

/// Four usual fees buy all the priority there is (ZIP 317), also by the rate before ZIP 2009. A larger
/// one is rather a payment the search server left out.
const MOST_FEE: u64 = 4 * LEGACY_COST_PER_ACTION / REDUCED_COST_PER_ACTION;

/// The search server that said what the wallet has marked so far.
const SERVER_PROP: &str = "private_details_server";

/// Why a transaction has no details.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MissingReason {
    NotFetchedYet,
    /// The next pass tries again.
    Failed,
    /// Only a public request gives them, which the user decides.
    PublicOnly,
    /// Of a transparent payment: only its recipient is missing.
    RecipientPublicOnly,
}

#[derive(Debug, PartialEq)]
enum Plan {
    Public,
    /// The Ironwood actions to look up, by index in the transaction.
    Private(BTreeMap<u32, PendingAction>),
    /// A transparent payment, looked up by its display entry.
    Display,
    AskUser,
}

/// A note the transaction gave the account.
#[derive(Clone, Debug, PartialEq)]
struct OwnNote {
    id: u32,
    pool: u8,
    scope: Option<u8>,
    vout: Option<u32>,
    value: i64,
    position: Option<u32>,
    diversifier: Option<Vec<u8>>,
    rseed: Option<Vec<u8>>,
    rho: Option<Vec<u8>>,
    cmx: Option<Vec<u8>>,
}

/// A transaction without details, as the wallet has it.
#[derive(Clone, Debug, Default, PartialEq)]
struct MissingTx {
    id: u32,
    txid: [u8; 32],
    height: u32,
    /// 0 when the wallet does not know it.
    fee: u64,
    notes: Vec<OwnNote>,
    /// Pool and value of the notes it spent.
    spends: Vec<(u8, i64)>,
    /// Pool and value of the outputs known already.
    outputs: Vec<(u8, i64)>,
    /// Pool and index of the others.
    pending: Vec<(u8, u32, PirData)>,
}

/// The account's keys for Ironwood, which are its Orchard keys.
#[derive(Default)]
struct Keys {
    external: Option<IncomingViewingKey>,
    internal: Option<IncomingViewingKey>,
    ovk: Option<OutgoingViewingKey>,
}

/// What a private lookup gave.
#[derive(Debug, Default, PartialEq)]
struct Found {
    fee: u64,
    expiry_height: Option<u32>,
    outputs: Vec<FoundOutput>,
    /// Of the payments received, by the note.
    memos: Vec<(u32, u32, [u8; 512])>,
    /// Why the transaction waits for more than this.
    incomplete: Option<PirData>,
}

#[derive(Debug, PartialEq)]
struct FoundOutput {
    pool: u8,
    vout: u32,
    value: u64,
    address: String,
    memo: Option<[u8; 512]>,
}

impl Keys {
    async fn load(connection: &mut SqliteConnection, account: u32) -> Result<Self> {
        let Some(fvk) = get_orchard_vk(connection, account).await? else {
            return Ok(Self::default());
        };
        Ok(Self {
            external: Some(fvk.to_ivk(Scope::External)),
            internal: Some(fvk.to_ivk(Scope::Internal)),
            ovk: Some(fvk.to_ovk(Scope::External)),
        })
    }

    fn incoming(&self, note: &OwnNote) -> Option<&IncomingViewingKey> {
        match note.scope {
            Some(1) => self.internal.as_ref(),
            _ => self.external.as_ref(),
        }
    }
}

impl OwnNote {
    /// The note's action as the scan saw it. `None` when the wallet does not have all of it: a
    /// note scanned by an earlier version has no index.
    fn action(&self, keys: &Keys) -> Option<(u32, PendingAction)> {
        let compact = compact_action(
            keys.incoming(self)?,
            self.diversifier.as_deref()?,
            self.value.try_into().ok()?,
            self.rho.as_deref()?,
            self.rseed.as_deref()?,
        )?;
        if Some(&compact.cmx) != self.cmx.as_ref() {
            return None;
        }
        let position = self.position?;
        Some((self.vout?, PendingAction { position, compact }))
    }
}

impl MissingTx {
    /// `None` when the account no longer has it, or has its details.
    async fn load(connection: &mut SqliteConnection, id: u32) -> Result<Option<Self>> {
        let row: Option<(Vec<u8>, u32, i64)> = sqlx::query_as(
            "SELECT txid, height, fee FROM transactions WHERE id_tx = ? AND details = FALSE",
        )
        .bind(id)
        .fetch_optional(&mut *connection)
        .await?;
        let Some((txid, height, fee)) = row else {
            return Ok(None);
        };
        let spends = sqlx::query_as("SELECT pool, -value FROM spends WHERE tx = ?")
            .bind(id)
            .fetch_all(&mut *connection)
            .await?;
        let outputs = sqlx::query_as("SELECT pool, value FROM outputs WHERE tx = ?")
            .bind(id)
            .fetch_all(&mut *connection)
            .await?;
        let pending: Vec<(u8, u32, Vec<u8>)> = sqlx::query_as(
            "SELECT pool, vout, data FROM pending_outputs WHERE tx = ? ORDER BY pool, vout",
        )
        .bind(id)
        .fetch_all(&mut *connection)
        .await?;
        Ok(Some(Self {
            id,
            txid: txid.as_slice().try_into().context("size of a txid")?,
            height,
            fee: fee.try_into().unwrap_or_default(),
            notes: own_notes(connection, id).await?,
            spends,
            outputs,
            pending: pending
                .into_iter()
                .map(|(pool, vout, data)| Ok((pool, vout, PirData::from_bytes(&data)?)))
                .collect::<Result<_>>()?,
        }))
    }

    fn plan(&self, mode: PirMode, keys: &Keys) -> Plan {
        // The server was asked about the addresses, so it knows these transactions already.
        if mode == PirMode::Off {
            return Plan::Public;
        }
        // The addresses were looked up privately: a request by id would undo that.
        if self.touches_transparent() {
            return if self.transparent_spend() && self.pending.is_empty() {
                Plan::Display
            } else {
                Plan::AskUser
            };
        }
        // In every mode: otherwise the search server could cause a public request.
        if self.marked(&PirData::Unexplained) {
            return Plan::AskUser;
        }
        let public = match mode {
            PirMode::Always => Plan::AskUser,
            _ => Plan::Public,
        };
        if self.marked(&PirData::PublicOnly) || self.notes.iter().any(|note| note.pool != 3) {
            return public;
        }
        match self.actions(keys) {
            Some(actions) if !actions.is_empty() => Plan::Private(actions),
            _ => public,
        }
    }

    fn marked(&self, wanted: &PirData) -> bool {
        self.pending.iter().any(|(_, _, data)| data == wanted)
    }

    fn touches_transparent(&self) -> bool {
        let notes = self.notes.iter().map(|note| note.pool);
        let spends = self.spends.iter().map(|(pool, _)| *pool);
        notes.chain(spends).any(|pool| pool == 0)
    }

    fn transparent_only(&self) -> bool {
        let notes = self.notes.iter().map(|note| note.pool);
        let spends = self.spends.iter().map(|(pool, _)| *pool);
        let outputs = self.outputs.iter().map(|(pool, _)| *pool);
        let pending = self.pending.iter().map(|(pool, _, _)| *pool);
        notes
            .chain(spends)
            .chain(outputs)
            .chain(pending)
            .all(|pool| pool == 0)
    }

    fn transparent_spend(&self) -> bool {
        !self.spends.is_empty() && self.transparent_only()
    }

    /// Nothing is missing of a transparent transaction that took nothing out of the account: a
    /// payment received, or a transfer to itself whose published fee is all it cost.
    fn explains_itself(&self) -> bool {
        self.transparent_only() && (self.spends.is_empty() || self.stayed_in_the_account())
    }

    fn stayed_in_the_account(&self) -> bool {
        self.fee > 0 && self.left_the_account() == self.fee as i64
    }

    fn left_the_account(&self) -> i64 {
        let spent: i64 = self.spends.iter().map(|(_, value)| value).sum();
        let back: i64 = self.notes.iter().map(|note| note.value).sum();
        spent - back
    }

    fn actions(&self, keys: &Keys) -> Option<BTreeMap<u32, PendingAction>> {
        if self.spends.is_empty() {
            return self.notes.iter().map(|note| note.action(keys)).collect();
        }
        // Change included. There is none when no action is Ironwood's, or when the scan did not
        // keep them because the setting was off.
        let actions = self
            .pending
            .iter()
            .filter_map(|(_, vout, data)| match data {
                PirData::Action(action) => Some((*vout, action.clone())),
                _ => None,
            });
        Some(actions.collect())
    }

    fn reason(&self, mode: PirMode, keys: &Keys, failed: bool) -> MissingReason {
        match self.plan(mode, keys) {
            Plan::AskUser if self.transparent_spend() => MissingReason::RecipientPublicOnly,
            Plan::AskUser => MissingReason::PublicOnly,
            _ if failed => MissingReason::Failed,
            _ => MissingReason::NotFetchedYet,
        }
    }

    /// What a transaction like this one pays by ZIP 317, as far as the wallet can tell.
    fn usual_fee(&self, network: &Network) -> u64 {
        // The counters of the rule are bytes.
        const MOST: usize = u8::MAX as usize;
        let mut fee = FeeManager::at(network, self.height);
        let spends = self.spends.iter().filter(|(pool, _)| *pool != 3);
        for (pool, _) in spends.take(MOST) {
            fee.add_input(*pool);
        }
        let known = self.outputs.iter().map(|(pool, _)| pool);
        let pending = self.pending.iter().map(|(pool, _, _)| pool);
        for _ in known.chain(pending).filter(|pool| **pool == 3).take(MOST) {
            fee.add_output(3);
        }
        fee.fee()
    }

    /// `None` when there is nothing to look up privately.
    async fn look_up(
        &self,
        network: &Network,
        lwd: &mut Client,
        answers: &mut impl Answers,
        plan: Plan,
        keys: &Keys,
    ) -> Option<Result<Found, DetailsFailure>> {
        match plan {
            Plan::Private(actions) => {
                let positions: Vec<u64> = actions.values().map(|a| a.position.into()).collect();
                let records = answers.records(network, lwd, &positions).await;
                Some(records.and_then(|records| self.read(network, keys, &actions, &records)))
            }
            Plan::Display => {
                let entry = answers.display(self.txid, self.height).await;
                Some(entry.map(|entry| self.read_display(network, &entry)))
            }
            Plan::Public | Plan::AskUser => None,
        }
    }

    /// A record is right when it opens with a key of the account. One that opens with none is a
    /// dummy's, or wrong; the amounts tell which: what the account spent, less what came back and
    /// the payments read, is the fee.
    fn read(
        &self,
        network: &Network,
        keys: &Keys,
        actions: &BTreeMap<u32, PendingAction>,
        records: &HashMap<u64, EnhanceRecord>,
    ) -> Result<Found, DetailsFailure> {
        let unreadable = |what: &str| DetailsFailure::Record(what.to_string());
        let mut found = Found::default();
        let mut server_fee = None;
        let mut pays_transparent = false;
        for (&vout, pending) in actions {
            let record = records
                .get(&pending.position.into())
                .ok_or_else(|| unreadable("the search server left out a record"))?;
            server_fee = server_fee.or(record.metadata().fee_zatoshis());
            pays_transparent |= record.has_transparent_outputs();
            found.expiry_height = Some(record.metadata().expiry_height());
            let action = PirAction::new(&pending.compact, record)
                .map_err(|error| unreadable(&format!("{error:#}")))?;

            let own = self
                .notes
                .iter()
                .find(|note| note.pool == 3 && note.vout == Some(vout));
            if let Some(own) = own {
                let (_, _, memo) = keys
                    .incoming(own)
                    .and_then(|ivk| action.received(ivk))
                    .ok_or_else(|| unreadable("a payment received does not decrypt"))?;
                found.memos.push((own.id, vout, memo));
            } else if let Some((note, address, memo)) =
                keys.ovk.as_ref().and_then(|ovk| action.sent(ovk))
            {
                found.outputs.push(FoundOutput {
                    pool: 3,
                    vout,
                    value: note.value().inner(),
                    address: ironwood_address(network, address)
                        .ok_or_else(|| unreadable("a payment sent has no address"))?,
                    memo: Some(memo),
                });
            }
        }
        self.settle_fee(network, &mut found, server_fee, pays_transparent);
        Ok(found)
    }

    fn settle_fee(
        &self,
        network: &Network,
        found: &mut Found,
        server_fee: Option<u64>,
        pays_transparent: bool,
    ) {
        found.fee = server_fee.unwrap_or_default();
        if self.spends.is_empty() {
            return;
        }
        let known: i64 = self.outputs.iter().map(|(_, value)| value).sum();
        let paid: i64 = found.outputs.iter().map(|output| output.value as i64).sum();
        // Less than nothing when someone else paid into it as well.
        let Ok(left) = u64::try_from(self.left_the_account() - known - paid) else {
            return;
        };
        let usual = self.usual_fee(network);
        let stated = server_fee == Some(left) && !pays_transparent && left <= MOST_FEE * usual;
        if stated || left <= usual {
            found.fee = left;
        } else if pays_transparent {
            found.incomplete = Some(PirData::PublicOnly);
        } else {
            found.incomplete = Some(PirData::Unexplained);
        }
    }

    /// The entry is the server's word, and so was the history. When the two disagree on the fee or
    /// on amounts the account alone paid, nothing of the entry is kept.
    fn read_display(&self, network: &Network, entry: &DisplayEntry) -> Found {
        let unexplained = || Found {
            incomplete: Some(PirData::Unexplained),
            ..Found::default()
        };
        if self.fee != 0 && self.fee != entry.fee {
            return unexplained();
        }
        let outputs: Vec<FoundOutput> = (0..)
            .zip(entry.outputs.iter())
            .filter_map(|(vout, output)| {
                let output = output.as_ref()?;
                let address = match output.address.kind {
                    AddressKind::P2pkh => TransparentAddress::PublicKeyHash(output.address.hash),
                    AddressKind::P2sh => TransparentAddress::ScriptHash(output.address.hash),
                    _ => return None,
                };
                Some(FoundOutput {
                    pool: 0,
                    vout,
                    value: output.value,
                    address: address.encode(network),
                    memo: None,
                })
            })
            .collect();
        // The entry names two transparent recipients at most and no shielded one.
        let named_all = !entry.shielded_components && outputs.len() == entry.output_count as usize;
        let spent: i64 = self.spends.iter().map(|(_, value)| value).sum();
        let paid: u64 = outputs.iter().map(|output| output.value).sum();
        let adds_up = u64::try_from(spent).ok() == Some(paid + entry.fee);
        let paid_alone = entry.input_count as usize == self.spends.len();
        if named_all && !adds_up && paid_alone {
            return unexplained();
        }
        Found {
            fee: entry.fee,
            outputs,
            incomplete: (!named_all || !adds_up).then_some(PirData::PublicOnly),
            ..Found::default()
        }
    }

    /// Does nothing if the transaction has got its details, or has left the chain, meanwhile.
    async fn store(
        &self,
        connection: &mut SqliteConnection,
        account: u32,
        found: &Found,
    ) -> Result<()> {
        let mut db_tx = connection.begin_with("BEGIN IMMEDIATE").await?;
        let current: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM transactions
                WHERE id_tx = ? AND txid = ? AND details = FALSE)",
        )
        .bind(self.id)
        .bind(&self.txid[..])
        .fetch_one(&mut *db_tx)
        .await?;
        if !current {
            return Ok(());
        }
        for output in &found.outputs {
            self.store_payment(&mut db_tx, account, output).await?;
        }
        for (note, vout, memo) in &found.memos {
            let note = Some(*note);
            process_memo(
                &mut db_tx,
                account,
                self.height,
                self.id,
                note,
                None,
                3,
                *vout,
                memo,
            )
            .await?;
        }
        match &found.incomplete {
            Some(reason) => mark(&mut db_tx, account, self.id, reason).await?,
            None => {
                sqlx::query("UPDATE transactions SET fee = ?, expiry_height = ? WHERE id_tx = ?")
                    .bind(found.fee as i64)
                    .bind(found.expiry_height)
                    .bind(self.id)
                    .execute(&mut *db_tx)
                    .await?;
            }
        }
        store_summary(&mut db_tx, self.id, found.incomplete.is_none()).await?;
        db_tx.commit().await?;
        Ok(())
    }

    async fn store_payment(
        &self,
        connection: &mut SqliteConnection,
        account: u32,
        output: &FoundOutput,
    ) -> Result<()> {
        let FoundOutput { pool, vout, .. } = *output;
        let id = store_output(
            connection,
            account,
            self.height,
            self.id,
            pool,
            vout,
            output.value,
            &output.address,
        )
        .await?;
        if let Some(memo) = &output.memo {
            process_memo(
                connection,
                account,
                self.height,
                self.id,
                None,
                Some(id),
                pool,
                vout,
                memo,
            )
            .await?;
        }
        sqlx::query("DELETE FROM pending_outputs WHERE tx = ? AND pool = ? AND vout = ?")
            .bind(self.id)
            .bind(pool)
            .bind(vout)
            .execute(connection)
            .await?;
        Ok(())
    }
}

async fn own_notes(connection: &mut SqliteConnection, id_tx: u32) -> Result<Vec<OwnNote>> {
    let notes = sqlx::query(
        "SELECT id_note, pool, scope, output_index, value, position, diversifier, rcm, rho, cmx
        FROM notes WHERE tx = ?",
    )
    .bind(id_tx)
    .map(|row: SqliteRow| OwnNote {
        id: row.get(0),
        pool: row.get(1),
        scope: row.get(2),
        vout: row.get(3),
        value: row.get(4),
        position: row.get(5),
        diversifier: row.get(6),
        rseed: row.get(7),
        rho: row.get(8),
        cmx: row.get(9),
    })
    .fetch_all(connection)
    .await?;
    Ok(notes)
}

/// Not an output the wallet knows of: a mark on the transaction. No scanned output is pending in
/// the transparent pool, so the place is free.
async fn mark(
    connection: &mut SqliteConnection,
    account: u32,
    id_tx: u32,
    reason: &PirData,
) -> Result<()> {
    sqlx::query(
        "INSERT OR REPLACE INTO pending_outputs(account, tx, pool, vout, data)
        VALUES (?, ?, 0, 0, ?)",
    )
    .bind(account)
    .bind(id_tx)
    .bind(reason.to_bytes())
    .execute(connection)
    .await?;
    Ok(())
}

fn ironwood_address(network: &Network, address: Address) -> Option<String> {
    let address = UnifiedAddress::from_receivers(Some(address), None, None, None, None)?;
    Some(address.encode(network))
}

/// What the search server tells of a transaction; a trait so that tests need no server.
trait Answers {
    async fn records(
        &mut self,
        network: &Network,
        lwd: &mut Client,
        positions: &[u64],
    ) -> Result<HashMap<u64, EnhanceRecord>, DetailsFailure>;

    async fn display(
        &mut self,
        txid: [u8; 32],
        height: u32,
    ) -> Result<DisplayEntry, DetailsFailure>;
}

/// Remembers that a service is down, so that no further lookup waits for it to fail again.
#[derive(Default)]
struct Breaker(Option<DetailsFailure>);

impl Breaker {
    fn check(&self) -> Result<(), DetailsFailure> {
        self.0.clone().map_or(Ok(()), Err)
    }

    fn note<T>(&mut self, answer: Result<T, DetailsFailure>) -> Result<T, DetailsFailure> {
        if let Err(failure @ DetailsFailure::Server(_)) = &answer {
            self.0 = Some(failure.clone());
        }
        answer
    }
}

struct SearchServer {
    line: Line,
    records: Option<Records<Line>>,
    records_breaker: Breaker,
    displays: Arc<TxidDisplayService>,
    displays_breaker: Breaker,
}

impl SearchServer {
    fn new(line: Line) -> Self {
        Self {
            line,
            records: None,
            records_breaker: Breaker::default(),
            displays: Arc::new(TxidDisplayService::new()),
            displays_breaker: Breaker::default(),
        }
    }

    async fn read_records(
        &mut self,
        network: &Network,
        lwd: &mut Client,
        positions: &[u64],
    ) -> Result<HashMap<u64, EnhanceRecord>, DetailsFailure> {
        let records = match &mut self.records {
            Some(records) => records,
            None => {
                let line = self.line.clone();
                let opened = Records::open(network, line, &self.line.server, lwd).await?;
                self.records.insert(opened)
            }
        };
        records.get(network, lwd, positions).await
    }
}

impl Answers for SearchServer {
    async fn records(
        &mut self,
        network: &Network,
        lwd: &mut Client,
        positions: &[u64],
    ) -> Result<HashMap<u64, EnhanceRecord>, DetailsFailure> {
        self.records_breaker.check()?;
        let answer = self.read_records(network, lwd, positions).await;
        self.records_breaker.note(answer)
    }

    async fn display(
        &mut self,
        txid: [u8; 32],
        height: u32,
    ) -> Result<DisplayEntry, DetailsFailure> {
        self.displays_breaker.check()?;
        let service = Arc::clone(&self.displays);
        let exchange = Exchange::new(self.line.clone());
        let lookup = move || display_entry(&service, &exchange, txid, height);
        let answer = tokio::task::spawn_blocking(lookup)
            .await
            .unwrap_or_else(|error| Err(DetailsFailure::Server(error.to_string())));
        self.displays_breaker.note(answer)
    }
}

/// How a pass completes the wallet's transactions while the private lookup is on.
pub(crate) struct PrivateDetails {
    setting: PrivateLookup,
    line: Line,
}

impl PrivateDetails {
    pub(crate) fn new(setting: PrivateLookup, line: Line) -> Self {
        Self { setting, line }
    }

    /// The half without private lookups: transactions the wallet can explain itself, and those
    /// the setting lets it ask its own server for. `scanned` is the height up to which it knows
    /// its shielded part of them.
    pub(crate) async fn settle(
        &self,
        network: &Network,
        connection: &mut SqliteConnection,
        client: &mut Client,
        account: u32,
        scanned: u32,
    ) -> Result<()> {
        self.retry_unexplained(connection).await?;
        let keys = Keys::load(connection, account).await?;
        let known_to = own_addresses_known_to(connection, account).await?;
        let mut public = vec![];
        for id in missing(connection, account, scanned).await? {
            let Some(tx) = MissingTx::load(connection, id).await? else {
                continue;
            };
            let done = tx.explains_itself();
            store_summary(connection, id, done).await?;
            // Until then an address of the wallet's own may turn up in it.
            let settled = tx.height <= known_to;
            if !done && settled && tx.plan(self.setting.mode(), &keys) == Plan::Public {
                public.push((id, tx.txid.to_vec()));
            }
        }
        match self.setting.uncovered_tx_query() {
            Some(query) => fetch_each(network, connection, client, account, &query, &public).await,
            None => Ok(()),
        }
    }

    /// The private half. A lookup that fails is left for the next pass and does not fail this one.
    pub(crate) async fn fetch(
        &self,
        network: &Network,
        connection: &mut SqliteConnection,
        client: &mut Client,
        accounts: &[u32],
        scanned: u32,
    ) -> Result<()> {
        // A lookup left behind on its thread must end too.
        let cancel = self.line.cancel.child_token();
        let _stop = cancel.clone().drop_guard();
        let mut server = SearchServer::new(self.line.with_cancel(cancel));
        self.fetch_from(&mut server, network, connection, client, accounts, scanned)
            .await
    }

    async fn fetch_from(
        &self,
        answers: &mut impl Answers,
        network: &Network,
        connection: &mut SqliteConnection,
        client: &mut Client,
        accounts: &[u32],
        scanned: u32,
    ) -> Result<()> {
        let deadline = Instant::now() + PASS_TIME;
        for &account in accounts {
            let keys = Keys::load(connection, account).await?;
            let mut uncovered = false;
            for id in missing(connection, account, scanned).await? {
                if Instant::now() >= deadline {
                    return Ok(());
                }
                let Some(tx) = MissingTx::load(connection, id).await? else {
                    continue;
                };
                let plan = tx.plan(self.setting.mode(), &keys);
                let found = tokio::select! {
                    biased;
                    _ = self.line.cancel.cancelled() => return Ok(()),
                    _ = self.setting.replaced().cancelled() => return Ok(()),
                    found = tx.look_up(network, client, answers, plan, &keys) => found,
                };
                match found {
                    None => {}
                    Some(Ok(found)) => {
                        tx.store(connection, account, &found).await?;
                        uncovered |= found.incomplete == Some(PirData::PublicOnly);
                    }
                    Some(Err(failure)) => record_failure(connection, id, &failure).await?,
                }
            }
            if uncovered {
                self.settle(network, connection, client, account, scanned)
                    .await?;
            }
        }
        Ok(())
    }

    /// Another search server may explain what the last one could not, as long as something of the
    /// transaction is left to look up.
    async fn retry_unexplained(&self, connection: &mut SqliteConnection) -> Result<()> {
        let server = &self.line.server;
        if get_prop(connection, SERVER_PROP).await?.as_ref() == Some(server) {
            return Ok(());
        }
        sqlx::query(
            "DELETE FROM pending_outputs WHERE pool = 0
            AND (EXISTS (SELECT 1 FROM pending_outputs o
                    WHERE o.tx = pending_outputs.tx AND o.pool = 3)
                OR (data = ?
                    AND NOT EXISTS (SELECT 1 FROM notes n
                        WHERE n.tx = pending_outputs.tx AND n.pool <> 0)
                    AND NOT EXISTS (SELECT 1 FROM spends s
                        WHERE s.tx = pending_outputs.tx AND s.pool <> 0)))",
        )
        .bind(PirData::Unexplained.to_bytes())
        .execute(&mut *connection)
        .await?;
        put_prop(connection, SERVER_PROP, server).await
    }
}

/// The account's transactions without details up to `scanned`, the newest first. Those that failed
/// come last, so that they do not hold up the rest.
async fn missing(
    connection: &mut SqliteConnection,
    account: u32,
    scanned: u32,
) -> Result<Vec<u32>> {
    let ids = sqlx::query_scalar(
        "SELECT id_tx FROM transactions WHERE account = ? AND details = FALSE AND height <= ?
        ORDER BY details_error IS NOT NULL, height DESC, id_tx",
    )
    .bind(account)
    .bind(scanned)
    .fetch_all(connection)
    .await?;
    Ok(ids)
}

/// The height up to which every transparent address of the account is known and read.
async fn own_addresses_known_to(connection: &mut SqliteConnection, account: u32) -> Result<u32> {
    if !has_pool(&mut *connection, account, 0).await? {
        return Ok(u32::MAX);
    }
    if !read_transparent_coverage(connection, account)
        .await?
        .certified
    {
        return Ok(0);
    }
    let checked: Option<u32> = sqlx::query_scalar(
        "SELECT MIN(COALESCE(checked_height, 0)) FROM transparent_address_accounts
        WHERE account = ? AND scope = 2",
    )
    .bind(account)
    .fetch_one(connection)
    .await?;
    Ok(checked.unwrap_or(u32::MAX))
}

/// The account's transactions without details, and why. Empty in public mode, where the next pass
/// asks for them itself.
pub(crate) async fn missing_reasons(
    connection: &mut SqliteConnection,
    mode: PirMode,
    account: u32,
) -> Result<HashMap<u32, MissingReason>> {
    if mode == PirMode::Off {
        return Ok(HashMap::new());
    }
    let keys = Keys::load(connection, account).await?;
    let scanned = account_seam(connection, account).await?;
    let ids: Vec<(u32, bool)> = sqlx::query_as(
        "SELECT id_tx, details_error IS NOT NULL FROM transactions
        WHERE account = ? AND details = FALSE",
    )
    .bind(account)
    .fetch_all(&mut *connection)
    .await?;
    let mut reasons = HashMap::new();
    for (id, failed) in ids {
        let Some(tx) = MissingTx::load(connection, id).await? else {
            continue;
        };
        if tx.explains_itself() || tx.stayed_in_the_account() {
            continue;
        }
        let reason = if tx.height > scanned {
            MissingReason::NotFetchedYet
        } else {
            tx.reason(mode, &keys, failed)
        };
        reasons.insert(id, reason);
    }
    Ok(reasons)
}

/// Asks the wallet's server for one transaction, whatever the setting: the user agreed to show it
/// that the transaction is theirs. `txid` is in display order.
pub async fn fetch_publicly(c: &Coin, account: u32, txid: &str) -> Result<()> {
    let txid = stored_txid(txid)?;
    let mut connection = c.get_connection().await?;
    let mut client = c.client().await?;
    let query = c.private_lookup.agreed_tx_query();
    fetch_agreed(
        &c.network(),
        &mut connection,
        &mut client,
        &query,
        account,
        &txid,
    )
    .await
}

fn stored_txid(displayed: &str) -> Result<Vec<u8>> {
    let mut txid = hex::decode(displayed)?;
    txid.reverse();
    Ok(txid)
}

async fn fetch_agreed(
    network: &Network,
    connection: &mut SqliteConnection,
    client: &mut Client,
    query: &PublicTxQuery,
    account: u32,
    txid: &[u8],
) -> Result<()> {
    let known: Option<(bool, u32)> =
        sqlx::query_as("SELECT details, height FROM transactions WHERE account = ? AND txid = ?")
            .bind(account)
            .bind(txid)
            .fetch_optional(&mut *connection)
            .await?;
    let (done, height) = known.context("the wallet no longer has this transaction")?;
    if done {
        return Ok(());
    }
    // Its shielded part would be missing from the summary for good.
    ensure!(
        height <= account_seam(connection, account).await?,
        "the wallet has not scanned the block of this transaction yet"
    );
    let (height, transaction) = fetch_transaction(network, client, query, txid).await?;
    let block = client.block(network, height).await?;

    let mut db_tx = connection.begin_with("BEGIN IMMEDIATE").await?;
    // A reorganisation may have moved it meanwhile.
    let id_tx: Option<u32> = sqlx::query_scalar(
        "UPDATE transactions SET time = ? WHERE account = ? AND txid = ? AND height = ?
        RETURNING id_tx",
    )
    .bind(block.time)
    .bind(account)
    .bind(txid)
    .bind(height)
    .fetch_optional(&mut *db_tx)
    .await?;
    let id_tx = id_tx.context("the transaction has moved to another block")?;
    let fetched = (height, transaction);
    store_transaction(network, &mut db_tx, account, id_tx, txid, fetched).await?;
    db_tx.commit().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use orchard::{
        keys::{FullViewingKey, SpendingKey},
        note::{AssetBase, ExtractedNoteCommitment, Note, NoteVersion, RandomSeed, Rho},
        note_encryption::IronwoodNoteEncryption,
        value::{NoteValue, ValueCommitment},
    };
    use tokio_util::sync::CancellationToken;
    use zakura_pir_client::enhance::{EnhanceRecordParts, EnhanceTransactionMetadata};
    use zakura_pir_client::transparent::testing::shard::txid::Tag;
    use zakura_pir_client::transparent::{EntryAddress, EntryOutput};
    use zcash_protocol::TxId;

    use super::*;
    use crate::account::tests::{restore, TEST_PHRASE};
    use crate::db::tests::memory_db;
    use crate::db::write_transparent_coverage;
    use crate::lwd::CompactOrchardAction;
    use crate::net::pir::tests::recorded_compact;
    use crate::pay::plan_tests::{Asked, BroadcastReply, LookupReply, ScriptedServer};
    use crate::sync::tests::transaction_paying;

    const HEIGHT: u32 = 3_700_000;
    const FIRST_POSITION: u32 = 100;
    const TX: [u8; 32] = [1; 32];
    const PRIVATE: [PirMode; 2] = [PirMode::WhenPossible, PirMode::Always];

    fn stranger() -> FullViewingKey {
        FullViewingKey::from(&SpendingKey::from_bytes([7; 32]).unwrap())
    }

    /// An Ironwood action as a compact block has it and as the search server completes it.
    struct Sealed {
        note: Note,
        compact: CompactOrchardAction,
        record: EnhanceRecord,
    }

    #[derive(Clone, Copy, Default)]
    struct Shape {
        fee: Option<u64>,
        pays_transparent: bool,
    }

    fn seal(
        id: u8,
        to: &FullViewingKey,
        value: u64,
        ovk: Option<&FullViewingKey>,
        text: &str,
        shape: Shape,
    ) -> Sealed {
        let rho = Rho::from_bytes(&[id; 32]).unwrap();
        let address = to.address_at(0u32, Scope::External);
        let note = Note::from_parts(
            address,
            NoteValue::from_raw(value),
            AssetBase::zatoshi(),
            rho,
            RandomSeed::from_bytes([4; 32], &rho).unwrap(),
            NoteVersion::V3,
        )
        .unwrap();
        let mut memo = [0; 512];
        memo[..text.len()].copy_from_slice(text.as_bytes());
        if text.is_empty() {
            memo[0] = 0xf6;
        }
        let ovk = ovk.map(|fvk| fvk.to_ovk(Scope::External));
        let encryption = IronwoodNoteEncryption::new(ovk, note, memo);
        let enc = encryption.encrypt_note_plaintext();
        let cmx: ExtractedNoteCommitment = note.commitment().into();
        let cv = ValueCommitment::derive_public(NoteValue::from_raw(1) - NoteValue::from_raw(0));
        let compact = compact_action(
            &to.to_ivk(Scope::External),
            address.diversifier().as_array(),
            value,
            &[id; 32],
            &[4; 32],
        )
        .unwrap();
        assert_eq!(compact.ciphertext, enc.as_ref()[..52]);
        let record = EnhanceRecord::from_parts(EnhanceRecordParts {
            enc_ciphertext_suffix: enc.as_ref()[52..].try_into().unwrap(),
            cv_net: cv.to_bytes(),
            out_ciphertext: encryption.encrypt_outgoing_plaintext(&cv, &cmx, &mut rand::rng()),
            has_transparent_inputs: false,
            has_transparent_outputs: shape.pays_transparent,
            metadata: EnhanceTransactionMetadata::new(HEIGHT + 40, shape.fee).unwrap(),
        });
        Sealed {
            note,
            compact,
            record,
        }
    }

    /// Scripted answers of the search server, and what it was asked for.
    #[derive(Default)]
    struct Script {
        records: HashMap<u64, EnhanceRecord>,
        entries: HashMap<[u8; 32], DisplayEntry>,
        record_lookups: u32,
        display_lookups: Vec<[u8; 32]>,
        /// How long every lookup takes.
        takes: Duration,
    }

    impl Answers for Script {
        async fn records(
            &mut self,
            _: &Network,
            _: &mut Client,
            positions: &[u64],
        ) -> Result<HashMap<u64, EnhanceRecord>, DetailsFailure> {
            self.record_lookups += 1;
            if !self.takes.is_zero() {
                tokio::time::advance(self.takes).await;
            }
            let record = |position: &u64| Some((*position, self.records.get(position)?.clone()));
            positions
                .iter()
                .map(|position| record(position).ok_or(DetailsFailure::Record("none".to_string())))
                .collect()
        }

        async fn display(
            &mut self,
            txid: [u8; 32],
            _: u32,
        ) -> Result<DisplayEntry, DetailsFailure> {
            self.display_lookups.push(txid);
            let entry = self.entries.get(&txid).cloned();
            entry.ok_or(DetailsFailure::Record("none".to_string()))
        }
    }

    struct Wallet {
        db: SqliteConnection,
        account: u32,
        ours: FullViewingKey,
        lwd: ScriptedServer,
        server: String,
        search: Script,
        cancel: CancellationToken,
    }

    impl Wallet {
        async fn new() -> Self {
            let mut db = memory_db().await;
            let account = restore(&mut db, TEST_PHRASE, 0, None).await.unwrap();
            let ours = get_orchard_vk(&mut db, account).await.unwrap().unwrap();
            write_transparent_coverage(&mut db, account, 20)
                .await
                .unwrap();
            sqlx::query(
                "UPDATE transparent_address_accounts SET checked_height = ? WHERE scope = 2",
            )
            .bind(HEIGHT)
            .execute(&mut db)
            .await
            .unwrap();
            let mut wallet = Self {
                db,
                account,
                ours,
                lwd: ScriptedServer::new(&[HEIGHT], BroadcastReply::TransportFailure),
                server: "https://pir.example".to_string(),
                search: Script::default(),
                cancel: CancellationToken::new(),
            };
            wallet.scanned_to(HEIGHT).await;
            wallet
        }

        async fn scanned_to(&mut self, height: u32) {
            sqlx::query("UPDATE sync_heights SET height = ?")
                .bind(height)
                .execute(&mut self.db)
                .await
                .unwrap();
        }

        fn details(&self, mode: PirMode) -> PrivateDetails {
            let coin = Coin::new(None)
                .set_private_lookup(mode, self.server.clone())
                .unwrap();
            let line = Line::new(&coin, self.cancel.clone());
            PrivateDetails::new(coin.private_lookup, line)
        }

        /// Both halves of a pass, as the sync runs them.
        async fn pass(&mut self, mode: PirMode) {
            self.settle(mode).await.unwrap();
            self.search_pass(mode).await;
        }

        async fn settle(&mut self, mode: PirMode) -> Result<()> {
            let mut client = self.lwd.client();
            self.details(mode)
                .settle(
                    &Network::Main,
                    &mut self.db,
                    &mut client,
                    self.account,
                    HEIGHT,
                )
                .await
        }

        async fn search_pass(&mut self, mode: PirMode) {
            let mut client = self.lwd.client();
            self.details(mode)
                .fetch_from(
                    &mut self.search,
                    &Network::Main,
                    &mut self.db,
                    &mut client,
                    &[self.account],
                    HEIGHT,
                )
                .await
                .unwrap();
        }

        async fn insert_tx(&mut self, txid: [u8; 32], fee: u64) -> u32 {
            sqlx::query_scalar(
                "INSERT INTO transactions(account, txid, height, time, fee)
                VALUES (?, ?, ?, 0, ?) RETURNING id_tx",
            )
            .bind(self.account)
            .bind(&txid[..])
            .bind(HEIGHT)
            .bind(fee as i64)
            .fetch_one(&mut self.db)
            .await
            .unwrap()
        }

        async fn receive(&mut self, id_tx: u32, pool: u8, value: i64) -> u32 {
            let nullifier: [u8; 32] = rand::random();
            sqlx::query_scalar(
                "INSERT INTO notes(account, height, pool, scope, nullifier, tx, value)
                VALUES (?, ?, ?, 0, ?, ?, ?) RETURNING id_note",
            )
            .bind(self.account)
            .bind(HEIGHT)
            .bind(pool)
            .bind(&nullifier[..])
            .bind(id_tx)
            .bind(value)
            .fetch_one(&mut self.db)
            .await
            .unwrap()
        }

        async fn spend(&mut self, id_tx: u32, pool: u8, value: i64) {
            // The transaction it came with is not what the tests are about.
            let note = self.receive(0, pool, value).await;
            sqlx::query(
                "INSERT INTO spends(id_note, account, height, pool, tx, value)
                VALUES (?, ?, ?, ?, ?, ?)",
            )
            .bind(note)
            .bind(self.account)
            .bind(HEIGHT)
            .bind(pool)
            .bind(id_tx)
            .bind(-value)
            .execute(&mut self.db)
            .await
            .unwrap();
        }

        /// The transaction as the scan leaves it: what the account spent, and the Ironwood
        /// actions with whether each is the account's own.
        async fn scanned(
            &mut self,
            txid: [u8; 32],
            spends: &[(u8, i64)],
            actions: &[(&Sealed, bool)],
        ) -> u32 {
            let id_tx = self.insert_tx(txid, 0).await;
            for (pool, value) in spends {
                self.spend(id_tx, *pool, *value).await;
            }
            for (vout, (action, own)) in (0..).zip(actions) {
                let position = FIRST_POSITION * id_tx + vout;
                let record = action.record.clone();
                self.search.records.insert(position.into(), record);
                if *own {
                    self.receive_action(id_tx, vout, position, &action.note)
                        .await;
                }
                if !spends.is_empty() {
                    let data = PirData::Action(PendingAction {
                        position,
                        compact: action.compact.clone(),
                    });
                    self.keep_pending(id_tx, 3, vout, &data).await;
                }
            }
            id_tx
        }

        async fn receive_action(&mut self, id_tx: u32, vout: u32, position: u32, note: &Note) {
            let id = self.receive(id_tx, 3, note.value().inner() as i64).await;
            let cmx: ExtractedNoteCommitment = note.commitment().into();
            sqlx::query(
                "UPDATE notes SET output_index = ?, position = ?, diversifier = ?, rcm = ?,
                    rho = ?, cmx = ? WHERE id_note = ?",
            )
            .bind(vout)
            .bind(position)
            .bind(&note.recipient().diversifier().as_array()[..])
            .bind(&note.rseed().as_bytes()[..])
            .bind(&note.rho().to_bytes()[..])
            .bind(&cmx.to_bytes()[..])
            .bind(id)
            .execute(&mut self.db)
            .await
            .unwrap();
        }

        async fn keep_pending(&mut self, id_tx: u32, pool: u8, vout: u32, data: &PirData) {
            sqlx::query(
                "INSERT INTO pending_outputs(account, tx, pool, vout, data)
                VALUES (?, ?, ?, ?, ?)",
            )
            .bind(self.account)
            .bind(id_tx)
            .bind(pool)
            .bind(vout)
            .bind(data.to_bytes())
            .execute(&mut self.db)
            .await
            .unwrap();
        }

        /// A transparent payment of 80 000 with the fee the history published.
        async fn transparent_payment(&mut self) -> u32 {
            let id_tx = self.insert_tx(TX, 10_000).await;
            self.spend(id_tx, 0, 80_000).await;
            id_tx
        }

        async fn plan(&mut self, mode: PirMode, id_tx: u32) -> Plan {
            let keys = Keys::load(&mut self.db, self.account).await.unwrap();
            let tx = MissingTx::load(&mut self.db, id_tx).await.unwrap();
            tx.expect("without details").plan(mode, &keys)
        }

        async fn reasons(&mut self, mode: PirMode) -> HashMap<u32, MissingReason> {
            missing_reasons(&mut self.db, mode, self.account)
                .await
                .unwrap()
        }

        /// Fee, type, value, expiry height and whether the details are done.
        async fn summary(&mut self, id_tx: u32) -> (i64, Option<u8>, i64, Option<u32>, bool) {
            sqlx::query_as(
                "SELECT fee, tpe, value, expiry_height, details FROM transactions
                WHERE id_tx = ?",
            )
            .bind(id_tx)
            .fetch_one(&mut self.db)
            .await
            .unwrap()
        }

        /// Pool, index, value and address.
        async fn outputs(&mut self, id_tx: u32) -> Vec<(u8, u32, i64, String)> {
            sqlx::query_as(
                "SELECT pool, vout, value, address FROM outputs WHERE tx = ? ORDER BY pool, vout",
            )
            .bind(id_tx)
            .fetch_all(&mut self.db)
            .await
            .unwrap()
        }

        /// Text, and whether it belongs to a note or to an output.
        async fn memos(&mut self) -> Vec<(String, bool, bool)> {
            sqlx::query_as(
                "SELECT memo_text, note IS NOT NULL, output IS NOT NULL FROM memos ORDER BY vout",
            )
            .fetch_all(&mut self.db)
            .await
            .unwrap()
        }

        async fn pending(&mut self, id_tx: u32) -> Vec<(u8, u32)> {
            sqlx::query_as(
                "SELECT pool, vout FROM pending_outputs WHERE tx = ? ORDER BY pool, vout",
            )
            .bind(id_tx)
            .fetch_all(&mut self.db)
            .await
            .unwrap()
        }
    }

    fn note(pool: u8, value: i64) -> OwnNote {
        OwnNote {
            id: 1,
            pool,
            scope: Some(0),
            vout: Some(0),
            value,
            position: None,
            diversifier: None,
            rseed: None,
            rho: None,
            cmx: None,
        }
    }

    fn action() -> PirData {
        PirData::Action(PendingAction {
            position: FIRST_POSITION,
            compact: recorded_compact(),
        })
    }

    #[test]
    fn plan_of_each_kind_of_transaction_follows_the_table() {
        let private = || Plan::Private(BTreeMap::from([(0, kept())]));
        fn kept() -> PendingAction {
            match action() {
                PirData::Action(action) => action,
                _ => unreachable!(),
            }
        }
        let tx = |notes: &[u8], spends: &[u8], pending: Vec<(u8, u32, PirData)>| MissingTx {
            notes: notes.iter().map(|pool| note(*pool, 10)).collect(),
            spends: spends.iter().map(|pool| (*pool, 100)).collect(),
            pending,
            ..MissingTx::default()
        };
        let only = |data| vec![(0, 0, data)];
        let cases = [
            // An Ironwood note scanned before its place was kept.
            (
                "old note",
                tx(&[3], &[], vec![]),
                [Plan::Public, Plan::AskUser],
            ),
            (
                "Sapling note",
                tx(&[1], &[], vec![]),
                [Plan::Public, Plan::AskUser],
            ),
            (
                "Orchard note",
                tx(&[2], &[], vec![]),
                [Plan::Public, Plan::AskUser],
            ),
            (
                "not kept",
                tx(&[], &[3], vec![]),
                [Plan::Public, Plan::AskUser],
            ),
            (
                "Ironwood",
                tx(&[3], &[3], vec![(3, 0, action())]),
                [private(), private()],
            ),
            (
                "migration",
                tx(&[3], &[2], vec![(3, 0, action())]),
                [private(), private()],
            ),
            (
                "Sapling output",
                tx(
                    &[],
                    &[3],
                    vec![(1, 0, PirData::PublicOnly), (3, 0, action())],
                ),
                [Plan::Public, Plan::AskUser],
            ),
            (
                "pays transparent",
                tx(
                    &[],
                    &[3],
                    vec![(0, 0, PirData::PublicOnly), (3, 0, action())],
                ),
                [Plan::Public, Plan::AskUser],
            ),
            (
                "unexplained",
                tx(
                    &[],
                    &[3],
                    vec![(0, 0, PirData::Unexplained), (3, 0, action())],
                ),
                [Plan::AskUser, Plan::AskUser],
            ),
            (
                "transparent",
                tx(&[], &[0], vec![]),
                [Plan::Display, Plan::Display],
            ),
            (
                "with change",
                tx(&[0], &[0], vec![]),
                [Plan::Display, Plan::Display],
            ),
            (
                "looked up",
                tx(&[], &[0], only(PirData::PublicOnly)),
                [Plan::AskUser, Plan::AskUser],
            ),
            (
                "shielding",
                tx(&[3], &[0], vec![(3, 0, action())]),
                [Plan::AskUser, Plan::AskUser],
            ),
            (
                "unshielding",
                tx(&[0], &[3], vec![(3, 0, action())]),
                [Plan::AskUser, Plan::AskUser],
            ),
        ];
        for (name, tx, expected) in cases {
            let keys = Keys::default();
            assert_eq!(tx.plan(PirMode::Off, &keys), Plan::Public, "{name}");
            assert_eq!(PRIVATE.map(|mode| tx.plan(mode, &keys)), expected, "{name}");
        }
    }

    #[test]
    fn explains_itself_only_when_nothing_left_a_transparent_account() {
        let tx = |fee, notes: &[(u8, i64)], spends: &[(u8, i64)]| MissingTx {
            fee,
            notes: notes
                .iter()
                .map(|(pool, value)| note(*pool, *value))
                .collect(),
            spends: spends.to_vec(),
            ..MissingTx::default()
        };
        for (name, tx, expected) in [
            ("received", tx(0, &[(0, 50)], &[]), true),
            ("to itself", tx(10, &[(0, 30), (0, 40)], &[(0, 80)]), true),
            ("paid", tx(10, &[(0, 30)], &[(0, 80)]), false),
            ("no fee known", tx(0, &[(0, 80)], &[(0, 80)]), false),
            ("shielded note", tx(0, &[(3, 50)], &[]), false),
            ("shielding", tx(10, &[(3, 70)], &[(0, 80)]), false),
            ("unshielding", tx(10, &[(0, 70)], &[(3, 80)]), false),
        ] {
            assert_eq!(tx.explains_itself(), expected, "{name}");
        }
    }

    #[tokio::test]
    async fn fetch_payment_received_reads_its_memo_and_fee() {
        let mut wallet = Wallet::new().await;
        // What else the sender paid is not the wallet's to know.
        let shape = Shape {
            fee: Some(10_000),
            pays_transparent: true,
        };
        let received = seal(1, &wallet.ours, 70_000, None, "thanks", shape);
        let id_tx = wallet.scanned(TX, &[], &[(&received, true)]).await;

        wallet.pass(PirMode::Always).await;
        wallet.pass(PirMode::Always).await;

        let expected = (10_000, Some(1), 70_000, Some(HEIGHT + 40), true);
        assert_eq!(wallet.summary(id_tx).await, expected);
        assert_eq!(wallet.memos().await, [("thanks".to_string(), true, false)]);
        assert_eq!(wallet.search.record_lookups, 1);
        assert_eq!(wallet.lwd.asked(), []);
    }

    #[tokio::test]
    async fn plan_note_that_does_not_match_its_commitment_is_not_looked_up() {
        let mut wallet = Wallet::new().await;
        let received = seal(1, &wallet.ours, 70_000, None, "", Shape::default());
        let id_tx = wallet.scanned(TX, &[], &[(&received, true)]).await;
        let plan = wallet.plan(PirMode::Always, id_tx).await;
        assert!(matches!(plan, Plan::Private(_)), "{plan:?}");

        sqlx::query("UPDATE notes SET value = value + 1")
            .execute(&mut wallet.db)
            .await
            .unwrap();

        let plan = wallet.plan(PirMode::Always, id_tx).await;
        assert_eq!(plan, Plan::AskUser);
    }

    /// The user can load the same transaction in public while its lookup runs.
    #[tokio::test]
    async fn store_transaction_that_got_its_details_meanwhile_is_left_alone() {
        let mut wallet = Wallet::new().await;
        let id_tx = wallet.transparent_payment().await;
        let tx = MissingTx::load(&mut wallet.db, id_tx).await.unwrap();
        store_summary(&mut wallet.db, id_tx, true).await.unwrap();
        let found = Found {
            incomplete: Some(PirData::PublicOnly),
            ..Found::default()
        };

        tx.expect("without details")
            .store(&mut wallet.db, wallet.account, &found)
            .await
            .unwrap();

        assert!(wallet.summary(id_tx).await.4);
        assert_eq!(wallet.pending(id_tx).await, []);
    }

    #[tokio::test]
    async fn fetch_forged_record_is_refused_and_asked_for_again() {
        let mut wallet = Wallet::new().await;
        let received = seal(1, &wallet.ours, 70_000, None, "", Shape::default());
        let forged = seal(
            2,
            &wallet.ours,
            70_000,
            None,
            "send it back",
            Shape::default(),
        );
        let id_tx = wallet.scanned(TX, &[], &[(&received, true)]).await;
        let position = u64::from(FIRST_POSITION * id_tx);
        wallet.search.records.insert(position, forged.record);

        wallet.pass(PirMode::WhenPossible).await;

        assert!(!wallet.summary(id_tx).await.4);
        assert_eq!(wallet.memos().await, []);
        let reasons = wallet.reasons(PirMode::WhenPossible).await;
        assert_eq!(reasons, HashMap::from([(id_tx, MissingReason::Failed)]));
        assert_eq!(
            wallet.lwd.asked(),
            [],
            "a failed lookup is never made public"
        );

        wallet.search.records.insert(position, received.record);
        wallet.pass(PirMode::WhenPossible).await;
        assert!(wallet.summary(id_tx).await.4);
        assert_eq!(wallet.reasons(PirMode::WhenPossible).await, HashMap::new());
    }

    #[tokio::test]
    async fn fetch_payment_made_reads_its_recipient_and_drops_the_dummies() {
        let mut wallet = Wallet::new().await;
        // The server claims a transparent output; the amounts say otherwise.
        let shape = Shape {
            fee: None,
            pays_transparent: true,
        };
        let ours = wallet.ours.clone();
        let paid = seal(1, &stranger(), 35_000, Some(&ours), "rent", shape);
        let change = seal(2, &ours, 62_000, Some(&ours), "", shape);
        let dummy = seal(3, &stranger(), 0, None, "", shape);
        let actions = [(&paid, false), (&change, true), (&dummy, false)];
        let spends = [(3, 60_000), (2, 40_000)];
        let id_tx = wallet.scanned(TX, &spends, &actions).await;

        wallet.pass(PirMode::WhenPossible).await;

        let expected = (3_000, Some(2), -38_000, Some(HEIGHT + 40), true);
        assert_eq!(wallet.summary(id_tx).await, expected);
        assert_eq!(wallet.memos().await, [("rent".to_string(), false, true)]);
        let address = stranger().address_at(0u32, Scope::External);
        let address = ironwood_address(&Network::Main, address).unwrap();
        assert_eq!(wallet.outputs(id_tx).await, [(3, 0, 35_000, address)]);
        assert_eq!(wallet.pending(id_tx).await, []);
        assert_eq!(wallet.lwd.asked(), []);
    }

    #[tokio::test]
    async fn fetch_stated_fee_is_believed_only_when_a_transaction_could_pay_it() {
        let ours = Wallet::new().await.ours;
        for (fee, pays_transparent, believed) in [
            (40_000, false, true),
            (40_000, true, false),
            (41_000, false, false),
        ] {
            let mut wallet = Wallet::new().await;
            let shape = Shape {
                fee: Some(fee),
                pays_transparent,
            };
            // What was paid has no recipient in the answer.
            let paid = seal(1, &stranger(), 1_000, None, "", shape);
            let change = seal(2, &ours, 1_000_000 - fee, None, "", shape);
            let actions = [(&paid, false), (&change, true)];
            let id_tx = wallet.scanned(TX, &[(3, 1_000_000)], &actions).await;

            wallet.pass(PirMode::Always).await;

            let done = wallet.summary(id_tx).await.4;
            assert_eq!(done, believed, "{fee}, {pays_transparent}");
        }
    }

    /// A payment whose record is wrong looks like a dummy; the amounts give it away.
    #[tokio::test]
    async fn fetch_amounts_nothing_explains_wait_for_the_user_or_another_server() {
        let mut wallet = Wallet::new().await;
        let ours = wallet.ours.clone();
        let shape = Shape {
            fee: Some(5_000),
            pays_transparent: false,
        };
        let read = seal(1, &stranger(), 20_000, Some(&ours), "", shape);
        let hidden = seal(2, &stranger(), 35_000, None, "", shape);
        let change = seal(3, &ours, 40_000, None, "", shape);
        let actions = [(&read, false), (&hidden, false), (&change, true)];
        let id_tx = wallet.scanned(TX, &[(3, 100_000)], &actions).await;

        wallet.pass(PirMode::WhenPossible).await;
        wallet.pass(PirMode::WhenPossible).await;

        assert_eq!(
            wallet.summary(id_tx).await,
            (0, Some(2), -60_000, None, false)
        );
        assert_eq!(
            wallet.outputs(id_tx).await.len(),
            1,
            "what was read is kept"
        );
        assert_eq!(wallet.search.record_lookups, 1);
        assert_eq!(wallet.lwd.asked(), []);
        let reasons = wallet.reasons(PirMode::WhenPossible).await;
        assert_eq!(reasons, HashMap::from([(id_tx, MissingReason::PublicOnly)]));

        let better = seal(2, &stranger(), 35_000, Some(&ours), "", shape);
        let position = u64::from(FIRST_POSITION * id_tx + 1);
        wallet.search.records.insert(position, better.record);
        wallet.server = "https://other.example".to_string();
        wallet.pass(PirMode::WhenPossible).await;
        let expected = (5_000, Some(2), -60_000, Some(HEIGHT + 40), true);
        assert_eq!(wallet.summary(id_tx).await, expected);
        assert_eq!(wallet.outputs(id_tx).await.len(), 2);
    }

    #[tokio::test]
    async fn fetch_payment_that_also_pays_transparent_goes_public_only_when_allowed() {
        for (mode, asked) in [
            (PirMode::WhenPossible, vec![Asked::Transaction(TX.to_vec())]),
            (PirMode::Always, vec![]),
        ] {
            let mut wallet = Wallet::new().await;
            let shape = Shape {
                fee: Some(5_000),
                pays_transparent: true,
            };
            let change = seal(1, &wallet.ours, 40_000, None, "", shape);
            let id_tx = wallet
                .scanned(TX, &[(3, 100_000)], &[(&change, true)])
                .await;
            wallet.lwd.answer_lookup(&TX, LookupReply::NotFound);
            wallet.settle(mode).await.unwrap();

            let mut client = wallet.lwd.client();
            let result = wallet
                .details(mode)
                .fetch_from(
                    &mut wallet.search,
                    &Network::Main,
                    &mut wallet.db,
                    &mut client,
                    &[wallet.account],
                    HEIGHT,
                )
                .await;

            assert_eq!(result.is_err(), mode == PirMode::WhenPossible, "{mode:?}");
            assert_eq!(wallet.lwd.asked(), asked, "{mode:?}");
            assert_eq!(wallet.pending(id_tx).await, [(0, 0), (3, 0)], "{mode:?}");
        }
    }

    fn entry(inputs: u32, outputs: &[(u64, AddressKind, u8)], count: u32) -> DisplayEntry {
        let mut slots = [None, None];
        for (slot, (value, kind, byte)) in slots.iter_mut().zip(outputs) {
            *slot = Some(EntryOutput {
                value: *value,
                address: EntryAddress {
                    kind: *kind,
                    hash: [*byte; 20],
                },
            });
        }
        DisplayEntry {
            tag: Tag([1; 16]),
            coinbase: false,
            shielded_components: false,
            multiple_source_scripts: false,
            shielded_and_transparent_funding: false,
            fee: 10_000,
            input_count: inputs,
            output_count: count,
            source: EntryAddress {
                kind: AddressKind::P2pkh,
                hash: [9; 20],
            },
            outputs: slots,
        }
    }

    fn p2pkh(byte: u8) -> String {
        TransparentAddress::PublicKeyHash([byte; 20]).encode(&Network::Main)
    }

    #[tokio::test]
    async fn fetch_transparent_payment_reads_its_recipients_from_the_display_entry() {
        let mut wallet = Wallet::new().await;
        let id_tx = wallet.transparent_payment().await;
        let paid = [
            (50_000, AddressKind::P2pkh, 1),
            (20_000, AddressKind::P2sh, 2),
        ];
        wallet.search.entries.insert(TX, entry(1, &paid, 2));

        wallet.pass(PirMode::Always).await;

        let p2sh = TransparentAddress::ScriptHash([2; 20]).encode(&Network::Main);
        let expected = [(0, 0, 50_000, p2pkh(1)), (0, 1, 20_000, p2sh)];
        assert_eq!(wallet.outputs(id_tx).await, expected);
        assert_eq!(
            wallet.summary(id_tx).await,
            (10_000, Some(2), -80_000, None, true)
        );
        assert_eq!(wallet.lwd.asked(), []);
    }

    #[tokio::test]
    async fn fetch_display_entry_of_a_part_is_kept_and_not_asked_for_again() {
        let one = |kind| [(50_000, kind, 1)];
        let two = [
            (50_000, AddressKind::P2pkh, 1),
            (10_000, AddressKind::P2pkh, 2),
        ];
        let shielded = DisplayEntry {
            shielded_components: true,
            ..entry(1, &one(AddressKind::P2pkh), 1)
        };
        for (name, entry, kept) in [
            ("a third output", entry(1, &two, 3), 2),
            (
                "a script with no address",
                entry(1, &one(AddressKind::Other), 1),
                0,
            ),
            ("a shielded part", shielded, 1),
            (
                "another payer",
                entry(2, &[(100_000, AddressKind::P2pkh, 1)], 1),
                1,
            ),
        ] {
            let mut wallet = Wallet::new().await;
            let id_tx = wallet.transparent_payment().await;
            wallet.search.entries.insert(TX, entry);

            wallet.pass(PirMode::WhenPossible).await;
            wallet.pass(PirMode::WhenPossible).await;

            assert_eq!(wallet.outputs(id_tx).await.len(), kept, "{name}");
            assert_eq!(wallet.search.display_lookups, [TX], "{name}");
            assert_eq!(wallet.lwd.asked(), [], "{name}");
            let reasons = wallet.reasons(PirMode::WhenPossible).await;
            let expected = MissingReason::RecipientPublicOnly;
            assert_eq!(reasons, HashMap::from([(id_tx, expected)]), "{name}");
        }
    }

    #[tokio::test]
    async fn fetch_display_entry_the_history_contradicts_is_not_stored() {
        let short = [
            (50_000, AddressKind::P2pkh, 1),
            (10_000, AddressKind::P2pkh, 2),
        ];
        // Its amounts add up, only not to the fee of the history.
        let other_fee = DisplayEntry {
            fee: 20_000,
            ..entry(1, &short, 2)
        };
        for (name, entry) in [("fee", other_fee), ("amounts", entry(1, &short, 2))] {
            let mut wallet = Wallet::new().await;
            let id_tx = wallet.transparent_payment().await;
            wallet.search.entries.insert(TX, entry);

            wallet.pass(PirMode::Always).await;

            assert_eq!(wallet.outputs(id_tx).await, [], "{name}");
            let expected = (10_000, Some(2), -80_000, None, false);
            assert_eq!(wallet.summary(id_tx).await, expected, "{name}");
            assert_eq!(wallet.plan(PirMode::Always, id_tx).await, Plan::AskUser);

            wallet.server = "https://other.example".to_string();
            wallet.settle(PirMode::Always).await.unwrap();
            let plan = wallet.plan(PirMode::Always, id_tx).await;
            assert_eq!(plan, Plan::Display, "{name}");
        }
    }

    #[tokio::test]
    async fn settle_transparent_receive_and_self_transfer_miss_nothing_in_every_mode() {
        for mode in PRIVATE {
            let mut wallet = Wallet::new().await;
            let received = wallet.insert_tx([2; 32], 0).await;
            wallet.receive(received, 0, 50_000).await;
            let to_itself = wallet.insert_tx([3; 32], 10_000).await;
            wallet.spend(to_itself, 0, 80_000).await;
            wallet.receive(to_itself, 0, 70_000).await;
            assert_eq!(wallet.reasons(mode).await, HashMap::new(), "{mode:?}");

            wallet.settle(mode).await.unwrap();

            assert_eq!(wallet.reasons(mode).await, HashMap::new(), "{mode:?}");
            assert_eq!(wallet.summary(received).await.2, 50_000);
            assert_eq!(wallet.summary(to_itself).await.2, -10_000);
            assert_eq!(wallet.lwd.asked(), []);
        }
    }

    #[tokio::test]
    async fn settle_uncovered_transaction_is_asked_for_only_when_own_addresses_are_known() {
        let asked = vec![Asked::Transaction(TX.to_vec())];
        let unread = "UPDATE transparent_address_accounts SET checked_height = checked_height - 1
            WHERE scope = 2 AND dindex = 0";
        let uncertain = "DELETE FROM props WHERE key LIKE 'tcov_certified%'";
        for (name, mode, change, expected) in [
            ("known", PirMode::WhenPossible, None, asked),
            ("always", PirMode::Always, None, vec![]),
            ("not read yet", PirMode::WhenPossible, Some(unread), vec![]),
            (
                "no certificate",
                PirMode::WhenPossible,
                Some(uncertain),
                vec![],
            ),
        ] {
            let mut wallet = Wallet::new().await;
            if let Some(change) = change {
                let changed = sqlx::query(change).execute(&mut wallet.db).await.unwrap();
                assert_eq!(changed.rows_affected(), 1, "{name}");
            }
            wallet.scanned(TX, &[(3, 80_000)], &[]).await;

            // The scripted server does not have it, which is the pass's failure.
            let result = wallet.settle(mode).await;

            assert_eq!(result.is_err(), !expected.is_empty(), "{name}");
            assert_eq!(wallet.lwd.asked(), expected, "{name}");
        }
    }

    #[tokio::test]
    async fn settle_transaction_above_the_scanned_height_is_left_alone() {
        let mut wallet = Wallet::new().await;
        let id_tx = wallet.insert_tx(TX, 0).await;
        wallet.receive(id_tx, 0, 50_000).await;
        sqlx::query("UPDATE transactions SET height = height + 1")
            .execute(&mut wallet.db)
            .await
            .unwrap();

        wallet.pass(PirMode::Always).await;

        assert!(!wallet.summary(id_tx).await.4);
    }

    #[tokio::test]
    async fn fetch_unreachable_search_server_fails_the_transactions_and_not_the_pass() {
        let mut wallet = Wallet::new().await;
        wallet.server = "http://127.0.0.1:1".to_string();
        let received = seal(1, &wallet.ours, 70_000, None, "", Shape::default());
        let ironwood = wallet.scanned([2; 32], &[], &[(&received, true)]).await;
        let transparent = wallet.transparent_payment().await;
        let mut client = wallet.lwd.client();

        wallet
            .details(PirMode::WhenPossible)
            .fetch(
                &Network::Main,
                &mut wallet.db,
                &mut client,
                &[wallet.account],
                HEIGHT,
            )
            .await
            .expect("the pass goes on");

        let reasons = wallet.reasons(PirMode::WhenPossible).await;
        let failed = [ironwood, transparent].map(|id| (id, MissingReason::Failed));
        assert_eq!(reasons, HashMap::from(failed));
        assert_eq!(wallet.lwd.asked(), []);
    }

    #[test]
    fn breaker_only_a_failure_of_the_server_stops_the_next_lookup() {
        let mut breaker = Breaker::default();
        let record = DetailsFailure::Record("forged".to_string());
        assert_eq!(breaker.note::<()>(Err(record.clone())), Err(record));
        assert_eq!(breaker.check(), Ok(()));

        let down = DetailsFailure::Server("down".to_string());
        assert_eq!(breaker.note::<()>(Err(down.clone())), Err(down.clone()));
        assert_eq!(breaker.check(), Err(down));
    }

    #[tokio::test]
    async fn fetch_long_backlog_is_spread_over_passes_and_failures_come_last() {
        let mut wallet = Wallet::new().await;
        tokio::time::pause();
        wallet.search.takes = PASS_TIME;
        let received = seal(1, &wallet.ours, 70_000, None, "", Shape::default());
        let mut ids = vec![];
        for txid in [2, 3, 4] {
            ids.push(wallet.scanned([txid; 32], &[], &[(&received, true)]).await);
            sqlx::query("UPDATE notes SET nullifier = randomblob(32)")
                .execute(&mut wallet.db)
                .await
                .unwrap();
        }
        let broken = u64::from(FIRST_POSITION * ids[0]);
        wallet.search.records.remove(&broken);

        for lookups in 1..=3 {
            wallet.pass(PirMode::Always).await;
            assert_eq!(wallet.search.record_lookups, lookups);
        }

        let mut done = vec![];
        for id in &ids {
            done.push(wallet.summary(*id).await.4);
        }
        assert_eq!(done, [false, true, true]);
    }

    #[tokio::test]
    async fn missing_reasons_are_told_only_with_a_private_lookup() {
        let mut wallet = Wallet::new().await;
        let id_tx = wallet.transparent_payment().await;

        assert_eq!(wallet.reasons(PirMode::Off).await, HashMap::new());
        assert_eq!(
            wallet.reasons(PirMode::Always).await,
            HashMap::from([(id_tx, MissingReason::NotFetchedYet)])
        );
    }

    #[tokio::test]
    async fn missing_reasons_before_the_block_is_scanned_offer_no_public_request() {
        let mut wallet = Wallet::new().await;
        let id_tx = wallet.insert_tx(TX, 10_000).await;
        wallet.spend(id_tx, 3, 80_000).await;
        wallet.receive(id_tx, 0, 50_000).await;

        for (scanned, reason) in [
            (HEIGHT - 1, MissingReason::NotFetchedYet),
            (HEIGHT, MissingReason::PublicOnly),
        ] {
            wallet.scanned_to(scanned).await;
            let reasons = wallet.reasons(PirMode::Always).await;
            assert_eq!(reasons, HashMap::from([(id_tx, reason)]), "{scanned}");
        }
    }

    #[tokio::test]
    async fn missing_reasons_funds_moved_between_own_pools_miss_nothing() {
        for (from, to) in [(0, 2), (0, 3), (3, 0)] {
            let mut wallet = Wallet::new().await;
            let id_tx = wallet.insert_tx(TX, 10_000).await;
            wallet.spend(id_tx, from, 80_000).await;
            wallet.receive(id_tx, to, 70_000).await;
            wallet.scanned_to(HEIGHT).await;

            for mode in PRIVATE {
                let reasons = wallet.reasons(mode).await;
                assert_eq!(reasons, HashMap::new(), "{from} to {to}, {mode:?}");
            }
        }
    }

    #[test]
    fn stored_txid_is_the_displayed_one_reversed() {
        let txid = TxId::from_bytes(std::array::from_fn(|n| n as u8));

        assert_eq!(stored_txid(&txid.to_string()).unwrap(), txid.as_ref());
        assert!(stored_txid("not a txid").is_err());
    }

    #[tokio::test]
    async fn fetch_cancelled_looks_nothing_up() {
        let mut wallet = Wallet::new().await;
        let id_tx = wallet.transparent_payment().await;
        wallet.cancel.cancel();

        wallet.search_pass(PirMode::Always).await;

        assert_eq!(wallet.search.display_lookups, [] as [[u8; 32]; 0]);
        let reasons = wallet.reasons(PirMode::Always).await;
        assert_eq!(
            reasons,
            HashMap::from([(id_tx, MissingReason::NotFetchedYet)])
        );
    }

    /// Changes the setting as soon as it is asked, and never answers.
    struct Silent(PrivateLookup);

    impl Silent {
        async fn change_setting<T>(&self) -> T {
            self.0.changed(&Network::Main, PirMode::Off, "").unwrap();
            std::future::pending().await
        }
    }

    impl Answers for Silent {
        async fn records(
            &mut self,
            _: &Network,
            _: &mut Client,
            _: &[u64],
        ) -> Result<HashMap<u64, EnhanceRecord>, DetailsFailure> {
            self.change_setting().await
        }

        async fn display(&mut self, _: [u8; 32], _: u32) -> Result<DisplayEntry, DetailsFailure> {
            self.change_setting().await
        }
    }

    #[tokio::test]
    async fn fetch_ends_when_the_setting_changes() {
        let mut wallet = Wallet::new().await;
        wallet.transparent_payment().await;
        let details = wallet.details(PirMode::Always);
        let mut client = wallet.lwd.client();
        let accounts = [wallet.account];
        let mut silent = Silent(details.setting.clone());

        let fetch = details.fetch_from(
            &mut silent,
            &Network::Main,
            &mut wallet.db,
            &mut client,
            &accounts,
            HEIGHT,
        );
        let ended = tokio::time::timeout(Duration::from_secs(20), fetch).await;

        ended.expect("ends at once").unwrap();
    }

    #[tokio::test]
    async fn settle_after_the_setting_changed_touches_no_transaction() {
        let mut wallet = Wallet::new().await;
        for txid in [TX, [2; 32]] {
            wallet.scanned(txid, &[(3, 80_000)], &[]).await;
        }
        let details = wallet.details(PirMode::WhenPossible);
        let query = details.setting.uncovered_tx_query().unwrap();
        details
            .setting
            .changed(&Network::Main, PirMode::Always, &wallet.server)
            .unwrap();
        let mut client = wallet.lwd.client();
        let txs = [(1, TX.to_vec()), (2, vec![2; 32])];

        let network = &Network::Main;
        let account = wallet.account;
        let result = fetch_each(network, &mut wallet.db, &mut client, account, &query, &txs).await;

        assert!(result.is_err());
        assert_eq!(wallet.lwd.asked(), []);
        let failed: u32 =
            sqlx::query_scalar("SELECT COUNT(*) FROM transactions WHERE details_error IS NOT NULL")
                .fetch_one(&mut wallet.db)
                .await
                .unwrap();
        assert_eq!(failed, 0);
    }

    async fn fetch_agreed_on(wallet: &mut Wallet, txid: &[u8]) -> Result<()> {
        let mut client = wallet.lwd.client();
        let query = PrivateLookup::default().agreed_tx_query();
        let account = wallet.account;
        fetch_agreed(
            &Network::Main,
            &mut wallet.db,
            &mut client,
            &query,
            account,
            txid,
        )
        .await
    }

    /// 70 000 paid to `p2pkh(5)`, which only the wallet's own server can tell.
    async fn ironwood_payment_to_p2pkh(wallet: &mut Wallet) -> ([u8; 32], u32) {
        let paying = transaction_paying(&p2pkh(5), 70_000);
        let txid: [u8; 32] = *paying.txid().as_ref();
        let mut raw = vec![];
        paying.write(&mut raw).unwrap();
        let id_tx = wallet.scanned(txid, &[(3, 80_000)], &[]).await;
        wallet.keep_pending(id_tx, 0, 0, &PirData::PublicOnly).await;
        wallet
            .lwd
            .answer_lookup(&txid, LookupReply::Found(HEIGHT, raw));
        wallet.lwd.answer_block(HEIGHT, 1_800_000_000);
        (txid, id_tx)
    }

    #[tokio::test]
    async fn fetch_agreed_asks_for_that_transaction_alone_and_completes_it() {
        let mut wallet = Wallet::new().await;
        let (txid, id_tx) = ironwood_payment_to_p2pkh(&mut wallet).await;
        wallet.scanned([9; 32], &[(3, 80_000)], &[]).await;

        fetch_agreed_on(&mut wallet, &txid).await.unwrap();
        fetch_agreed_on(&mut wallet, &txid).await.unwrap();

        let asked = [Asked::Transaction(txid.to_vec()), Asked::Block(HEIGHT)];
        assert_eq!(wallet.lwd.asked(), asked);
        assert_eq!(wallet.outputs(id_tx).await, [(0, 0, 70_000, p2pkh(5))]);
        assert_eq!(wallet.pending(id_tx).await, []);
        assert!(wallet.summary(id_tx).await.4);
        let time: u32 = sqlx::query_scalar("SELECT time FROM transactions WHERE id_tx = ?")
            .bind(id_tx)
            .fetch_one(&mut wallet.db)
            .await
            .unwrap();
        assert_eq!(time, 1_800_000_000);
    }

    #[tokio::test]
    async fn fetch_agreed_replaces_the_recipients_the_search_server_named() {
        let mut wallet = Wallet::new().await;
        let (txid, id_tx) = ironwood_payment_to_p2pkh(&mut wallet).await;
        let account = wallet.account;
        for vout in [0, 1] {
            let wrong = p2pkh(6);
            store_output(&mut wallet.db, account, HEIGHT, id_tx, 0, vout, 1, &wrong)
                .await
                .unwrap();
        }

        fetch_agreed_on(&mut wallet, &txid).await.unwrap();

        assert_eq!(wallet.outputs(id_tx).await, [(0, 0, 70_000, p2pkh(5))]);
    }

    #[tokio::test]
    async fn fetch_agreed_before_the_block_is_scanned_asks_nothing() {
        let mut wallet = Wallet::new().await;
        let (txid, id_tx) = ironwood_payment_to_p2pkh(&mut wallet).await;
        wallet.scanned_to(HEIGHT - 1).await;

        assert!(fetch_agreed_on(&mut wallet, &txid).await.is_err());

        assert_eq!(wallet.lwd.asked(), []);
        assert!(!wallet.summary(id_tx).await.4);
    }

    #[tokio::test]
    async fn fetch_agreed_transaction_a_reorg_took_away_is_not_asked_for() {
        let mut wallet = Wallet::new().await;
        // Its row went to another transaction.
        wallet.scanned([9; 32], &[(3, 80_000)], &[]).await;

        assert!(fetch_agreed_on(&mut wallet, &TX).await.is_err());

        assert_eq!(wallet.lwd.asked(), []);
    }

    #[tokio::test]
    async fn fetch_agreed_transaction_mined_elsewhere_changes_nothing() {
        let mut wallet = Wallet::new().await;
        let paying = transaction_paying(&p2pkh(5), 70_000);
        let txid: [u8; 32] = *paying.txid().as_ref();
        let mut raw = vec![];
        paying.write(&mut raw).unwrap();
        let id_tx = wallet.scanned(txid, &[(3, 80_000)], &[]).await;
        let reply = LookupReply::Found(HEIGHT + 1, raw);
        wallet.lwd.answer_lookup(&txid, reply);
        wallet.lwd.answer_block(HEIGHT + 1, 1_800_000_000);

        assert!(fetch_agreed_on(&mut wallet, &txid).await.is_err());

        assert_eq!(wallet.outputs(id_tx).await, []);
        assert!(!wallet.summary(id_tx).await.4);
    }
}
