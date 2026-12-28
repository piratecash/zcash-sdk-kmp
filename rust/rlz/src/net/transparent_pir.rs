//! Transparent history through Transparent PIR: the search server learns which ranges of blocks
//! the wallet reads, never its addresses. Nothing here falls back to a public lookup.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{self, Arc, LazyLock, PoisonError};

use anyhow::{anyhow, Context as _, Result};
use hyper::Method;
use rusqlite::Connection;
use sha2::{Digest as _, Sha256};
use sqlx::SqliteConnection;
use tokio::runtime::Handle;
use tokio::sync::{Mutex, OwnedMutexGuard};
use tokio_util::sync::CancellationToken;
use zakura_pir_client::transparent::engine::client::ClientError;
use zakura_pir_client::transparent::engine::store::uncovered;
use zakura_pir_client::transparent::engine::{
    parse_init, sync_into, Acceptance, Anchor, ChainView, Completion, FilterSource,
    IncompleteReason, ScriptEntry, ScriptOrigin, ServiceGeometry, ShardTransport, StaticScripts,
    StoreError, SyncError, SyncReport, TableKey, WalletStore, WorkLimits, MAX_CONTENT_FAILURES,
};
use zakura_pir_client::transparent::engine_store::SqliteStore;
use zakura_pir_client::transparent::{
    DisplayEntry, HttpExchange, HttpFailure, HttpMethod, HttpReply, HttpRequest,
    TransparentPirHttp, TxidDisplayService, TxidError, TxidLookup,
};
use zakura_pir_protocol::transparent::events::{FeeState, TransparentEvent};
use zakura_pir_protocol::transparent::filter::{
    LookupKey, ShardMap, MAINNET_GENESIS_DISPLAY, NETWORK,
};
use zakura_pir_protocol::transparent::shard::SCHEMA;
use zcash_keys::address::TransparentReceiver;
use zcash_script::script::Evaluable as _;
use zcash_transparent::bundle::OutPoint;

use crate::api::coin::Coin;
use crate::db::{get_prop, put_prop};
use crate::keys::outpoint_bytes;
use crate::net::http::{self, RouteError};
use crate::net::pir::{DetailsFailure, Line, LookupFailure, PrivateLookup};
use crate::net::{bounded, UNARY_DEADLINE};
use crate::sync::WindowRows;
use crate::Client;

const KEY_PROP: &str = "private_lookup_key";
/// The server the store was filled by.
const SERVER_PROP: &str = "private_lookup_server";
const EMPTIED_PROP: &str = "private_lookup_emptied_at";

/// The parameters of a query are the largest reply, tens of megabytes.
const MAX_REPLY_BYTES: usize = 128 << 20;

/// A pass that reaches a limit goes on in the next one, so a cancel comes between them.
const PASS_LIMITS: WorkLimits = WorkLimits {
    max_queries: Some(64),
    max_private_bytes: Some(256 << 20),
};

/// Blocks the search server may be behind the wallet's own server.
const MAX_LAG: u64 = 10;

/// Seconds between two fillings of the store from nothing: a faulty server would otherwise have
/// everything downloaded again on every pass.
const EMPTY_PAUSE: i64 = 60 * 60;

/// Held while the store of this wallet is open or deleted.
fn store_lock(db_path: &Path) -> Arc<Mutex<()>> {
    static LOCKS: LazyLock<sync::Mutex<HashMap<PathBuf, Arc<Mutex<()>>>>> =
        LazyLock::new(Default::default);
    // One wallet can be opened by several paths.
    let wallet = db_path
        .canonicalize()
        .unwrap_or_else(|_| db_path.to_owned());
    let mut locks = LOCKS.lock().unwrap_or_else(PoisonError::into_inner);
    locks.entry(wallet).or_default().clone()
}

/// Next to the wallet's database, so it is found and deleted with it.
pub(crate) fn store_dir(db_path: &Path) -> PathBuf {
    let mut dir = db_path.as_os_str().to_owned();
    dir.push(".pir");
    dir.into()
}

/// The store names the wallet's addresses, so it is encrypted with a key only the wallet's
/// database holds.
async fn store_key(connection: &mut SqliteConnection) -> Result<String> {
    if let Some(key) = get_prop(connection, KEY_PROP).await? {
        return Ok(key);
    }
    let key = hex::encode(rand::random::<[u8; 32]>());
    put_prop(connection, KEY_PROP, &key).await?;
    Ok(key)
}

fn open_store(db_path: &Path, key: &str) -> Result<SqliteStore> {
    let dir = store_dir(db_path);
    std::fs::create_dir_all(&dir)?;
    let connection = Connection::open(dir.join("store.db"))?;
    // A SQLite without SQLCipher ignores the key.
    connection
        .query_row("PRAGMA cipher_version", [], |row| row.get::<_, String>(0))
        .context("SQLCipher is not available")?;
    connection.pragma_update(None, "key", key)?;
    Ok(SqliteStore::from_connection(connection)?)
}

fn remove_dir(db_path: &Path) -> Result<()> {
    match std::fs::remove_dir_all(store_dir(db_path)) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            Err(error).context("cannot delete the private lookup store")
        }
        _ => Ok(()),
    }
}

/// Everything in the store can be asked for again.
pub(crate) async fn remove_store(db_path: &Path) -> Result<()> {
    let lock = store_lock(db_path);
    let _guard = lock.lock().await;
    remove_dir(db_path)
}

/// The key an address is looked up under.
fn table_key(address: &TransparentReceiver) -> Result<TableKey> {
    let key = match address {
        TransparentReceiver::Legacy(address) => LookupKey::legacy(address.script().to_bytes()),
        TransparentReceiver::PqP2sh(receiver) => {
            LookupKey::pq(0, receiver.scheme().to_u8(), *receiver.commitment())
        }
    };
    TableKey::try_from(key).map_err(|error| anyhow!("{error}"))
}

fn script_entries(addresses: &[(TransparentReceiver, u32)]) -> Result<Vec<ScriptEntry>> {
    addresses
        .iter()
        .map(|(address, from)| {
            Ok(ScriptEntry {
                script: table_key(address)?,
                origin: ScriptOrigin::Derived,
                required_from: u64::from(*from),
            })
        })
        .collect()
}

/// What is known about one address.
struct Answer {
    through: u32,
    events: Vec<TransparentEvent>,
}

/// The history of the wallet's addresses as the search server gave it.
pub(crate) struct PrivateHistory {
    db_path: PathBuf,
    setting: PrivateLookup,
    line: Line,
    answers: HashMap<Vec<u8>, Answer>,
    /// The block the last lookup reached: its height and hash.
    reached: Option<(u32, Vec<u8>)>,
}

impl PrivateHistory {
    pub(crate) fn new(coin: &Coin, line: Line) -> Self {
        Self {
            db_path: PathBuf::from(&coin.db_filepath),
            setting: coin.private_lookup.clone(),
            line,
            answers: HashMap::new(),
            reached: None,
        }
    }

    /// Learns the history of `addresses`, each from its own height, up to `target`: a height and
    /// its block's hash from the wallet's own server. Returns the height it is known up to, lower
    /// than `target` when the search server is a few blocks behind. `now` is in Unix seconds.
    pub(crate) async fn refresh(
        &mut self,
        connection: &mut SqliteConnection,
        client: &mut Client,
        addresses: &[(TransparentReceiver, u32)],
        target: (u32, &[u8]),
        now: i64,
    ) -> Result<u32> {
        let replaced = self.setting.replaced().clone();
        let guard = tokio::select! {
            _ = self.line.cancel.cancelled() => return Err(cancelled()),
            _ = replaced.cancelled() => return Err(cancelled()),
            guard = store_lock(&self.db_path).lock_owned() => guard,
        };
        self.claim_store(connection).await?;
        // Dropping this future must end the pass on its thread too.
        let cancel = self.line.cancel.child_token();
        let _stop = cancel.clone().drop_guard();
        let line = self.line.with_cancel(cancel.clone());
        let pass = Pass {
            db_path: self.db_path.clone(),
            key: store_key(connection).await?,
            entries: script_entries(addresses)?,
            chain: WalletChain::new(client.duplicate(), target, &line),
            exchange: Exchange::new(line),
            target: Anchor {
                height: target.0.into(),
                hash: hex::encode(target.1),
            },
        };
        let (guard, outcome) = tokio::select! {
            _ = replaced.cancelled() => return Err(cancelled()),
            ended = tokio::task::spawn_blocking(move || (guard, pass.run())) => ended?,
        };
        if cancel.is_cancelled() {
            return Err(cancelled());
        }
        let outcome = outcome.map_err(|stop| match stop {
            Stop::Other(error) if error.is::<StoreError>() => Stop::StoreUseless,
            stop => stop,
        });
        match outcome {
            Ok((reached, answers)) => {
                self.answers.extend(answers);
                let height = reached.height as u32;
                self.reached = Some((height, hex::decode(reached.hash)?));
                Ok(height)
            }
            Err(Stop::Other(error)) => Err(error),
            Err(Stop::Failed(kind, detail)) => Err(self.setting.failed(kind, detail).into()),
            Err(Stop::StoreUseless) => {
                self.empty_store(connection, guard, now).await?;
                let detail = "the stored history was not usable".to_string();
                let failure = self.setting.failed(LookupFailure::Unreadable, detail);
                Err(failure.into())
            }
        }
    }

    /// Answers of another server are not mixed with this one's.
    async fn claim_store(&self, connection: &mut SqliteConnection) -> Result<()> {
        if get_prop(connection, SERVER_PROP).await?.as_deref() != Some(&self.line.server) {
            remove_dir(&self.db_path)?;
            put_prop(connection, SERVER_PROP, &self.line.server).await?;
        }
        Ok(())
    }

    /// The next pass fills it again.
    async fn empty_store(
        &self,
        connection: &mut SqliteConnection,
        _guard: OwnedMutexGuard<()>,
        now: i64,
    ) -> Result<()> {
        let emptied: Option<i64> = get_prop(connection, EMPTIED_PROP)
            .await?
            .and_then(|at| at.parse().ok());
        // A clock set back must not hold it off for longer.
        if emptied.is_some_and(|at| (at..at + EMPTY_PAUSE).contains(&now)) {
            return Ok(());
        }
        remove_dir(&self.db_path)?;
        put_prop(connection, EMPTIED_PROP, &now.to_string()).await
    }

    pub(crate) async fn cancelled(&self) {
        self.line.cancel.cancelled().await
    }

    pub(crate) fn reached(&self) -> Option<&(u32, Vec<u8>)> {
        self.reached.as_ref()
    }

    /// The heights in `lo..=hi` where any of the addresses received or spent.
    pub(crate) fn event_heights(&self, lo: u32, hi: u32) -> HashSet<u32> {
        self.answers
            .values()
            .flat_map(|answer| &answer.events)
            .map(TransparentEvent::height)
            .filter(|height| (lo..=hi).contains(height))
            .collect()
    }

    /// Whether every one of `addresses` has been looked up.
    pub(crate) fn covers(&self, addresses: &[(TransparentReceiver, u32)]) -> Result<bool> {
        for (address, _) in addresses {
            if self.through(address)?.is_none() {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub(crate) fn through(&self, address: &TransparentReceiver) -> Result<Option<u32>> {
        let key = table_key(address)?;
        Ok(self
            .answers
            .get(key.as_slice())
            .map(|answer| answer.through))
    }

    /// What a public lookup of `address` over the same heights would write down.
    pub(crate) fn rows(
        &self,
        address: &TransparentReceiver,
        lo: u32,
        hi: u32,
    ) -> Result<WindowRows> {
        let answer = self
            .answers
            .get(table_key(address)?.as_slice())
            .filter(|answer| hi <= answer.through)
            .with_context(|| format!("the private lookup has no answer up to {hi}"))?;
        let mut rows = WindowRows::default();
        for event in &answer.events {
            if (lo..=hi).contains(&event.height()) {
                add_event(&mut rows, event);
            }
        }
        Ok(rows)
    }
}

fn add_event(rows: &mut WindowRows, event: &TransparentEvent) {
    let (txid, height) = (event.txid().0.to_vec(), event.height());
    match event {
        TransparentEvent::Receive(receive) => rows.notes.push((
            txid.clone(),
            height,
            outpoint_bytes(&OutPoint::new(receive.txid.0, receive.output_index)),
            receive.value as i64,
            receive.coinbase,
        )),
        TransparentEvent::Spend(spend) => rows.vins.push((
            txid.clone(),
            height,
            outpoint_bytes(&OutPoint::new(spend.spent_txid.0, spend.spent_output_index)),
        )),
    }
    // Events are in chain order, so those of one transaction follow each other.
    if rows
        .transactions
        .last()
        .is_some_and(|(last, _)| *last == txid)
    {
        return;
    }
    if let Some(FeeState::Exact(fee)) = event.metadata().map(|metadata| metadata.fee) {
        rows.fees.push((txid.clone(), height, fee));
    }
    rows.transactions.push((txid, height));
}

fn cancelled() -> anyhow::Error {
    anyhow!("private lookup cancelled")
}

/// Why a pass gave no answer.
enum Stop {
    Failed(LookupFailure, String),
    /// Only an emptied store can be filled from this server again.
    StoreUseless,
    /// Not the search server's fault.
    Other(anyhow::Error),
}

impl<E: Into<anyhow::Error>> From<E> for Stop {
    fn from(error: E) -> Self {
        Self::Other(error.into())
    }
}

impl Stop {
    /// The library's errors quote the server, so their text goes no further.
    fn unreadable() -> Self {
        let detail = "the server's answer is not readable".to_string();
        Self::Failed(LookupFailure::Unreadable, detail)
    }

    fn unknown_format() -> Self {
        let detail = "the server answers in an unknown format".to_string();
        Self::Failed(LookupFailure::UpdateNeeded, detail)
    }
}

/// One lookup, on a thread of its own: the library waits for every reply.
struct Pass {
    db_path: PathBuf,
    key: String,
    entries: Vec<ScriptEntry>,
    chain: WalletChain,
    exchange: Exchange,
    target: Anchor,
}

impl Pass {
    fn run(self) -> Result<(Anchor, HashMap<Vec<u8>, Answer>), Stop> {
        let mut store = open_store(&self.db_path, &self.key).or_else(|error| {
            tracing::warn!("private lookup store is damaged, starting over: {error:#}");
            remove_dir(&self.db_path)?;
            open_store(&self.db_path, &self.key)
        })?;
        let outcome = self.fill(&mut store);
        // A block the wallet's own server did not give is behind whatever the pass ended with.
        if let Some(error) = self.chain.failure.take() {
            return Err(Stop::Other(error));
        }
        let covered = outcome?;
        let answers = self.answers(&store, covered.height)?;
        let reached = match covered.height > self.target.height {
            true => self.target,
            false => covered,
        };
        Ok((reached, answers))
    }

    /// Returns the block every address is covered up to.
    fn fill(&self, store: &mut SqliteStore) -> Result<Anchor, Stop> {
        let held = highest_block(store)?.filter(|held| held.height > self.target.height);
        // The wallet's own server stepped back, or it is on another chain now.
        let goal = held
            .filter(|held| self.chain.has(held))
            .unwrap_or_else(|| self.target.clone());
        if self.is_covered(store, &goal)? {
            return Ok(goal);
        }
        let mut http = TransparentPirHttp::new(&self.exchange, MAX_REPLY_BYTES);
        let (mut filters, mut shards) = http.split();
        let publication = self.publication(&mut filters, &mut shards)?;
        let goal = self.within_publication(&publication.map, goal)?;
        if highest_block(store)?.is_some_and(|held| held.height > goal.height) {
            store.rollback_above(&goal, "the target is lower")?;
        }
        loop {
            let report = sync_into(
                store,
                &publication.map,
                publication.map_bytes,
                &publication.geometry,
                &self.chain,
                &mut StaticScripts(self.entries.clone()),
                &mut filters,
                &mut shards,
                &PASS_LIMITS,
                &goal,
            )
            .map_err(|error| self.sync_stop(error))?;
            if self.is_complete(report)? {
                return Ok(goal);
            }
            if self.exchange.line.cancel.is_cancelled() {
                return Err(cancelled().into());
            }
        }
    }

    fn is_covered(&self, store: &SqliteStore, goal: &Anchor) -> Result<bool, StoreError> {
        for entry in self
            .entries
            .iter()
            .filter(|e| e.required_from <= goal.height)
        {
            let ranges = store.coverage(entry.script.as_slice())?;
            let ends_there = ranges.iter().any(|range| {
                range.end_height == goal.height && range.terminal_block_hash == goal.hash
            });
            if !ends_there || !uncovered(&ranges, entry.required_from, goal.height).is_empty() {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// The map and the parameters it is read with come in two requests, so a publication between
    /// them is waited out once.
    fn publication(
        &self,
        filters: &mut impl FilterSource,
        shards: &mut impl ShardTransport,
    ) -> Result<Publication, Stop> {
        for _ in 0..2 {
            let (raw_map, map_bytes) = filters.shard_map().map_err(|_| self.request_stop())?;
            let map: ShardMap = serde_json::from_slice(&raw_map).map_err(|_| Stop::unreadable())?;
            if map.network != NETWORK || map.genesis_hash != MAINNET_GENESIS_DISPLAY {
                let detail = "the server is for another network".to_string();
                return Err(Stop::Failed(LookupFailure::WrongChain, detail));
            }
            map.check_supported_format()
                .map_err(|_| Stop::unknown_format())?;
            let (raw_init, _) = shards.init().map_err(|_| self.request_stop())?;
            let init: serde_json::Value =
                serde_json::from_slice(&raw_init).map_err(|_| Stop::unreadable())?;
            if init["schema"]
                .as_str()
                .is_some_and(|schema| schema != SCHEMA)
            {
                return Err(Stop::unknown_format());
            }
            if init["map_sha256"] == hex::encode(Sha256::digest(&raw_map)) {
                return Ok(Publication {
                    map,
                    map_bytes,
                    geometry: parse_init(&raw_init).map_err(|_| Stop::unreadable())?,
                });
            }
        }
        let detail = "the server is publishing new blocks".to_string();
        Err(Stop::Failed(LookupFailure::Busy, detail))
    }

    /// `goal`, or the last published block when it is not far below the wallet's target.
    fn within_publication(&self, map: &ShardMap, goal: Anchor) -> Result<Anchor, Stop> {
        let end = map.shards.last().map_or(0, |shard| shard.end_height);
        if end.saturating_add(MAX_LAG) < self.target.height {
            let detail = format!("the server has blocks up to {end}");
            return Err(Stop::Failed(LookupFailure::Behind, detail));
        }
        let goal = match end < goal.height {
            true => Anchor {
                height: end,
                hash: self.chain.hash_at(end).context("the block is not known")?,
            },
            false => goal,
        };
        let published = map.shard_for_height(goal.height);
        if published.is_some_and(|shard| {
            shard.end_height == goal.height && shard.terminal_block_hash != goal.hash
        }) {
            let detail = format!("another block at {}", goal.height);
            return Err(Stop::Failed(LookupFailure::WrongChain, detail));
        }
        Ok(goal)
    }

    /// `false` when the pass only reached its limits.
    fn is_complete(&self, report: SyncReport) -> Result<bool, Stop> {
        let Completion::Incomplete { reason, .. } = report.completion else {
            return Ok(true);
        };
        let detail = format!("{reason:?}");
        match reason {
            IncompleteReason::QueryBudget
            | IncompleteReason::ByteBudget
            | IncompleteReason::PendingLimit => Ok(false),
            // A coin received before the wallet's birth height: no note, as in a public lookup.
            IncompleteReason::UnresolvedSpends => Ok(true),
            IncompleteReason::Overloaded { .. } => Err(Stop::Failed(LookupFailure::Busy, detail)),
            IncompleteReason::PublicationBehind { .. } => {
                Err(Stop::Failed(LookupFailure::Behind, detail))
            }
            IncompleteReason::ContentFailed
                if report
                    .failed_entries
                    .iter()
                    .any(|entry| entry.failures >= MAX_CONTENT_FAILURES) =>
            {
                Err(Stop::StoreUseless)
            }
            IncompleteReason::ContentFailed
            | IncompleteReason::ChainUnknown { .. }
            | IncompleteReason::DiscoveryUnbounded => {
                Err(Stop::Failed(LookupFailure::Unreadable, detail))
            }
        }
    }

    /// The library keeps only the text of a failed request, so its kind comes from the exchange.
    fn request_stop(&self) -> Stop {
        match self.exchange.failure.take() {
            Some((kind, detail)) => Stop::Failed(kind, detail),
            None => Stop::unreadable(),
        }
    }

    fn sync_stop(&self, error: SyncError) -> Stop {
        match error {
            SyncError::Transport(_)
            | SyncError::StaleRevision { .. }
            | SyncError::Client(ClientError::Transport(_) | ClientError::Stale(_)) => {
                self.request_stop()
            }
            SyncError::Overloaded { .. } | SyncError::Client(ClientError::Overloaded(_)) => {
                Stop::Failed(LookupFailure::Busy, "the server is overloaded".to_string())
            }
            SyncError::Schema { .. }
            | SyncError::UnknownGeometry(_)
            | SyncError::UnknownProfile(_) => Stop::unknown_format(),
            // What it holds contradicts what the server publishes now.
            SyncError::Store(_)
            | SyncError::Ledger(_)
            | SyncError::MapDiverged(_)
            | SyncError::SealedRewrite { .. } => Stop::StoreUseless,
            _ => Stop::unreadable(),
        }
    }

    fn answers(
        &self,
        store: &SqliteStore,
        through: u64,
    ) -> Result<HashMap<Vec<u8>, Answer>, StoreError> {
        let empty = || Answer {
            through: through as u32,
            events: vec![],
        };
        let mut answers: HashMap<Vec<u8>, Answer> = self
            .entries
            .iter()
            .map(|entry| (entry.script.as_slice().to_vec(), empty()))
            .collect();
        for stored in store.events()? {
            if let Some(answer) = answers.get_mut(&stored.script) {
                answer.events.push(stored.event);
            }
        }
        for answer in answers.values_mut() {
            answer
                .events
                .sort_by_key(|event| (event.height(), event.transaction_index()));
        }
        Ok(answers)
    }
}

/// The last block the store has read any history up to.
fn highest_block(store: &SqliteStore) -> Result<Option<Anchor>, StoreError> {
    let mut highest: Option<Anchor> = None;
    for entry in store.scripts()? {
        for range in store.coverage(entry.script.as_slice())? {
            if highest
                .as_ref()
                .is_none_or(|block| block.height < range.end_height)
            {
                highest = Some(Anchor {
                    height: range.end_height,
                    hash: range.terminal_block_hash,
                });
            }
        }
    }
    Ok(highest)
}

struct Publication {
    map: ShardMap,
    map_bytes: u64,
    geometry: ServiceGeometry,
}

/// The library's requests over the wallet's transport.
pub(crate) struct Exchange {
    line: Line,
    /// Why the last request failed.
    failure: RefCell<Option<(LookupFailure, String)>>,
}

impl Exchange {
    pub(crate) fn new(line: Line) -> Self {
        Self {
            line,
            failure: RefCell::new(None),
        }
    }

    async fn request(&self, request: &HttpRequest) -> Result<http::HttpReply, RouteError> {
        let method = match request.method {
            HttpMethod::Get => Method::GET,
            HttpMethod::Post => Method::POST,
        };
        let url = format!("{}{}", self.line.server, request.path);
        let limit = request.limit.max(request.error_limit);
        self.line
            .request(method, &url, request.body.clone(), limit)
            .await
    }
}

impl HttpExchange for Exchange {
    fn send(&self, request: &HttpRequest) -> Result<HttpReply, HttpFailure> {
        let reply = self.line.handle.block_on(async {
            tokio::select! {
                biased;
                _ = self.line.cancel.cancelled() => None,
                reply = self.request(request) => Some(reply),
            }
        });
        let (failure, reply) = match reply {
            None => (None, Err(HttpFailure::Cancelled)),
            Some(Err(error)) => {
                let (kind, failure) = match error {
                    RouteError::TooLarge => (LookupFailure::Unreadable, HttpFailure::TooLarge),
                    RouteError::Timeout => (LookupFailure::Unreachable, HttpFailure::Timeout),
                    RouteError::Unreachable(_) => {
                        (LookupFailure::Unreachable, HttpFailure::Unreachable)
                    }
                };
                (Some((kind, error.to_string())), Err(failure))
            }
            Some(Ok(reply)) => (
                status_failure(reply.status),
                Ok(library_reply(request, reply)),
            ),
        };
        self.failure.replace(failure);
        reply
    }
}

fn status_failure(status: u16) -> Option<(LookupFailure, String)> {
    let kind = match status {
        200..=299 => return None,
        429 | 503 => LookupFailure::Busy,
        _ => LookupFailure::Unreachable,
    };
    Some((kind, format!("HTTP status {status}")))
}

fn library_reply(request: &HttpRequest, reply: http::HttpReply) -> HttpReply {
    let header = |name: &str| Some(reply.headers.get(name)?.to_str().ok()?.to_string());
    let (retry_after, map_sha256) = (header("retry-after"), header("x-txid-map-sha256"));
    let mut body = reply.body;
    if !(200..300).contains(&reply.status) {
        body.truncate(request.error_limit);
    }
    HttpReply {
        status: reply.status,
        retry_after,
        map_sha256,
        body,
    }
}

/// The fee and the first two transparent outputs of `txid` (internal byte order), mined at
/// `height`. The server learns the shard of the height, not the transaction. Blocking.
pub(crate) fn display_entry(
    service: &TxidDisplayService,
    exchange: &impl HttpExchange,
    txid: [u8; 32],
    height: u32,
) -> Result<DisplayEntry, DetailsFailure> {
    let record = |text: &str| Err(DetailsFailure::Record(text.to_string()));
    match service
        .lookup(exchange, txid, height.into(), &|| false)
        .found
    {
        Ok(TxidLookup::Found { entry, .. }) => Ok(entry),
        // Its shard is still being published.
        Ok(TxidLookup::Absent | TxidLookup::PlacementUnknown(_)) => {
            record("the search server has not reached this transaction yet")
        }
        // A query would narrow it down to a few: it waits for more blocks.
        Ok(TxidLookup::RecentBelowFloor) => {
            record("too few recent transactions to hide this one among yet")
        }
        Err(TxidError::Protocol(kind)) => record(&format!("unreadable reply: {kind:?}")),
        Ok(TxidLookup::Unsupported) => Err(DetailsFailure::Server(
            "the search server needs a newer version".to_string(),
        )),
        Err(error) => Err(DetailsFailure::Server(error.to_string())),
    }
}

/// The chain of the wallet's own server, which everything the search server says is checked against.
struct WalletChain {
    client: RefCell<Client>,
    hashes: RefCell<BTreeMap<u64, String>>,
    failure: RefCell<Option<anyhow::Error>>,
    handle: Handle,
    cancel: CancellationToken,
}

impl WalletChain {
    fn new(client: Client, (height, hash): (u32, &[u8]), line: &Line) -> Self {
        Self {
            client: RefCell::new(client),
            hashes: RefCell::new(BTreeMap::from([(height.into(), hex::encode(hash))])),
            failure: RefCell::new(None),
            handle: line.handle.clone(),
            cancel: line.cancel.clone(),
        }
    }

    fn fetch(&self, height: u64) -> Result<String> {
        if let Some(hash) = self.hashes.borrow().get(&height) {
            return Ok(hash.clone());
        }
        let mut client = self.client.borrow_mut();
        let anchor = client.chain_anchor(u32::try_from(height)?);
        let hash = self.handle.block_on(async {
            tokio::select! {
                _ = self.cancel.cancelled() => Err(cancelled()),
                hash = bounded("block hash", UNARY_DEADLINE, anchor) => hash,
            }
        })?;
        let hash = hex::encode(hash);
        self.hashes.borrow_mut().insert(height, hash.clone());
        Ok(hash)
    }

    /// `false` also when the server has no block that high.
    fn has(&self, block: &Anchor) -> bool {
        self.fetch(block.height)
            .is_ok_and(|hash| hash == block.hash)
    }
}

impl ChainView for WalletChain {
    fn is_accepted(&self, height: u64, hash: &str) -> Acceptance {
        match self.hash_at(height) {
            Some(known) if known == hash => Acceptance::Accepted,
            Some(_) => Acceptance::Rejected,
            None => Acceptance::Unknown,
        }
    }

    fn tip(&self) -> Option<Anchor> {
        let hashes = self.hashes.borrow();
        let (height, hash) = hashes.last_key_value()?;
        Some(Anchor {
            height: *height,
            hash: hash.clone(),
        })
    }

    fn hash_at(&self, height: u64) -> Option<String> {
        // After one failure the server is not asked again in this pass.
        if self.failure.borrow().is_some() {
            return None;
        }
        self.fetch(height)
            .map_err(|error| self.failure.replace(Some(error)))
            .ok()
    }
}

/// The real shard service on a local port, for tests of everything that looks addresses up.
#[cfg(test)]
pub(crate) mod testing {
    use std::convert::Infallible;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use http_body_util::{BodyExt as _, Full};
    use hyper::body::{Bytes, Incoming};
    use hyper::server::conn::http1;
    use hyper::service::service_fn;
    use hyper::{Request, Response};
    use hyper_util::rt::TokioIo;
    use tokio::net::TcpListener;
    use zakura_pir_client::transparent::engine::StaticChain;
    use zakura_pir_client::transparent::testing::service::{
        publish, synthetic, InProcess, ShardSpec, SEAL,
    };
    use zakura_pir_protocol::transparent::events::{
        FeeState, ReceiveEvent, SpendEvent, TransactionMetadata, TransparentEvent, Txid,
    };
    use zakura_pir_protocol::transparent::filter::{BlockHash, LookupKey};
    use zcash_transparent::address::TransparentAddress;

    use super::*;
    use crate::api::sync::file_backed_coin;
    use crate::net::pir::PirMode;
    use crate::pay::plan_tests::{BroadcastReply, ScriptedServer};

    pub(crate) const START: u32 = 1_000_000;

    pub(crate) type Events = Vec<(LookupKey, TransparentEvent)>;

    /// Changes the reply to the request for a path.
    type Fault = Box<dyn Fn(&str, &mut Response<Vec<u8>>) + Send>;

    #[derive(Default)]
    struct Service {
        publication: Mutex<Option<InProcess>>,
        fault: Mutex<Option<Fault>>,
        requests: AtomicUsize,
    }

    impl Service {
        async fn answer(&self, request: Request<Incoming>) -> Response<Full<Bytes>> {
            self.requests.fetch_add(1, Ordering::SeqCst);
            let (head, body) = request.into_parts();
            let path = head.uri.path().to_string();
            let body = body.collect().await.expect("request body").to_bytes();
            let publication = self.publication.lock().unwrap().clone().expect("published");
            let mut reply = publication.answer(Request::from_parts(head, body.to_vec()));
            if let Some(fault) = &*self.fault.lock().unwrap() {
                fault(&path, &mut reply);
            }
            reply.map(|body| Full::new(body.into()))
        }
    }

    /// A wallet with its own server and a search server, both following one chain.
    pub(crate) struct World {
        pub coin: Coin,
        pub lwd: ScriptedServer,
        pub url: String,
        service: Arc<Service>,
        dir: PathBuf,
        publications: AtomicUsize,
    }

    impl World {
        /// The search server has published `events` from [`START`] through `end`.
        pub(crate) async fn new(end: u32, events: Events) -> Self {
            let service = Arc::new(Service::default());
            let url = serve(service.clone()).await;
            let coin = file_backed_coin().await;
            let dir = PathBuf::from(format!("{}.published", coin.db_filepath));
            let world = Self {
                coin: coin
                    .set_private_lookup(PirMode::WhenPossible, url.clone())
                    .expect("setting"),
                lwd: ScriptedServer::new(&[end], BroadcastReply::TransportFailure),
                url,
                service,
                dir,
                publications: AtomicUsize::new(0),
            };
            world.publish(tail(end, events));
            world
        }

        pub(crate) fn set_mode(&mut self, mode: PirMode) {
            let changed = self.coin.clone().set_private_lookup(mode, self.url.clone());
            self.coin = changed.expect("setting");
        }

        pub(crate) fn publish(&self, shard: ShardSpec) {
            self.publish_chain(shard, synthetic);
        }

        /// Publishes `shard` of the chain `hash`, which the wallet's own server follows too.
        pub(crate) fn publish_chain(&self, shard: ShardSpec, hash: impl Fn(u64) -> BlockHash) {
            let number = self.publications.fetch_add(1, Ordering::SeqCst);
            let dir = self.dir.join(number.to_string());
            let map = publish(&dir, &[shard], SEAL, &hash, vec![]);
            for height in StaticChain::from_map(&map).hashes.into_keys() {
                self.follow(height as u32, &hash);
            }
            *self.service.publication.lock().unwrap() = Some(InProcess::serve(&dir));
        }

        /// The wallet's own server has the block of the chain `hash` at `height`.
        pub(crate) fn follow(&self, height: u32, hash: impl Fn(u64) -> BlockHash) {
            let hash = hex::decode(hash(height.into()).to_display_hex()).expect("hash");
            self.lwd.answer_anchor(height, hash);
        }

        pub(crate) fn fail(&self, fault: impl Fn(&str, &mut Response<Vec<u8>>) + Send + 'static) {
            *self.service.fault.lock().unwrap() = Some(Box::new(fault));
        }

        pub(crate) fn recover(&self) {
            *self.service.fault.lock().unwrap() = None;
        }

        /// Requests the search server got since the last call.
        pub(crate) fn requests(&self) -> usize {
            self.service.requests.swap(0, Ordering::SeqCst)
        }

        pub(crate) fn store_file(&self) -> PathBuf {
            store_dir(Path::new(&self.coin.db_filepath)).join("store.db")
        }

        pub(crate) async fn look_up(
            &self,
            addresses: &[TransparentReceiver],
            target: u32,
        ) -> Result<(PrivateHistory, u32)> {
            self.look_up_at(addresses, target, 0).await
        }

        pub(crate) async fn look_up_at(
            &self,
            addresses: &[TransparentReceiver],
            target: u32,
            now: i64,
        ) -> Result<(PrivateHistory, u32)> {
            let mut client = self.lwd.client();
            let hash = client.chain_anchor(target).await?;
            let mut connection = self.coin.get_connection().await?;
            let mut history =
                PrivateHistory::new(&self.coin, Line::new(&self.coin, CancellationToken::new()));
            let addresses: Vec<_> = addresses.iter().map(|address| (*address, START)).collect();
            let reached = history
                .refresh(
                    &mut connection,
                    &mut client,
                    &addresses,
                    (target, &hash),
                    now,
                )
                .await?;
            Ok((history, reached))
        }
    }

    async fn serve(service: Arc<Service>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let service = service.clone();
                let answer = service_fn(move |request| {
                    let service = service.clone();
                    async move { Ok::<_, Infallible>(service.answer(request).await) }
                });
                tokio::spawn(http1::Builder::new().serve_connection(TokioIo::new(stream), answer));
            }
        });
        format!("http://{address}")
    }

    /// The growing last shard of a publication, from [`START`].
    pub(crate) fn tail(end: u32, events: Events) -> ShardSpec {
        ShardSpec::first(START.into(), end.into(), false, events)
    }

    pub(crate) fn address(n: u8) -> TransparentReceiver {
        TransparentReceiver::Legacy(TransparentAddress::PublicKeyHash([n; 20]))
    }

    pub(crate) fn key(address: &TransparentReceiver) -> LookupKey {
        match address {
            TransparentReceiver::Legacy(address) => LookupKey::legacy(address.script().to_bytes()),
            TransparentReceiver::PqP2sh(address) => {
                LookupKey::pq(0, address.scheme().to_u8(), *address.commitment())
            }
        }
    }

    fn paid(fee: u64) -> Option<TransactionMetadata> {
        Some(TransactionMetadata {
            fee: FeeState::Exact(fee),
            transparent_input_count: 1,
            has_shielded_components: false,
        })
    }

    pub(crate) fn receive(height: u32, txid: [u8; 32], value: u64) -> TransparentEvent {
        TransparentEvent::Receive(ReceiveEvent {
            metadata: paid(1_000),
            height,
            txid: Txid(txid),
            transaction_index: 1,
            output_index: 0,
            value,
            coinbase: false,
            pq: false,
        })
    }

    pub(crate) fn mined_coinbase(height: u32, txid: [u8; 32], value: u64) -> TransparentEvent {
        let TransparentEvent::Receive(event) = receive(height, txid, value) else {
            unreachable!()
        };
        TransparentEvent::Receive(ReceiveEvent {
            metadata: Some(TransactionMetadata {
                fee: FeeState::NotApplicable,
                transparent_input_count: 0,
                has_shielded_components: false,
            }),
            transaction_index: 0,
            coinbase: true,
            ..event
        })
    }

    pub(crate) fn spend(height: u32, txid: [u8; 32], spent_txid: [u8; 32]) -> TransparentEvent {
        TransparentEvent::Spend(SpendEvent {
            metadata: paid(2_000),
            height,
            spending_txid: Txid(txid),
            transaction_index: 1,
            input_index: 0,
            spent_txid: Txid(spent_txid),
            spent_output_index: 0,
            pq: false,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use hyper::{Response, StatusCode};
    use tokio::net::TcpListener;
    use zakura_pir_client::transparent::testing::service::synthetic;
    use zakura_pir_protocol::transparent::filter::BlockHash;

    use super::testing::*;
    use super::*;
    use crate::net::pir::{PirMode, PrivateLookupFailed};

    const END: u32 = START + 99;

    fn heights(history: &PrivateHistory, hi: u32) -> Vec<u32> {
        let rows = history.rows(&address(1), START, hi).expect("rows");
        rows.transactions
            .iter()
            .map(|(_, height)| *height)
            .collect()
    }

    fn history_of_one() -> Events {
        let ours = key(&address(1));
        vec![
            (ours.clone(), receive(START + 10, [1; 32], 50_000)),
            (ours, spend(START + 20, [2; 32], [1; 32])),
            (key(&address(2)), receive(START + 15, [3; 32], 7_000)),
        ]
    }

    fn failure(result: Result<(PrivateHistory, u32)>) -> PrivateLookupFailed {
        let error = result.err().expect("the lookup fails");
        error
            .downcast_ref::<PrivateLookupFailed>()
            .unwrap_or_else(|| panic!("not a private lookup failure: {error:#}"))
            .clone()
    }

    #[tokio::test]
    async fn refresh_finds_receives_spends_and_fees_of_the_asked_address_only() {
        let world = World::new(END, history_of_one()).await;

        let (history, reached) = world.look_up(&[address(1)], END).await.expect("refresh");

        assert_eq!(reached, END);
        assert_eq!(history.through(&address(1)).unwrap(), Some(END));
        assert_eq!(history.through(&address(2)).unwrap(), None);
        let rows = history.rows(&address(1), START, END).expect("rows");
        let outpoint = [&[1u8; 32][..], &0u32.to_le_bytes()].concat();
        assert_eq!(
            rows.transactions,
            [(vec![1; 32], START + 10), (vec![2; 32], START + 20)]
        );
        assert_eq!(
            rows.notes,
            [(vec![1; 32], START + 10, outpoint.clone(), 50_000, false)]
        );
        assert_eq!(rows.vins, [(vec![2; 32], START + 20, outpoint)]);
        assert_eq!(
            rows.fees,
            [
                (vec![1; 32], START + 10, 1_000),
                (vec![2; 32], START + 20, 2_000)
            ]
        );
    }

    #[tokio::test]
    async fn rows_outside_the_window_or_the_answer_are_not_given() {
        let world = World::new(END, history_of_one()).await;
        let (history, _) = world.look_up(&[address(1)], END).await.expect("refresh");

        let rows = history
            .rows(&address(1), START + 11, START + 19)
            .expect("rows");
        assert!(rows.transactions.is_empty() && rows.notes.is_empty() && rows.vins.is_empty());
        assert!(history.rows(&address(1), START, END + 1).is_err());
        assert!(history.rows(&address(2), START, END).is_err());
    }

    #[tokio::test]
    async fn refresh_at_a_still_tip_asks_the_search_server_nothing() {
        let world = World::new(END, history_of_one()).await;
        world.look_up(&[address(1)], END).await.expect("first");
        assert!(world.requests() > 0);

        let (history, reached) = world.look_up(&[address(1)], END).await.expect("second");

        assert_eq!(world.requests(), 0);
        assert_eq!(reached, END);
        assert_eq!(heights(&history, END), [START + 10, START + 20]);
    }

    #[tokio::test]
    async fn refresh_new_blocks_and_new_addresses_are_added() {
        let world = World::new(END, history_of_one()).await;
        world.look_up(&[address(1)], END).await.expect("first");
        let mut events = history_of_one();
        events.push((key(&address(1)), receive(END + 1, [4; 32], 9)));
        world.publish(tail(END + 1, events));

        let both = [address(1), address(2)];
        let (history, _) = world.look_up(&both, END + 1).await.expect("second");

        assert_eq!(
            heights(&history, END + 1),
            [START + 10, START + 20, END + 1]
        );
        let other = history.rows(&address(2), START, END + 1).expect("rows");
        assert_eq!(other.transactions, [(vec![3; 32], START + 15)]);
    }

    #[tokio::test]
    async fn refresh_server_a_few_blocks_behind_lowers_the_target() {
        let world = World::new(END, history_of_one()).await;
        world.follow(END + 10, synthetic);

        let (history, reached) = world
            .look_up(&[address(1)], END + 10)
            .await
            .expect("refresh");

        assert_eq!(reached, END);
        assert_eq!(history.through(&address(1)).unwrap(), Some(END));
    }

    #[tokio::test]
    async fn refresh_server_far_behind_fails() {
        let world = World::new(END, history_of_one()).await;
        world.follow(END + 11, synthetic);

        let failed = failure(world.look_up(&[address(1)], END + 11).await);

        assert_eq!(failed.kind, LookupFailure::Behind);
    }

    #[tokio::test]
    async fn refresh_after_the_tip_stepped_back_keeps_the_history() {
        let world = World::new(END, history_of_one()).await;
        world.look_up(&[address(1)], END).await.expect("first");
        world.follow(END - 3, synthetic);
        world.requests();

        let (history, reached) = world.look_up(&[address(1)], END - 3).await.expect("second");

        assert_eq!(reached, END - 3);
        assert_eq!(world.requests(), 0);
        assert_eq!(heights(&history, END - 3), [START + 10, START + 20]);
    }

    #[tokio::test]
    async fn refresh_new_address_after_the_search_server_stepped_back_is_answered() {
        let world = World::new(END, history_of_one()).await;
        world.look_up(&[address(1)], END).await.expect("first");
        world.publish(tail(END - 3, history_of_one()));

        let both = [address(1), address(2)];
        let (history, reached) = world.look_up(&both, END).await.expect("second");

        assert_eq!(reached, END - 3);
        assert_eq!(heights(&history, END - 3), [START + 10, START + 20]);
        let other = history.rows(&address(2), START, END - 3).expect("rows");
        assert_eq!(other.transactions, [(vec![3; 32], START + 15)]);
    }

    /// The same chain up to a fork at `START + 14`.
    fn forked(height: u64) -> BlockHash {
        if height <= u64::from(START + 14) {
            return synthetic(height);
        }
        let mut bytes = [0xEE; 32];
        bytes[..8].copy_from_slice(&height.to_le_bytes());
        BlockHash::from_internal_bytes(bytes)
    }

    #[tokio::test]
    async fn refresh_after_a_reorg_forgets_the_abandoned_blocks() {
        let world = World::new(END, history_of_one()).await;
        world.look_up(&[address(1)], END).await.expect("first");
        let ours = key(&address(1));
        let events = vec![
            (ours.clone(), receive(START + 10, [1; 32], 50_000)),
            (ours, receive(START + 30, [5; 32], 6)),
        ];
        world.publish_chain(tail(END, events), forked);

        let (history, _) = world.look_up(&[address(1)], END).await.expect("second");

        assert_eq!(heights(&history, END), [START + 10, START + 30]);
    }

    #[tokio::test]
    async fn refresh_address_needed_only_from_above_the_answer_is_known_empty() {
        let world = World::new(END, history_of_one()).await;
        world.follow(END + 2, synthetic);
        let mut connection = world.coin.get_connection().await.expect("connection");
        let mut client = world.lwd.client();
        let hash = client.chain_anchor(END + 2).await.expect("hash");
        let mut history = PrivateHistory::new(
            &world.coin,
            Line::new(&world.coin, CancellationToken::new()),
        );

        let reached = history
            .refresh(
                &mut connection,
                &mut client,
                &[(address(1), END + 1)],
                (END + 2, &hash),
                0,
            )
            .await
            .expect("refresh");

        assert_eq!(reached, END);
        assert!(heights(&history, END).is_empty());
    }

    #[tokio::test]
    async fn remove_store_while_another_wallet_looks_up_does_not_wait() {
        let one = store_lock(Path::new("one"));
        let _busy = one.lock().await;

        let removed = remove_store(Path::new("another"));
        let removed = tokio::time::timeout(Duration::from_secs(20), removed).await;

        removed.expect("does not wait").expect("removed");
    }

    #[tokio::test]
    async fn store_lock_of_a_wallet_opened_by_another_path_is_the_same() {
        let world = World::new(END, vec![]).await;
        let path = Path::new(&world.coin.db_filepath);
        let (dir, name) = (path.parent().unwrap(), path.file_name().unwrap());
        let detour = dir.join("..").join(dir.file_name().unwrap()).join(name);

        assert!(Arc::ptr_eq(&store_lock(path), &store_lock(&detour)));
    }

    #[tokio::test]
    async fn store_is_encrypted_and_goes_with_remove_store() {
        let world = World::new(END, history_of_one()).await;
        world.look_up(&[address(1)], END).await.expect("refresh");
        let bytes = std::fs::read(world.store_file()).expect("store");
        assert!(!bytes.starts_with(b"SQLite format 3"));

        remove_store(Path::new(&world.coin.db_filepath))
            .await
            .expect("remove");

        assert!(!store_dir(Path::new(&world.coin.db_filepath)).exists());
        remove_store(Path::new(&world.coin.db_filepath))
            .await
            .expect("a wallet without a store");
    }

    #[tokio::test]
    async fn refresh_damaged_store_is_filled_again() {
        let world = World::new(END, history_of_one()).await;
        world.look_up(&[address(1)], END).await.expect("first");
        std::fs::write(world.store_file(), [7; 8192]).expect("damage");

        let (history, _) = world.look_up(&[address(1)], END).await.expect("second");

        assert_eq!(heights(&history, END), [START + 10, START + 20]);
    }

    #[tokio::test]
    async fn refresh_store_damaged_where_opening_does_not_look_is_filled_again() {
        const PAGE: usize = 4096;
        let world = World::new(END, history_of_one()).await;
        world.look_up(&[address(1)], END).await.expect("first");
        let mut store = std::fs::read(world.store_file()).expect("store");
        store[3 * PAGE..4 * PAGE].fill(7);
        std::fs::write(world.store_file(), store).expect("damage");

        let kind = failure(world.look_up(&[address(1)], END).await).kind;
        let (history, _) = world.look_up(&[address(1)], END).await.expect("third");

        assert_eq!(kind, LookupFailure::Unreadable);
        assert_eq!(heights(&history, END), [START + 10, START + 20]);
    }

    #[tokio::test]
    async fn refresh_another_server_is_asked_for_everything_again() {
        let mut world = World::new(END, history_of_one()).await;
        world.look_up(&[address(1)], END).await.expect("first");
        world.requests();
        let other = world.url.replace("127.0.0.1", "localhost");
        world.coin = world
            .coin
            .set_private_lookup(PirMode::WhenPossible, other)
            .expect("setting");

        let (history, _) = world.look_up(&[address(1)], END).await.expect("second");

        assert!(world.requests() > 0);
        assert_eq!(heights(&history, END), [START + 10, START + 20]);
    }

    #[tokio::test]
    async fn refresh_entry_the_library_gave_up_on_is_read_again_after_an_hour() {
        let world = World::new(END, history_of_one()).await;
        world.fail(|path, reply| {
            if path.contains("/query/") {
                let half = reply.body().len() / 2;
                reply.body_mut()[half..]
                    .iter_mut()
                    .for_each(|byte| *byte ^= 0xa5);
            }
        });
        for attempt in 1..=6 {
            let failed = failure(world.look_up_at(&[address(1)], END, 1_000).await);
            assert_eq!(failed.kind, LookupFailure::Unreadable);
            assert_eq!(world.store_file().exists(), attempt != 3, "{attempt}");
        }
        world.recover();

        let later = 1_000 + EMPTY_PAUSE;
        assert!(world
            .look_up_at(&[address(1)], END, later - 1)
            .await
            .is_err());
        assert!(world.look_up_at(&[address(1)], END, later).await.is_err());
        let (history, _) = world
            .look_up_at(&[address(1)], END, later)
            .await
            .expect("filled again");

        assert_eq!(heights(&history, END), [START + 10, START + 20]);
    }

    fn status(code: u16) -> impl Fn(&str, &mut Response<Vec<u8>>) + Send + 'static {
        move |_, reply| *reply.status_mut() = StatusCode::from_u16(code).unwrap()
    }

    /// Replaces `from` in the replies to paths that end with `path`.
    fn replaced(
        path: &'static str,
        from: &'static str,
        to: &str,
    ) -> impl Fn(&str, &mut Response<Vec<u8>>) + Send + 'static {
        let to = to.to_string();
        move |asked, reply| {
            if asked.ends_with(path) {
                let text = String::from_utf8(reply.body().clone()).expect("text");
                assert!(text.contains(from), "{text}");
                *reply.body_mut() = text.replace(from, &to).into_bytes();
            }
        }
    }

    #[tokio::test]
    async fn refresh_server_failures_are_told_apart() {
        let world = World::new(END, history_of_one()).await;
        let kind = async || failure(world.look_up(&[address(1)], END).await).kind;

        for (code, expected) in [
            (503, LookupFailure::Busy),
            (429, LookupFailure::Busy),
            (404, LookupFailure::Unreachable),
            (500, LookupFailure::Unreachable),
        ] {
            world.fail(status(code));
            assert_eq!(kind().await, expected, "{code}");
        }
        for body in ["<html>", "\"the server's words\""] {
            world.fail(move |_, reply| *reply.body_mut() = body.as_bytes().to_vec());
            let odd = failure(world.look_up(&[address(1)], END).await);
            assert_eq!(odd.kind, LookupFailure::Unreadable);
            assert!(!odd.detail.contains("words"), "{odd}");
        }
        world.fail(replaced("/init", SCHEMA, "the server's words"));
        let later = failure(world.look_up(&[address(1)], END).await);
        assert_eq!(later.kind, LookupFailure::UpdateNeeded);
        assert!(!later.detail.contains("words"), "{later}");
        world.fail(replaced("/shards", NETWORK, "the server's words"));
        let foreign = failure(world.look_up(&[address(1)], END).await);
        assert_eq!(foreign.kind, LookupFailure::WrongChain);
        assert!(!foreign.detail.contains("words"), "{foreign}");
        world.fail(replaced(
            "/shards",
            MAINNET_GENESIS_DISPLAY,
            &"0".repeat(64),
        ));
        assert_eq!(kind().await, LookupFailure::WrongChain);
        world.recover();
        world.follow(END, forked);
        assert_eq!(kind().await, LookupFailure::WrongChain);

        world.follow(END, synthetic);
        world
            .look_up(&[address(1)], END)
            .await
            .expect("healthy again");
    }

    #[tokio::test]
    async fn refresh_failure_offers_a_public_lookup_only_when_possible() {
        let mut world = World::new(END, history_of_one()).await;
        world.fail(status(503));
        assert!(failure(world.look_up(&[address(1)], END).await).can_go_public);

        world.coin = world
            .coin
            .set_private_lookup(PirMode::Always, world.url.clone())
            .expect("setting");
        assert!(!failure(world.look_up(&[address(1)], END).await).can_go_public);
    }

    #[tokio::test]
    async fn refresh_failure_of_the_wallets_own_server_is_reported_as_its_own() {
        let world = World::new(END, history_of_one()).await;
        world.lwd.lose_anchor(START - 1);
        world.lwd.lose_anchor(END);
        let mut connection = world.coin.get_connection().await.expect("connection");
        let hash = hex::decode(synthetic(END.into()).to_display_hex()).expect("hash");
        world.follow(END + 1, synthetic);
        let mut history = PrivateHistory::new(
            &world.coin,
            Line::new(&world.coin, CancellationToken::new()),
        );

        let error = history
            .refresh(
                &mut connection,
                &mut world.lwd.client(),
                &[(address(1), START)],
                (END + 1, &hash),
                0,
            )
            .await
            .expect_err("the block below the target cannot be checked");

        assert!(error.downcast_ref::<PrivateLookupFailed>().is_none());
        assert!(format!("{error:#}").contains("no such block"), "{error:#}");
    }

    /// A lookup the server leaves without an answer, after `stop` was called.
    async fn stopped(stop: impl FnOnce(&Coin, &CancellationToken)) -> anyhow::Error {
        let mut world = World::new(END, history_of_one()).await;
        let silent = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let url = format!("http://{}", silent.local_addr().expect("address"));
        world.coin = world
            .coin
            .set_private_lookup(PirMode::Always, url)
            .expect("setting");
        let mut connection = world.coin.get_connection().await.expect("connection");
        let hash = hex::decode(synthetic(END.into()).to_display_hex()).expect("hash");
        let cancel = CancellationToken::new();
        let mut history = PrivateHistory::new(&world.coin, Line::new(&world.coin, cancel.clone()));

        let mut client = world.lwd.client();
        let addresses = [(address(1), START)];
        let refresh = history.refresh(&mut connection, &mut client, &addresses, (END, &hash), 0);
        let stop = async {
            let _asked = silent.accept().await.expect("a request");
            stop(&world.coin, &cancel);
            // Dropped only after the lookup ended, so the stop is what ended it.
            std::future::pending::<()>().await
        };
        let result = tokio::select! {
            result = tokio::time::timeout(Duration::from_secs(20), refresh) => result,
            _ = stop => unreachable!(),
        };
        result.expect("ends at once").expect_err("cancelled")
    }

    #[tokio::test]
    async fn refresh_cancelled_while_the_server_is_silent_ends_at_once() {
        let error = stopped(|_, cancel| cancel.cancel()).await;

        assert!(error.downcast_ref::<PrivateLookupFailed>().is_none());
    }

    #[tokio::test]
    async fn refresh_setting_changed_while_the_server_is_silent_ends_at_once() {
        let error = stopped(|coin, _| {
            coin.clone()
                .set_private_lookup(PirMode::Off, String::new())
                .expect("setting");
        })
        .await;

        assert!(error.downcast_ref::<PrivateLookupFailed>().is_none());
    }
}
