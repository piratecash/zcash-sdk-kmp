//! `plan_transaction` end to end: a real database and builder, a scripted server.
use std::collections::{HashMap, VecDeque};
use std::convert::Infallible;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex,
};

use anyhow::Result;
use pczt::Pczt;
use sqlx::SqliteConnection;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::async_trait;
use zcash_keys::address::UnifiedAddress;
use zcash_primitives::transaction::{
    builder::Error as BuilderError,
    fees::{transparent::InputSize, zip317::P2PKH_STANDARD_INPUT_SIZE, FeeRule as _},
    Transaction,
};

use sapling_crypto::{
    bundle::OutputDescription,
    note::ExtractedNoteCommitment as SaplingCommitment,
    note_encryption::{SaplingDomain, Zip212Enforcement},
    value::ValueCommitment,
};
use zcash_note_encryption::{try_output_recovery_with_ovk, EphemeralKeyBytes};

use orchard::{
    keys::{FullViewingKey, Scope},
    note::{AssetBase, ExtractedNoteCommitment, RandomSeed, Rho},
    value::NoteValue,
    Note, NoteVersion,
};
use zcash_address::{
    unified::{PqP2shReceiver, PqScheme},
    ToAddress as _, ZcashAddress,
};
use zcash_keys::encoding::{encode_extended_spending_key, AddressCodec as _};
use zcash_protocol::{
    consensus::{BlockHeight, BranchId, NetworkType},
    memo::MemoBytes,
};
use zcash_transparent::{
    address::{Script, TransparentAddress},
    bundle::OutPoint,
};

use crate::account::{
    derive_spending_key, get_account_full_address, get_sapling_vk,
    tests::{restore, test_usk, TEST_PHRASE},
};
use crate::api::coin::Network;
use crate::api::pay::{MaxSendable, PaymentOptions, PcztPackage};
use crate::api::sync::Balance;
use crate::db::tests::{memory_db, set_pool_sync_height_for_account};
use crate::lwd::CompactBlock;
use crate::mempool::{received_notes, viewing_keys};
use crate::net::{BroadcastOutcome, LwdServer};
use crate::pay::delivery::reserve_package;
use crate::pay::error::Error;
use crate::pay::external::prove_transaction;
use crate::pay::fee::{fee_rule, MAX_RELAY_TX_SIZE};
use crate::pay::plan::{
    extract_pczt, extract_transaction, get_transparent_address, is_builder_surplus,
    is_sapling_closed, max_sendable, plan_one_transaction, plan_transaction, sign_transaction,
    tests::transparent_only_tprv, transaction_id, transparent_signing_request,
};
use crate::pay::pool::{ALL_POOLS, NUM_POOLS};
use crate::pay::reserve::read_transaction;
use crate::pay::zip320::TexRefusal;
use crate::pay::{
    pool::{PoolMask, PQ_SOURCE},
    Recipient, TxPlan,
};
use crate::warp::{legacy::CommitmentTreeFrontier, Witness};
use crate::Client;

pub(crate) const NU7_ACTIVATION: u32 = 3_543_405;
const NU6_3_ACTIVATION: u32 = 3_428_143;
const NU6_3_BRANCH: u32 = 0x37a5_165b;
const NU7_BRANCH: u32 = 0x77190ad9;
const NU7_EXPIRY_DELTA: u32 = 120;
const LAST_LEGACY_TARGET: u32 = 3_589_999;
const FIRST_REDUCED_TARGET: u32 = 3_590_000;

#[derive(Clone)]
pub(crate) enum BroadcastReply {
    Verdict(i32, &'static str),
    TransportFailure,
}

/// The answer to a lookup by txid; a txid without one gets a transport failure.
#[derive(Clone)]
pub(crate) enum LookupReply {
    /// At this height (lightwalletd: 0 in the mempool, `u32::MAX` on an inactive fork).
    Found(u32, Vec<u8>),
    /// lightwalletd's answer for a txid the node does not know.
    NotFound,
}

/// A request that tells a server something about the wallet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Asked {
    Address(String),
    Transaction(Vec<u8>),
    Block(u32),
}

const TREE_STATE_UNAVAILABLE: &str = "tree state unavailable";

/// The time in every block a [`ScriptedServer`] streams.
pub(crate) fn streamed_time(height: u32) -> u32 {
    1_500_000_000 + height
}

/// Reports heights and answers broadcasts from scripts, the last entry of each repeating.
/// A `None` height is a height read that fails.
#[derive(Clone)]
pub(crate) struct ScriptedServer {
    heights: Arc<Mutex<VecDeque<Option<u32>>>>,
    height_reads: Arc<AtomicUsize>,
    replies: Arc<Mutex<VecDeque<BroadcastReply>>>,
    sapling_tree: Vec<u8>,
    orchard_tree: Vec<u8>,
    ironwood_tree: Vec<u8>,
    tree_state_reads: Arc<AtomicUsize>,
    failing_tree_state: Option<usize>,
    posted: Arc<Mutex<Vec<Vec<u8>>>>,
    lookups: Arc<Mutex<HashMap<Vec<u8>, VecDeque<LookupReply>>>>,
    block_times: Arc<Mutex<HashMap<u32, u32>>>,
    anchors: Arc<Mutex<HashMap<u32, Vec<u8>>>>,
    histories: Arc<Mutex<Option<HashMap<String, Vec<(u32, Vec<u8>)>>>>>,
    fork: Arc<Mutex<Option<u32>>>,
    asked: Arc<Mutex<Vec<Asked>>>,
}

impl ScriptedServer {
    pub(crate) fn new(heights: &[u32], reply: BroadcastReply) -> Self {
        let script: Vec<_> = heights.iter().copied().map(Some).collect();
        Self::scripted(&script, reply)
    }

    pub(crate) fn scripted(heights: &[Option<u32>], reply: BroadcastReply) -> Self {
        Self {
            heights: Arc::new(Mutex::new(heights.iter().copied().collect())),
            height_reads: Arc::new(AtomicUsize::new(0)),
            replies: Arc::new(Mutex::new(VecDeque::from([reply]))),
            sapling_tree: vec![],
            orchard_tree: vec![],
            ironwood_tree: vec![],
            tree_state_reads: Arc::default(),
            failing_tree_state: None,
            posted: Arc::default(),
            lookups: Arc::default(),
            block_times: Arc::default(),
            anchors: Arc::default(),
            histories: Arc::default(),
            fork: Arc::default(),
            asked: Arc::default(),
        }
    }

    /// Answers address lookups from now on; before that one is a test failure.
    pub(crate) fn answer_addresses(&self, address: &str, transactions: Vec<(u32, Vec<u8>)>) {
        let mut histories = self.histories.lock().unwrap();
        let histories = histories.get_or_insert_default();
        histories.insert(address.to_string(), transactions);
    }

    /// The next stream over `height` has a block there that does not link to the one before it.
    pub(crate) fn fork_once_at(&self, height: u32) {
        *self.fork.lock().unwrap() = Some(height);
    }

    /// What the server was asked about the wallet since the last call.
    pub(crate) fn asked(&self) -> Vec<Asked> {
        std::mem::take(&mut self.asked.lock().unwrap())
    }

    fn ask(&self, asked: Asked) {
        self.asked.lock().unwrap().push(asked);
    }

    /// Answers the broadcast after those already scripted with `reply`.
    pub(crate) fn then_reply(self, reply: BroadcastReply) -> Self {
        self.replies.lock().unwrap().push_back(reply);
        self
    }

    /// Answers lookups of `txid` (internal byte order) with `reply` from now on.
    pub(crate) fn answer_lookup(&self, txid: &[u8], reply: LookupReply) {
        self.answer_lookups(txid, [reply]);
    }

    /// Answers lookups of `txid` with `replies` in order, the last one repeating.
    pub(crate) fn answer_lookups(
        &self,
        txid: &[u8],
        replies: impl IntoIterator<Item = LookupReply>,
    ) {
        let replies = replies.into_iter().collect();
        self.lookups.lock().unwrap().insert(txid.to_vec(), replies);
    }

    /// Serves the block at `height` with `time` from now on; any other block is a failure.
    pub(crate) fn answer_block(&self, height: u32, time: u32) {
        self.block_times.lock().unwrap().insert(height, time);
    }

    /// Serves `hash` as the block at `height` from now on; any other block is a failure.
    pub(crate) fn answer_anchor(&self, height: u32, hash: Vec<u8>) {
        self.anchors.lock().unwrap().insert(height, hash);
    }

    pub(crate) fn lose_anchor(&self, height: u32) {
        self.anchors.lock().unwrap().remove(&height);
    }

    fn with_orchard_tree(self, orchard_tree: Vec<u8>) -> Self {
        Self {
            orchard_tree,
            ..self
        }
    }

    fn with_ironwood_tree(self, ironwood_tree: Vec<u8>) -> Self {
        Self {
            ironwood_tree,
            ..self
        }
    }

    fn with_sapling_tree(self, sapling_tree: Vec<u8>) -> Self {
        Self {
            sapling_tree,
            ..self
        }
    }

    /// Fails the `nth` tree-state request, counting from 1.
    fn failing_tree_state(self, nth: usize) -> Self {
        Self {
            failing_tree_state: Some(nth),
            ..self
        }
    }

    pub(crate) fn client(&self) -> Client {
        Box::new(self.clone())
    }

    fn height_reads(&self) -> usize {
        self.height_reads.load(Ordering::SeqCst)
    }

    /// Every transaction posted, in order.
    pub(crate) fn posted(&self) -> Vec<Vec<u8>> {
        self.posted.lock().unwrap().clone()
    }
}

#[async_trait]
impl LwdServer for ScriptedServer {
    fn duplicate(&self) -> Client {
        self.client()
    }

    async fn latest_height(&mut self) -> Result<u32> {
        self.height_reads.fetch_add(1, Ordering::SeqCst);
        next_scripted(&self.heights)
            .flatten()
            .ok_or_else(|| anyhow::anyhow!("height unavailable"))
    }

    async fn block(&mut self, _network: &Network, height: u32) -> Result<CompactBlock> {
        self.ask(Asked::Block(height));
        let time = self.block_times.lock().unwrap().get(&height).copied();
        let time = time.ok_or_else(|| anyhow::anyhow!("block unavailable"))?;
        Ok(CompactBlock {
            height: height.into(),
            time,
            ..CompactBlock::default()
        })
    }

    type CompactBlockStream = ReceiverStream<Result<CompactBlock>>;
    async fn block_range(
        &mut self,
        _network: &Network,
        start: u32,
        end: u32,
    ) -> Result<Self::CompactBlockStream> {
        let (tx, rx) = mpsc::channel(10);
        let fork = self.fork.clone();
        tokio::spawn(async move {
            for height in start..=end {
                let forks = fork
                    .lock()
                    .unwrap()
                    .take_if(|fork| *fork == height)
                    .is_some();
                let block = CompactBlock {
                    height: height.into(),
                    time: streamed_time(height),
                    prev_hash: if forks { vec![1] } else { vec![] },
                    ..CompactBlock::default()
                };
                if tx.send(Ok(block)).await.is_err() {
                    return;
                }
            }
        });
        Ok(ReceiverStream::new(rx))
    }

    async fn transaction(&mut self, _network: &Network, txid: &[u8]) -> Result<(u32, Transaction)> {
        self.ask(Asked::Transaction(txid.to_vec()));
        let reply = self.lookups.lock().unwrap().get_mut(txid).and_then(next_in);
        match reply {
            Some(LookupReply::Found(height, raw)) => Ok((height, read_transaction(&raw)?)),
            Some(LookupReply::NotFound) => {
                Err(tonic::Status::not_found("no such transaction").into())
            }
            None => anyhow::bail!("connection reset"),
        }
    }

    async fn post_transaction(&mut self, _height: u32, tx: &[u8]) -> Result<BroadcastOutcome> {
        self.posted.lock().unwrap().push(tx.to_vec());
        match next_scripted(&self.replies).expect("scripted reply") {
            BroadcastReply::Verdict(code, message) => {
                Ok(BroadcastOutcome::verdict(code, message.to_string()))
            }
            BroadcastReply::TransportFailure => anyhow::bail!("connection reset"),
        }
    }

    type TransactionStream = ReceiverStream<Result<(u32, Transaction, usize)>>;
    async fn taddress_txs(
        &mut self,
        _network: &Network,
        taddress: &str,
        start: u32,
        end: u32,
    ) -> Result<Self::TransactionStream> {
        self.ask(Asked::Address(taddress.to_string()));
        let histories = self.histories.lock().unwrap().clone();
        let mut histories = histories.expect("no address lookup is expected");
        let history = histories.remove(taddress).unwrap_or_default();
        let (tx, rx) = mpsc::channel(history.len() + 1);
        for (height, raw) in history {
            if (start..=end).contains(&height) {
                tx.send(Ok((height, read_transaction(&raw)?, raw.len())))
                    .await?;
            }
        }
        Ok(ReceiverStream::new(rx))
    }

    type MempoolStream = ReceiverStream<Result<(u32, Transaction, usize)>>;
    async fn mempool_stream(&mut self, _network: &Network) -> Result<Self::MempoolStream> {
        unimplemented!()
    }

    async fn tree_state(&mut self, _height: u32) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
        let read = self.tree_state_reads.fetch_add(1, Ordering::SeqCst) + 1;
        anyhow::ensure!(
            self.failing_tree_state != Some(read),
            TREE_STATE_UNAVAILABLE
        );
        Ok((
            self.sapling_tree.clone(),
            self.orchard_tree.clone(),
            self.ironwood_tree.clone(),
        ))
    }

    async fn chain_anchor(&mut self, height: u32) -> Result<Vec<u8>> {
        let hash = self.anchors.lock().unwrap().get(&height).cloned();
        hash.ok_or_else(|| anyhow::anyhow!("no such block"))
    }
}

/// The script's next entry; the last one repeats.
fn next_scripted<T: Clone>(script: &Mutex<VecDeque<T>>) -> Option<T> {
    next_in(&mut script.lock().unwrap())
}

fn next_in<T: Clone>(script: &mut VecDeque<T>) -> Option<T> {
    if script.len() > 1 {
        script.pop_front()
    } else {
        script.front().cloned()
    }
}

/// A restored mainnet account synced to `height`, holding one transparent note per value.
async fn funded_account(connection: &mut SqliteConnection, height: u32, values: &[u64]) -> u32 {
    funded_account_of(connection, TEST_PHRASE, None, height, values).await
}

async fn funded_account_of(
    connection: &mut SqliteConnection,
    key: &str,
    pools: Option<u8>,
    height: u32,
    values: &[u64],
) -> u32 {
    let account = restore(connection, key, 0, pools).await.expect("restore");
    for pool in 0..NUM_POOLS as u8 {
        set_pool_sync_height_for_account(connection, account, pool, height).await;
    }
    sqlx::query("INSERT OR REPLACE INTO headers(height, hash, time) VALUES (?1, ?2, 0)")
        .bind(height)
        .bind(vec![0u8; 32])
        .execute(&mut *connection)
        .await
        .expect("header");
    let taddress: u32 = sqlx::query_scalar(
        "SELECT id_taddress FROM transparent_address_accounts
        WHERE account = ?1 AND scope = 0 AND dindex = 0",
    )
    .bind(account)
    .fetch_one(&mut *connection)
    .await
    .expect("transparent address");
    for (index, value) in values.iter().enumerate() {
        let mut outpoint = vec![(index as u8).wrapping_add(1); 32];
        // The high byte keeps past 255 notes distinct and leaves fewer as they were.
        outpoint[31] ^= (index >> 8) as u8;
        outpoint.extend_from_slice(&0u32.to_le_bytes());
        sqlx::query(
            "INSERT INTO notes(height, account, pool, nullifier, tx, value, taddress)
            VALUES (?1, ?2, 0, ?3, 0, ?4, ?5)",
        )
        .bind(height)
        .bind(account)
        .bind(outpoint)
        .bind(*value as i64)
        .bind(taddress)
        .execute(&mut *connection)
        .await
        .expect("note");
    }
    account
}

async fn transparent_recipient(connection: &mut SqliteConnection, account: u32) -> String {
    sqlx::query_scalar(
        "SELECT address FROM transparent_address_accounts
        WHERE account = ?1 AND scope = 0 AND dindex = 0",
    )
    .bind(account)
    .fetch_one(connection)
    .await
    .expect("address")
}

async fn shielded_recipient(connection: &mut SqliteConnection, account: u32) -> String {
    get_account_full_address(&Network::Main, connection, account, 0, 0)
        .await
        .expect("unified address")
}

struct Payment {
    address: String,
    amount: u64,
    recipient_pays_fee: bool,
    hardware_signing: bool,
    external_pczt_signing: bool,
    pools: Option<u8>,
    src_pools: u8,
    others: Vec<Recipient>,
    asset_base: Vec<u8>,
    memo: Option<String>,
    memo_bytes: Option<Vec<u8>>,
    op_return: Option<String>,
}

impl Payment {
    fn to(address: String, amount: u64) -> Self {
        Self {
            address,
            amount,
            recipient_pays_fee: false,
            hardware_signing: false,
            external_pczt_signing: false,
            pools: None,
            src_pools: ALL_POOLS,
            others: vec![],
            asset_base: vec![],
            memo: None,
            memo_bytes: None,
            op_return: None,
        }
    }
}

async fn plan(
    connection: &mut SqliteConnection,
    server: &ScriptedServer,
    account: u32,
    payment: Payment,
) -> Result<PcztPackage> {
    let recipient = Recipient {
        address: payment.address,
        amount: payment.amount,
        pools: payment.pools,
        asset_base: payment.asset_base,
        user_memo: payment.memo,
        memo_bytes: payment.memo_bytes,
        op_return: payment.op_return,
        ..Recipient::default()
    };
    let recipients = [vec![recipient], payment.others].concat();
    plan_transaction(
        &Network::Main,
        connection,
        &mut server.client(),
        account,
        payment.src_pools,
        &recipients,
        payment.recipient_pays_fee,
        Some(0),
        false,
        None,
        None,
        false,
        None,
        None,
        payment.hardware_signing,
        payment.external_pczt_signing,
    )
    .await
}

fn silent_server(heights: &[u32]) -> ScriptedServer {
    ScriptedServer::new(heights, BroadcastReply::Verdict(0, "accepted"))
}

fn fee_of(package: &PcztPackage) -> u64 {
    TxPlan::from_package(&Network::Main, package)
        .expect("plan")
        .fee
}

fn header_of(package: &PcztPackage) -> (u32, u32, u32) {
    let pczt = Pczt::parse(&package.pczt).expect("pczt");
    let global = pczt.global();
    (
        *global.consensus_branch_id(),
        *global.tx_version(),
        *global.expiry_height(),
    )
}

#[tokio::test]
async fn plan_transaction_tip_is_last_block_before_nu7_builds_for_nu7() {
    let tip = NU7_ACTIVATION - 1;
    let mut connection = memory_db().await;
    let account = funded_account(&mut connection, tip, &[50_000]).await;
    let address = transparent_recipient(&mut connection, account).await;

    let package = plan(
        &mut connection,
        &silent_server(&[tip]),
        account,
        Payment::to(address, 10_000),
    )
    .await
    .expect("plan");

    assert_eq!(
        header_of(&package),
        (NU7_BRANCH, 6, NU7_ACTIVATION + NU7_EXPIRY_DELTA)
    );
}

/// A backend re-syncing from genesis answers `GetLatestBlock` with a height years old.
const STALE_SERVER_TIP: u32 = 805_800;

#[tokio::test]
async fn plan_transaction_server_tip_below_scanned_height_targets_after_scanned_height() {
    let scanned = NU7_ACTIVATION - 1;
    let mut connection = memory_db().await;
    let account = funded_account(&mut connection, scanned, &[50_000]).await;
    let address = transparent_recipient(&mut connection, account).await;

    let package = plan(
        &mut connection,
        &silent_server(&[STALE_SERVER_TIP]),
        account,
        Payment::to(address, 10_000),
    )
    .await
    .expect("plan");

    assert_eq!(
        header_of(&package),
        (NU7_BRANCH, 6, NU7_ACTIVATION + NU7_EXPIRY_DELTA)
    );
}

#[tokio::test]
async fn plan_transaction_tip_is_last_block_before_nu6_3_pays_the_ua_on_ironwood() {
    let tip = NU6_3_ACTIVATION - 1;
    let mut connection = memory_db().await;
    let account = funded_account(&mut connection, tip, &[50_000]).await;
    let address = shielded_recipient(&mut connection, account).await;

    let package = plan(
        &mut connection,
        &silent_server(&[tip]),
        account,
        Payment::to(address, 10_000),
    )
    .await
    .expect("plan");

    assert_eq!(header_of(&package).0, NU6_3_BRANCH);
    let plan = TxPlan::from_package(&Network::Main, &package).expect("plan");
    assert!(plan
        .outputs
        .iter()
        .any(|output| output.pool == 3 && output.amount == 10_000));
}

#[tokio::test]
async fn plan_transaction_hardware_signing_tip_is_last_block_before_nu7_builds_v5_for_nu7() {
    let tip = NU7_ACTIVATION - 1;
    let mut connection = memory_db().await;
    let account = funded_account(&mut connection, tip, &[50_000]).await;
    let address = transparent_recipient(&mut connection, account).await;

    let package = plan(
        &mut connection,
        &silent_server(&[tip]),
        account,
        Payment {
            hardware_signing: true,
            ..Payment::to(address, 10_000)
        },
    )
    .await
    .expect("plan");

    assert_eq!(
        header_of(&package),
        (NU7_BRANCH, 5, NU7_ACTIVATION + NU7_EXPIRY_DELTA)
    );
}

#[tokio::test]
async fn plan_transaction_height_grows_past_the_fee_boundary_reads_it_once() {
    // (scripted reads, expected fee, expected target)
    let cases: [(&[u32], u64, u32); 2] = [
        (
            &[LAST_LEGACY_TARGET - 1, LAST_LEGACY_TARGET],
            10_000,
            LAST_LEGACY_TARGET,
        ),
        (
            &[FIRST_REDUCED_TARGET - 1, FIRST_REDUCED_TARGET],
            2_000,
            FIRST_REDUCED_TARGET,
        ),
    ];
    for (heights, expected_fee, target) in cases {
        let mut connection = memory_db().await;
        let account = funded_account(&mut connection, heights[0], &[50_000]).await;
        let address = transparent_recipient(&mut connection, account).await;
        let server = silent_server(heights);

        let package = plan(
            &mut connection,
            &server,
            account,
            Payment::to(address, 10_000),
        )
        .await
        .expect("plan");

        assert_eq!(server.height_reads(), 1, "{heights:?}");
        assert_eq!(fee_of(&package), expected_fee, "{heights:?}");
        assert_eq!(
            header_of(&package).2,
            target + NU7_EXPIRY_DELTA,
            "{heights:?}"
        );
    }
}

#[tokio::test]
async fn plan_transaction_hardware_signing_with_ironwood_recipient_explains_the_refusal() {
    let tip = NU7_ACTIVATION + 10;
    let mut connection = memory_db().await;
    let account = funded_account(&mut connection, tip, &[50_000]).await;
    let address = shielded_recipient(&mut connection, account).await;

    let Err(error) = plan(
        &mut connection,
        &silent_server(&[tip]),
        account,
        Payment {
            hardware_signing: true,
            ..Payment::to(address, 10_000)
        },
    )
    .await
    else {
        panic!("a v5 transaction cannot carry Ironwood");
    };

    assert_eq!(
        error.to_string(),
        "Hardware signing cannot spend or receive Ironwood funds"
    );
}

#[tokio::test]
async fn plan_transaction_software_account_with_ironwood_recipient_still_builds() {
    let tip = NU7_ACTIVATION + 10;
    let mut connection = memory_db().await;
    let account = funded_account(&mut connection, tip, &[50_000]).await;
    let address = shielded_recipient(&mut connection, account).await;

    plan(
        &mut connection,
        &silent_server(&[tip]),
        account,
        Payment::to(address, 10_000),
    )
    .await
    .expect("the refusal is only for v5");
}

async fn quote(
    connection: &mut SqliteConnection,
    server: &ScriptedServer,
    account: u32,
    recipient: &Recipient,
    hardware_signing: bool,
) -> Result<MaxSendable> {
    let options = PaymentOptions {
        src_pools: ALL_POOLS,
        recipient_pays_fee: false,
        smart_transparent: false,
        confirmations: 0,
        category: None,
        hardware_signing,
        external_pczt_signing: false,
    };
    max_sendable(
        &Network::Main,
        connection,
        &mut server.client(),
        account,
        recipient,
        &options,
    )
    .await
}

async fn quote_max(
    connection: &mut SqliteConnection,
    server: &ScriptedServer,
    account: u32,
    address: String,
) -> MaxSendable {
    let recipient = Recipient {
        address,
        ..Recipient::default()
    };
    quote(connection, server, account, &recipient, false)
        .await
        .expect("max")
}

/// Output and input values, without the zero-value padding of a shielded bundle.
fn paid_outputs_and_inputs(package: &PcztPackage) -> (Vec<u64>, Vec<u64>) {
    let plan = TxPlan::from_package(&Network::Main, package).expect("plan");
    let outputs = plan.outputs.iter().map(|output| output.amount);
    let inputs = plan.inputs.iter().filter_map(|input| input.amount);
    (
        outputs.filter(|&amount| amount > 0).collect(),
        inputs.filter(|&amount| amount > 0).collect(),
    )
}

async fn send_everything(
    connection: &mut SqliteConnection,
    server: &ScriptedServer,
    account: u32,
    address: String,
    max: &MaxSendable,
) -> PcztPackage {
    let options = pq_options(ALL_POOLS, false, false);
    replay(connection, server, account, address, max, &options).await
}

/// Prepares `max` with nothing but what its quote over `options` returned.
async fn replay(
    connection: &mut SqliteConnection,
    server: &ScriptedServer,
    account: u32,
    address: String,
    max: &MaxSendable,
    options: &PaymentOptions,
) -> PcztPackage {
    plan(
        connection,
        server,
        account,
        Payment {
            recipient_pays_fee: true,
            src_pools: max.source_pools.unwrap_or(options.src_pools),
            hardware_signing: options.hardware_signing,
            ..Payment::to(address, max.amount + max.fee)
        },
    )
    .await
    .expect("plan")
}

/// Max to `address`, checked by its replay: the whole payment in one output, the quoted fee, and
/// Sapling never beside another pool.
async fn replayed_max(
    connection: &mut SqliteConnection,
    server: &ScriptedServer,
    account: u32,
    address: String,
    options: &PaymentOptions,
) -> MaxSendable {
    let max = quote_with(connection, server, account, address.clone(), options)
        .await
        .expect("max");
    let package = replay(connection, server, account, address, &max, options).await;
    let plan = TxPlan::from_package(&Network::Main, &package).expect("plan");
    let delivered: Vec<u64> = paid_outputs(&plan).iter().map(|paid| paid.2).collect();
    assert_eq!((delivered, plan.fee), (vec![max.amount], max.fee));
    let spent = plan
        .inputs
        .iter()
        .filter(|input| input.amount.unwrap_or_default() > 0)
        .fold(0, |pools, input| pools | 1 << input.pool);
    assert!(
        spent == SAPLING || spent & SAPLING == 0,
        "spends pools {spent:#b}"
    );
    max
}

// This is why a max send goes through recipient_pays_fee, not a plain plan for the amount.
#[tokio::test]
async fn plan_transaction_plain_plan_for_the_max_amount_strands_a_note_at_another_fee() {
    let tip = LAST_LEGACY_TARGET - 1;
    let mut connection = memory_db().await;
    let account = funded_account(&mut connection, tip, &[100_000, 5_000]).await;
    let address = shielded_recipient(&mut connection, account).await;
    let server = silent_server(&[tip]);

    let max = quote_max(&mut connection, &server, account, address.clone()).await;
    let package = plan(
        &mut connection,
        &server,
        account,
        Payment::to(address, max.amount),
    )
    .await
    .expect("plan");

    assert_eq!(
        max,
        MaxSendable {
            amount: 85_000,
            fee: 20_000,
            limited_by_size: false,
            source_pools: None,
        }
    );
    assert_eq!(fee_of(&package), 15_000);
    assert_eq!(
        paid_outputs_and_inputs(&package),
        (vec![85_000], vec![100_000])
    );
}

#[tokio::test]
async fn max_sendable_shielded_recipient_send_spends_every_note_without_change() {
    let tip = LAST_LEGACY_TARGET - 1;
    let mut connection = memory_db().await;
    let account = funded_account(&mut connection, tip, &[100_000, 5_000]).await;
    let address = shielded_recipient(&mut connection, account).await;
    let server = silent_server(&[tip]);

    let max = quote_max(&mut connection, &server, account, address.clone()).await;
    let package = send_everything(&mut connection, &server, account, address, &max).await;

    assert_eq!(fee_of(&package), max.fee);
    let (outputs, mut inputs) = paid_outputs_and_inputs(&package);
    inputs.sort_unstable();
    assert_eq!((outputs, inputs), (vec![max.amount], vec![5_000, 100_000]));
}

#[tokio::test]
async fn max_sendable_transparent_recipient_send_spends_every_note_without_change() {
    let tip = LAST_LEGACY_TARGET - 1;
    let mut connection = memory_db().await;
    let account = funded_account(&mut connection, tip, &[100_000, 20_000, 7_000]).await;
    let address = transparent_recipient(&mut connection, account).await;
    let server = silent_server(&[tip]);

    let max = quote_max(&mut connection, &server, account, address.clone()).await;
    let package = send_everything(&mut connection, &server, account, address, &max).await;

    assert_eq!(
        max,
        MaxSendable {
            amount: 112_000,
            fee: 15_000,
            limited_by_size: false,
            source_pools: None,
        }
    );
    assert_eq!(fee_of(&package), max.fee);
    let (outputs, mut inputs) = paid_outputs_and_inputs(&package);
    inputs.sort_unstable();
    assert_eq!(
        (outputs, inputs),
        (vec![112_000], vec![7_000, 20_000, 100_000])
    );
}

#[tokio::test]
async fn max_sendable_dust_floor_follows_the_target_height() {
    // (tip, notes, expected)
    let cases: [(u32, &[u64], MaxSendable); 2] = [
        (
            LAST_LEGACY_TARGET - 1,
            &[50_000, 4_999, 5_000],
            MaxSendable {
                amount: 45_000,
                fee: 10_000,
                limited_by_size: false,
                source_pools: None,
            },
        ),
        (
            FIRST_REDUCED_TARGET - 1,
            &[50_000, 999, 1_000],
            MaxSendable {
                amount: 49_000,
                fee: 2_000,
                limited_by_size: false,
                source_pools: None,
            },
        ),
    ];
    for (tip, notes, expected) in cases {
        let mut connection = memory_db().await;
        let account = funded_account(&mut connection, tip, notes).await;
        let address = transparent_recipient(&mut connection, account).await;
        let server = silent_server(&[tip]);

        let max = quote_max(&mut connection, &server, account, address).await;

        assert_eq!(max, expected, "tip {tip}");
    }
}

#[tokio::test]
async fn max_sendable_server_tip_below_scanned_height_uses_scanned_height_fee() {
    let scanned = FIRST_REDUCED_TARGET - 1;
    let mut connection = memory_db().await;
    let account = funded_account(&mut connection, scanned, &[50_000, 999, 1_000]).await;
    let address = transparent_recipient(&mut connection, account).await;
    let server = silent_server(&[STALE_SERVER_TIP]);

    let max = quote_max(&mut connection, &server, account, address).await;

    assert_eq!(
        max,
        MaxSendable {
            amount: 49_000,
            fee: 2_000,
            limited_by_size: false,
            source_pools: None,
        }
    );
}

#[tokio::test]
async fn max_sendable_balance_below_the_fee_quotes_zero() {
    let tip = LAST_LEGACY_TARGET - 1;
    for notes in [&[][..], &[6_000][..]] {
        let mut connection = memory_db().await;
        let account = funded_account(&mut connection, tip, notes).await;
        let address = transparent_recipient(&mut connection, account).await;
        let server = silent_server(&[tip]);

        let max = quote_max(&mut connection, &server, account, address).await;

        assert_eq!(max, MaxSendable::default(), "{notes:?}");
    }
}

async fn change_indices(connection: &mut SqliteConnection, account: u32) -> Vec<u32> {
    sqlx::query_scalar(
        "SELECT dindex FROM transparent_address_accounts
        WHERE account = ?1 AND scope = 1 ORDER BY dindex",
    )
    .bind(account)
    .fetch_all(connection)
    .await
    .expect("change indices")
}

#[tokio::test]
async fn max_sendable_repeated_quotes_do_not_grow_the_change_indices() {
    let tip = LAST_LEGACY_TARGET - 1;
    let mut connection = memory_db().await;
    let account = funded_account(&mut connection, tip, &[100_000]).await;
    let address = transparent_recipient(&mut connection, account).await;
    let server = silent_server(&[tip]);
    quote_max(&mut connection, &server, account, address.clone()).await;
    let after_first = change_indices(&mut connection, account).await;

    for _ in 0..25 {
        quote_max(&mut connection, &server, account, address.clone()).await;
    }
    plan(
        &mut connection,
        &server,
        account,
        Payment::to(address, 10_000),
    )
    .await
    .expect("a partial send pays change");

    assert_eq!(change_indices(&mut connection, account).await, after_first);
}

/// The account's UA reduced to its transparent and Sapling receivers.
async fn transparent_and_sapling_recipient(
    connection: &mut SqliteConnection,
    account: u32,
) -> String {
    let full = shielded_recipient(connection, account).await;
    let full = UnifiedAddress::decode(&Network::Main, &full).expect("unified address");
    UnifiedAddress::from_receivers(
        None,
        full.sapling().copied(),
        full.transparent().and_then(|r| r.legacy()).copied(),
        None,
        None,
    )
    .expect("receivers")
    .encode(&Network::Main)
}

#[tokio::test]
async fn max_sendable_forced_transparent_pool_quotes_what_the_send_builds() {
    let tip = LAST_LEGACY_TARGET - 1;
    let mut connection = memory_db().await;
    let account = funded_account(&mut connection, tip, &[100_000]).await;
    let address = transparent_and_sapling_recipient(&mut connection, account).await;
    let server = silent_server(&[tip]);
    let forced = Some(PoolMask::from_pool(0).0);
    let recipient = |pools| Recipient {
        address: address.clone(),
        pools,
        ..Recipient::default()
    };

    let free = quote(&mut connection, &server, account, &recipient(None), false)
        .await
        .expect("max");
    let max = quote(&mut connection, &server, account, &recipient(forced), false)
        .await
        .expect("max");
    let package = plan(
        &mut connection,
        &server,
        account,
        Payment {
            recipient_pays_fee: true,
            pools: forced,
            ..Payment::to(address.clone(), max.amount + max.fee)
        },
    )
    .await
    .expect("plan");

    assert_eq!(
        free,
        MaxSendable {
            amount: 85_000,
            fee: 15_000,
            limited_by_size: false,
            source_pools: None,
        }
    );
    assert_eq!(
        max,
        MaxSendable {
            amount: 90_000,
            fee: 10_000,
            limited_by_size: false,
            source_pools: None,
        }
    );
    let plan = TxPlan::from_package(&Network::Main, &package).expect("plan");
    assert_eq!(plan.fee, max.fee);
    assert!(plan
        .outputs
        .iter()
        .any(|output| output.pool == 0 && output.amount == max.amount));
}

#[tokio::test]
async fn max_sendable_hardware_signing_forced_transparent_pool_avoids_the_ironwood_refusal() {
    let tip = NU7_ACTIVATION + 10;
    let mut connection = memory_db().await;
    let account = funded_account(&mut connection, tip, &[100_000]).await;
    let address = shielded_recipient(&mut connection, account).await;
    let server = silent_server(&[tip]);
    let recipient = |pools| Recipient {
        address: address.clone(),
        pools,
        ..Recipient::default()
    };

    let error = quote(&mut connection, &server, account, &recipient(None), true)
        .await
        .expect_err("a v5 transaction cannot carry Ironwood");
    let max = quote(
        &mut connection,
        &server,
        account,
        &recipient(Some(PoolMask::from_pool(0).0)),
        true,
    )
    .await
    .expect("max");

    assert_eq!(
        error.to_string(),
        "Hardware signing cannot spend or receive Ironwood funds"
    );
    assert_eq!(
        max,
        MaxSendable {
            amount: 90_000,
            fee: 10_000,
            limited_by_size: false,
            source_pools: None,
        }
    );
}

/// A transparent note of `value` at the account's first ephemeral address.
async fn ephemeral_note(connection: &mut SqliteConnection, account: u32, height: u32, value: u64) {
    let mut outpoint = vec![0xee; 32];
    outpoint.extend_from_slice(&0u32.to_le_bytes());
    sqlx::query(
        "INSERT INTO notes(height, account, pool, nullifier, tx, value, taddress)
        SELECT ?1, ?2, 0, ?3, 0, ?4, id_taddress FROM transparent_address_accounts
        WHERE account = ?2 AND scope = 2 AND dindex = 0",
    )
    .bind(height)
    .bind(account)
    .bind(outpoint)
    .bind(value as i64)
    .execute(connection)
    .await
    .expect("ephemeral note");
}

/// The inputs a max send to a transparent address spends, beside 100_000 and 5_000 at the
/// receive address and `ephemeral` at an ephemeral one.
async fn max_send_inputs(ephemeral: u64, hardware_signing: bool) -> Vec<u64> {
    let tip = LAST_LEGACY_TARGET - 1;
    let mut connection = memory_db().await;
    let account = funded_account(&mut connection, tip, &[100_000, 5_000]).await;
    ephemeral_note(&mut connection, account, tip, ephemeral).await;
    let address = transparent_recipient(&mut connection, account).await;
    let server = silent_server(&[tip]);
    let recipient = Recipient {
        address: address.clone(),
        ..Recipient::default()
    };

    let max = quote(
        &mut connection,
        &server,
        account,
        &recipient,
        hardware_signing,
    )
    .await
    .expect("max");
    let package = plan(
        &mut connection,
        &server,
        account,
        Payment {
            recipient_pays_fee: true,
            hardware_signing,
            ..Payment::to(address, max.amount + max.fee)
        },
    )
    .await
    .expect("plan");

    assert_eq!(fee_of(&package), max.fee);
    let (_, mut inputs) = paid_outputs_and_inputs(&package);
    inputs.sort_unstable();
    inputs
}

#[tokio::test]
async fn max_sendable_ephemeral_note_worth_more_than_the_rest_is_spent_alone() {
    assert_eq!(max_send_inputs(200_000, false).await, vec![200_000]);
}

#[tokio::test]
async fn max_sendable_ephemeral_note_worth_less_than_the_rest_is_left_out() {
    assert_eq!(max_send_inputs(60_000, false).await, vec![5_000, 100_000]);
}

#[tokio::test]
async fn max_sendable_hardware_signing_never_spends_an_ephemeral_note() {
    assert_eq!(max_send_inputs(200_000, true).await, vec![5_000, 100_000]);
}

#[tokio::test]
async fn plan_transaction_ephemeral_note_outside_the_largest_group_is_never_an_input() {
    let tip = LAST_LEGACY_TARGET - 1;
    let mut connection = memory_db().await;
    let account = funded_account(&mut connection, tip, &[100_000, 5_000]).await;
    ephemeral_note(&mut connection, account, tip, 60_000).await;
    let address = transparent_recipient(&mut connection, account).await;
    let server = silent_server(&[tip]);

    let package = plan(
        &mut connection,
        &server,
        account,
        Payment::to(address, 40_000),
    )
    .await
    .expect("plan");

    let (_, inputs) = paid_outputs_and_inputs(&package);
    assert_eq!(inputs, vec![100_000]);
}

const TEX_RECEIVER: [u8; 20] = [4; 20];

fn tex_address() -> String {
    ZcashAddress::from_tex(NetworkType::Main, TEX_RECEIVER).encode()
}

/// The transparent address the TEX address's funds land on, as a plan's output shows it.
fn tex_p2pkh() -> String {
    TransparentAddress::PublicKeyHash(TEX_RECEIVER).encode(&Network::Main)
}

async fn ephemeral_address(connection: &mut SqliteConnection, account: u32, dindex: u32) -> String {
    sqlx::query_scalar(
        "SELECT address FROM transparent_address_accounts
        WHERE account = ?1 AND scope = 2 AND dindex = ?2",
    )
    .bind(account)
    .bind(dindex)
    .fetch_one(connection)
    .await
    .expect("ephemeral address")
}

/// An account synced to `tip` whose only funds are one Ironwood note of `value`, the single leaf
/// of the tree the returned server reports.
async fn ironwood_funded(
    connection: &mut SqliteConnection,
    tip: u32,
    value: u64,
) -> (u32, ScriptedServer) {
    let account = funded_account(connection, tip, &[]).await;
    let fvk = FullViewingKey::from(test_usk(0).orchard().expect("orchard"));
    let address = fvk.address_at(0u32, Scope::External);
    let rho = Rho::from_bytes(&[0u8; 32]).expect("rho");
    let rcm = [7u8; 32];
    let rseed = RandomSeed::from_bytes(rcm, &rho).expect("rseed");
    let note = Note::from_parts(
        address,
        NoteValue::from_raw(value),
        AssetBase::zatoshi(),
        rho,
        rseed,
        NoteVersion::V3,
    )
    .expect("note");
    let cmx = ExtractedNoteCommitment::from(note.commitment()).to_bytes();
    let id_note: u32 = sqlx::query_scalar(
        "INSERT INTO notes(height, account, pool, scope, nullifier, tx, value, cmx, position,
            diversifier, rcm, rho)
        VALUES (?1, ?2, 3, 0, ?3, 0, ?4, ?5, 0, ?6, ?7, ?8) RETURNING id_note",
    )
    .bind(tip)
    .bind(account)
    .bind(note.nullifier(&fvk).to_bytes().to_vec())
    .bind(value as i64)
    .bind(cmx.to_vec())
    .bind(address.diversifier().as_array().to_vec())
    .bind(rcm.to_vec())
    .bind(rho.to_bytes().to_vec())
    .fetch_one(&mut *connection)
    .await
    .expect("note");
    let witness = Witness {
        value: cmx,
        position: 0,
        ..Witness::default()
    };
    sqlx::query("INSERT INTO witnesses(account, note, height, witness) VALUES (?1, ?2, ?3, ?4)")
        .bind(account)
        .bind(id_note)
        .bind(tip)
        .bind(bincode::encode_to_vec(&witness, bincode::config::legacy()).expect("witness"))
        .execute(&mut *connection)
        .await
        .expect("witness");
    let mut tree = vec![];
    CommitmentTreeFrontier {
        left: Some(cmx),
        right: None,
        parents: vec![],
    }
    .write(&mut tree)
    .expect("tree");
    (account, silent_server(&[tip]).with_ironwood_tree(tree))
}

fn refusal(error: anyhow::Error) -> TexRefusal {
    *error.downcast_ref::<TexRefusal>().expect("typed refusal")
}

fn is_no_feasible_selection(error: &anyhow::Error) -> bool {
    matches!(error.downcast_ref(), Some(Error::NoFeasibleSelection))
}

/// Paid outputs as (pool, transparent address, amount).
fn paid_outputs(plan: &TxPlan) -> Vec<(u8, Option<String>, u64)> {
    plan.outputs
        .iter()
        .filter(|output| output.amount > 0)
        .map(|output| {
            let address = (output.pool == 0).then(|| output.address.clone());
            (output.pool, address, output.amount)
        })
        .collect()
}

fn input_total(plan: &TxPlan) -> u64 {
    plan.inputs.iter().filter_map(|input| input.amount).sum()
}

// Ref pool.rs `send_multi_step_proposed_transfer`: step 0 fee 3 actions, step 1 fee 2 actions.
#[tokio::test]
async fn plan_transaction_tex_from_ironwood_pays_the_ephemeral_address_amount_and_child_fee() {
    let tip = LAST_LEGACY_TARGET - 1;
    let mut connection = memory_db().await;
    let (account, server) = ironwood_funded(&mut connection, tip, 100_000).await;
    let ephemeral = ephemeral_address(&mut connection, account, 0).await;

    let mut package = plan(
        &mut connection,
        &server,
        account,
        Payment::to(tex_address(), 50_000),
    )
    .await
    .expect("plan");

    let follow_up = package.follow_up.take().expect("two steps");
    let parent = TxPlan::from_package(&Network::Main, &package).expect("parent");
    assert_eq!(
        (
            follow_up.ephemeral_index,
            &follow_up.ephemeral_address,
            follow_up.amount,
            follow_up.fee
        ),
        (0, &ephemeral, 50_000, 10_000)
    );
    assert_eq!(follow_up.tex, tex_address());
    assert_eq!(parent.fee, 15_000);
    assert_eq!(
        paid_outputs(&parent),
        vec![(0, Some(ephemeral), 60_000), (3, None, 25_000)]
    );
    assert!(parent.inputs.iter().all(|input| input.pool == 3));
}

#[tokio::test]
async fn to_plan_tex_from_ironwood_shows_the_payment_and_both_fees_in_two_steps() {
    let tip = LAST_LEGACY_TARGET - 1;
    let mut connection = memory_db().await;
    let (account, server) = ironwood_funded(&mut connection, tip, 100_000).await;

    let package = plan(
        &mut connection,
        &server,
        account,
        Payment::to(tex_address(), 50_000),
    )
    .await
    .expect("plan");

    let plan = TxPlan::from_package(&Network::Main, &package).expect("plan");
    assert_eq!((plan.steps, plan.fee), (2, 25_000));
    assert_eq!(
        paid_outputs(&plan),
        vec![(0, Some(tex_address()), 50_000), (3, None, 25_000)]
    );
    let outputs: u64 = plan.outputs.iter().map(|output| output.amount).sum();
    assert_eq!(outputs + plan.fee, input_total(&plan));
}

#[tokio::test]
async fn plan_transaction_tex_recipient_pays_fee_takes_both_fees_from_the_payment() {
    let tip = LAST_LEGACY_TARGET - 1;
    let mut connection = memory_db().await;
    let (account, server) = ironwood_funded(&mut connection, tip, 100_000).await;

    let package = plan(
        &mut connection,
        &server,
        account,
        Payment {
            recipient_pays_fee: true,
            ..Payment::to(tex_address(), 50_000)
        },
    )
    .await
    .expect("plan");

    let plan = TxPlan::from_package(&Network::Main, &package).expect("plan");
    assert_eq!(package.follow_up.expect("two steps").amount, 25_000);
    assert_eq!(
        paid_outputs(&plan),
        vec![(0, Some(tex_address()), 25_000), (3, None, 50_000)]
    );
}

#[tokio::test]
async fn plan_transaction_tex_recipient_pays_fee_leaving_nothing_is_no_feasible_selection() {
    let tip = LAST_LEGACY_TARGET - 1;
    // (requested, delivered): both fees are 15_000 + 10_000.
    let cases = [(25_000, None), (25_001, Some(1))];
    for (requested, delivered) in cases {
        let mut connection = memory_db().await;
        let (account, server) = ironwood_funded(&mut connection, tip, 100_000).await;

        let planned = plan(
            &mut connection,
            &server,
            account,
            Payment {
                recipient_pays_fee: true,
                ..Payment::to(tex_address(), requested)
            },
        )
        .await;

        match (planned, delivered) {
            (Ok(package), Some(amount)) => {
                assert_eq!(package.follow_up.expect("two steps").amount, amount)
            }
            (Err(error), None) => assert!(is_no_feasible_selection(&error), "{error}"),
            (planned, _) => panic!("{requested}: {:?}", planned.map(|_| "planned")),
        }
    }
}

#[tokio::test]
async fn plan_transaction_tex_from_shielded_refuses_what_two_steps_cannot_carry() {
    let tip = LAST_LEGACY_TARGET - 1;
    let shielded_other = |address: String| Recipient {
        address,
        amount: 10_000,
        ..Recipient::default()
    };
    let mut connection = memory_db().await;
    let (account, server) = ironwood_funded(&mut connection, tip, 100_000).await;
    let other = shielded_other(shielded_recipient(&mut connection, account).await);
    let cases = [
        (
            Payment {
                others: vec![other],
                ..Payment::to(tex_address(), 10_000)
            },
            TexRefusal::PaymentSingleRecipient,
        ),
        (
            Payment {
                hardware_signing: true,
                ..Payment::to(tex_address(), 10_000)
            },
            TexRefusal::RequiresSoftwareSigning,
        ),
        (
            Payment {
                external_pczt_signing: true,
                ..Payment::to(tex_address(), 10_000)
            },
            TexRefusal::RequiresSoftwareSigning,
        ),
    ];

    for (payment, expected) in cases {
        let error = plan(&mut connection, &server, account, payment)
            .await
            .err()
            .expect("refused");

        assert_eq!(refusal(error), expected);
    }
}

#[tokio::test]
async fn plan_transaction_tex_from_a_sapling_key_account_refuses_without_a_transparent_key() {
    let tip = LAST_LEGACY_TARGET - 1;
    let mut connection = memory_db().await;
    let esk = encode_extended_spending_key(
        zcash_keys::constants::hrp_sapling_extended_spending_key(NetworkType::Main),
        test_usk(0).sapling().expect("sapling"),
    );
    let account = restore(&mut connection, &esk, 0, None)
        .await
        .expect("restore");

    let error = plan(
        &mut connection,
        &silent_server(&[tip]),
        account,
        Payment::to(tex_address(), 10_000),
    )
    .await
    .err()
    .expect("refused");

    assert_eq!(refusal(error), TexRefusal::RequiresTransparentKey);
}

#[tokio::test]
async fn plan_transaction_tex_from_shielded_with_details_pending_refuses_not_ready() {
    let tip = LAST_LEGACY_TARGET - 1;
    let mut connection = memory_db().await;
    let (account, server) = ironwood_funded(&mut connection, tip, 100_000).await;
    sqlx::query("INSERT INTO transactions(txid, height, account, details) VALUES (?, ?, ?, 0)")
        .bind(vec![1u8; 32])
        .bind(tip)
        .bind(account)
        .execute(&mut connection)
        .await
        .expect("transaction");

    let error = plan(
        &mut connection,
        &server,
        account,
        Payment::to(tex_address(), 10_000),
    )
    .await
    .err()
    .expect("refused");

    assert_eq!(refusal(error), TexRefusal::EphemeralNotReady);
}

#[tokio::test]
async fn plan_transaction_tex_from_shielded_with_the_gap_exposed_refuses_too_many_pending() {
    let tip = LAST_LEGACY_TARGET - 1;
    let mut connection = memory_db().await;
    let (account, server) = ironwood_funded(&mut connection, tip, 100_000).await;
    sqlx::query("UPDATE transparent_address_accounts SET exposed_height = ? WHERE scope = 2")
        .bind(tip)
        .execute(&mut connection)
        .await
        .expect("expose");

    let error = plan(
        &mut connection,
        &server,
        account,
        Payment::to(tex_address(), 10_000),
    )
    .await
    .err()
    .expect("refused");

    assert_eq!(refusal(error), TexRefusal::TooManyPending);
}

#[tokio::test]
async fn plan_transaction_tex_in_another_asset_refuses_zec_only() {
    let tip = LAST_LEGACY_TARGET - 1;
    let mut connection = memory_db().await;
    let (account, server) = ironwood_funded(&mut connection, tip, 100_000).await;

    let error = plan(
        &mut connection,
        &server,
        account,
        Payment {
            asset_base: vec![1; 32],
            ..Payment::to(tex_address(), 10_000)
        },
    )
    .await
    .err()
    .expect("refused");

    assert_eq!(refusal(error), TexRefusal::RequiresZec);
}

async fn tex_ephemeral_index(
    connection: &mut SqliteConnection,
    server: &ScriptedServer,
    account: u32,
) -> u32 {
    plan(
        connection,
        server,
        account,
        Payment::to(tex_address(), 10_000),
    )
    .await
    .expect("plan")
    .follow_up
    .expect("two steps")
    .ephemeral_index
}

#[tokio::test]
async fn plan_transaction_tex_from_an_account_without_ephemeral_rows_derives_them_and_pays_index_zero(
) {
    let tip = LAST_LEGACY_TARGET - 1;
    let mut connection = memory_db().await;
    let (account, server) = ironwood_funded(&mut connection, tip, 100_000).await;
    sqlx::query("DELETE FROM transparent_address_accounts WHERE scope = 2")
        .execute(&mut connection)
        .await
        .expect("an account from before ephemeral addresses");

    let index = tex_ephemeral_index(&mut connection, &server, account).await;

    assert_eq!(index, 0);
}

#[tokio::test]
async fn plan_transaction_tex_index_an_own_stored_output_paid_is_skipped() {
    let tip = LAST_LEGACY_TARGET - 1;
    let mut connection = memory_db().await;
    let (account, server) = ironwood_funded(&mut connection, tip, 100_000).await;
    let first = ephemeral_address(&mut connection, account, 0).await;
    let id_tx: u32 = sqlx::query_scalar(
        "INSERT INTO transactions(txid, height, account, details) VALUES (?, ?, ?, TRUE)
        RETURNING id_tx",
    )
    .bind(vec![1u8; 32])
    .bind(tip)
    .bind(account)
    .fetch_one(&mut connection)
    .await
    .expect("own transaction");
    sqlx::query(
        "INSERT INTO outputs(account, height, tx, pool, vout, value, address)
        VALUES (?, ?, ?, 0, 0, 60000, ?)",
    )
    .bind(account)
    .bind(tip)
    .bind(id_tx)
    .bind(&first)
    .execute(&mut connection)
    .await
    .expect("its output to index 0, stored by a details fetch");

    let index = tex_ephemeral_index(&mut connection, &server, account).await;

    assert_eq!(index, 1);
}

#[tokio::test]
async fn plan_transaction_tex_from_transparent_only_sources_is_one_transaction() {
    let tip = LAST_LEGACY_TARGET - 1;
    let tprv = transparent_only_tprv();
    // (account key, source pools): a transparent-only account, and a phrase account restricted.
    let cases = [
        (tprv.as_str(), ALL_POOLS),
        (TEST_PHRASE, PoolMask::from_pool(0).0),
    ];
    for (key, src_pools) in cases {
        let mut connection = memory_db().await;
        let account = funded_account_of(&mut connection, key, None, tip, &[100_000]).await;

        let package = plan(
            &mut connection,
            &silent_server(&[tip]),
            account,
            Payment {
                src_pools,
                ..Payment::to(tex_address(), 50_000)
            },
        )
        .await
        .expect("plan");

        let plan = TxPlan::from_package(&Network::Main, &package).expect("plan");
        assert!(package.follow_up.is_none(), "{src_pools}");
        assert_eq!(plan.steps, 1);
        assert_eq!(paid_outputs(&plan)[0], (0, Some(tex_p2pkh()), 50_000));
    }
}

#[tokio::test]
async fn plan_one_transaction_tex_recipient_with_a_shielded_spend_pays_tex_from_shielded() {
    let tip = LAST_LEGACY_TARGET - 1;
    let mut connection = memory_db().await;
    let (account, server) = ironwood_funded(&mut connection, tip, 100_000).await;
    let tex = Recipient {
        address: tex_address(),
        amount: 50_000,
        ..Recipient::default()
    };

    let error = plan_one_transaction(
        &Network::Main,
        &mut connection,
        &mut server.client(),
        account,
        ALL_POOLS,
        &[tex],
        false,
        Some(0),
        false,
        None,
        None,
        false,
        None,
        None,
        false,
        false,
        tip + 1,
        ALL_POOLS,
    )
    .await
    .err()
    .expect("refused");

    assert!(
        matches!(error.downcast_ref(), Some(Error::PaysTexFromShielded)),
        "{error}"
    );
}

#[tokio::test]
async fn plan_transaction_tex_from_transparent_funds_of_a_unified_account_keeps_the_change_shielded(
) {
    let tip = LAST_LEGACY_TARGET - 1;
    let mut connection = memory_db().await;
    let account = funded_account(&mut connection, tip, &[100_000]).await;

    let package = plan(
        &mut connection,
        &silent_server(&[tip]),
        account,
        Payment::to(tex_address(), 50_000),
    )
    .await
    .expect("plan");

    let plan = TxPlan::from_package(&Network::Main, &package).expect("plan");
    let paid = paid_outputs(&plan);
    assert_eq!(paid[0], (0, Some(tex_address()), 50_000));
    let (change_pool, _, change) = &paid[1];
    assert!(*change_pool != 0 && *change == 25_000, "{paid:?}");
}

async fn tex_max(
    connection: &mut SqliteConnection,
    server: &ScriptedServer,
    account: u32,
) -> (MaxSendable, u64) {
    let recipient = Recipient {
        address: tex_address(),
        ..Recipient::default()
    };
    let max = quote(connection, server, account, &recipient, false)
        .await
        .expect("max");
    let package = send_everything(connection, server, account, tex_address(), &max).await;
    (max, package.follow_up.expect("two steps").amount)
}

// Ref pool.rs `send_max_to_tex`: max = inputs - fee1 - fee2.
#[tokio::test]
async fn max_sendable_tex_from_ironwood_quotes_inputs_less_both_fees() {
    let tip = LAST_LEGACY_TARGET - 1;
    let mut connection = memory_db().await;
    let (account, server) = ironwood_funded(&mut connection, tip, 100_000).await;

    let (max, delivered) = tex_max(&mut connection, &server, account).await;

    assert_eq!(
        max,
        MaxSendable {
            amount: 75_000,
            fee: 25_000,
            limited_by_size: false,
            source_pools: None,
        }
    );
    assert_eq!(delivered, max.amount);
}

#[tokio::test]
async fn max_sendable_tex_from_transparent_funds_of_a_unified_account_quotes_two_steps() {
    let tip = LAST_LEGACY_TARGET - 1;
    let mut connection = memory_db().await;
    let account = funded_account(&mut connection, tip, &[100_000, 5_000]).await;
    let server = silent_server(&[tip]);

    let (max, delivered) = tex_max(&mut connection, &server, account).await;

    assert_eq!(
        max,
        MaxSendable {
            amount: 85_000,
            fee: 20_000,
            limited_by_size: false,
            source_pools: None,
        }
    );
    assert_eq!(delivered, max.amount);
}

#[tokio::test]
async fn two_step_package_extract_and_device_entry_points_refuse_it() {
    let tip = LAST_LEGACY_TARGET - 1;
    let mut connection = memory_db().await;
    let (account, server) = ironwood_funded(&mut connection, tip, 100_000).await;
    let package = plan(
        &mut connection,
        &server,
        account,
        Payment::to(tex_address(), 50_000),
    )
    .await
    .expect("plan");

    let extracted = extract_transaction(&package).await.err().expect("extract");
    let request = transparent_signing_request(&Network::Main, &package)
        .err()
        .expect("request");
    let proved = prove_transaction(&package).await.err().expect("prove");

    assert!(
        extracted.to_string().contains("broadcast(package)"),
        "{extracted}"
    );
    assert!(request.to_string().contains("hardwareSigning"), "{request}");
    assert!(
        proved.to_string().contains("externalPcztSigning"),
        "{proved}"
    );
}

/// A Unified account's transparent funds paid in full to the TEX address in two signed steps.
async fn signed_tex_payment(connection: &mut SqliteConnection) -> (u32, PcztPackage) {
    let tip = LAST_LEGACY_TARGET - 1;
    let account = funded_account(connection, tip, &[100_000, 5_000]).await;
    let server = silent_server(&[tip]);
    let package = plan(
        connection,
        &server,
        account,
        Payment {
            recipient_pays_fee: true,
            ..Payment::to(tex_address(), 105_000)
        },
    )
    .await
    .expect("plan");
    let usk = derive_spending_key(&Network::Main, TEST_PHRASE, None, 0).expect("usk");
    let signed = sign_transaction(connection, account, &Network::Main, &package, &usk)
        .await
        .expect("sign");
    (account, signed)
}

#[tokio::test]
async fn sign_transaction_two_steps_signs_a_child_spending_only_the_ephemeral_output() {
    let mut connection = memory_db().await;

    let (_, signed) = signed_tex_payment(&mut connection).await;

    let follow_up = signed.follow_up.clone().expect("two steps");
    let parent = transaction(&extract_pczt(&signed.pczt).await.expect("parent"));
    let child = transaction(&follow_up.child.expect("signed child"));
    let parent_outputs = parent.transparent_bundle().expect("parent outputs").vout();
    let vout = parent_outputs
        .iter()
        .position(|output| output.value().into_u64() == follow_up.amount + follow_up.fee)
        .expect("ephemeral output");
    let bundle = child.transparent_bundle().expect("child bundle");
    assert_eq!(
        bundle
            .vin()
            .iter()
            .map(|input| input.prevout().clone())
            .collect::<Vec<_>>(),
        vec![OutPoint::new(*parent.txid().as_ref(), vout as u32)]
    );
    assert_eq!(bundle.vout().len(), 1);
    assert_eq!(bundle.vout()[0].value().into_u64(), follow_up.amount);
    assert_eq!(
        bundle.vout()[0].recipient_address(),
        Some(TransparentAddress::PublicKeyHash(TEX_RECEIVER))
    );
    assert_eq!(child.expiry_height(), parent.expiry_height());
    assert!(child.sapling_bundle().is_none() && child.orchard_bundle().is_none());
}

#[tokio::test]
async fn reserve_package_signed_two_step_payment_is_reserved_as_the_planned_payment() {
    let mut connection = memory_db().await;
    let (account, signed) = signed_tex_payment(&mut connection).await;
    let parent = extract_pczt(&signed.pczt).await.expect("parent");
    let follow_up = signed.follow_up.expect("two steps");

    let id = reserve_package(
        &Network::Main,
        &mut connection,
        account,
        &parent,
        Some(&follow_up),
        None,
        0,
        async || anyhow::bail!("no network"),
    )
    .await
    .expect("reserved");

    let child = follow_up.child.expect("signed child");
    assert_eq!(id, transaction_id(&child).expect("child txid"));
}

fn transaction(raw: &[u8]) -> Transaction {
    Transaction::read(raw, BranchId::Nu7).expect("transaction")
}

async fn insert_sapling_note(
    connection: &mut SqliteConnection,
    account: u32,
    height: u32,
    value: u64,
) -> Vec<u8> {
    let dfvk = test_usk(0)
        .sapling()
        .expect("sapling")
        .to_diversifiable_full_viewing_key();
    let (_, recipient) = dfvk.default_address();
    let note = sapling_crypto::Note::from_parts(
        recipient,
        sapling_crypto::value::NoteValue::from_raw(value),
        sapling_crypto::Rseed::BeforeZip212(ff::Field::ZERO),
    );
    let nf = note.nf(&dfvk.fvk().vk.nk(), 0);
    let cmu = note.cmu().to_bytes();
    let id_note: u32 = sqlx::query_scalar(
        "INSERT INTO notes(height, account, pool, scope, nullifier, tx, value, cmx, position,
            diversifier, rcm)
        VALUES (?1, ?2, 1, 0, ?3, 0, ?4, ?5, 0, ?6, ?7) RETURNING id_note",
    )
    .bind(height)
    .bind(account)
    .bind(nf.to_vec())
    .bind(value as i64)
    .bind(cmu.to_vec())
    .bind(recipient.diversifier().0.to_vec())
    .bind(vec![0u8; 32])
    .fetch_one(&mut *connection)
    .await
    .expect("sapling note");
    let witness = Witness {
        value: cmu,
        position: 0,
        ..Witness::default()
    };
    sqlx::query("INSERT INTO witnesses(account, note, height, witness) VALUES (?1, ?2, ?3, ?4)")
        .bind(account)
        .bind(id_note)
        .bind(height)
        .bind(bincode::encode_to_vec(&witness, bincode::config::legacy()).expect("witness"))
        .execute(&mut *connection)
        .await
        .expect("witness");
    let mut tree = vec![];
    CommitmentTreeFrontier {
        left: Some(cmu),
        right: None,
        parents: vec![],
    }
    .write(&mut tree)
    .expect("sapling tree");
    tree
}

async fn insert_ironwood_note(
    connection: &mut SqliteConnection,
    account: u32,
    height: u32,
    value: u64,
) -> Vec<u8> {
    let fvk = FullViewingKey::from(test_usk(0).orchard().expect("orchard"));
    let address = fvk.address_at(0u32, Scope::External);
    let rho = Rho::from_bytes(&[0u8; 32]).expect("rho");
    let rcm = [7u8; 32];
    let rseed = RandomSeed::from_bytes(rcm, &rho).expect("rseed");
    let note = Note::from_parts(
        address,
        NoteValue::from_raw(value),
        AssetBase::zatoshi(),
        rho,
        rseed,
        NoteVersion::V3,
    )
    .expect("note");
    let cmx = ExtractedNoteCommitment::from(note.commitment()).to_bytes();
    let id_note: u32 = sqlx::query_scalar(
        "INSERT INTO notes(height, account, pool, scope, nullifier, tx, value, cmx, position,
            diversifier, rcm, rho)
        VALUES (?1, ?2, 3, 0, ?3, 0, ?4, ?5, 0, ?6, ?7, ?8) RETURNING id_note",
    )
    .bind(height)
    .bind(account)
    .bind(note.nullifier(&fvk).to_bytes().to_vec())
    .bind(value as i64)
    .bind(cmx.to_vec())
    .bind(address.diversifier().as_array().to_vec())
    .bind(rcm.to_vec())
    .bind(rho.to_bytes().to_vec())
    .fetch_one(&mut *connection)
    .await
    .expect("ironwood note");
    let witness = Witness {
        value: cmx,
        position: 0,
        ..Witness::default()
    };
    sqlx::query("INSERT INTO witnesses(account, note, height, witness) VALUES (?1, ?2, ?3, ?4)")
        .bind(account)
        .bind(id_note)
        .bind(height)
        .bind(bincode::encode_to_vec(&witness, bincode::config::legacy()).expect("witness"))
        .execute(&mut *connection)
        .await
        .expect("witness");
    let mut tree = vec![];
    CommitmentTreeFrontier {
        left: Some(cmx),
        right: None,
        parents: vec![],
    }
    .write(&mut tree)
    .expect("ironwood tree");
    tree
}

async fn sapling_only_recipient(connection: &mut SqliteConnection, account: u32) -> String {
    let full = shielded_recipient(connection, account).await;
    let ua = UnifiedAddress::decode(&Network::Main, &full).expect("ua");
    ua.sapling().expect("sapling").encode(&Network::Main)
}

#[test]
fn is_sapling_closed_matches_nu8_activation_boundaries() {
    use zcash_protocol::consensus::BlockHeight;

    assert!(!is_sapling_closed(&Network::Main, 3_684_999));
    assert!(is_sapling_closed(&Network::Main, 3_685_000));
    assert_eq!(
        BranchId::for_height(&Network::Main, BlockHeight::from_u32(3_684_999)),
        BranchId::Nu7
    );
    assert_eq!(
        BranchId::for_height(&Network::Main, BlockHeight::from_u32(3_685_000)),
        BranchId::Nu8
    );

    assert!(!is_sapling_closed(&Network::Test, 4_725_999));
    assert!(is_sapling_closed(&Network::Test, 4_726_000));
    assert_eq!(
        BranchId::for_height(&Network::Test, BlockHeight::from_u32(4_725_999)),
        BranchId::Nu7
    );
    assert_eq!(
        BranchId::for_height(&Network::Test, BlockHeight::from_u32(4_726_000)),
        BranchId::Nu8
    );
}

#[tokio::test]
async fn plan_one_transaction_returns_sapling_pool_closed_from_non_sapling_at_nu8() {
    // Pre-NU8 (scanned/tip = 3_684_998 => target = 3_684_999): allowed.
    {
        let mut connection = memory_db().await;
        let account = funded_account(&mut connection, 3_684_998, &[100_000]).await;
        let recipient = sapling_only_recipient(&mut connection, account).await;
        plan(
            &mut connection,
            &silent_server(&[3_684_998]),
            account,
            Payment::to(recipient, 50_000),
        )
        .await
        .expect("pre-NU8 T -> Sapling must succeed");
    }

    // NU8 (scanned/tip = 3_684_999 => target = 3_685_000): refused with SaplingPoolClosed.
    {
        let mut connection = memory_db().await;
        let account = funded_account(&mut connection, 3_684_999, &[100_000]).await;
        let recipient = sapling_only_recipient(&mut connection, account).await;
        let err = plan(
            &mut connection,
            &silent_server(&[3_684_999]),
            account,
            Payment::to(recipient, 50_000),
        )
        .await
        .err()
        .expect("NU8 T -> Sapling must fail");
        assert!(
            matches!(err.downcast_ref::<Error>(), Some(Error::SaplingPoolClosed)),
            "expected SaplingPoolClosed, got {err:#}"
        );
    }
}

async fn check_nu8_sapling_max_sendable_replay(
    connection: &mut SqliteConnection,
    srv: &ScriptedServer,
    account: u32,
    address: String,
    expected_amount: u64,
    expected_fee: u64,
) {
    let max = quote_max(connection, srv, account, address.clone()).await;
    assert_eq!((max.amount, max.fee), (expected_amount, expected_fee));

    let package = send_everything(connection, srv, account, address, &max).await;
    let plan = TxPlan::from_package(&Network::Main, &package).expect("plan");
    assert_eq!(plan.fee, max.fee);
    let delivered: u64 = plan
        .outputs
        .iter()
        .filter(|o| o.pool == 1)
        .map(|o| o.amount)
        .sum();
    assert_eq!(delivered, max.amount);
}

#[tokio::test]
async fn max_sendable_nu8_sapling_recipient_cases_and_replay_invariance() {
    let tip = 3_685_000;
    let server = |sapling_tree: Vec<u8>, ironwood_tree: Vec<u8>| {
        silent_server(&[tip])
            .with_sapling_tree(sapling_tree)
            .with_ironwood_tree(ironwood_tree)
    };
    let default_opts = || PaymentOptions {
        src_pools: ALL_POOLS,
        recipient_pays_fee: false,
        smart_transparent: false,
        confirmations: 0,
        category: None,
        hardware_signing: false,
        external_pczt_signing: false,
    };

    // 1. Dust-only / empty wallet at NU8 -> Ok(0, 0).
    {
        // Sapling-only dust (< f_unit = 1,000) returns Ok(0, 0), never SaplingPoolClosed.
        let mut connection = memory_db().await;
        let account = funded_account(&mut connection, tip, &[]).await;
        let _s_tree = insert_sapling_note(&mut connection, account, tip, 500).await;
        let addr = sapling_only_recipient(&mut connection, account).await;
        let mut client = silent_server(&[tip]).client();
        let max = max_sendable(
            &Network::Main,
            &mut connection,
            &mut client,
            account,
            &Recipient {
                address: addr.clone(),
                ..Recipient::default()
            },
            &default_opts(),
        )
        .await
        .expect("sapling dust-only returns Ok(0, 0)");
        assert_eq!((max.amount, max.fee), (0, 0));

        // Transparent-only dust (< f_unit) also returns Ok(0, 0).
        let mut t_conn = memory_db().await;
        let t_acct = funded_account(&mut t_conn, tip, &[500]).await;
        let mut t_client = silent_server(&[tip]).client();
        let max_t = max_sendable(
            &Network::Main,
            &mut t_conn,
            &mut t_client,
            t_acct,
            &Recipient {
                address: addr,
                ..Recipient::default()
            },
            &default_opts(),
        )
        .await
        .expect("transparent dust-only returns Ok(0, 0)");
        assert_eq!((max_t.amount, max_t.fee), (0, 0));
    }

    // 2. Non-Sapling only -> Err(SaplingPoolClosed).
    {
        let mut connection = memory_db().await;
        let account = funded_account(&mut connection, tip, &[100_000]).await;
        let addr = sapling_only_recipient(&mut connection, account).await;
        let mut client = silent_server(&[tip]).client();
        let err = max_sendable(
            &Network::Main,
            &mut connection,
            &mut client,
            account,
            &Recipient {
                address: addr,
                ..Recipient::default()
            },
            &default_opts(),
        )
        .await
        .err()
        .expect("non-Sapling -> Sapling returns SaplingPoolClosed");
        assert!(matches!(
            err.downcast_ref::<Error>(),
            Some(Error::SaplingPoolClosed)
        ));
    }

    // 3. Beside other funds Sapling is spent alone and pays the whole fee: (98_000, 2_000).
    // 3a. 100k Sapling + 3k Transparent.
    {
        let mut connection = memory_db().await;
        let account = funded_account(&mut connection, tip, &[3_000]).await;
        let s_tree = insert_sapling_note(&mut connection, account, tip, 100_000).await;
        let addr = sapling_only_recipient(&mut connection, account).await;
        let srv = server(s_tree, vec![]);
        check_nu8_sapling_max_sendable_replay(&mut connection, &srv, account, addr, 98_000, 2_000)
            .await;
    }

    // 3b. 100k Sapling + 2k Transparent.
    {
        let mut connection = memory_db().await;
        let account = funded_account(&mut connection, tip, &[2_000]).await;
        let s_tree = insert_sapling_note(&mut connection, account, tip, 100_000).await;
        let addr = sapling_only_recipient(&mut connection, account).await;
        let srv = server(s_tree, vec![]);
        check_nu8_sapling_max_sendable_replay(&mut connection, &srv, account, addr, 98_000, 2_000)
            .await;
    }

    // 3c. 100k Sapling + 10k Transparent + 3.5k Ironwood.
    {
        let mut connection = memory_db().await;
        let account = funded_account(&mut connection, tip, &[10_000]).await;
        let s_tree = insert_sapling_note(&mut connection, account, tip, 100_000).await;
        let iw_tree = insert_ironwood_note(&mut connection, account, tip, 3_500).await;
        let addr = sapling_only_recipient(&mut connection, account).await;
        let srv = server(s_tree, iw_tree);
        check_nu8_sapling_max_sendable_replay(&mut connection, &srv, account, addr, 98_000, 2_000)
            .await;
    }
}

const NU8_ACTIVATION: u32 = 3_685_000;
const NU8_BRANCH: u32 = 0x42e1_3092;

fn pq_only_ua() -> String {
    let pq = PqP2shReceiver::from_parts(PqScheme::BONSAI, [0x42; 32]);
    UnifiedAddress::from_pq_p2sh_receiver(None, pq, None, None).encode(&Network::Main)
}

async fn full_ua(connection: &mut SqliteConnection, account: u32) -> UnifiedAddress {
    let full = shielded_recipient(connection, account).await;
    UnifiedAddress::decode(&Network::Main, &full).expect("unified address")
}

async fn orchard_pq_ua(connection: &mut SqliteConnection, account: u32) -> String {
    let full = full_ua(connection, account).await;
    let pq = PqP2shReceiver::from_parts(PqScheme::BONSAI, [0x42; 32]);
    UnifiedAddress::from_pq_p2sh_receiver(full.orchard().copied(), pq, None, None)
        .encode(&Network::Main)
}

#[tokio::test]
async fn zip273_pq_only_ua_from_a_seed_wallet_builds_v7_paying_one_pq_output() {
    let tip = NU8_ACTIVATION - 1;
    let mut connection = memory_db().await;
    let (account, server) = ironwood_funded(&mut connection, tip, 100_000).await;
    let pq_ua = pq_only_ua();

    let package = plan(
        &mut connection,
        &server,
        account,
        Payment::to(pq_ua.clone(), 10_000),
    )
    .await
    .expect("a seed wallet pays a post-quantum address");
    let quoted = quote(
        &mut connection,
        &server,
        account,
        &Recipient {
            address: pq_ua.clone(),
            ..Recipient::default()
        },
        false,
    )
    .await
    .expect("quote");

    assert_eq!(header_of(&package).1, 7);
    let outputs = TxPlan::from_package(&Network::Main, &package)
        .expect("plan")
        .outputs;
    assert!(outputs
        .iter()
        .any(|o| (o.pool, o.amount, o.address.as_str()) == (PQ_SOURCE, 10_000, pq_ua.as_str())));
    assert!(quoted.amount > 0);
    assert!(get_transparent_address(&Network::Main, &pq_ua).is_err());
    assert_eq!(
        PoolMask::from_address(&pq_ua).expect("PoolMask PQ-only UA"),
        PoolMask::from_pool(PQ_SOURCE)
    );
}

#[tokio::test]
async fn zip273_combined_orchard_pq_ua_succeeds_via_ironwood_and_rejects_forced_transparent() {
    let tip = NU8_ACTIVATION - 1;
    let mut connection = memory_db().await;
    let (account, server) = ironwood_funded(&mut connection, tip, 100_000).await;
    let combined = orchard_pq_ua(&mut connection, account).await;

    assert_eq!(
        PoolMask::from_address(&combined).expect("pool mask"),
        PoolMask(4 | 8)
    );

    let package = plan(
        &mut connection,
        &server,
        account,
        Payment::to(combined.clone(), 10_000),
    )
    .await
    .expect("combined Orchard+PQ UA must succeed via Ironwood");
    assert_eq!(
        header_of(&package),
        (NU8_BRANCH, 6, NU8_ACTIVATION + NU7_EXPIRY_DELTA)
    );

    let forced_err = plan(
        &mut connection,
        &server,
        account,
        Payment {
            pools: Some(PoolMask::from_pool(0).0),
            ..Payment::to(combined, 10_000)
        },
    )
    .await
    .err()
    .expect("explicit transparent pool on a UA without a legacy transparent receiver");
    assert!(
        forced_err
            .to_string()
            .contains("Invalid transparent address"),
        "{forced_err}"
    );
    for ua in [pq_only_ua(), orchard_pq_ua(&mut connection, account).await] {
        assert!(
            get_transparent_address(&Network::Main, &ua).is_err(),
            "{ua}"
        );
    }
}

#[tokio::test]
async fn zip316_expiring_and_transparent_only_r2_uas_rejected_uniformly() {
    let tip = NU8_ACTIVATION - 1;
    let mut connection = memory_db().await;
    let (account, server) = ironwood_funded(&mut connection, tip, 100_000).await;
    let full = full_ua(&mut connection, account).await;

    let expiring_height = UnifiedAddress::from_receivers(
        full.orchard().copied(),
        None,
        full.transparent().and_then(|r| r.legacy()).copied(),
        Some(BlockHeight::from_u32(4_000_000)),
        None,
    )
    .expect("ua")
    .encode(&Network::Main);
    let expiring_time = UnifiedAddress::from_receivers(
        full.orchard().copied(),
        None,
        None,
        None,
        Some(1_800_000_000),
    )
    .expect("ua")
    .encode(&Network::Main);
    let transparent_only_r2 = UnifiedAddress::from_receivers(
        None,
        None,
        full.transparent().and_then(|r| r.legacy()).copied(),
        None,
        None,
    )
    .expect("ua")
    .encode(&Network::Main);

    for addr in [&expiring_height, &expiring_time, &transparent_only_r2] {
        assert!(
            plan(
                &mut connection,
                &server,
                account,
                Payment::to(addr.clone(), 10_000)
            )
            .await
            .is_err(),
            "planner must reject {addr}"
        );
        assert!(
            PoolMask::from_address(addr).is_err(),
            "PoolMask must reject {addr}"
        );
        assert!(
            get_transparent_address(&Network::Main, addr).is_err(),
            "get_transparent_address must reject {addr}"
        );
    }
}

#[tokio::test]
async fn whitespace_trailing_newline_trimmed_across_planner_and_pool_mask() {
    let tip = NU8_ACTIVATION - 1;
    let mut connection = memory_db().await;
    let (account, server) = ironwood_funded(&mut connection, tip, 100_000).await;
    let combined = orchard_pq_ua(&mut connection, account).await;
    let padded_ua = format!("  {combined}\n");

    assert_eq!(
        PoolMask::from_address(&padded_ua).expect("trimmed mask"),
        PoolMask(4 | 8)
    );
    let package = plan(
        &mut connection,
        &server,
        account,
        Payment::to(padded_ua, 10_000),
    )
    .await
    .expect("trimmed padded UA must plan cleanly");
    assert_eq!(
        header_of(&package),
        (NU8_BRANCH, 6, NU8_ACTIVATION + NU7_EXPIRY_DELTA)
    );

    let taddr = transparent_recipient(&mut connection, account).await;
    let padded_t = format!(" {taddr}\r\n ");
    assert_eq!(
        PoolMask::from_address(&padded_t).expect("t mask"),
        PoolMask(1)
    );
    assert!(plan(
        &mut connection,
        &server,
        account,
        Payment::to(padded_t, 10_000)
    )
    .await
    .is_ok());
}

#[tokio::test]
async fn trezor_v5_and_ledger_v6_plan_for_nu8() {
    let tip = NU8_ACTIVATION - 1;
    {
        let mut connection = memory_db().await;
        let account = funded_account(&mut connection, tip, &[50_000]).await;
        let address = transparent_recipient(&mut connection, account).await;
        let package = plan(
            &mut connection,
            &silent_server(&[tip]),
            account,
            Payment {
                hardware_signing: true,
                ..Payment::to(address, 10_000)
            },
        )
        .await
        .expect("trezor nu8 plan");
        assert_eq!(
            header_of(&package),
            (NU8_BRANCH, 5, NU8_ACTIVATION + NU7_EXPIRY_DELTA)
        );
    }
    {
        let mut connection = memory_db().await;
        let (account, server) = ironwood_funded(&mut connection, tip, 100_000).await;
        let combined = orchard_pq_ua(&mut connection, account).await;
        let package = plan(
            &mut connection,
            &server,
            account,
            Payment {
                external_pczt_signing: true,
                ..Payment::to(combined, 10_000)
            },
        )
        .await
        .expect("ledger nu8 plan");
        assert_eq!(
            header_of(&package),
            (NU8_BRANCH, 6, NU8_ACTIVATION + NU7_EXPIRY_DELTA)
        );
    }
}

/// Legacy Orchard notes of `values`, see [`insert_action_notes`].
async fn insert_orchard_notes(
    connection: &mut SqliteConnection,
    account: u32,
    height: u32,
    values: &[u64],
) -> Vec<u8> {
    insert_action_notes(connection, account, height, 2, values).await
}

/// Legacy Orchard (`pool` 2) or Ironwood (3) notes of `values` at positions 0.. of a tree holding
/// only them; returns the tree the server reports for it.
async fn insert_action_notes(
    connection: &mut SqliteConnection,
    account: u32,
    height: u32,
    pool: u8,
    values: &[u64],
) -> Vec<u8> {
    let version = if pool == 3 {
        NoteVersion::V3
    } else {
        NoteVersion::V2
    };
    let fvk = FullViewingKey::from(test_usk(0).orchard().expect("orchard"));
    let address = fvk.address_at(0u32, Scope::External);
    let mut cmxs = vec![];
    let mut id_notes = vec![];
    for (idx, &value) in values.iter().enumerate() {
        let seed = |offset: usize| {
            let mut bytes = [0u8; 32];
            bytes[..2].copy_from_slice(&((idx + offset) as u16).to_le_bytes());
            bytes
        };
        let rho = Rho::from_bytes(&seed(10)).expect("rho");
        let rcm = seed(20);
        let rseed = RandomSeed::from_bytes(rcm, &rho).expect("rseed");
        let note = Note::from_parts(
            address,
            NoteValue::from_raw(value),
            AssetBase::zatoshi(),
            rho,
            rseed,
            version,
        )
        .expect("note");
        let cmx = ExtractedNoteCommitment::from(note.commitment()).to_bytes();
        cmxs.push(cmx);
        id_notes.push(
            sqlx::query_scalar::<_, u32>(
                "INSERT INTO notes(height, account, pool, scope, nullifier, tx, value, cmx,
                    position, diversifier, rcm, rho)
                VALUES (?1, ?2, ?10, 0, ?3, 0, ?4, ?5, ?6, ?7, ?8, ?9) RETURNING id_note",
            )
            .bind(height)
            .bind(account)
            .bind(note.nullifier(&fvk).to_bytes().to_vec())
            .bind(value as i64)
            .bind(cmx.to_vec())
            .bind(idx as u32)
            .bind(address.diversifier().as_array().to_vec())
            .bind(rcm.to_vec())
            .bind(rho.to_bytes().to_vec())
            .bind(pool)
            .fetch_one(&mut *connection)
            .await
            .expect("note"),
        );
    }

    let levels = orchard_tree_levels(&cmxs);
    let size = cmxs.len();
    for (position, (id_note, cmx)) in id_notes.into_iter().zip(&cmxs).enumerate() {
        let mut witness = Witness {
            value: *cmx,
            position: position as u32,
            ..Witness::default()
        };
        // A sibling is an ommer once every leaf under it exists; the rest the edge supplies.
        for (level, nodes) in levels.iter().enumerate() {
            let sibling = (position >> level) ^ 1;
            if (sibling + 1) << level <= size {
                witness.ommers.0[level] = Some(nodes[sibling]);
            }
        }
        sqlx::query(
            "INSERT INTO witnesses(account, note, height, witness) VALUES (?1, ?2, ?3, ?4)",
        )
        .bind(account)
        .bind(id_note)
        .bind(height)
        .bind(bincode::encode_to_vec(&witness, bincode::config::legacy()).expect("witness"))
        .execute(&mut *connection)
        .await
        .expect("witness");
    }

    let last = size - 1;
    let parents = (1..levels.len())
        .map(|level| ((last >> level) & 1 == 1).then(|| levels[level][(last >> level) - 1]))
        .collect::<Vec<_>>();
    let used = parents
        .iter()
        .rposition(Option::is_some)
        .map_or(0, |i| i + 1);
    let mut tree = vec![];
    CommitmentTreeFrontier {
        left: Some(cmxs[last & !1]),
        right: (last & 1 == 1).then(|| cmxs[last]),
        parents: parents[..used].to_vec(),
    }
    .write(&mut tree)
    .expect("orchard tree");
    tree
}

/// The nodes of every level of an Orchard tree over `leaves`, padded with empty nodes, up to the
/// level of a single node.
fn orchard_tree_levels(leaves: &[[u8; 32]]) -> Vec<Vec<[u8; 32]>> {
    use crate::warp::{hasher::OrchardHasher, Hasher as _};
    let hasher = OrchardHasher::default();
    let mut empty = hasher.empty();
    let mut levels = vec![leaves.to_vec()];
    while levels.last().map_or(0, Vec::len) > 1 {
        let level = levels.len() - 1;
        let mut nodes = levels[level].clone();
        if nodes.len() % 2 == 1 {
            nodes.push(empty);
        }
        levels.push(
            nodes
                .chunks(2)
                .map(|pair| hasher.combine(level as u8, &pair[0], &pair[1]))
                .collect(),
        );
        empty = hasher.combine(level as u8, &empty, &empty);
    }
    levels
}

#[tokio::test]
async fn zip219_max_sendable_sapling_beside_legacy_orchard_pays_the_fee_from_sapling() {
    let tip = NU8_ACTIVATION - 1;
    let mut connection = memory_db().await;
    let account = funded_account(&mut connection, tip, &[]).await;
    let s_tree = insert_sapling_note(&mut connection, account, tip, 100_000).await;
    let o_tree = insert_orchard_notes(&mut connection, account, tip, &[3_000, 3_000]).await;
    let addr = sapling_only_recipient(&mut connection, account).await;
    let srv = silent_server(&[tip])
        .with_sapling_tree(s_tree)
        .with_orchard_tree(o_tree);

    check_nu8_sapling_max_sendable_replay(&mut connection, &srv, account, addr, 98_000, 2_000)
        .await;
}

#[tokio::test]
async fn zip219_max_sendable_mixed_sapling_and_legacy_orchard_zero_change_boundary() {
    let tip = NU8_ACTIVATION - 1;
    let mut connection = memory_db().await;
    let account = funded_account(&mut connection, tip, &[]).await;
    let s_tree = insert_sapling_note(&mut connection, account, tip, 100_000).await;
    let o_tree = insert_orchard_notes(&mut connection, account, tip, &[2_500, 2_500]).await;
    let addr = sapling_only_recipient(&mut connection, account).await;
    let srv = silent_server(&[tip])
        .with_sapling_tree(s_tree)
        .with_orchard_tree(o_tree);

    check_nu8_sapling_max_sendable_replay(&mut connection, &srv, account, addr, 98_000, 2_000)
        .await;
}

#[tokio::test]
async fn whitespace_trailing_newline_trimmed_sent_address_attribution() {
    use sqlx::Row as _;

    let tip = NU8_ACTIVATION - 1;
    let mut connection = memory_db().await;
    let (account, server) = ironwood_funded(&mut connection, tip, 100_000).await;
    let combined = orchard_pq_ua(&mut connection, account).await;
    let padded = format!("  {combined}\n");

    let package = plan(
        &mut connection,
        &server,
        account,
        Payment::to(padded.clone(), 10_000),
    )
    .await
    .expect("plan padded combined UA");
    let tx_plan = TxPlan::from_package(&Network::Main, &package).expect("plan");
    assert_eq!(tx_plan.fee, 2_000);

    let expanded = crate::memo::expand_address_to_receivers_with_pool(&padded, &Network::Main)
        .expect("expand");
    assert_eq!(expanded.len(), 1);
    assert_eq!(expanded[0].1, 2);

    let txid = [0xabu8; 32];
    crate::db::store_sent_addresses(&mut connection, account, &Network::Main, &txid, &[padded])
        .await
        .expect("store_sent_addresses");
    let row =
        sqlx::query("SELECT address, receiver FROM sent_addresses WHERE account = ? AND txid = ?")
            .bind(account)
            .bind(txid.as_slice())
            .fetch_one(&mut connection)
            .await
            .expect("sent_addresses row");
    assert_eq!(row.get::<String, _>(0), combined);
    assert_eq!(row.get::<String, _>(1), expanded[0].0);
}

#[tokio::test]
async fn plan_transaction_tex_from_transparent_funds_at_nu8_selects_ironwood_change_and_extracts() {
    let tip = NU8_ACTIVATION - 1;
    let mut connection = memory_db().await;
    let account = funded_account(&mut connection, tip, &[100_000]).await;
    let server = silent_server(&[tip]);

    let package = plan(
        &mut connection,
        &server,
        account,
        Payment::to(tex_address(), 50_000),
    )
    .await
    .expect("plan");

    let tx_plan = TxPlan::from_package(&Network::Main, &package).expect("tx_plan");
    let paid = paid_outputs(&tx_plan);
    assert_eq!(paid[0], (0, Some(tex_address()), 50_000));
    assert_eq!(
        paid[1].0, 3,
        "at NU8, shielded change must enter Ironwood (pool 3), not closed Sapling/legacy Orchard: {paid:?}"
    );
    assert_eq!(paid[1].2, 45_000, "{paid:?}");

    let usk = derive_spending_key(&Network::Main, TEST_PHRASE, None, 0).expect("usk");
    let signed = sign_transaction(&mut connection, account, &Network::Main, &package, &usk)
        .await
        .expect("sign");
    let parent_raw = extract_pczt(&signed.pczt).await.expect("extract parent");
    let parent = read_transaction(&parent_raw).expect("read parent");
    assert!(
        parent.orchard_bundle().is_none(),
        "legacy Orchard must remain empty"
    );
    assert!(
        parent.sapling_bundle().is_none(),
        "Sapling must remain empty"
    );
    assert!(
        parent.ironwood_bundle().is_some(),
        "Ironwood change must be present"
    );
}

#[tokio::test]
async fn max_sendable_keeps_consistent_target_height_across_nu8_activation_boundary() {
    let mut connection = memory_db().await;
    let account = funded_account(&mut connection, NU8_ACTIVATION - 2, &[100_000]).await;
    let recipient = Recipient {
        address: sapling_only_recipient(&mut connection, account).await,
        ..Recipient::default()
    };
    let server = silent_server(&[NU8_ACTIVATION - 2, NU8_ACTIVATION - 1]);

    let max = quote(&mut connection, &server, account, &recipient, false)
        .await
        .expect("max_sendable must stick to its initial target_height snapshot");

    assert_eq!(server.height_reads(), 1);
    assert_eq!(max.amount, 97_000);
    assert_eq!(max.fee, 3_000);
}

#[tokio::test]
async fn zip219_max_sendable_sapling_beside_three_transparent_utxos_pays_the_fee_from_sapling() {
    let tip = NU8_ACTIVATION - 1;
    let mut connection = memory_db().await;
    let account = funded_account(&mut connection, tip, &[4_500, 2_000, 1_500]).await;
    let s_tree = insert_sapling_note(&mut connection, account, tip, 100_000).await;
    let addr = sapling_only_recipient(&mut connection, account).await;
    let srv = silent_server(&[tip]).with_sapling_tree(s_tree);

    check_nu8_sapling_max_sendable_replay(&mut connection, &srv, account, addr, 98_000, 2_000)
        .await;
}

#[tokio::test]
async fn nu8_transparent_and_sapling_only_account_uses_transparent_change() {
    let tip = NU8_ACTIVATION - 1;
    let mut connection = memory_db().await;
    // Software account with only Transparent (bit 0) + Sapling (bit 1): NO Orchard key.
    let account = restore(&mut connection, TEST_PHRASE, 0, Some(3))
        .await
        .expect("restore T+S account");
    for pool in 0..NUM_POOLS as u8 {
        set_pool_sync_height_for_account(&mut connection, account, pool, tip).await;
    }
    sqlx::query("INSERT OR REPLACE INTO headers(height, hash, time) VALUES (?1, ?2, 0)")
        .bind(tip)
        .bind(vec![0u8; 32])
        .execute(&mut connection)
        .await
        .expect("header");
    let taddress: u32 = sqlx::query_scalar(
        "SELECT id_taddress FROM transparent_address_accounts
        WHERE account = ?1 AND scope = 0 AND dindex = 0",
    )
    .bind(account)
    .fetch_one(&mut connection)
    .await
    .expect("transparent address");
    for (index, value) in [7_000u64].iter().enumerate() {
        let mut outpoint = vec![index as u8 + 1; 32];
        outpoint.extend_from_slice(&0u32.to_le_bytes());
        sqlx::query(
            "INSERT INTO notes(height, account, pool, nullifier, tx, value, taddress)
            VALUES (?1, ?2, 0, ?3, 0, ?4, ?5)",
        )
        .bind(tip)
        .bind(account)
        .bind(outpoint)
        .bind(*value as i64)
        .bind(taddress)
        .execute(&mut connection)
        .await
        .expect("t note");
    }
    let s_tree = insert_sapling_note(&mut connection, account, tip, 100_000).await;
    let addr = sapling_only_recipient(&mut connection, account).await;
    let srv = silent_server(&[tip]).with_sapling_tree(s_tree);

    let package = plan(
        &mut connection,
        &srv,
        account,
        Payment {
            src_pools: 1,
            ..Payment::to(foreign_transparent(), 1_000)
        },
    )
    .await
    .expect("T+S-only account must select transparent change at NU8");
    let tx_plan = TxPlan::from_package(&Network::Main, &package).expect("plan");
    let paid = paid_outputs(&tx_plan);
    assert!(
        paid.contains(&(0, Some(foreign_transparent()), 1_000)),
        "missing transparent recipient output: {paid:?}"
    );
    assert!(
        paid.iter().any(|&(p, _, amt)| p == 0 && amt == 4_000),
        "change must go to transparent pool 0: {paid:?}"
    );

    check_nu8_sapling_max_sendable_replay(&mut connection, &srv, account, addr, 98_000, 2_000)
        .await;

    // A T+S-only account (with BIP-44 transparent xvk but no Orchard key):
    // 1) Paying TEX from Sapling funds is legal at NU8 (Sapling change has non-negative net value balance).
    let sapling_tex = plan(
        &mut connection,
        &srv,
        account,
        Payment::to(tex_address(), 2_000),
    )
    .await
    .expect("Sapling-funded TEX keeps change in Sapling");
    let sapling_tex_plan = TxPlan::from_package(&Network::Main, &sapling_tex).expect("tex plan");
    assert!(paid_outputs(&sapling_tex_plan)
        .iter()
        .any(|&(p, _, _)| p == 1));

    // 2) Paying TEX on a T+S-only account with only Transparent funds (no Sapling notes,
    // src_pools = ALL_POOLS) triggers ZIP 320 shielded change (`change_pools = shielded`):
    // with B4 masking out Ironwood (no Orchard key), it refuses cleanly with `SaplingPoolClosed`
    // rather than crashing trying to build an Ironwood change output.
    let ts_t_only_account = restore(&mut connection, TEST_PHRASE, 1, Some(3))
        .await
        .expect("restore second T+S account");
    for pool in 0..NUM_POOLS as u8 {
        set_pool_sync_height_for_account(&mut connection, ts_t_only_account, pool, tip).await;
    }
    let ts_taddr: u32 = sqlx::query_scalar(
        "SELECT id_taddress FROM transparent_address_accounts
        WHERE account = ?1 AND scope = 0 AND dindex = 0",
    )
    .bind(ts_t_only_account)
    .fetch_one(&mut connection)
    .await
    .expect("ts_taddr");
    let mut t_op = vec![0x77u8; 32];
    t_op.extend_from_slice(&0u32.to_le_bytes());
    sqlx::query(
        "INSERT INTO notes(height, account, pool, nullifier, tx, value, taddress)
        VALUES (?1, ?2, 0, ?3, 0, 10000, ?4)",
    )
    .bind(tip)
    .bind(ts_t_only_account)
    .bind(t_op)
    .bind(ts_taddr)
    .execute(&mut connection)
    .await
    .expect("t note");

    let tex_err = plan(
        &mut connection,
        &srv,
        ts_t_only_account,
        Payment::to(tex_address(), 2_000),
    )
    .await
    .err()
    .expect("T-funded TEX on T+S account cannot shield change into Sapling at NU8");
    assert!(
        matches!(
            tex_err.downcast_ref::<Error>(),
            Some(Error::SaplingPoolClosed)
        ),
        "expected SaplingPoolClosed, got {tex_err:#}"
    );
}

/// A wallet with the keys of `pools` synced to `tip`, holding one Sapling note of 100 000.
async fn sapling_funded(
    connection: &mut SqliteConnection,
    pools: Option<u8>,
    tip: u32,
) -> (u32, ScriptedServer) {
    let account = restore(connection, TEST_PHRASE, 0, pools)
        .await
        .expect("restore");
    for pool in 0..NUM_POOLS as u8 {
        set_pool_sync_height_for_account(connection, account, pool, tip).await;
    }
    sqlx::query("INSERT OR REPLACE INTO headers(height, hash, time) VALUES (?1, ?2, 0)")
        .bind(tip)
        .bind(vec![0u8; 32])
        .execute(&mut *connection)
        .await
        .expect("header");
    let s_tree = insert_sapling_note(connection, account, tip, 100_000).await;
    (account, silent_server(&[tip]).with_sapling_tree(s_tree))
}

/// Only the Sapling key: no transparent address, no Orchard key.
const SAPLING_KEY_ONLY: Option<u8> = Some(2);

/// A Sapling-only account synced to `tip` with one Sapling note of 100 000, paying 50 000 of it to
/// `foreign_transparent()`.
async fn sapling_only_payment(connection: &mut SqliteConnection, tip: u32) -> (u32, PcztPackage) {
    let (account, srv) = sapling_funded(connection, SAPLING_KEY_ONLY, tip).await;
    let package = plan(
        connection,
        &srv,
        account,
        Payment::to(foreign_transparent(), 50_000),
    )
    .await
    .expect("Sapling-only account paying T at NU8 must keep change in Sapling");
    (account, package)
}

#[tokio::test]
async fn nu8_sapling_only_account_paying_transparent_keeps_change_in_sapling() {
    let mut connection = memory_db().await;

    let (_, package) = sapling_only_payment(&mut connection, NU8_ACTIVATION - 1).await;

    let tx_plan = TxPlan::from_package(&Network::Main, &package).expect("plan");
    let paid = paid_outputs(&tx_plan);
    assert_eq!(paid[0], (0, Some(foreign_transparent()), 50_000));
    assert_eq!(paid[1].0, 1, "change must stay in Sapling: {paid:?}");
    assert_eq!(paid[1].2, 47_000);
}

/// What `account`'s keys find for it in the signed `tx`, as (pool, value).
async fn received(
    connection: &mut SqliteConnection,
    account: u32,
    tx: &Transaction,
) -> Vec<(u8, i64)> {
    let keys = viewing_keys(&Network::Main, connection, Some(account))
        .await
        .expect("viewing keys");
    received_notes(
        &Network::Main,
        PQ_TIP,
        &keys.transparent,
        &keys.sapling,
        &keys.orchard,
        tx,
    )
    .iter()
    .map(|note| (note.pool, note.value))
    .collect()
}

/// A signed payment from a wallet whose only coin is a Sapling note of 100 000.
struct SaplingPayment {
    tx: Transaction,
    recipient_received: Vec<(u8, i64)>,
    sender_received: Vec<(u8, i64)>,
}

impl SaplingPayment {
    fn left_sapling(&self) -> i64 {
        let bundle = self.tx.sapling_bundle().expect("a Sapling spend");
        (*bundle.value_balance()).into()
    }

    fn pq_outputs(&self) -> usize {
        self.tx
            .transparent_bundle()
            .map_or(0, |bundle| bundle.pq_outputs().len())
    }
}

/// Pays `amount`, or everything without one, from a wallet with the keys of `pools` to the address
/// that receives in `to_pool` of the seed's account `to_index`; the wallet itself is account 0.
async fn pay_from_sapling(
    pools: Option<u8>,
    to_index: u32,
    to_pool: u8,
    amount: Option<u64>,
) -> SaplingPayment {
    let mut connection = memory_db().await;
    let (account, server) = sapling_funded(&mut connection, pools, PQ_TIP).await;
    let recipient = match to_index {
        0 => account,
        _ => restore(&mut connection, TEST_PHRASE, to_index, None)
            .await
            .expect("recipient"),
    };
    let address = match to_pool {
        PQ_SOURCE => own_pq_address(&mut connection, recipient).await,
        _ => shielded_recipient(&mut connection, recipient).await,
    };
    let package = match amount {
        Some(amount) => plan(
            &mut connection,
            &server,
            account,
            Payment::to(address, amount),
        )
        .await
        .expect("plan"),
        None => {
            let max = quote_max(&mut connection, &server, account, address.clone()).await;
            send_everything(&mut connection, &server, account, address, &max).await
        }
    };
    let raw = signed_with_the_seed(&mut connection, account, &package).await;
    let tx = read_transaction(&raw).expect("transaction");
    SaplingPayment {
        recipient_received: received(&mut connection, recipient, &tx).await,
        sender_received: received(&mut connection, account, &tx).await,
        tx,
    }
}

/// A full wallet moving its coins to itself, and one with only the Sapling key paying another account.
const SAPLING_SWEEPS: [(Option<u8>, u32); 2] = [(None, 0), (SAPLING_KEY_ONLY, 1)];

#[tokio::test]
async fn plan_transaction_sapling_note_to_a_unified_address_pays_ironwood_and_keeps_change_in_sapling(
) {
    let payment = pay_from_sapling(None, 1, 3, Some(50_000)).await;

    assert_eq!(payment.recipient_received, vec![(3, 50_000)]);
    assert_eq!(payment.sender_received, vec![(1, 46_000)]);
}

#[tokio::test]
async fn plan_transaction_sapling_note_to_a_pq_address_pays_one_pq_output_and_keeps_change_in_sapling(
) {
    let payment = pay_from_sapling(None, 1, PQ_SOURCE, Some(50_000)).await;

    assert_eq!(payment.recipient_received, vec![(PQ_SOURCE, 50_000)]);
    assert_eq!(payment.pq_outputs(), 1);
    assert_eq!(payment.sender_received, vec![(1, 46_000)]);
}

#[tokio::test]
async fn max_sendable_sapling_note_to_a_unified_address_leaves_nothing_in_sapling() {
    for (pools, to_index) in SAPLING_SWEEPS {
        let payment = pay_from_sapling(pools, to_index, 3, None).await;

        assert_eq!(payment.recipient_received, vec![(3, 96_000)], "{pools:?}");
        assert_eq!(payment.left_sapling(), 100_000, "{pools:?}");
    }
}

#[tokio::test]
async fn max_sendable_sapling_note_to_a_pq_address_leaves_nothing_in_sapling() {
    for (pools, to_index) in SAPLING_SWEEPS {
        let payment = pay_from_sapling(pools, to_index, PQ_SOURCE, None).await;

        assert_eq!(
            payment.recipient_received,
            vec![(PQ_SOURCE, 96_000)],
            "{pools:?}"
        );
        assert_eq!(payment.pq_outputs(), 1, "{pools:?}");
        assert_eq!(payment.left_sapling(), 100_000, "{pools:?}");
    }
}

#[tokio::test]
async fn nu8_single_taddr_and_sapling_account_uses_single_taddr_for_transparent_change_and_refuses_tex(
) {
    let tip = NU8_ACTIVATION - 1;
    let mut connection = memory_db().await;
    let account = restore(&mut connection, TEST_PHRASE, 0, Some(3))
        .await
        .expect("restore T+S account");
    // Drop the BIP-44 transparent xprv/xpub so `select_account_transparent` exercises the
    // single-taddress (BIP38/zpk) branch where `tkeys.xvk` is None and `tkeys.address` is Some.
    sqlx::query("UPDATE transparent_accounts SET xsk = NULL, xvk = NULL WHERE account = ?")
        .bind(account)
        .execute(&mut connection)
        .await
        .expect("clear transparent xvk");
    for pool in 0..NUM_POOLS as u8 {
        set_pool_sync_height_for_account(&mut connection, account, pool, tip).await;
    }
    sqlx::query("INSERT OR REPLACE INTO headers(height, hash, time) VALUES (?1, ?2, 0)")
        .bind(tip)
        .bind(vec![0u8; 32])
        .execute(&mut connection)
        .await
        .expect("header");
    let (taddress, taddr_str): (u32, String) = sqlx::query_as(
        "SELECT id_taddress, address FROM transparent_address_accounts
        WHERE account = ?1 AND scope = 0 AND dindex = 0",
    )
    .bind(account)
    .fetch_one(&mut connection)
    .await
    .expect("transparent address");
    for (index, value) in [4_500u64, 1_500].iter().enumerate() {
        let mut outpoint = vec![index as u8 + 1; 32];
        outpoint.extend_from_slice(&0u32.to_le_bytes());
        sqlx::query(
            "INSERT INTO notes(height, account, pool, nullifier, tx, value, taddress)
            VALUES (?1, ?2, 0, ?3, 0, ?4, ?5)",
        )
        .bind(tip)
        .bind(account)
        .bind(outpoint)
        .bind(*value as i64)
        .bind(taddress)
        .execute(&mut connection)
        .await
        .expect("t note");
    }
    let s_tree = insert_sapling_note(&mut connection, account, tip, 100_000).await;
    let addr = sapling_only_recipient(&mut connection, account).await;
    let srv = silent_server(&[tip]).with_sapling_tree(s_tree);

    let max = quote(
        &mut connection,
        &srv,
        account,
        &Recipient {
            address: addr.clone(),
            ..Recipient::default()
        },
        false,
    )
    .await
    .expect("single-taddr T+S account must quote Sapling max_sendable from Sapling alone");
    assert_eq!(
        max,
        MaxSendable {
            amount: 98_000,
            fee: 2_000,
            limited_by_size: false,
            source_pools: Some(SAPLING),
        }
    );
    let replayed = send_everything(&mut connection, &srv, account, addr, &max).await;
    assert_eq!(fee_of(&replayed), max.fee);

    let package = plan(
        &mut connection,
        &srv,
        account,
        Payment {
            src_pools: 1,
            ..Payment::to(foreign_transparent(), 1_000)
        },
    )
    .await
    .expect("single-taddr T+S account pays from its transparent funds");
    let tx_plan = TxPlan::from_package(&Network::Main, &package).expect("plan");
    let paid = paid_outputs(&tx_plan);
    assert!(
        paid.iter().any(|(p, a, amt)| *p == 0
            && a.as_deref() == Some(taddr_str.as_str())
            && *amt == 1_500),
        "transparent change must go to the single imported taddr: {paid:?}"
    );

    // Without a BIP-44 transparent xvk, two-step shielded TEX refuses cleanly.
    let tex_err = plan(
        &mut connection,
        &srv,
        account,
        Payment::to(tex_address(), 2_000),
    )
    .await
    .err()
    .expect("single-taddr T+S account has no transparent xvk for TEX");
    assert!(
        matches!(
            tex_err.downcast_ref::<TexRefusal>(),
            Some(TexRefusal::RequiresTransparentKey)
        ),
        "expected RequiresTransparentKey, got {tex_err:#}"
    );
}

/// Every key, and an account without an Orchard one.
const KEYS_WITH_SAPLING_AND_TRANSPARENT: [Option<u8>; 2] = [None, Some(0b0011)];

/// An account with the keys of `pools` at NU8, holding the `transparent` notes and one `sapling`
/// note.
async fn transparent_and_sapling_funded(
    connection: &mut SqliteConnection,
    pools: Option<u8>,
    transparent: &[u64],
    sapling: u64,
) -> (u32, ScriptedServer) {
    let account = funded_account_of(connection, TEST_PHRASE, pools, PQ_TIP, transparent).await;
    let tree = insert_sapling_note(connection, account, PQ_TIP, sapling).await;
    (account, silent_server(&[PQ_TIP]).with_sapling_tree(tree))
}

#[tokio::test]
async fn plan_transaction_sapling_and_transparent_funds_at_nu8_spends_only_one_of_them() {
    for keys in KEYS_WITH_SAPLING_AND_TRANSPARENT {
        for (amount, spent) in [
            (50_000, vec![(1, 100_000)]),
            (150_000, vec![(0, 80_000), (0, 80_000)]),
        ] {
            let mut connection = memory_db().await;
            let (account, server) =
                transparent_and_sapling_funded(&mut connection, keys, &[80_000; 2], 100_000).await;

            let package = plan(
                &mut connection,
                &server,
                account,
                Payment::to(foreign_transparent(), amount),
            )
            .await
            .expect("plan");

            let plan = TxPlan::from_package(&Network::Main, &package).expect("plan");
            let inputs: Vec<(u8, u64)> = plan
                .inputs
                .iter()
                .map(|input| (input.pool, input.amount.unwrap_or_default()))
                .filter(|&(_, value)| value > 0)
                .collect();
            assert_eq!(inputs, spent, "{amount} with keys {keys:?}");
        }
    }
}

#[tokio::test]
async fn plan_transaction_payment_only_a_sapling_mix_can_fund_at_nu8_is_sapling_pool_closed() {
    for keys in KEYS_WITH_SAPLING_AND_TRANSPARENT {
        let mut connection = memory_db().await;
        let (account, server) =
            transparent_and_sapling_funded(&mut connection, keys, &[100_000], 100_000).await;
        let sapling = sapling_only_recipient(&mut connection, account).await;
        for (address, amount) in [(foreign_transparent(), 150_000), (sapling, 99_000)] {
            let refused = plan(
                &mut connection,
                &server,
                account,
                Payment::to(address.clone(), amount),
            )
            .await
            .err()
            .unwrap_or_else(|| panic!("{address} was paid with keys {keys:?}"));

            assert!(
                matches!(refused.downcast_ref(), Some(Error::SaplingPoolClosed)),
                "{address} with keys {keys:?}: {refused:#}"
            );
        }
    }
}

#[tokio::test]
async fn plan_transaction_refusals_of_a_wallet_with_sapling_at_nu8_name_their_reason() {
    /// 1 PQ input and 1 legacy output cost 10 actions, which leaves a change of 30.
    const PQ_DUST_PAYMENT: u64 = 1_000_000 - 10_000 - 30;
    let mut connection = memory_db().await;
    let (account, server) =
        transparent_and_sapling_funded(&mut connection, None, &[100_000], 100_000).await;
    let tree = insert_orchard_notes(&mut connection, account, PQ_TIP, &[100_000; 150]).await;
    pq_coin(&mut connection, account, PQ_TIP, 1_000_000).await;
    let server = server.with_orchard_tree(tree);

    let mut reasons = vec![];
    for (src_pools, amount) in [
        (ALL_POOLS, 14_500_000),
        (1 << 1 | 1 << PQ_SOURCE, PQ_DUST_PAYMENT),
        (0b0011, 150_000),
        (0b0011, 500_000),
    ] {
        let error = plan(
            &mut connection,
            &server,
            account,
            Payment {
                src_pools,
                ..Payment::to(foreign_transparent(), amount)
            },
        )
        .await
        .err()
        .expect("refused");
        reasons.push(match error.downcast_ref() {
            Some(Error::TransactionTooLarge) => "too large",
            Some(Error::DustChange) => "dust change",
            Some(Error::SaplingPoolClosed) => "only a mix",
            Some(Error::NoFeasibleSelection) => "not enough",
            _ => panic!("{error:#}"),
        });
    }

    assert_eq!(
        reasons,
        ["too large", "dust change", "only a mix", "not enough"]
    );
}

/// Such an account has only the closed Sapling pool for the change of the first step.
#[tokio::test]
async fn plan_transaction_tex_of_an_account_without_orchard_at_nu8_works_only_without_change() {
    let mut connection = memory_db().await;
    let account = funded_account_of(
        &mut connection,
        TEST_PHRASE,
        Some(0b0011),
        PQ_TIP,
        &[10_000],
    )
    .await;
    let server = silent_server(&[PQ_TIP]);

    let exact = plan(
        &mut connection,
        &server,
        account,
        Payment::to(tex_address(), 6_000),
    )
    .await
    .expect("10 000 less the fees of both steps");
    let with_change = plan(
        &mut connection,
        &server,
        account,
        Payment::to(tex_address(), 2_000),
    )
    .await
    .err()
    .expect("refused");

    let usk = derive_spending_key(&Network::Main, TEST_PHRASE, None, 0).expect("usk");
    let signed = sign_transaction(&mut connection, account, &Network::Main, &exact, &usk)
        .await
        .expect("sign");
    let raw = extract_pczt(&signed.pczt).await.expect("extract");
    let parent = read_transaction(&raw).expect("parent");
    assert!(parent.sapling_bundle().is_none());
    assert!(
        matches!(with_change.downcast_ref(), Some(Error::SaplingPoolClosed)),
        "{with_change:#}"
    );
}

const SAPLING: u8 = 1 << 1;
const NOT_SAPLING: u8 = ALL_POOLS & !SAPLING;

/// The coins of a wallet with every key at NU8.
#[derive(Default)]
struct Funds<'a> {
    transparent: &'a [u64],
    sapling: u64,
    orchard: &'a [u64],
    ironwood: &'a [u64],
    pq: u64,
}

async fn funded_at_nu8(
    connection: &mut SqliteConnection,
    funds: Funds<'_>,
) -> (u32, ScriptedServer) {
    funded_at(connection, PQ_TIP, funds).await
}

async fn funded_at(
    connection: &mut SqliteConnection,
    tip: u32,
    funds: Funds<'_>,
) -> (u32, ScriptedServer) {
    let account = funded_account(connection, tip, funds.transparent).await;
    let mut server = silent_server(&[tip]);
    if funds.sapling > 0 {
        let tree = insert_sapling_note(connection, account, tip, funds.sapling).await;
        server = server.with_sapling_tree(tree);
    }
    if !funds.orchard.is_empty() {
        let tree = insert_action_notes(connection, account, tip, 2, funds.orchard).await;
        server = server.with_orchard_tree(tree);
    }
    if !funds.ironwood.is_empty() {
        let tree = insert_action_notes(connection, account, tip, 3, funds.ironwood).await;
        server = server.with_ironwood_tree(tree);
    }
    if funds.pq > 0 {
        pq_coin(connection, account, tip, funds.pq).await;
    }
    (account, server)
}

#[tokio::test]
async fn max_sendable_sapling_beside_another_pool_at_nu8_quotes_and_replays_the_richer_set() {
    // (the pool beside Sapling, the fee of its two notes to a unified and a transparent address)
    for (pool, to_unified, to_transparent) in
        [(0, 4_000, 2_000), (2, 4_000, 3_000), (3, 2_000, 3_000)]
    {
        for (notes, unified, transparent) in [
            (
                &[60_000, 60_000][..],
                (120_000 - to_unified, to_unified, NOT_SAPLING),
                (120_000 - to_transparent, to_transparent, NOT_SAPLING),
            ),
            (
                &[50_000][..],
                (96_000, 4_000, SAPLING),
                (97_000, 3_000, SAPLING),
            ),
        ] {
            let mut connection = memory_db().await;
            let notes_of = |other| if pool == other { notes } else { &[] };
            let funds = Funds {
                transparent: notes_of(0),
                sapling: 100_000,
                orchard: notes_of(2),
                ironwood: notes_of(3),
                ..Funds::default()
            };
            let (account, server) = funded_at_nu8(&mut connection, funds).await;
            for (address, expected) in [
                (
                    sapling_only_recipient(&mut connection, account).await,
                    (98_000, 2_000, SAPLING),
                ),
                (shielded_recipient(&mut connection, account).await, unified),
                (foreign_transparent(), transparent),
            ] {
                let max = replayed_max(
                    &mut connection,
                    &server,
                    account,
                    address.clone(),
                    &pq_options(ALL_POOLS, false, false),
                )
                .await;

                assert_eq!(
                    (max.amount, max.fee, max.source_pools),
                    (expected.0, expected.1, Some(expected.2)),
                    "{notes:?} in pool {pool} to {address}"
                );
            }
        }
    }
}

#[tokio::test]
async fn max_sendable_sapling_beside_costlier_coins_at_nu8_quotes_what_they_deliver_after_fees() {
    let mut connection = memory_db().await;
    let ten_notes = Funds {
        sapling: 100_000,
        ironwood: &[10_000; 10],
        ..Funds::default()
    };
    let (account, server) = funded_at_nu8(&mut connection, ten_notes).await;
    let unified = shielded_recipient(&mut connection, account).await;
    let max = replayed_max(
        &mut connection,
        &server,
        account,
        unified,
        &pq_options(ALL_POOLS, false, false),
    )
    .await;
    assert_eq!((max.amount, max.source_pools), (96_000, Some(SAPLING)));

    let mut connection = memory_db().await;
    let every_pool = Funds {
        transparent: &[2_000; 32],
        sapling: 100_000,
        ironwood: &[25_500],
        pq: 10_500,
        ..Funds::default()
    };
    let (account, server) = funded_at_nu8(&mut connection, every_pool).await;
    let unified = shielded_recipient(&mut connection, account).await;
    let max = replayed_max(
        &mut connection,
        &server,
        account,
        unified,
        &pq_options(WITH_PQ, false, false),
    )
    .await;
    assert_eq!((max.amount, max.source_pools), (96_000, Some(SAPLING)));

    let mut connection = memory_db().await;
    let larger_sum = Funds {
        transparent: &[50_000; 2],
        sapling: 100_000,
        orchard: &[1_100],
        ironwood: &[1_100],
        ..Funds::default()
    };
    let (account, server) = funded_at_nu8(&mut connection, larger_sum).await;
    let max = replayed_max(
        &mut connection,
        &server,
        account,
        foreign_transparent(),
        &pq_options(ALL_POOLS, false, false),
    )
    .await;
    assert_eq!((max.amount, max.source_pools), (97_000, Some(SAPLING)));
}

#[tokio::test]
async fn max_sendable_with_the_pq_bit_at_nu8_keeps_it_in_the_pools_to_prepare_with() {
    let mut connection = memory_db().await;
    let funds = Funds {
        sapling: 20_000,
        pq: 1_000_000,
        ..Funds::default()
    };
    let (account, server) = funded_at_nu8(&mut connection, funds).await;
    let unified = shielded_recipient(&mut connection, account).await;

    let max = replayed_max(
        &mut connection,
        &server,
        account,
        unified,
        &pq_options(WITH_PQ, false, false),
    )
    .await;

    assert_eq!(max.amount, 988_000);
    assert_eq!(max.source_pools, Some(WITH_PQ & !SAPLING));
}

#[tokio::test]
async fn max_sendable_a_set_that_cannot_pay_at_nu8_does_not_hide_the_other() {
    for (ironwood, sapling, address, amount, winner) in [
        (3_000, 100_000, foreign_transparent(), 97_000, SAPLING),
        (3_000, 100_000, tex_address(), 95_000, SAPLING),
        (100_000, 3_000, foreign_transparent(), 97_000, NOT_SAPLING),
        (100_000, 3_000, tex_address(), 95_000, NOT_SAPLING),
        // 56 after the fee of 4 000, one below what a post-quantum output may carry.
        (100_000, 4_056, pq_only_ua(), 96_000, NOT_SAPLING),
    ] {
        let mut connection = memory_db().await;
        let funds = Funds {
            sapling,
            ironwood: &[ironwood],
            ..Funds::default()
        };
        let (account, server) = funded_at_nu8(&mut connection, funds).await;

        let max = replayed_max(
            &mut connection,
            &server,
            account,
            address.clone(),
            &pq_options(ALL_POOLS, false, false),
        )
        .await;

        assert_eq!(
            (max.amount, max.source_pools),
            (amount, Some(winner)),
            "Ironwood {ironwood}, Sapling {sapling} to {address}"
        );
    }
}

/// Only a comparison of two sets reads the builder's surplus as nothing to deliver.
#[tokio::test]
async fn max_sendable_one_pool_worth_only_its_fee_at_nu8_returns_the_builder_error() {
    let mut connection = memory_db().await;
    let funds = Funds {
        ironwood: &[3_000],
        ..Funds::default()
    };
    let (account, server) = funded_at_nu8(&mut connection, funds).await;

    let error = quote_with(
        &mut connection,
        &server,
        account,
        foreign_transparent(),
        &pq_options(1 << 3, false, false),
    )
    .await
    .expect_err("the builder is left with a surplus");

    assert!(is_builder_surplus(&error), "{error:#}");
}

#[tokio::test]
async fn max_sendable_hardware_signing_at_nu8_quotes_sapling_beside_ironwood_it_cannot_spend() {
    let options = pq_options(ALL_POOLS, true, false);
    let mut connection = memory_db().await;
    let beside_sapling = Funds {
        sapling: 100_000,
        ironwood: &[200_000],
        ..Funds::default()
    };
    let (account, server) = funded_at_nu8(&mut connection, beside_sapling).await;
    let max = replayed_max(
        &mut connection,
        &server,
        account,
        foreign_transparent(),
        &options,
    )
    .await;
    assert_eq!((max.amount, max.source_pools), (97_000, Some(SAPLING)));

    let mut connection = memory_db().await;
    let alone = Funds {
        ironwood: &[200_000],
        ..Funds::default()
    };
    let (account, server) = funded_at_nu8(&mut connection, alone).await;
    let error = quote_with(
        &mut connection,
        &server,
        account,
        foreign_transparent(),
        &options,
    )
    .await
    .expect_err("a v5 transaction cannot carry Ironwood");
    assert_eq!(
        error.to_string(),
        "Hardware signing cannot spend or receive Ironwood funds"
    );
}

#[tokio::test]
async fn max_sendable_tex_without_funds_at_nu8_stays_a_typed_refusal() {
    for (keys, hardware_signing, expected) in [
        (None, true, TexRefusal::RequiresSoftwareSigning),
        (SAPLING_KEY_ONLY, false, TexRefusal::RequiresTransparentKey),
    ] {
        let mut connection = memory_db().await;
        let account = restore(&mut connection, TEST_PHRASE, 0, keys)
            .await
            .expect("restore");
        for pool in 0..NUM_POOLS as u8 {
            set_pool_sync_height_for_account(&mut connection, account, pool, PQ_TIP).await;
        }

        let error = quote_with(
            &mut connection,
            &silent_server(&[PQ_TIP]),
            account,
            tex_address(),
            &pq_options(ALL_POOLS, hardware_signing, false),
        )
        .await
        .expect_err("refused");

        assert_eq!(refusal(error), expected);
    }
}

#[tokio::test]
async fn max_sendable_equal_sets_at_nu8_leaves_sapling_alone() {
    let mut connection = memory_db().await;
    let funds = Funds {
        sapling: 100_000,
        ironwood: &[100_000],
        ..Funds::default()
    };
    let (account, server) = funded_at_nu8(&mut connection, funds).await;

    let max = replayed_max(
        &mut connection,
        &server,
        account,
        foreign_transparent(),
        &pq_options(ALL_POOLS, false, false),
    )
    .await;

    assert_eq!(
        max,
        MaxSendable {
            amount: 97_000,
            fee: 3_000,
            limited_by_size: false,
            source_pools: Some(NOT_SAPLING),
        }
    );
}

#[tokio::test]
async fn max_sendable_tree_state_request_failing_at_nu8_is_returned_as_it_is() {
    for (ironwood, to_sapling, failing) in [
        (60_000, false, 1),
        (60_000, false, 2),
        // The set without Sapling answers before it plans, so the first request is Sapling's.
        (60_000, true, 1),
        // This set covers only its own fee, which must not turn its failure into a zero.
        (3_000, false, 1),
    ] {
        let mut connection = memory_db().await;
        let funds = Funds {
            sapling: 100_000,
            ironwood: &[ironwood],
            ..Funds::default()
        };
        let (account, server) = funded_at_nu8(&mut connection, funds).await;
        let address = if to_sapling {
            sapling_only_recipient(&mut connection, account).await
        } else {
            foreign_transparent()
        };

        let quoted = quote_with(
            &mut connection,
            &server.failing_tree_state(failing),
            account,
            address,
            &pq_options(ALL_POOLS, false, false),
        )
        .await;

        assert_eq!(
            quoted.map_err(|error| error.to_string()),
            Err(TREE_STATE_UNAVAILABLE.to_string()),
            "Ironwood {ironwood}, to Sapling {to_sapling}, request {failing}"
        );
    }
}

#[tokio::test]
async fn max_sendable_tex_from_transparent_funds_at_nu8_takes_two_steps_only_with_an_orchard_key() {
    for (keys, amount, steps) in [(Some(0b0011), 8_000, 1), (None, 6_000, 2)] {
        let mut connection = memory_db().await;
        let account =
            funded_account_of(&mut connection, TEST_PHRASE, keys, PQ_TIP, &[10_000]).await;
        let server = silent_server(&[PQ_TIP]);
        let options = pq_options(ALL_POOLS, false, false);

        let max = replayed_max(&mut connection, &server, account, tex_address(), &options).await;
        let package = send_everything(&mut connection, &server, account, tex_address(), &max).await;

        let plan = TxPlan::from_package(&Network::Main, &package).expect("plan");
        assert_eq!((max.amount, plan.steps), (amount, steps), "{keys:?}");
    }
}

#[tokio::test]
async fn max_sendable_without_two_sets_to_choose_from_at_nu8_names_no_source_pools() {
    let funds = || Funds {
        transparent: &[100_000],
        sapling: 100_000,
        orchard: &[100_000],
        ironwood: &[100_000],
        ..Funds::default()
    };
    for (src_pools, external_pczt_signing) in [
        (1, false),
        (1 << 1, false),
        (1 << 2, false),
        (1 << 3, false),
        (NOT_SAPLING, false),
        (ALL_POOLS, true),
    ] {
        let mut connection = memory_db().await;
        let (account, server) = funded_at_nu8(&mut connection, funds()).await;

        let max = quote_with(
            &mut connection,
            &server,
            account,
            foreign_transparent(),
            &pq_options(src_pools, false, external_pczt_signing),
        )
        .await
        .expect("max");

        assert!(max.amount > 0, "{src_pools:#b}");
        assert_eq!(max.source_pools, None, "{src_pools:#b}");
    }

    let mut connection = memory_db().await;
    let account = funded_account(&mut connection, PQ_TIP, &[500]).await;
    let nothing = quote_max(
        &mut connection,
        &silent_server(&[PQ_TIP]),
        account,
        foreign_transparent(),
    )
    .await;
    assert_eq!(nothing, MaxSendable::default());
}

#[tokio::test]
async fn max_sendable_sapling_beside_transparent_before_nu8_still_spends_both() {
    let tip = NU8_ACTIVATION - 2;
    let mut connection = memory_db().await;
    let account = funded_account(&mut connection, tip, &[50_000]).await;
    let tree = insert_sapling_note(&mut connection, account, tip, 100_000).await;
    let server = silent_server(&[tip]).with_sapling_tree(tree);

    let max = quote_max(&mut connection, &server, account, foreign_transparent()).await;

    assert_eq!((max.amount, max.source_pools), (147_000, None));
}

/// Unified addresses without an Orchard receiver, from the public zcash-test-vectors: nobody's here.
const SAPLING_P2PKH_UA: &str = "u1l8xunezsvhq8fgzfl7404m450nwnd76zshscn6nfys7vyz2ywyh4cc5daaq0c7q2su5lqfh23sp7fkf3kt27ve5948mzpfdvckzaect2jtte308mkwlycj2u0eac077wu70vqcetkxf";
const SAPLING_P2SH_UA: &str = "u1j8jgd2veckfxv4lx5snl65cck7afde2hv0hd6hhzdqg65kxyxl7w4jgmjzdcattpmq5p5nm74822kw8hmj8j425f4ljhxu7lxnype5nhfzc6kx3v0qlrv24x2hrtrmlvqspvwq3rqes";

const TRANSPARENT: u8 = 1;
/// The masks of the Kotlin `PoolSet.SHIELDED` and `PoolSet.ALL`.
const SHIELDED_MASK: u8 = 0b1110;
const EVERY_POOL_MASK: u8 = 0b11111;

/// The pools of the outputs worth `amount`.
fn pools_receiving(package: &PcztPackage, amount: u64) -> Vec<u8> {
    let plan = TxPlan::from_package(&Network::Main, package).expect("plan");
    paid_outputs(&plan)
        .iter()
        .filter(|paid| paid.2 == amount)
        .map(|paid| paid.0)
        .collect()
}

fn pools_spent(package: &PcztPackage) -> Vec<u8> {
    let plan = TxPlan::from_package(&Network::Main, package).expect("plan");
    let spent = plan.inputs.iter().filter(|i| i.amount.unwrap_or(0) > 0);
    let mut pools: Vec<u8> = spent.map(|input| input.pool).collect();
    pools.dedup();
    pools
}

/// The memo of the Sapling output worth `amount`, read with the sender's own key.
async fn sapling_memo(
    connection: &mut SqliteConnection,
    account: u32,
    package: &PcztPackage,
    amount: u64,
) -> Vec<u8> {
    let viewing_key = get_sapling_vk(connection, account).await.expect("read");
    let ovk = viewing_key.expect("sapling key").to_ovk(Scope::External);
    let pczt = Pczt::parse(&package.pczt).expect("pczt");
    let mut outputs = pczt.sapling().outputs().iter();
    let paid = outputs.find(|output| *output.value() == Some(amount));
    let paid = paid.expect("a sapling output of the amount");

    let cv = ValueCommitment::from_bytes_not_small_order(paid.cv()).unwrap();
    let out_ciphertext = paid.out_ciphertext().clone().try_into().unwrap();
    let output = OutputDescription::from_parts(
        cv.clone(),
        SaplingCommitment::from_bytes(paid.cmu()).unwrap(),
        EphemeralKeyBytes(*paid.ephemeral_key()),
        paid.enc_ciphertext().clone().try_into().unwrap(),
        out_ciphertext,
        (),
    );
    let domain = SaplingDomain::new(Zip212Enforcement::On);
    let (_, _, memo) =
        try_output_recovery_with_ovk(&domain, &ovk, &output, &cv, &out_ciphertext).expect("own");
    MemoBytes::from_bytes(&memo)
        .expect("memo")
        .as_slice()
        .to_vec()
}

/// Why a plan or a quote was refused, in the words of the error's kind.
fn reason<T>(result: Result<T>) -> &'static str {
    match result.err().expect("refused").downcast_ref() {
        Some(Error::SaplingPoolClosed) => "sapling closed",
        Some(Error::NoFeasibleSelection) => "not enough",
        Some(Error::MemoNotAllowed) => "no memo",
        Some(Error::OpReturnNotAllowed) => "no text",
        Some(_) => "another refusal",
        None => "invalid",
    }
}

#[tokio::test]
async fn plan_and_max_sendable_sapling_and_transparent_ua_across_nu8_pay_the_receiver_zip316_leaves(
) {
    for target in [NU8_ACTIVATION - 1, NU8_ACTIVATION, NU8_ACTIVATION + 1] {
        let fallback = if target < NU8_ACTIVATION { 1 } else { 0 };
        for (source, receiver) in [(0, fallback), (1, 1), (3, fallback)] {
            for address in [SAPLING_P2PKH_UA, SAPLING_P2SH_UA] {
                let notes_of = |pool| if pool == source { &[100_000][..] } else { &[] };
                let funds = Funds {
                    transparent: notes_of(0),
                    sapling: notes_of(1).iter().sum(),
                    ironwood: notes_of(3),
                    ..Funds::default()
                };
                let mut connection = memory_db().await;
                let (account, server) = funded_at(&mut connection, target - 1, funds).await;
                let case = format!("{address} from pool {source} at {target}");

                let package = plan(
                    &mut connection,
                    &server,
                    account,
                    Payment::to(address.to_string(), 30_000),
                )
                .await
                .unwrap_or_else(|error| panic!("{case}: {error:#}"));
                assert_eq!(pools_receiving(&package, 30_000), [receiver], "{case}");
                assert_eq!(pools_spent(&package), [source], "{case}");

                let options = pq_options(ALL_POOLS, false, false);
                let address = address.to_string();
                let max = quote_with(&mut connection, &server, account, address.clone(), &options)
                    .await
                    .unwrap_or_else(|error| panic!("{case}: {error:#}"));
                let everything =
                    replay(&mut connection, &server, account, address, &max, &options).await;
                assert_eq!(
                    pools_receiving(&everything, max.amount),
                    [receiver],
                    "{case}"
                );
                assert_eq!(fee_of(&everything), max.fee, "{case}");
                assert_eq!(max.amount + max.fee, 100_000, "{case}");
            }
        }
    }
}

#[tokio::test]
async fn plan_transaction_sapling_and_transparent_ua_from_every_source_prefers_sapling_and_never_mixes_it(
) {
    for (amount, expected) in [
        (50_000, Ok((1, 1))),
        (150_000, Ok((0, 0))),
        (200_000, Err("sapling closed")),
        (500_000, Err("not enough")),
    ] {
        let mut connection = memory_db().await;
        let (account, server) =
            transparent_and_sapling_funded(&mut connection, None, &[80_000; 2], 100_000).await;

        let planned = plan(
            &mut connection,
            &server,
            account,
            Payment::to(SAPLING_P2PKH_UA.to_string(), amount),
        )
        .await;

        match expected {
            Ok((spent, receiver)) => {
                let package = planned.expect("plan");
                assert_eq!(pools_spent(&package), [spent], "{amount}");
                assert_eq!(pools_receiving(&package, amount), [receiver], "{amount}");
            }
            Err(expected) => assert_eq!(reason(planned), expected, "{amount}"),
        }
    }
}

#[tokio::test]
async fn max_sendable_sapling_and_transparent_ua_beside_sapling_quotes_and_replays_the_richer_set()
{
    for (ironwood, sources, receiver) in [(60_000, SAPLING, 1), (200_000, NOT_SAPLING, 0)] {
        let mut connection = memory_db().await;
        let funds = Funds {
            sapling: 100_000,
            ironwood: &[ironwood],
            ..Funds::default()
        };
        let (account, server) = funded_at_nu8(&mut connection, funds).await;
        let options = pq_options(ALL_POOLS, false, false);
        let address = SAPLING_P2PKH_UA.to_string();

        let max = replayed_max(&mut connection, &server, account, address.clone(), &options).await;
        let package = replay(&mut connection, &server, account, address, &max, &options).await;

        assert_eq!(max.source_pools, Some(sources), "{ironwood}");
        assert_eq!(
            pools_receiving(&package, max.amount),
            [receiver],
            "{ironwood}"
        );
    }
}

#[tokio::test]
async fn plan_transaction_pools_of_a_sapling_and_transparent_ua_allow_or_refuse_the_public_receiver(
) {
    let masks = [
        (None, Ok(0)),
        (Some(0), Ok(0)),
        (Some(ALL_POOLS), Ok(0)),
        (Some(EVERY_POOL_MASK), Ok(0)),
        (Some(SAPLING | TRANSPARENT), Ok(0)),
        (Some(SAPLING), Err("sapling closed")),
        (Some(SHIELDED_MASK), Err("sapling closed")),
    ];
    for (tip, closed) in [(NU8_ACTIVATION - 2, false), (NU8_ACTIVATION - 1, true)] {
        let mut connection = memory_db().await;
        let account = funded_account(&mut connection, tip, &[100_000]).await;
        for (pools, at_nu8) in masks {
            let planned = plan(
                &mut connection,
                &silent_server(&[tip]),
                account,
                Payment {
                    pools,
                    ..Payment::to(SAPLING_P2PKH_UA.to_string(), 30_000)
                },
            )
            .await;

            let result = match planned {
                Ok(package) => Ok(pools_receiving(&package, 30_000)[0]),
                refused => Err(reason(refused)),
            };
            let expected = if closed { at_nu8 } else { Ok(1) };
            assert_eq!(result, expected, "{pools:?} with the tip at {tip}");
        }
    }
}

#[tokio::test]
async fn max_sendable_shielded_pools_of_a_sapling_and_transparent_ua_at_nu8_never_quote_a_public_output(
) {
    let mut connection = memory_db().await;
    let account = funded_account(&mut connection, PQ_TIP, &[100_000]).await;
    let server = silent_server(&[PQ_TIP]);
    for (pools, expected) in [
        (SHIELDED_MASK, Err("sapling closed")),
        (SAPLING, Err("sapling closed")),
        (EVERY_POOL_MASK, Ok(98_000)),
    ] {
        let recipient = Recipient {
            address: SAPLING_P2PKH_UA.to_string(),
            pools: Some(pools),
            ..Recipient::default()
        };

        let quoted = quote(&mut connection, &server, account, &recipient, false).await;

        let result = match quoted {
            Ok(max) => Ok(max.amount),
            refused => Err(reason(refused)),
        };
        assert_eq!(result, expected, "{pools:#b}");
    }
}

#[tokio::test]
async fn plan_transaction_pools_of_other_addresses_at_nu8_mean_what_they_did() {
    let mut connection = memory_db().await;
    let account = funded_account(&mut connection, PQ_TIP, &[100_000]).await;
    let full = shielded_recipient(&mut connection, account).await;
    let all_receivers = {
        let ua = UnifiedAddress::decode(&Network::Main, &full).expect("unified address");
        let sapling = UnifiedAddress::decode(&Network::Main, SAPLING_P2PKH_UA).expect("vector");
        UnifiedAddress::from_receivers(
            ua.orchard().copied(),
            sapling.sapling().copied(),
            sapling.transparent().and_then(|r| r.legacy()).copied(),
            None,
            None,
        )
        .expect("receivers")
        .encode(&Network::Main)
    };
    let sapling = {
        let ua = UnifiedAddress::decode(&Network::Main, SAPLING_P2PKH_UA).expect("vector");
        ua.sapling().expect("sapling").encode(&Network::Main)
    };
    for (address, pools, memo, expected) in [
        (&all_receivers, None, None, Ok(3)),
        (&all_receivers, Some(ALL_POOLS), None, Ok(3)),
        (&all_receivers, Some(SHIELDED_MASK), None, Ok(3)),
        (
            &all_receivers,
            Some(SAPLING | TRANSPARENT),
            None,
            Err("sapling closed"),
        ),
        (&sapling, None, None, Err("sapling closed")),
        (&sapling, Some(ALL_POOLS), None, Err("invalid")),
        (&pq_only_ua(), Some(EVERY_POOL_MASK), None, Err("invalid")),
        (
            &foreign_transparent(),
            Some(ALL_POOLS),
            Some("hi"),
            Err("invalid"),
        ),
        (
            &foreign_transparent(),
            Some(SAPLING | TRANSPARENT),
            Some("hi"),
            Err("sapling closed"),
        ),
    ] {
        let planned = plan(
            &mut connection,
            &silent_server(&[PQ_TIP]),
            account,
            Payment {
                pools,
                memo: memo.map(str::to_string),
                ..Payment::to(address.clone(), 30_000)
            },
        )
        .await;

        let result = match planned {
            Ok(package) => Ok(pools_receiving(&package, 30_000)[0]),
            refused => Err(reason(refused)),
        };
        assert_eq!(result, expected, "{address} with {pools:?} and {memo:?}");
    }
}

#[tokio::test]
async fn plan_transaction_memo_to_a_sapling_and_transparent_ua_is_kept_in_sapling_or_refused() {
    let text = (Some("order 42".to_string()), None, b"order 42".to_vec());
    let binary = (None, Some(vec![0xff, 1, 2]), vec![0xff, 1, 2]);
    for (memo, memo_bytes, sent) in [text, binary] {
        for (sapling, transparent, pools, amount, refusal) in [
            (100_000, 0, None, 30_000, None),
            (100_000, 100_000, None, 30_000, None),
            (0, 100_000, None, 30_000, Some("no memo")),
            (100_000, 200_000, None, 150_000, Some("no memo")),
            (0, 100_000, Some(TRANSPARENT), 30_000, Some("no memo")),
            (0, 100_000, None, 300_000, Some("not enough")),
        ] {
            let mut connection = memory_db().await;
            let transparent: &[u64] = if transparent > 0 { &[transparent] } else { &[] };
            let funds = Funds {
                transparent,
                sapling,
                ..Funds::default()
            };
            let (account, server) = funded_at_nu8(&mut connection, funds).await;

            let planned = plan(
                &mut connection,
                &server,
                account,
                Payment {
                    pools,
                    memo: memo.clone(),
                    memo_bytes: memo_bytes.clone(),
                    ..Payment::to(SAPLING_P2PKH_UA.to_string(), amount)
                },
            )
            .await;

            let result = match planned {
                Ok(package) => Ok(sapling_memo(&mut connection, account, &package, amount).await),
                refused => Err(reason(refused)),
            };
            let expected = refusal.map_or(Ok(sent.clone()), Err);
            assert_eq!(
                result, expected,
                "{sapling} {transparent:?} {pools:?} {amount}"
            );
        }
    }
}

#[tokio::test]
async fn plan_transaction_sapling_and_transparent_ua_beside_an_orchard_recipient_pays_each_its_own()
{
    let mut connection = memory_db().await;
    let account = funded_account(&mut connection, PQ_TIP, &[200_000]).await;
    let unified = shielded_recipient(&mut connection, account).await;
    let other = Recipient {
        address: SAPLING_P2PKH_UA.to_string(),
        amount: 40_000,
        ..Recipient::default()
    };

    let package = plan(
        &mut connection,
        &silent_server(&[PQ_TIP]),
        account,
        Payment {
            others: vec![other],
            ..Payment::to(unified, 30_000)
        },
    )
    .await
    .expect("plan");

    assert_eq!(pools_receiving(&package, 30_000), [3]);
    assert_eq!(pools_receiving(&package, 40_000), [0]);
}

#[tokio::test]
async fn plan_and_max_sendable_external_signer_sapling_and_transparent_ua_at_nu8_stay_refused() {
    let mut connection = memory_db().await;
    let account = funded_account(&mut connection, PQ_TIP, &[100_000]).await;
    let server = silent_server(&[PQ_TIP]);
    for src_pools in [ALL_POOLS, NOT_SAPLING] {
        let address = SAPLING_P2PKH_UA.to_string();

        let planned = plan(
            &mut connection,
            &server,
            account,
            Payment {
                src_pools,
                external_pczt_signing: true,
                ..Payment::to(address.clone(), 30_000)
            },
        )
        .await;
        let options = pq_options(src_pools, false, true);
        let quoted = quote_with(&mut connection, &server, account, address, &options).await;

        for error in [planned.err(), quoted.err()] {
            let error = error.expect("refused").to_string();
            assert!(error.contains("[external-signing:sapling]"), "{error}");
        }
    }
}

#[tokio::test]
async fn plan_transaction_smart_transparent_to_a_sapling_and_transparent_ua_at_nu8_stays_refused() {
    let mut connection = memory_db().await;
    let account = funded_account(&mut connection, PQ_TIP, &[100_000]).await;
    let recipient = Recipient {
        address: SAPLING_P2PKH_UA.to_string(),
        ..Recipient::default()
    };

    let planned = plan_transaction(
        &Network::Main,
        &mut connection,
        &mut silent_server(&[PQ_TIP]).client(),
        account,
        ALL_POOLS,
        &[recipient],
        true,
        Some(0),
        true,
        None,
        None,
        false,
        None,
        None,
        false,
        false,
    )
    .await;

    assert_eq!(reason(planned), "sapling closed");
}

/// A mature 200 000 coinbase coin beside 60 000 at the receive address, and 61 000 in ten coins at
/// an ephemeral one: without the coinbase the ephemeral group is the larger.
#[tokio::test]
async fn max_sendable_coinbase_beside_a_smaller_group_to_a_transparent_receiver_replays() {
    let mut connection = memory_db().await;
    let account = funded_account(&mut connection, PQ_TIP, &[200_000, 60_000]).await;
    sqlx::query("UPDATE notes SET coinbase = TRUE, height = ?1 WHERE value = 200000")
        .bind(PQ_TIP - 200)
        .execute(&mut connection)
        .await
        .expect("coinbase");
    for index in 0..10u8 {
        sqlx::query(
            "INSERT INTO notes(height, account, pool, nullifier, tx, value, taddress)
            SELECT ?1, ?2, 0, ?3, 0, 6100, id_taddress FROM transparent_address_accounts
            WHERE account = ?2 AND scope = 2 AND dindex = 0",
        )
        .bind(PQ_TIP)
        .bind(account)
        .bind([vec![0xe0 + index; 32], vec![0; 4]].concat())
        .execute(&mut connection)
        .await
        .expect("ephemeral note");
    }
    let server = silent_server(&[PQ_TIP]);

    for address in [SAPLING_P2PKH_UA.to_string(), foreign_transparent()] {
        let options = pq_options(ALL_POOLS, false, false);
        let max = replayed_max(&mut connection, &server, account, address, &options).await;

        assert_eq!((max.amount, max.fee), (51_000, 10_000));
    }
}

/// Adds a post-quantum coin of `value` at `height` to `account`'s post-quantum address.
async fn pq_coin(connection: &mut SqliteConnection, account: u32, height: u32, value: u64) {
    let stored: Option<u32> = sqlx::query_scalar(
        "SELECT id_taddress FROM transparent_address_accounts WHERE account = ?1 AND scope = 3",
    )
    .bind(account)
    .fetch_optional(&mut *connection)
    .await
    .expect("pq address");
    let taddress = match stored {
        Some(id) => id,
        None => {
            crate::db::tests::insert_scoped_taddress_for_account(
                connection, account, 9_000, 3, 0, "pq",
            )
            .await;
            9_000
        }
    };
    let coins: u32 = sqlx::query_scalar("SELECT COUNT(*) FROM notes WHERE taddress = ?1")
        .bind(taddress)
        .fetch_one(&mut *connection)
        .await
        .expect("count");
    let mut outpoint = vec![0x77; 32];
    outpoint.extend_from_slice(&coins.to_le_bytes());
    sqlx::query(
        "INSERT INTO notes(height, account, pool, nullifier, tx, value, taddress)
        VALUES (?1, ?2, 0, ?3, 0, ?4, ?5)",
    )
    .bind(height)
    .bind(account)
    .bind(outpoint)
    .bind(value as i64)
    .bind(taddress)
    .execute(&mut *connection)
    .await
    .expect("pq coin");
}

const WITH_PQ: u8 = ALL_POOLS | 1 << PQ_SOURCE;

#[tokio::test]
async fn plan_transaction_hardware_signing_with_the_pq_bit_plans_as_without_it() {
    let tip = NU7_ACTIVATION - 1;
    let mut packages = vec![];
    for src_pools in [ALL_POOLS, WITH_PQ] {
        let mut connection = memory_db().await;
        let account = funded_account(&mut connection, tip, &[50_000, 30_000]).await;
        let address = transparent_recipient(&mut connection, account).await;
        let package = plan(
            &mut connection,
            &silent_server(&[tip]),
            account,
            Payment {
                hardware_signing: true,
                src_pools,
                ..Payment::to(address, 60_000)
            },
        )
        .await
        .expect("plan");
        packages.push((
            paid_outputs_and_inputs(&package),
            fee_of(&package),
            header_of(&package),
        ));
    }

    assert_eq!(packages[0], packages[1]);
}

#[tokio::test]
async fn plan_transaction_without_the_pq_bit_never_spends_a_pq_coin() {
    let tip = LAST_LEGACY_TARGET - 1;
    let mut connection = memory_db().await;
    let account = funded_account(&mut connection, tip, &[100_000]).await;
    pq_coin(&mut connection, account, tip, 1_000_000).await;
    let address = transparent_recipient(&mut connection, account).await;

    let paid = plan(
        &mut connection,
        &silent_server(&[tip]),
        account,
        Payment::to(address.clone(), 50_000),
    )
    .await
    .expect("plan");
    let short = plan(
        &mut connection,
        &silent_server(&[tip]),
        account,
        Payment::to(address, 500_000),
    )
    .await
    .err()
    .expect("short");

    assert_eq!(paid_outputs_and_inputs(&paid).1, vec![100_000]);
    assert!(is_no_feasible_selection(&short), "{short}");
}

#[tokio::test]
async fn plan_transaction_tex_recipient_never_spends_a_pq_coin() {
    let tip = LAST_LEGACY_TARGET - 1;
    let mut connection = memory_db().await;
    let account = funded_account(&mut connection, tip, &[100_000]).await;
    pq_coin(&mut connection, account, tip, 1_000_000).await;

    let error = plan(
        &mut connection,
        &silent_server(&[tip]),
        account,
        Payment {
            src_pools: WITH_PQ,
            ..Payment::to(tex_address(), 500_000)
        },
    )
    .await
    .err()
    .expect("only the transparent coin");

    assert!(is_no_feasible_selection(&error), "{error}");
}

#[tokio::test]
async fn max_sendable_tex_recipient_leaves_the_pq_coin_out() {
    let tip = LAST_LEGACY_TARGET - 1;
    let mut quotes = vec![];
    for with_coin in [false, true] {
        let mut connection = memory_db().await;
        let account = funded_account(&mut connection, tip, &[100_000]).await;
        if with_coin {
            pq_coin(&mut connection, account, tip, 1_000_000).await;
        }
        let options = PaymentOptions {
            src_pools: WITH_PQ,
            recipient_pays_fee: false,
            smart_transparent: false,
            confirmations: 0,
            category: None,
            hardware_signing: false,
            external_pczt_signing: false,
        };
        let recipient = Recipient {
            address: tex_address(),
            ..Recipient::default()
        };
        quotes.push(
            max_sendable(
                &Network::Main,
                &mut connection,
                &mut silent_server(&[tip]).client(),
                account,
                &recipient,
                &options,
            )
            .await
            .expect("max"),
        );
    }

    assert_eq!(quotes[0], quotes[1]);
    assert!(quotes[1].amount > 0);
}

#[tokio::test]
async fn plan_transaction_amount_only_past_the_relay_size_is_transaction_too_large() {
    let tip = LAST_LEGACY_TARGET - 1;
    let mut connection = memory_db().await;
    let account = funded_account(&mut connection, tip, &[100_000; 2_300]).await;
    let address = transparent_recipient(&mut connection, account).await;

    let error = plan(
        &mut connection,
        &silent_server(&[tip]),
        account,
        Payment::to(address, 209_000_000),
    )
    .await
    .err()
    .expect("refused");

    assert!(
        matches!(error.downcast_ref(), Some(Error::TransactionTooLarge)),
        "{error}"
    );
}

/// The account's own Orchard receiver beside a post-quantum one.
async fn orchard_and_pq_recipient(connection: &mut SqliteConnection, account: u32) -> String {
    let address = shielded_recipient(connection, account).await;
    let orchard = *UnifiedAddress::decode(&Network::Main, &address)
        .expect("ua")
        .orchard()
        .expect("orchard");
    UnifiedAddress::from_pq_p2sh_receiver(
        Some(orchard),
        PqP2shReceiver::from_parts(PqScheme::BONSAI, [0x42; 32]),
        None,
        None,
    )
    .encode(&Network::Main)
}

#[tokio::test]
async fn plan_transaction_pq_recipient_below_the_dust_threshold_is_dust_output() {
    let tip = LAST_LEGACY_TARGET - 1;
    let mut errors = vec![];
    for amount in [56, 57] {
        let mut connection = memory_db().await;
        let account = funded_account(&mut connection, tip, &[100_000]).await;
        let address = orchard_and_pq_recipient(&mut connection, account).await;
        let error = plan(
            &mut connection,
            &silent_server(&[tip]),
            account,
            Payment {
                pools: Some(1 << PQ_SOURCE),
                ..Payment::to(address, amount)
            },
        )
        .await
        .err()
        .expect("refused");
        errors.push(matches!(error.downcast_ref(), Some(Error::DustOutput)));
    }

    assert_eq!(errors, vec![true, false]);
}

/// Past NU8, where a post-quantum input or output can be built.
const PQ_TIP: u32 = NU8_ACTIVATION + 10;

fn pq_options(
    src_pools: u8,
    hardware_signing: bool,
    external_pczt_signing: bool,
) -> PaymentOptions {
    PaymentOptions {
        src_pools,
        recipient_pays_fee: false,
        smart_transparent: false,
        confirmations: 0,
        category: None,
        hardware_signing,
        external_pczt_signing,
    }
}

async fn quote_with(
    connection: &mut SqliteConnection,
    server: &ScriptedServer,
    account: u32,
    address: String,
    options: &PaymentOptions,
) -> Result<MaxSendable> {
    let recipient = Recipient {
        address,
        ..Recipient::default()
    };
    max_sendable(
        &Network::Main,
        connection,
        &mut server.client(),
        account,
        &recipient,
        options,
    )
    .await
}

async fn own_pq_address(connection: &mut SqliteConnection, account: u32) -> String {
    crate::pq::stored_address(connection, account)
        .await
        .expect("query")
        .expect("pq address")
}

#[tokio::test]
async fn plan_transaction_builds_v7_only_with_a_pq_input_or_output() {
    let mut connection = memory_db().await;
    let account = funded_account(&mut connection, PQ_TIP, &[100_000]).await;
    pq_coin(&mut connection, account, PQ_TIP, 1_000_000).await;
    let transparent = transparent_recipient(&mut connection, account).await;
    let server = silent_server(&[PQ_TIP]);

    let mut versions = vec![];
    for payment in [
        Payment {
            src_pools: WITH_PQ,
            ..Payment::to(transparent.clone(), 50_000)
        },
        Payment {
            src_pools: WITH_PQ,
            ..Payment::to(transparent, 500_000)
        },
        Payment::to(pq_only_ua(), 50_000),
    ] {
        let package = plan(&mut connection, &server, account, payment)
            .await
            .expect("plan");
        versions.push(header_of(&package).1);
    }

    assert_eq!(versions, vec![6, 7, 7]);
}

#[tokio::test]
async fn plan_one_transaction_transparent_change_of_a_pq_spend_goes_to_the_pq_address() {
    let mut connection = memory_db().await;
    let account = funded_account(&mut connection, PQ_TIP, &[]).await;
    pq_coin(&mut connection, account, PQ_TIP, 1_000_000).await;
    let recipient = Recipient {
        address: transparent_recipient(&mut connection, account).await,
        amount: 300_000,
        ..Recipient::default()
    };

    let package = plan_one_transaction(
        &Network::Main,
        &mut connection,
        &mut silent_server(&[PQ_TIP]).client(),
        account,
        WITH_PQ,
        &[recipient],
        false,
        Some(0),
        false,
        None,
        None,
        false,
        None,
        None,
        false,
        false,
        PQ_TIP + 1,
        1,
    )
    .await
    .expect("plan");

    let plan = TxPlan::from_package(&Network::Main, &package).expect("plan");
    let pq_outputs: Vec<(u64, String)> = plan
        .outputs
        .iter()
        .filter(|output| output.pool == PQ_SOURCE)
        .map(|output| (output.amount, output.address.clone()))
        .collect();
    assert_eq!(
        pq_outputs,
        vec![(
            1_000_000 - 300_000 - plan.fee,
            own_pq_address(&mut connection, account).await
        )]
    );
}

/// The raw transaction of `package` signed the way `send` signs it, with the seed.
async fn signed_with_the_seed(
    connection: &mut SqliteConnection,
    account: u32,
    package: &PcztPackage,
) -> Vec<u8> {
    let usk = derive_spending_key(&Network::Main, TEST_PHRASE, None, 0).expect("usk");
    let seed = crate::account::seed_from_phrase(TEST_PHRASE, "").expect("seed");
    let signed = crate::pay::plan::sign_transaction_with_seed(
        connection,
        account,
        &Network::Main,
        package,
        &usk,
        Some(seed.as_slice()),
    )
    .await
    .expect("signed");
    extract_transaction(&signed).await.expect("extracted")
}

#[tokio::test]
async fn sign_transaction_with_seed_planned_pq_spend_extracts_a_v7_spending_the_pq_coin() {
    let mut connection = memory_db().await;
    let account = funded_account(&mut connection, PQ_TIP, &[]).await;
    pq_coin(&mut connection, account, PQ_TIP, 1_000_000).await;
    let address = transparent_recipient(&mut connection, account).await;
    let package = plan(
        &mut connection,
        &silent_server(&[PQ_TIP]),
        account,
        Payment {
            src_pools: WITH_PQ,
            ..Payment::to(address, 300_000)
        },
    )
    .await
    .expect("plan");

    let raw = signed_with_the_seed(&mut connection, account, &package).await;

    let tx = read_transaction(&raw).expect("transaction");
    let bundle = tx.transparent_bundle().expect("transparent bundle");
    let spent: Vec<Vec<u8>> = bundle
        .pq_inputs()
        .iter()
        .map(|input| crate::keys::outpoint_bytes(input.prevout()))
        .collect();
    let mut coin = vec![0x77; 32];
    coin.extend_from_slice(&0u32.to_le_bytes());
    assert!(package.can_sign);
    assert_eq!(tx.version(), zcash_primitives::transaction::TxVersion::V7);
    assert_eq!(spent, vec![coin]);
}

#[tokio::test]
async fn max_sendable_to_a_pq_recipient_sends_everything_in_one_pq_output() {
    let mut connection = memory_db().await;
    let account = funded_account(&mut connection, PQ_TIP, &[100_000, 50_000]).await;
    let server = silent_server(&[PQ_TIP]);

    let max = quote_max(&mut connection, &server, account, pq_only_ua()).await;
    let package = send_everything(&mut connection, &server, account, pq_only_ua(), &max).await;

    let plan = TxPlan::from_package(&Network::Main, &package).expect("plan");
    let outputs: Vec<(u8, u64)> = plan.outputs.iter().map(|o| (o.pool, o.amount)).collect();
    assert_eq!(header_of(&package).1, 7);
    assert_eq!(outputs, vec![(PQ_SOURCE, max.amount)]);
    assert_eq!(max.amount + max.fee, 150_000);
}

/// The recipient-paid plan of the whole of one PQ coin worth `value`, to a PQ recipient.
async fn pq_coin_sent_whole_to_a_pq_recipient(value: u64) -> Result<PcztPackage> {
    let mut connection = memory_db().await;
    let account = funded_account(&mut connection, PQ_TIP, &[]).await;
    pq_coin(&mut connection, account, PQ_TIP, value).await;
    plan(
        &mut connection,
        &silent_server(&[PQ_TIP]),
        account,
        Payment {
            src_pools: 1 << PQ_SOURCE,
            recipient_pays_fee: true,
            ..Payment::to(pq_only_ua(), value)
        },
    )
    .await
}

#[tokio::test]
async fn plan_transaction_recipient_paid_fee_leaving_pq_dust_is_dust_output() {
    let fee = fee_of(
        &pq_coin_sent_whole_to_a_pq_recipient(1_000_000)
            .await
            .expect("plan"),
    );

    let dust = pq_coin_sent_whole_to_a_pq_recipient(fee + 56).await;
    let paid = pq_coin_sent_whole_to_a_pq_recipient(fee + 57).await;

    let error = dust.err().expect("dust");
    assert!(
        matches!(error.downcast_ref(), Some(Error::DustOutput)),
        "{error}"
    );
    assert!(paid.is_ok());
}

#[tokio::test]
async fn max_sendable_to_a_pq_recipient_without_an_economic_coin_is_zero() {
    let mut quotes = vec![];
    for coins in [&[][..], &[10_000]] {
        let mut connection = memory_db().await;
        let account = funded_account(&mut connection, PQ_TIP, &[]).await;
        for &coin in coins {
            pq_coin(&mut connection, account, PQ_TIP, coin).await;
        }
        quotes.push(
            quote_with(
                &mut connection,
                &silent_server(&[PQ_TIP]),
                account,
                pq_only_ua(),
                &pq_options(WITH_PQ, false, false),
            )
            .await
            .expect("max"),
        );
    }

    assert_eq!(quotes, [MaxSendable::default(), MaxSendable::default()]);
}

#[tokio::test]
async fn max_sendable_pq_coins_to_the_own_unified_address_shields_at_most_38_into_one_output() {
    let mut connection = memory_db().await;
    let account = funded_account(&mut connection, PQ_TIP, &[]).await;
    for _ in 0..40 {
        pq_coin(&mut connection, account, PQ_TIP, 100_000).await;
    }
    let unified = shielded_recipient(&mut connection, account).await;
    let server = silent_server(&[PQ_TIP]);
    let shield_from = 1 << PQ_SOURCE;

    let max = quote_with(
        &mut connection,
        &server,
        account,
        unified.clone(),
        &pq_options(shield_from, false, false),
    )
    .await
    .expect("max");
    let package = plan(
        &mut connection,
        &server,
        account,
        Payment {
            src_pools: shield_from,
            recipient_pays_fee: true,
            ..Payment::to(unified, max.amount + max.fee)
        },
    )
    .await
    .expect("shield");

    let plan = TxPlan::from_package(&Network::Main, &package).expect("plan");
    let inputs: Vec<u8> = plan
        .inputs
        .iter()
        .filter(|input| input.amount.unwrap_or_default() > 0)
        .map(|input| input.pool)
        .collect();
    assert_eq!(header_of(&package).1, 7);
    assert_eq!(inputs, vec![PQ_SOURCE; crate::pay::fee::MAX_PQ_INPUTS]);
    assert_eq!(paid_outputs(&plan), vec![(3, None, max.amount)]);
    assert_eq!(max.amount + max.fee, 38 * 100_000);
    assert!(max.limited_by_size);
}

#[tokio::test]
async fn max_sendable_150_orchard_notes_to_a_unified_address_serializes_within_the_relay_size() {
    let mut connection = memory_db().await;
    let account = funded_account(&mut connection, PQ_TIP, &[]).await;
    let tree = insert_orchard_notes(&mut connection, account, PQ_TIP, &[100_000; 150]).await;
    let unified = shielded_recipient(&mut connection, account).await;
    let server = silent_server(&[PQ_TIP]).with_orchard_tree(tree);

    let max = quote_max(&mut connection, &server, account, unified.clone()).await;
    let package = plan(
        &mut connection,
        &server,
        account,
        Payment {
            recipient_pays_fee: true,
            ..Payment::to(unified, max.amount + max.fee)
        },
    )
    .await
    .expect("max package");
    let effects = Pczt::parse(&package.pczt)
        .expect("pczt")
        .into_effects()
        .expect("effects");
    let ironwood_actions = effects
        .ironwood_bundle()
        .map(|bundle| bundle.actions().len());
    let raw = serialized_with_placeholder_authorization(effects);

    assert!(max.limited_by_size);
    assert!(ironwood_actions.is_some());
    assert!(raw.len() <= MAX_RELAY_TX_SIZE, "{} bytes", raw.len());
}

const ORCHARD_AND_IRONWOOD: u8 = 0b1100;

/// What Max delivers to `address` from an account holding only these legacy Orchard and Ironwood
/// notes; no `address` is the account's own unified one.
async fn max_from_orchard_and_ironwood(
    orchard: &[u64],
    ironwood: &[u64],
    address: Option<String>,
) -> u64 {
    let mut connection = memory_db().await;
    let funds = Funds {
        orchard,
        ironwood,
        ..Funds::default()
    };
    let (account, server) = funded_at_nu8(&mut connection, funds).await;
    let address = match address {
        Some(address) => address,
        None => shielded_recipient(&mut connection, account).await,
    };
    quote_with(
        &mut connection,
        &server,
        account,
        address,
        &pq_options(ORCHARD_AND_IRONWOOD, false, false),
    )
    .await
    .expect("max")
    .amount
}

#[tokio::test]
async fn max_sendable_orchard_note_and_96_ironwood_notes_delivers_what_fits_the_relay_size() {
    let amount = max_from_orchard_and_ironwood(&[300_000], &[100_000; 96], None).await;

    assert_eq!(amount, 9_505_000);
}

#[tokio::test]
async fn max_sendable_98_orchard_notes_and_an_ironwood_one_delivers_what_fits_the_relay_size() {
    let orchard: Vec<u64> = (0..12).map(|k| 1_000 << k).chain([5_000_000; 86]).collect();

    let amount =
        max_from_orchard_and_ironwood(&orchard, &[3_000], Some(foreign_transparent())).await;

    assert_eq!(amount, 433_996_000);
}

/// `effects` as a transaction whose proofs and signatures are zeros of their real sizes.
fn serialized_with_placeholder_authorization(
    effects: zcash_primitives::transaction::TransactionData<
        zcash_primitives::transaction::EffectsOnly,
    >,
) -> Vec<u8> {
    use orchard::{bundle::Authorized, primitives::redpallas::Signature, tree::Anchor, Proof};
    let authorized = effects.map_bundles::<zcash_primitives::transaction::Authorized>(
        |transparent| {
            assert!(transparent.is_none(), "an Orchard-only package");
            None
        },
        |sapling| {
            assert!(sapling.is_none(), "an Orchard-only package");
            None
        },
        |bundle| {
            bundle.map(|bundle| {
                let proof = Proof::new(vec![0; Proof::expected_proof_size(bundle.actions().len())]);
                bundle.map_authorization_with_anchor(
                    &mut (),
                    |_, anchor| anchor.unwrap_or_else(Anchor::empty_tree),
                    |_, _, _| Signature::from([0; 64]),
                    |_, _| Authorized::from_parts(proof, Signature::from([0; 64])),
                )
            })
        },
    );
    let mut raw = vec![];
    authorized
        .freeze()
        .expect("transaction")
        .write(&mut raw)
        .expect("write");
    raw
}

#[tokio::test]
async fn plan_transaction_memo_to_a_pq_recipient_is_memo_not_allowed() {
    let mut connection = memory_db().await;
    let account = funded_account(&mut connection, PQ_TIP, &[100_000]).await;
    let combined = orchard_and_pq_recipient(&mut connection, account).await;
    let server = silent_server(&[PQ_TIP]);

    let mut refused = vec![];
    for (address, pools) in [
        (pq_only_ua(), None),
        (combined.clone(), Some(1 << PQ_SOURCE)),
        (combined, None),
    ] {
        let result = plan(
            &mut connection,
            &server,
            account,
            Payment {
                pools,
                memo: Some("hello".to_string()),
                ..Payment::to(address, 10_000)
            },
        )
        .await;
        refused.push(matches!(
            result.as_ref().err().and_then(|error| error.downcast_ref()),
            Some(Error::MemoNotAllowed)
        ));
    }

    assert_eq!(refused, vec![true, true, false]);
}

#[tokio::test]
async fn plan_and_max_sendable_device_signer_pq_recipient_is_hardware_recipient_unsupported() {
    for (hardware_signing, external_pczt_signing) in [(true, false), (false, true)] {
        let mut connection = memory_db().await;
        let account = funded_account(&mut connection, PQ_TIP, &[100_000]).await;
        let server = silent_server(&[PQ_TIP]);

        let planned = plan(
            &mut connection,
            &server,
            account,
            Payment {
                hardware_signing,
                external_pczt_signing,
                src_pools: WITH_PQ,
                ..Payment::to(pq_only_ua(), 10_000)
            },
        )
        .await;
        let quoted = quote_with(
            &mut connection,
            &server,
            account,
            pq_only_ua(),
            &pq_options(WITH_PQ, hardware_signing, external_pczt_signing),
        )
        .await;

        for error in [planned.err(), quoted.err()] {
            let error = error.expect("refused");
            assert!(
                matches!(
                    error.downcast_ref(),
                    Some(Error::HardwareRecipientUnsupported)
                ),
                "{error}"
            );
        }
    }
}

#[tokio::test]
async fn max_sendable_hardware_signing_with_the_pq_bit_quotes_as_without_it() {
    let tip = NU7_ACTIVATION - 1;
    let mut quotes = vec![];
    for src_pools in [ALL_POOLS, WITH_PQ] {
        let mut connection = memory_db().await;
        let account = funded_account(&mut connection, tip, &[50_000, 30_000]).await;
        let address = transparent_recipient(&mut connection, account).await;
        quotes.push(
            quote_with(
                &mut connection,
                &silent_server(&[tip]),
                account,
                address,
                &pq_options(src_pools, true, false),
            )
            .await
            .expect("max"),
        );
    }

    assert_eq!(quotes[0], quotes[1]);
    assert!(quotes[0].amount > 0);
}

async fn shield_pq(
    connection: &mut SqliteConnection,
    account: u32,
    tip: u32,
) -> Result<PcztPackage> {
    let unified = shielded_recipient(connection, account).await;
    let server = silent_server(&[tip]);
    let max = quote_with(
        connection,
        &server,
        account,
        unified.clone(),
        &pq_options(1 << PQ_SOURCE, false, false),
    )
    .await?;
    plan(
        connection,
        &server,
        account,
        Payment {
            src_pools: 1 << PQ_SOURCE,
            recipient_pays_fee: true,
            ..Payment::to(unified, max.amount + max.fee)
        },
    )
    .await
}

async fn set_pq_coverage(connection: &mut SqliteConnection, account: u32, height: u32) {
    sqlx::query(
        "UPDATE transparent_address_accounts SET backfilled_height = ?2
        WHERE account = ?1 AND scope = 3",
    )
    .bind(account)
    .bind(height)
    .execute(connection)
    .await
    .expect("coverage");
}

#[tokio::test]
async fn reserve_and_send_pq_shield_after_a_broadcast_failure_holds_the_coin_until_pq_coverage_passes_expiry(
) {
    let mut connection = memory_db().await;
    let account = funded_account(&mut connection, PQ_TIP, &[]).await;
    pq_coin(&mut connection, account, PQ_TIP, 1_000_000).await;
    let first = shield_pq(&mut connection, account, PQ_TIP)
        .await
        .expect("first shield");
    let raw = signed_with_the_seed(&mut connection, account, &first).await;
    let expiry = header_of(&first).2;
    let mut client = ScriptedServer::new(&[PQ_TIP], BroadcastReply::TransportFailure).client();
    crate::pay::reserve::reserve_and_send(
        &Network::Main,
        &mut connection,
        &mut client,
        account,
        PQ_TIP,
        &raw,
        crate::pay::reserve::OwnInputs::Required,
    )
    .await
    .expect_err("the bytes may have left");
    let past_expiry = expiry + crate::api::pay::DEFAULT_CONFIRMATIONS;
    for pool in 0..NUM_POOLS as u8 {
        set_pool_sync_height_for_account(&mut connection, account, pool, past_expiry).await;
    }
    sqlx::query("INSERT INTO headers(height, hash, time) VALUES (?1, ?2, 0)")
        .bind(past_expiry)
        .bind(vec![0u8; 32])
        .execute(&mut connection)
        .await
        .expect("header");

    let mut shields = vec![shield_pq(&mut connection, account, past_expiry)
        .await
        .is_ok()];
    set_pq_coverage(&mut connection, account, past_expiry - 1).await;
    shields.push(
        shield_pq(&mut connection, account, past_expiry)
            .await
            .is_ok(),
    );
    set_pq_coverage(&mut connection, account, past_expiry).await;
    shields.push(
        shield_pq(&mut connection, account, past_expiry)
            .await
            .is_ok(),
    );

    assert_eq!(shields, vec![false, false, true]);
}

pub(crate) async fn recorded_returns(
    connection: &mut SqliteConnection,
    account: u32,
) -> Vec<(u8, i64)> {
    sqlx::query_as(
        "SELECT pool, value FROM pending_send_returns WHERE account = ?1 ORDER BY txid, pool",
    )
    .bind(account)
    .fetch_all(connection)
    .await
    .expect("send returns")
}

async fn balances(connection: &mut SqliteConnection, account: u32) -> Vec<Balance> {
    crate::db::calculate_balance_breakdown(connection, account, 0)
        .await
        .expect("balance")
        .0
}

/// Every pool empty but `pool`, which holds `balance`.
fn only_in(pool: u8, balance: Balance) -> Vec<Balance> {
    let mut balances = vec![Balance::default(); PQ_SOURCE as usize + 1];
    balances[pool as usize] = balance;
    balances
}

fn pending_change(value: u64) -> Balance {
    Balance {
        change_pending: value,
        ..Balance::default()
    }
}

fn foreign_transparent() -> String {
    TransparentAddress::PublicKeyHash([0x22; 20]).encode(&Network::Main)
}

#[tokio::test]
async fn reserve_package_transparent_change_is_pending_in_the_transparent_pool_once() {
    let tip = NU8_ACTIVATION - 1;
    let mut connection = memory_db().await;
    let account = funded_account_of(&mut connection, TEST_PHRASE, Some(3), tip, &[100_000]).await;
    let package = plan(
        &mut connection,
        &silent_server(&[tip]),
        account,
        Payment::to(foreign_transparent(), 30_000),
    )
    .await
    .expect("plan");
    let raw = signed_with_the_seed(&mut connection, account, &package).await;

    for _ in 0..2 {
        reserve_package(
            &Network::Main,
            &mut connection,
            account,
            &raw,
            None,
            None,
            0,
            async || Ok(tip),
        )
        .await
        .expect("reserved");
    }

    let change = 100_000 - 30_000 - fee_of(&package);
    assert_eq!(
        recorded_returns(&mut connection, account).await,
        vec![(0, change as i64)]
    );
    assert_eq!(
        balances(&mut connection, account).await,
        only_in(0, pending_change(change))
    );
}

async fn reserve_for_delivery_of(connection: &mut SqliteConnection, account: u32, raw: &[u8]) {
    reserve_package(
        &Network::Main,
        connection,
        account,
        raw,
        None,
        Some(crate::pay::delivery::SendSummary {
            recipients: vec![foreign_transparent()],
            amount: 50_000,
        }),
        0,
        async || anyhow::bail!("no network"),
    )
    .await
    .expect("reserved");
}

#[tokio::test]
async fn reserve_package_kept_for_delivery_sapling_change_is_pending_in_the_sapling_pool() {
    let mut connection = memory_db().await;
    let (account, package) = sapling_only_payment(&mut connection, NU8_ACTIVATION - 1).await;
    let raw = signed_with_the_seed(&mut connection, account, &package).await;

    reserve_for_delivery_of(&mut connection, account, &raw).await;

    let change = 100_000 - 50_000 - fee_of(&package);
    assert_eq!(
        recorded_returns(&mut connection, account).await,
        vec![(1, change as i64)]
    );
    assert_eq!(
        balances(&mut connection, account).await,
        only_in(1, pending_change(change))
    );
}

#[tokio::test]
async fn reserve_package_account_scanned_below_canopy_records_the_change_of_a_modern_send() {
    let mut connection = memory_db().await;
    let (account, package) = sapling_only_payment(&mut connection, NU8_ACTIVATION - 1).await;
    let raw = signed_with_the_seed(&mut connection, account, &package).await;
    // Mainnet Canopy activates at 1 046 400: an account still restoring sits below it.
    for pool in 0..NUM_POOLS as u8 {
        set_pool_sync_height_for_account(&mut connection, account, pool, 1_000_000).await;
    }

    reserve_for_delivery_of(&mut connection, account, &raw).await;

    let change = 100_000 - 50_000 - fee_of(&package);
    assert_eq!(
        recorded_returns(&mut connection, account).await,
        vec![(1, change as i64)]
    );
}

#[tokio::test]
async fn reserve_package_orchard_change_is_pending_in_the_orchard_pool() {
    let tip = NU6_3_ACTIVATION - 10;
    let mut connection = memory_db().await;
    let account = funded_account(&mut connection, tip, &[]).await;
    let tree = insert_orchard_notes(&mut connection, account, tip, &[100_000]).await;
    let server = silent_server(&[tip]).with_orchard_tree(tree);
    let package = plan(
        &mut connection,
        &server,
        account,
        Payment::to(foreign_transparent(), 50_000),
    )
    .await
    .expect("plan");
    let raw = signed_with_the_seed(&mut connection, account, &package).await;

    reserve_package(
        &Network::Main,
        &mut connection,
        account,
        &raw,
        None,
        None,
        0,
        async || Ok(tip),
    )
    .await
    .expect("reserved");

    let change = 100_000 - 50_000 - fee_of(&package);
    assert_eq!(
        recorded_returns(&mut connection, account).await,
        vec![(2, change as i64)]
    );
    assert_eq!(
        balances(&mut connection, account).await,
        only_in(2, pending_change(change))
    );
}

#[tokio::test]
async fn reserve_and_send_pq_coin_to_the_own_transparent_address_is_pending_in_both_pools() {
    let mut connection = memory_db().await;
    let account = funded_account(&mut connection, PQ_TIP, &[]).await;
    pq_coin(&mut connection, account, PQ_TIP, 1_000_000).await;
    let own = transparent_recipient(&mut connection, account).await;
    let package = plan(
        &mut connection,
        &silent_server(&[PQ_TIP]),
        account,
        Payment {
            src_pools: WITH_PQ,
            ..Payment::to(own, 300_000)
        },
    )
    .await
    .expect("plan");
    let raw = signed_with_the_seed(&mut connection, account, &package).await;

    crate::pay::reserve::reserve_and_send(
        &Network::Main,
        &mut connection,
        &mut silent_server(&[PQ_TIP]).client(),
        account,
        PQ_TIP,
        &raw,
        crate::pay::reserve::OwnInputs::Required,
    )
    .await
    .expect("sent");

    let change = 1_000_000 - 300_000 - fee_of(&package);
    assert_eq!(
        recorded_returns(&mut connection, account).await,
        vec![(0, 300_000), (PQ_SOURCE, change as i64)]
    );
    let mut expected = only_in(0, pending_change(300_000));
    expected[PQ_SOURCE as usize] = pending_change(change);
    assert_eq!(balances(&mut connection, account).await, expected);
}

#[tokio::test]
async fn reserve_package_pq_shield_is_pending_in_the_ironwood_pool() {
    let mut connection = memory_db().await;
    let account = funded_account(&mut connection, PQ_TIP, &[]).await;
    pq_coin(&mut connection, account, PQ_TIP, 1_000_000).await;
    let package = shield_pq(&mut connection, account, PQ_TIP)
        .await
        .expect("shield");
    let raw = signed_with_the_seed(&mut connection, account, &package).await;

    reserve_package(
        &Network::Main,
        &mut connection,
        account,
        &raw,
        None,
        None,
        0,
        async || Ok(PQ_TIP),
    )
    .await
    .expect("reserved");

    let shielded = 1_000_000 - fee_of(&package);
    assert_eq!(
        recorded_returns(&mut connection, account).await,
        vec![(3, shielded as i64)]
    );
    assert_eq!(
        balances(&mut connection, account).await,
        only_in(3, pending_change(shielded))
    );
}

/// The TEX address of the account's own first transparent address.
async fn own_tex(connection: &mut SqliteConnection, account: u32) -> String {
    let own = transparent_recipient(connection, account).await;
    let Ok(TransparentAddress::PublicKeyHash(hash)) =
        TransparentAddress::decode(&Network::Main, &own)
    else {
        panic!("not a P2PKH address: {own}");
    };
    ZcashAddress::from_tex(NetworkType::Main, hash).encode()
}

#[tokio::test]
async fn reserve_package_tex_payment_to_the_own_tex_address_is_pending_until_its_child_fails() {
    let tip = LAST_LEGACY_TARGET - 1;
    let mut connection = memory_db().await;
    let account = funded_account(&mut connection, tip, &[100_000, 5_000]).await;
    let tex = own_tex(&mut connection, account).await;
    let package = plan(
        &mut connection,
        &silent_server(&[tip]),
        account,
        Payment {
            recipient_pays_fee: true,
            ..Payment::to(tex, 105_000)
        },
    )
    .await
    .expect("plan");
    let usk = derive_spending_key(&Network::Main, TEST_PHRASE, None, 0).expect("usk");
    let signed = sign_transaction(&mut connection, account, &Network::Main, &package, &usk)
        .await
        .expect("sign");
    let parent = extract_pczt(&signed.pczt).await.expect("parent");
    let follow_up = signed.follow_up.expect("two steps");

    reserve_package(
        &Network::Main,
        &mut connection,
        account,
        &parent,
        Some(&follow_up),
        None,
        0,
        async || anyhow::bail!("no network"),
    )
    .await
    .expect("reserved");
    let pending = balances(&mut connection, account).await;
    let child = read_transaction(&follow_up.child.expect("child"))
        .expect("child")
        .txid();
    crate::pay::reserve::release_reservation(&mut connection, account, child.as_ref(), false).await;

    assert_eq!(pending, only_in(0, pending_change(follow_up.amount)));
    assert_eq!(recorded_returns(&mut connection, account).await, vec![]);
    assert_eq!(
        balances(&mut connection, account).await,
        only_in(
            0,
            Balance {
                locked: 105_000,
                ..Balance::default()
            }
        )
    );
}

/// Texts on both sides of the longest one a single push opcode carries, and the longest of all.
const OP_RETURN_LENGTHS: [usize; 4] = [63, 75, 76, 80];

fn op_return_text(length: usize) -> String {
    format!("{:x<length$}", "=:r:")
}

fn op_return_script(text: &str) -> Vec<u8> {
    let length = text.len() as u8;
    let push = if length > 75 {
        vec![0x4c, length]
    } else {
        vec![length]
    };
    [vec![0x6a], push, text.as_bytes().to_vec()].concat()
}

fn transparent_funds(coins: &[u64]) -> Funds<'_> {
    Funds {
        transparent: coins,
        ..Funds::default()
    }
}

fn payment_with_text(address: &str, amount: u64, text: &str) -> Payment {
    Payment {
        op_return: Some(text.to_string()),
        ..Payment::to(address.to_string(), amount)
    }
}

async fn max_with_text(
    connection: &mut SqliteConnection,
    server: &ScriptedServer,
    account: u32,
    address: &str,
    text: &str,
) -> Result<MaxSendable> {
    let recipient = Recipient {
        address: address.to_string(),
        op_return: Some(text.to_string()),
        ..Recipient::default()
    };
    quote(connection, server, account, &recipient, false).await
}

/// The values of every transparent output but the last, which must carry `text` and no value.
fn outputs_before_the_text(package: &PcztPackage, text: &str) -> Vec<u64> {
    let pczt = Pczt::parse(&package.pczt).expect("pczt");
    let (last, others) = pczt
        .transparent()
        .outputs()
        .split_last()
        .expect("transparent outputs");
    assert_eq!(
        (*last.value(), last.script_pubkey()),
        (0, &op_return_script(text))
    );
    others.iter().map(|output| *output.value()).collect()
}

/// What the builder's rule asks for the transparent inputs and outputs of `package` at NU8.
fn rule_fee_at_nu8(package: &PcztPackage) -> u64 {
    let pczt = Pczt::parse(&package.pczt).expect("pczt");
    let bundle = pczt.transparent();
    fee_rule(&Network::Main, PQ_TIP + 1)
        .fee_required(
            &Network::Main,
            BlockHeight::from_u32(PQ_TIP + 1),
            bundle
                .inputs()
                .iter()
                .map(|_| InputSize::Legacy(P2PKH_STANDARD_INPUT_SIZE)),
            bundle
                .outputs()
                .iter()
                .map(|output| 8 + 1 + output.script_pubkey().len()),
            0,
            0,
            0,
            0,
        )
        .expect("fee")
        .into_u64()
}

#[tokio::test]
async fn plan_transaction_op_return_to_a_p2pkh_address_signs_the_payment_the_change_and_the_text() {
    let p2pkh = |hash| TransparentAddress::PublicKeyHash(hash).encode(&Network::Main);
    for (address, paid) in [
        (foreign_transparent(), p2pkh([0x22; 20])),
        (tex_address(), p2pkh(TEX_RECEIVER)),
    ] {
        for length in OP_RETURN_LENGTHS {
            let text = op_return_text(length);
            let mut connection = memory_db().await;
            let (account, server) =
                funded_at_nu8(&mut connection, transparent_funds(&[100_000])).await;

            let package = plan(
                &mut connection,
                &server,
                account,
                payment_with_text(&address, 50_000, &text),
            )
            .await
            .expect("plan");
            let raw = signed_with_the_seed(&mut connection, account, &package).await;

            let change: String = sqlx::query_scalar(
                "SELECT address FROM transparent_address_accounts
                WHERE account = ?1 AND scope = 1 ORDER BY dindex DESC LIMIT 1",
            )
            .bind(account)
            .fetch_one(&mut connection)
            .await
            .expect("change address");
            let script_of = |address: &str| {
                let address = TransparentAddress::decode(&Network::Main, address).expect("address");
                Script::from(address.script()).0 .0
            };
            let signed: Vec<(u64, Vec<u8>)> = transaction(&raw)
                .transparent_bundle()
                .expect("transparent bundle")
                .vout()
                .iter()
                .map(|output| {
                    let script = output.script_pubkey().0 .0.clone();
                    (output.value().into_u64(), script)
                })
                .collect();
            assert_eq!(
                signed,
                vec![
                    (50_000, script_of(&paid)),
                    (45_000, script_of(&change)),
                    (0, op_return_script(&text)),
                ],
                "{address} {length}"
            );
            let plan = TxPlan::from_package(&Network::Main, &package).expect("plan");
            assert_eq!(
                paid_outputs(&plan),
                vec![(0, Some(paid.clone()), 50_000), (0, Some(change), 45_000)]
            );
            assert_eq!(plan.op_return, Some(text));
            assert_eq!((plan.steps, plan.fee), (1, rule_fee_at_nu8(&package)));
        }
    }
}

#[tokio::test]
async fn plan_transaction_op_return_from_one_coin_pays_every_amount_up_to_max() {
    for length in OP_RETURN_LENGTHS {
        let text = op_return_text(length);
        let address = foreign_transparent();
        let mut connection = memory_db().await;
        let (account, server) = funded_at_nu8(&mut connection, transparent_funds(&[100_000])).await;
        let form_max = crate::db::max_spendable_from_pools(
            &Network::Main,
            &mut connection,
            account,
            PoolMask::from_pool(0),
            0,
        )
        .await
        .expect("form max");
        let max = max_with_text(&mut connection, &server, account, &address, &text)
            .await
            .expect("max");
        assert_eq!((form_max, max.amount, max.fee), (95_000, 96_000, 4_000));

        for (amount, change) in [
            (form_max - 1, Some(1)),
            (form_max, None),
            (form_max + 1, None),
            (max.amount - 1, None),
            (max.amount, None),
        ] {
            let package = plan(
                &mut connection,
                &server,
                account,
                payment_with_text(&address, amount, &text),
            )
            .await
            .unwrap_or_else(|error| panic!("{amount}: {error}"));

            let paid: Vec<u64> = std::iter::once(amount).chain(change).collect();
            assert_eq!(outputs_before_the_text(&package, &text), paid);
            let over_the_rule = fee_of(&package) - rule_fee_at_nu8(&package);
            let most = if change.is_some() { 0 } else { 1_000 };
            assert!(over_the_rule <= most, "{amount}: {over_the_rule}");
        }

        let everything = plan(
            &mut connection,
            &server,
            account,
            Payment {
                recipient_pays_fee: true,
                ..payment_with_text(&address, max.amount + max.fee, &text)
            },
        )
        .await
        .expect("everything");
        assert_eq!(
            outputs_before_the_text(&everything, &text),
            vec![max.amount]
        );
        assert_eq!(fee_of(&everything), max.fee);
        let past_max = payment_with_text(&address, max.amount + 1, &text);
        assert_eq!(
            reason(plan(&mut connection, &server, account, past_max).await),
            "not enough"
        );
    }
}

#[tokio::test]
async fn plan_transaction_op_return_beside_other_coins_spends_transparent_ones_in_one_transaction()
{
    let text = op_return_text(63);
    for address in [foreign_transparent(), tex_address()] {
        let mut connection = memory_db().await;
        let funds = Funds {
            transparent: &[100_000],
            sapling: 300_000,
            ironwood: &[500_000],
            pq: 1_000_000,
            ..Funds::default()
        };
        let (account, server) = funded_at_nu8(&mut connection, funds).await;
        let payment = |amount| Payment {
            src_pools: WITH_PQ,
            ..payment_with_text(&address, amount, &text)
        };

        let package = plan(&mut connection, &server, account, payment(50_000))
            .await
            .expect("plan");

        assert!(package.follow_up.is_none());
        assert_eq!(package.n_spends, [1, 0, 0, 0]);
        assert_eq!(
            outputs_before_the_text(&package, &text),
            vec![50_000, 45_000]
        );
        let plan_of_it = TxPlan::from_package(&Network::Main, &package).expect("plan");
        assert!(plan_of_it.outputs.iter().all(|output| output.pool == 0));
        let max = max_with_text(&mut connection, &server, account, &address, &text)
            .await
            .expect("max");
        assert_eq!((max.amount, max.fee), (96_000, 4_000));
        assert_eq!(
            reason(plan(&mut connection, &server, account, payment(200_000)).await),
            "not enough"
        );
    }
}

#[tokio::test]
async fn max_sendable_op_return_of_a_balance_within_the_fee_is_zero_and_sending_it_is_refused() {
    let text = op_return_text(80);
    let address = foreign_transparent();
    for (coins, expected) in [
        (&[][..], 0),
        (&[3_999], 0),
        (&[4_000], 0),
        (&[2_000, 2_000], 0),
        (&[4_001], 1),
    ] {
        let mut connection = memory_db().await;
        let (account, server) = funded_at_nu8(&mut connection, transparent_funds(coins)).await;

        let max = max_with_text(&mut connection, &server, account, &address, &text)
            .await
            .expect("max");

        assert_eq!(max.amount, expected, "{coins:?}");
        if expected == 0 {
            let everything = Payment {
                recipient_pays_fee: true,
                ..payment_with_text(&address, coins.iter().sum(), &text)
            };
            let sent = plan(&mut connection, &server, account, everything).await;
            assert_eq!(reason(sent), "not enough", "{coins:?}");
        }
    }
}

#[tokio::test]
async fn plan_and_max_sendable_op_return_to_any_other_address_is_op_return_not_allowed() {
    let text = op_return_text(63);
    let mut connection = memory_db().await;
    let (account, server) = funded_at_nu8(&mut connection, transparent_funds(&[100_000])).await;
    let p2sh = TransparentAddress::ScriptHash([0x22; 20]).encode(&Network::Main);
    for address in [
        p2sh,
        SAPLING_P2PKH_UA.to_string(),
        shielded_recipient(&mut connection, account).await,
        sapling_only_recipient(&mut connection, account).await,
        orchard_pq_ua(&mut connection, account).await,
        pq_only_ua(),
    ] {
        let payment = payment_with_text(&address, 50_000, &text);
        let planned = plan(&mut connection, &server, account, payment).await;
        let max = max_with_text(&mut connection, &server, account, &address, &text).await;

        assert_eq!(reason(planned), "no text", "{address}");
        assert_eq!(reason(max), "no text", "{address}");
    }
}

#[tokio::test]
async fn plan_transaction_op_return_past_80_bytes_is_the_builders_refusal_and_reserves_nothing() {
    let mut connection = memory_db().await;
    let (account, server) = funded_at_nu8(&mut connection, transparent_funds(&[100_000])).await;
    let before = balances(&mut connection, account).await;

    let payment = payment_with_text(&foreign_transparent(), 50_000, &op_return_text(81));
    let error = plan(&mut connection, &server, account, payment)
        .await
        .err()
        .expect("refused");

    assert!(
        matches!(
            error.downcast_ref(),
            Some(BuilderError::<Infallible>::NullDataTooLong {
                actual: 81,
                limit: 80
            })
        ),
        "{error}"
    );
    assert_eq!(balances(&mut connection, account).await, before);
}

#[tokio::test]
async fn plan_transaction_without_op_return_keeps_its_inputs_outputs_and_fee() {
    let to = |amount| Payment::to(foreign_transparent(), amount);
    let other = Recipient {
        address: tex_p2pkh(),
        amount: 50_000,
        ..Recipient::default()
    };
    let with_memo = Payment {
        memo: Some("=:r:memo".to_string()),
        ..to(50_000)
    };
    let to_both = |amount| Payment {
        others: vec![other.clone()],
        ..to(amount)
    };
    // (payment, its outputs and fee)
    for (payment, expected) in [
        (to(50_000), Ok((vec![50_000, 48_000], 2_000))),
        (with_memo, Ok((vec![50_000, 48_000], 2_000))),
        (to(97_999), Ok((vec![97_999, 1], 2_000))),
        (to(98_000), Ok((vec![98_000], 2_000))),
        (to_both(46_999), Ok((vec![46_999, 50_000, 1], 3_000))),
        (to_both(47_000), Err("not enough")),
        (to_both(47_500), Err("not enough")),
        (to_both(48_000), Ok((vec![48_000, 50_000], 2_000))),
    ] {
        let mut connection = memory_db().await;
        let (account, server) = funded_at_nu8(&mut connection, transparent_funds(&[100_000])).await;
        let payment = Payment {
            src_pools: TRANSPARENT,
            ..payment
        };

        let planned = plan(&mut connection, &server, account, payment).await;

        match expected {
            Ok((outputs, fee)) => {
                let package = planned.expect("plan");
                assert_eq!(paid_outputs_and_inputs(&package), (outputs, vec![100_000]));
                let plan = TxPlan::from_package(&Network::Main, &package).expect("plan");
                assert_eq!((plan.fee, plan.op_return), (fee, None));
            }
            Err(expected) => assert_eq!(reason(planned), expected),
        }
    }
}

#[tokio::test]
async fn from_package_output_without_an_address_is_an_error_unless_it_is_a_text() {
    let mut connection = memory_db().await;
    let (account, server) = funded_at_nu8(&mut connection, transparent_funds(&[100_000])).await;
    let mut package = plan(
        &mut connection,
        &server,
        account,
        Payment::to(foreign_transparent(), 50_000),
    )
    .await
    .expect("plan");
    let paid = [&[0x76, 0xa9, 0x14][..], &[0x22; 20], &[0x88, 0xac]].concat();
    let at = package
        .pczt
        .windows(paid.len())
        .position(|window| window == paid)
        .expect("script");

    let unknown = [&[0x61][..], &paid[1..]].concat();
    let text_with_a_value = [&[0x6a, 23][..], &[b'x'; 23]].concat();
    for script in [unknown, text_with_a_value] {
        package.pczt[at..at + script.len()].copy_from_slice(&script);

        assert!(TxPlan::from_package(&Network::Main, &package).is_err());
    }
}
