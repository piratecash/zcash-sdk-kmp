//! `plan_transaction` end to end: a real database and builder, a scripted server.
use std::collections::{HashMap, VecDeque};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex,
};

use anyhow::Result;
use pczt::Pczt;
use sqlx::SqliteConnection;
use tokio_stream::wrappers::ReceiverStream;
use tonic::async_trait;
use zcash_keys::address::UnifiedAddress;
use zcash_primitives::transaction::Transaction;

use orchard::{
    keys::{FullViewingKey, Scope},
    note::{AssetBase, ExtractedNoteCommitment, RandomSeed, Rho},
    value::NoteValue,
    Note, NoteVersion,
};
use zcash_address::{ToAddress as _, ZcashAddress};
use zcash_keys::encoding::{encode_extended_spending_key, AddressCodec as _};
use zcash_protocol::consensus::{BranchId, NetworkType};
use zcash_transparent::{address::TransparentAddress, bundle::OutPoint};

use crate::account::{
    derive_spending_key, get_account_full_address,
    tests::{restore, test_usk, TEST_PHRASE},
};
use crate::api::coin::Network;
use crate::api::pay::{MaxSendable, PaymentOptions, PcztPackage};
use crate::db::tests::{memory_db, set_pool_sync_height_for_account};
use crate::lwd::CompactBlock;
use crate::net::{BroadcastOutcome, LwdServer};
use crate::pay::delivery::reserve_package;
use crate::pay::error::Error;
use crate::pay::external::prove_transaction;
use crate::pay::plan::{
    extract_pczt, extract_transaction, max_sendable, plan_one_transaction, plan_transaction,
    sign_transaction, tests::transparent_only_tprv, transaction_id, transparent_signing_request,
};
use crate::pay::pool::{ALL_POOLS, NUM_POOLS};
use crate::pay::reserve::read_transaction;
use crate::pay::zip320::TexRefusal;
use crate::pay::{pool::PoolMask, Recipient, TxPlan};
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

/// Reports heights and answers broadcasts from scripts, the last entry of each repeating.
/// A `None` height is a height read that fails.
#[derive(Clone)]
pub(crate) struct ScriptedServer {
    heights: Arc<Mutex<VecDeque<Option<u32>>>>,
    height_reads: Arc<AtomicUsize>,
    replies: Arc<Mutex<VecDeque<BroadcastReply>>>,
    ironwood_tree: Vec<u8>,
    posted: Arc<Mutex<Vec<Vec<u8>>>>,
    lookups: Arc<Mutex<HashMap<Vec<u8>, LookupReply>>>,
    block_times: Arc<Mutex<HashMap<u32, u32>>>,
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
            ironwood_tree: vec![],
            posted: Arc::default(),
            lookups: Arc::default(),
            block_times: Arc::default(),
        }
    }

    /// Answers the broadcast after those already scripted with `reply`.
    pub(crate) fn then_reply(self, reply: BroadcastReply) -> Self {
        self.replies.lock().unwrap().push_back(reply);
        self
    }

    /// Answers lookups of `txid` (internal byte order) with `reply` from now on.
    pub(crate) fn answer_lookup(&self, txid: &[u8], reply: LookupReply) {
        self.lookups.lock().unwrap().insert(txid.to_vec(), reply);
    }

    /// Serves the block at `height` with `time` from now on; any other block is a failure.
    pub(crate) fn answer_block(&self, height: u32, time: u32) {
        self.block_times.lock().unwrap().insert(height, time);
    }

    fn with_ironwood_tree(self, ironwood_tree: Vec<u8>) -> Self {
        Self {
            ironwood_tree,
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
        _start: u32,
        _end: u32,
    ) -> Result<Self::CompactBlockStream> {
        unimplemented!()
    }

    async fn transaction(&mut self, _network: &Network, txid: &[u8]) -> Result<(u32, Transaction)> {
        let reply = self.lookups.lock().unwrap().get(txid).cloned();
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
        Ok((vec![], vec![], self.ironwood_tree.clone()))
    }

    async fn chain_anchor(&mut self, _height: u32) -> Result<Vec<u8>> {
        unimplemented!()
    }
}

/// The script's next entry; the last one repeats.
fn next_scripted<T: Clone>(script: &Mutex<VecDeque<T>>) -> Option<T> {
    let mut script = script.lock().unwrap();
    if script.len() > 1 {
        script.pop_front()
    } else {
        script.front().cloned()
    }
}

/// A restored mainnet account synced to `height`, holding one transparent note per value.
async fn funded_account(connection: &mut SqliteConnection, height: u32, values: &[u64]) -> u32 {
    funded_account_of(connection, TEST_PHRASE, height, values).await
}

async fn funded_account_of(
    connection: &mut SqliteConnection,
    key: &str,
    height: u32,
    values: &[u64],
) -> u32 {
    let account = restore(connection, key, 0, None).await.expect("restore");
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
        let mut outpoint = vec![index as u8 + 1; 32];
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
    plan(
        connection,
        server,
        account,
        Payment {
            recipient_pays_fee: true,
            ..Payment::to(address, max.amount + max.fee)
        },
    )
    .await
    .expect("plan")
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
            fee: 20_000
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
            fee: 15_000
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
            },
        ),
        (
            FIRST_REDUCED_TARGET - 1,
            &[50_000, 999, 1_000],
            MaxSendable {
                amount: 49_000,
                fee: 2_000,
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

        assert_eq!(max, MaxSendable { amount: 0, fee: 0 }, "{notes:?}");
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
        full.transparent().copied(),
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
            fee: 15_000
        }
    );
    assert_eq!(
        max,
        MaxSendable {
            amount: 90_000,
            fee: 10_000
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
            fee: 10_000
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
    let fvk = FullViewingKey::from(test_usk(0).orchard());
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
        test_usk(0).sapling(),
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
        let account = funded_account_of(&mut connection, key, tip, &[100_000]).await;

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
    let package = plan(
        connection,
        server,
        account,
        Payment {
            recipient_pays_fee: true,
            ..Payment::to(tex_address(), max.amount + max.fee)
        },
    )
    .await
    .expect("plan");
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
            fee: 25_000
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
            fee: 20_000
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
    let parent_outputs = &parent.transparent_bundle().expect("parent outputs").vout;
    let vout = parent_outputs
        .iter()
        .position(|output| output.value().into_u64() == follow_up.amount + follow_up.fee)
        .expect("ephemeral output");
    let bundle = child.transparent_bundle().expect("child bundle");
    assert_eq!(
        bundle
            .vin
            .iter()
            .map(|input| input.prevout().clone())
            .collect::<Vec<_>>(),
        vec![OutPoint::new(*parent.txid().as_ref(), vout as u32)]
    );
    assert_eq!(bundle.vout.len(), 1);
    assert_eq!(bundle.vout[0].value().into_u64(), follow_up.amount);
    assert_eq!(
        bundle.vout[0].recipient_address(),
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
