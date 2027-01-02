use std::collections::VecDeque;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use anyhow::{Context as _, Result};
use futures::{pin_mut, Stream, StreamExt};
use prost::Message as _;
use tokio::sync::mpsc::Sender;
use zcash_primitives::transaction::Transaction;
use zcash_protocol::consensus::BranchId;

use tonic::async_trait;

use crate::{api::coin::Network, lwd::*, Client, Hash32};

pub(crate) mod http;
pub mod lwd;
pub mod pir;
pub(crate) mod transparent_pir;
pub mod zebra;

pub const NYM_URL_SCHEME: &str = "nym://";

/// Reads one transaction while advancing the caller's reader cursor.
///
/// Fails closed if `Transaction::read` leaves any v7 bundles in `uninterpreted_bundles()` so
/// unrecognized inputs or outputs are never silently treated as absent.
pub(crate) fn read_transaction<R: std::io::Read>(
    reader: R,
    branch_id: BranchId,
) -> Result<Transaction> {
    let tx = Transaction::read(reader, branch_id)?;
    anyhow::ensure!(
        tx.uninterpreted_bundles().is_empty(),
        "transaction {} has bundles this version of the wallet cannot read: {:?}",
        tx.txid(),
        tx.uninterpreted_bundles().keys().collect::<Vec<_>>()
    );
    Ok(tx)
}

const UNINTERPRETED_WARN_CAP: usize = 256;

fn record_uninterpreted_warn(
    ring: &mut VecDeque<zcash_primitives::transaction::TxId>,
    txid: zcash_primitives::transaction::TxId,
    cap: usize,
) -> bool {
    if ring.contains(&txid) {
        return false;
    }
    if ring.len() >= cap {
        ring.pop_front();
    }
    ring.push_back(txid);
    true
}

fn should_warn_uninterpreted(txid: zcash_primitives::transaction::TxId) -> bool {
    static SEEN: OnceLock<Mutex<VecDeque<zcash_primitives::transaction::TxId>>> = OnceLock::new();
    let ring = SEEN.get_or_init(|| Mutex::new(VecDeque::with_capacity(UNINTERPRETED_WARN_CAP)));
    let mut guard = ring.lock().unwrap_or_else(|e| e.into_inner());
    record_uninterpreted_warn(&mut guard, txid, UNINTERPRETED_WARN_CAP)
}

/// Logs a warning and returns `true` when `tx` carries bundles this build cannot interpret.
/// Warnings are deduplicated per txid across a bounded ring so mempool resubscriptions do not
/// flood logs.
pub(crate) fn warn_if_uninterpreted(tx: &Transaction, source: &str) -> bool {
    if tx.uninterpreted_bundles().is_empty() {
        return false;
    }
    if should_warn_uninterpreted(tx.txid()) {
        tracing::warn!(
            source,
            txid = %tx.txid(),
            bundles = ?tx.uninterpreted_bundles().keys().collect::<Vec<_>>(),
            "skipping mempool tx with uninterpreted bundles"
        );
    }
    true
}

/// Decodes `CompactTx` field 10 as ZSA `CompactIssuance`s on [`Network::ZsaRegtest`] only; ignores
/// tag-10 bytes on all other chains where the field carries non-issuance data (such as NU8 `pqVin`).
pub(crate) fn compact_issuances(network: &Network, tx: &CompactTx) -> Result<Vec<CompactIssuance>> {
    if !matches!(network, Network::ZsaRegtest(_)) {
        return Ok(vec![]);
    }
    tx.issuances
        .iter()
        .map(|bytes| CompactIssuance::decode(bytes.as_slice()).context("invalid compact issuance"))
        .collect()
}
pub(crate) const TRANSPORT_2_UNSUPPORTED: &str = "transport 2 (nym) is not supported";

pub(crate) const CONNECT_TIMEOUT: Duration = Duration::from_secs(60);
pub(crate) const UNARY_DEADLINE: Duration = Duration::from_secs(60);
pub(crate) const STREAM_IDLE: Duration = Duration::from_secs(60);

pub(crate) struct StreamStats {
    breaks: AtomicU64,
    resumed: AtomicU64,
}

impl StreamStats {
    pub(crate) const fn new() -> Self {
        StreamStats {
            breaks: AtomicU64::new(0),
            resumed: AtomicU64::new(0),
        }
    }

    pub(crate) fn record_break(&self) {
        self.breaks.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_resumed(&self) {
        self.resumed.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn snapshot(&self) -> NetworkStats {
        NetworkStats {
            stream_breaks: self.breaks.load(Ordering::Relaxed),
            stream_resumed: self.resumed.load(Ordering::Relaxed),
        }
    }
}

pub(crate) static STREAM_STATS: StreamStats = StreamStats::new();

/// Context of a stream error whose failures are already counted in [`StreamStats`].
#[derive(Debug)]
pub(crate) struct BreakCounted;

impl std::fmt::Display for BreakCounted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("every block stream failed")
    }
}

/// Process-wide: `stream_breaks` counts every failure of a scan's compact-block stream, a failed
/// reopen included; `stream_resumed` counts reopens that then delivered a block.
#[derive(Debug, PartialEq)]
pub struct NetworkStats {
    pub stream_breaks: u64,
    pub stream_resumed: u64,
}

pub fn network_stats() -> NetworkStats {
    STREAM_STATS.snapshot()
}

/// Bounds one network await, so a server that goes silent cannot hold the caller forever.
pub(crate) async fn bounded<T, E: Into<anyhow::Error>>(
    what: &str,
    deadline: Duration,
    fut: impl Future<Output = Result<T, E>>,
) -> Result<T> {
    match tokio::time::timeout(deadline, fut).await {
        Ok(result) => result.map_err(Into::into),
        Err(_) => Err(deadline_exceeded(format!(
            "{what} timed out after {} s",
            deadline.as_secs()
        ))),
    }
}

fn deadline_exceeded(message: String) -> anyhow::Error {
    anyhow::Error::new(tonic::Status::deadline_exceeded(message))
}

async fn next_within<T>(
    source: &mut (impl Stream<Item = Result<T>> + Unpin),
    idle: Option<Duration>,
) -> Option<Result<T>> {
    match idle {
        None => source.next().await,
        Some(idle) => tokio::time::timeout(idle, source.next())
            .await
            .unwrap_or_else(|_| {
                Some(Err(deadline_exceeded(format!(
                    "stream timed out: no data for {} s",
                    idle.as_secs()
                ))))
            }),
    }
}

pub(crate) async fn forward_stream<T>(
    source: impl Stream<Item = Result<T>>,
    sender: Sender<Result<T>>,
) {
    forward_stream_with_idle(source, sender, None).await
}

/// With `idle`, a source that yields nothing for that long ends with a terminal error.
pub(crate) async fn forward_stream_with_idle<T>(
    source: impl Stream<Item = Result<T>>,
    sender: Sender<Result<T>>,
    idle: Option<Duration>,
) {
    pin_mut!(source);
    loop {
        // A dropped receiver must end the upstream request now, not whenever the next item lands:
        // a stalled stream would otherwise stay open on the server after its reader is gone.
        // Biased so an item already in hand is still forwarded, exactly as before.
        let item = tokio::select! {
            biased;
            item = next_within(&mut source, idle) => item,
            _ = sender.closed() => break,
        };
        let Some(item) = item else { break };
        let failed = item.is_err();
        if sender.send(item).await.is_err() {
            break;
        }
        if failed {
            break;
        }
    }
}

/// True when `url` names a nym mixnet server. Kept after nym's removal: without it a
/// `nym://` URL would reach tonic and connect in the clear.
pub fn is_nym_url(url: &str) -> bool {
    url.trim_start()
        .as_bytes()
        .get(..NYM_URL_SCHEME.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(NYM_URL_SCHEME.as_bytes()))
}

/// Raw outcome of a broadcast. A non-zero `error_code` means the node rejected the
/// transaction and `message` carries its reason; on success `message` is the txid.
#[derive(Clone, Debug, PartialEq)]
pub struct BroadcastOutcome {
    pub error_code: i32,
    pub message: String,
    /// The rejection freed this transaction's reserved inputs: they are spendable again.
    pub inputs_released: bool,
    pub status: BroadcastStatus,
    /// The node refused it because spends from Sapling are paused. Set on a `Queued` send too.
    pub sapling_frozen: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BroadcastStatus {
    Accepted,
    /// Not accepted yet, but kept: the wallet resends it until it is mined or proven unmineable.
    /// `message` is the txid.
    Queued,
    Rejected,
}

impl BroadcastOutcome {
    /// The node's answer: accepted when `error_code` is 0, rejected otherwise.
    pub fn verdict(error_code: i32, message: String) -> Self {
        let status = if error_code == 0 {
            BroadcastStatus::Accepted
        } else {
            BroadcastStatus::Rejected
        };
        let sapling_frozen =
            error_code != 0 && message.to_lowercase().contains("sapling pool is frozen");
        BroadcastOutcome {
            error_code,
            message,
            inputs_released: false,
            status,
            sapling_frozen,
        }
    }

    pub(crate) fn queued(txid: String) -> Self {
        BroadcastOutcome {
            status: BroadcastStatus::Queued,
            ..Self::verdict(0, txid)
        }
    }
}

#[async_trait]
pub trait LwdServer: Send {
    /// A second handle on the *same* connection, so concurrent requests multiplex over it
    /// instead of opening one connection each.
    fn duplicate(&self) -> Client;

    async fn latest_height(&mut self) -> Result<u32>;
    async fn block(&mut self, network: &Network, height: u32) -> Result<CompactBlock>;

    type CompactBlockStream: Stream<Item = Result<CompactBlock>>;
    async fn block_range(
        &mut self,
        network: &Network,
        start: u32,
        end: u32,
    ) -> Result<Self::CompactBlockStream>;

    async fn transaction(&mut self, network: &Network, txid: &[u8]) -> Result<(u32, Transaction)>;
    async fn post_transaction(&mut self, height: u32, tx: &[u8]) -> Result<BroadcastOutcome>;

    type TransactionStream: Stream<Item = Result<(u32, Transaction, usize)>>;
    async fn taddress_txs(
        &mut self,
        network: &Network,
        taddress: &str,
        start: u32,
        end: u32,
    ) -> Result<Self::TransactionStream>;

    /// Items are fallible on purpose: the reader runs in its own task, so a mid-stream failure
    /// would otherwise be indistinguishable from the server ending the epoch.
    type MempoolStream: Stream<Item = Result<(u32, Transaction, usize)>>;
    async fn mempool_stream(&mut self, network: &Network) -> Result<Self::MempoolStream>;

    async fn tree_state(&mut self, height: u32) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>)>;

    /// The backend's hash of the block at `height`. Taken from `GetTreeState`, which lightwalletd
    /// serves from the node rather than from its compact-block cache, so two equal answers bracket
    /// a transparent walk against one and the same chain.
    async fn chain_anchor(&mut self, height: u32) -> Result<Vec<u8>>;

    /// Only lightwalletd serves it.
    async fn lightd_info(&mut self) -> Result<LightdInfo> {
        anyhow::bail!("lightd info is not available on this server")
    }

    /// Completed subtrees of a pool's note commitment tree from subtree `start` on (`protocol` 0 is
    /// Sapling, 1 Orchard, 2 Ironwood): `roots[i]` is subtree `start + i`. Only lightwalletd serves them.
    async fn subtree_roots(
        &mut self,
        _protocol: i32,
        _start: u32,
    ) -> Result<Vec<CompletedSubtree>> {
        anyhow::bail!("subtree roots are not available on this server")
    }
}

/// A completed subtree as the server describes it: its root and the block that completed it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompletedSubtree {
    pub root: Hash32,
    pub height: u32,
    pub hash: Hash32,
}

impl CompletedSubtree {
    /// The completing block's hash in `CompactBlock::hash` order: lightwalletd sends it reversed.
    pub fn block_hash(&self) -> Hash32 {
        let mut hash = self.hash;
        hash.reverse();
        hash
    }
}

/// Subtrees asked for per pool: more than a wallet's scan spans, and a bound on what a server can make us hold.
pub(crate) const MAX_SUBTREE_ROOTS: u32 = 4096;

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use tokio_stream::wrappers::ReceiverStream;

    #[test]
    fn is_nym_url_accepts_the_scheme_in_any_case() {
        assert!(is_nym_url("nym://abc"));
        assert!(is_nym_url("NYM://abc"));
        assert!(is_nym_url("NyM://abc"));
        assert!(is_nym_url("   nym://abc"));
    }

    #[test]
    fn is_nym_url_rejects_everything_else() {
        assert!(!is_nym_url("https://zec.rocks"));
        assert!(!is_nym_url("nym:/abc"));
        assert!(!is_nym_url(""));
        assert!(!is_nym_url("日本語"));
    }

    #[tokio::test]
    async fn forward_stream_source_fails_forwards_the_error_before_closing() {
        let source = tokio_stream::iter([
            Ok(7),
            Err(anyhow::Error::new(tonic::Status::unavailable(
                "stream failed",
            ))),
        ]);
        let (sender, receiver) = tokio::sync::mpsc::channel(2);

        forward_stream(source, sender).await;

        let items = ReceiverStream::new(receiver).collect::<Vec<_>>().await;
        assert_eq!(
            2,
            items.len(),
            "the terminal source error must be observable"
        );
        assert_eq!(7, *items[0].as_ref().expect("first item"));
        assert!(items[1]
            .as_ref()
            .expect_err("source error")
            .to_string()
            .contains("stream failed"));
    }

    #[tokio::test(start_paused = true)]
    async fn forward_stream_idle_source_fails_with_timeout() {
        let source = futures::stream::pending::<Result<u32>>();
        let (sender, receiver) = tokio::sync::mpsc::channel(2);

        tokio::time::timeout(
            STREAM_IDLE * 2,
            forward_stream_with_idle(source, sender, Some(STREAM_IDLE)),
        )
        .await
        .expect("an idle source must end the stream");

        let items = ReceiverStream::new(receiver).collect::<Vec<_>>().await;
        assert_eq!(1, items.len());
        let error = items[0].as_ref().expect_err("idle timeout");
        assert!(error.to_string().contains("timed out"), "{error}");
    }

    #[tokio::test(start_paused = true)]
    async fn forward_stream_without_idle_waits_forever_on_a_quiet_source() {
        let source = futures::stream::pending::<Result<u32>>();
        let (sender, receiver) = tokio::sync::mpsc::channel(1);
        let mut forwarder = tokio::spawn(forward_stream_with_idle(source, sender, None));

        let still_running = tokio::time::timeout(Duration::from_secs(600), &mut forwarder).await;

        assert!(
            still_running.is_err(),
            "a quiet source must not end the stream"
        );
        drop(receiver);
        forwarder.await.expect("forwarder task");
    }

    #[tokio::test(start_paused = true)]
    async fn bounded_pending_future_fails_with_deadline_exceeded() {
        let pending = futures::future::pending::<Result<u32, tonic::Status>>();

        let error = tokio::time::timeout(
            UNARY_DEADLINE * 2,
            bounded("get_latest_block", UNARY_DEADLINE, pending),
        )
        .await
        .expect("bounded must give up at its deadline")
        .expect_err("deadline");

        let status = error
            .downcast_ref::<tonic::Status>()
            .expect("a gRPC status");
        assert_eq!(tonic::Code::DeadlineExceeded, status.code());
        assert!(status.message().contains("get_latest_block"), "{status}");
    }

    #[tokio::test(start_paused = true)]
    async fn bounded_ready_future_passes_the_value_through() {
        let ready = futures::future::ready(Ok::<_, tonic::Status>(7));

        assert_eq!(
            7,
            bounded("get_block", UNARY_DEADLINE, ready)
                .await
                .expect("value")
        );
    }

    #[tokio::test]
    async fn forward_stream_ends_when_the_receiver_is_dropped() {
        let source = futures::stream::pending::<Result<u32>>();
        let (sender, receiver) = tokio::sync::mpsc::channel(1);
        let forwarder = tokio::spawn(forward_stream(source, sender));

        drop(receiver);

        tokio::time::timeout(std::time::Duration::from_secs(1), forwarder)
            .await
            .expect("the forwarder must end as soon as its receiver is dropped")
            .expect("forwarder task");
    }

    pub(crate) const V7_VECTORS: [(&str, &str, &str, [usize; 2]); 5] = [
        (
            "LEGACY",
            "0700008020a387879230e14264000000020000f40100000000000005000cfeffffffffffff010000\
             4401010101010101010101010101010101010101010101010101010101010101010100000000ffff\
             ffff022c010000000000000152c80000000000000001530000b6c62d000100000401000151",
            "ae82679326a1ce37612a76e988b844714605c02204bc70bdbdd645725bfb71f9",
            [1, 2],
        ),
        (
            "MIXED",
            "0700008020a387879230e14264000000020000e803000000000000050018fcffffffffffff010000\
             e801010101010101010101010101010101010101010101010101010101010101010100000000ffff\
             ffff022c010000000000000152c80000000000000001530202020202020202020202020202020202\
             0202020202020202020202020202020205000000feffffff03030303030303030303030303030303\
             03030303030303030303030303030303010000000000000002900100000000000000011111111111\
             11111111111111111111111111111111111111111111111111111158020000000000000001222222\
             2222222222222222222222222222222222222222222222222222222222b6c62d0001000011010001\
             5101000502aabb01510100020151",
            "bf2c40320aa50fbe578818378378c6a59cdc23f5051b77bb119f3d5b08b7227c",
            [1, 2],
        ),
        (
            "PQ_ONLY",
            "0700008020a387879230e14264000000020000f40100000000000005000cfeffffffffffff010000\
             ac000002020202020202020202020202020202020202020202020202020202020202020205000000\
             feffffff030303030303030303030303030303030303030303030303030303030303030301000000\
             00000000029001000000000000000111111111111111111111111111111111111111111111111111\
             11111111111111580200000000000000012222222222222222222222222222222222222222222222\
             222222222222222222b6c62d000100000d01000502aabb01510100020151",
            "d765acc70476c25586e2abb1a03674ad656112465515558bb320f6df3996093d",
            [0, 0],
        ),
        (
            "PQ_OUTPUTS",
            "0700008020a387879230e14264000000020000640000000000000005009cffffffffffffff010000\
             8401010101010101010101010101010101010101010101010101010101010101010100000000ffff\
             ffff0000029001000000000000000155555555555555555555555555555555555555555555555555\
             55555555555555f40100000000000000016666666666666666666666666666666666666666666666\
             666666666666666666b6c62d000100000401000151",
            "4feb6f42b6ce2018e3eea83103bdd1116a5e09f443074cee1f8d21292fc1449e",
            [1, 0],
        ),
        (
            "COINBASE",
            "0700008020a387879230e142c1c62d00020000a0eacdf7ffffffff01006015320800000000020000\
             2e000000016015320800000000000177777777777777777777777777777777777777777777777777\
             77777777777777010018c1c62d00902f5009000000000100301a1e0100000000000000",
            "c59326e8091f823136ca0e2032f0813a5cd8a492da134835c1e646b175476602",
            [0, 0],
        ),
    ];

    pub(crate) fn v7_clean_bytes() -> Vec<u8> {
        hex::decode(V7_VECTORS[0].1).expect("v7 clean hex")
    }

    /// Flip the sighash version byte of V7_VECTORS[0] to an unknown version so
    /// `Transaction::read` retains its transparent bundle inside `uninterpreted_bundles()`.
    pub(crate) fn v7_opaque_bytes() -> Vec<u8> {
        let mut bytes = v7_clean_bytes();
        let at = bytes.len() - 3;
        assert_eq!(bytes[at - 1..], [1, 0, 1, 0x51]);
        bytes[at] = 1;
        bytes
    }

    #[test]
    fn v7_transactions_are_read_with_their_transparent_part() {
        for (name, hex_bytes, txid, counts) in V7_VECTORS {
            let bytes = hex::decode(hex_bytes).expect("hex");
            for branch in [BranchId::Nu8, BranchId::Nu6_3] {
                let mut cursor = &bytes[..];
                let tx = read_transaction(&mut cursor, branch).expect(name);
                assert!(cursor.is_empty(), "{name}");
                assert_eq!(hex::encode(tx.txid().as_ref()), txid, "{name}");
                assert_eq!(tx.consensus_branch_id(), BranchId::Nu8, "{name}");
                let read = tx
                    .transparent_bundle()
                    .map_or([0, 0], |b| [b.vin().len(), b.vout().len()]);
                assert_eq!(read, counts, "{name}");
            }
        }
    }

    #[test]
    fn uninterpreted_v7_bundles_fail_closed() {
        let bytes = v7_opaque_bytes();
        let tx = Transaction::read(&mut &bytes[..], BranchId::Nu8).expect("wire read");
        assert!(tx.transparent_bundle().is_none());
        assert!(!tx.uninterpreted_bundles().is_empty());
        let err = read_transaction(&mut &bytes[..], BranchId::Nu8).unwrap_err();
        assert!(err.to_string().contains("cannot read"), "{err}");
    }

    #[test]
    fn warn_if_uninterpreted_deduplicates_per_txid() {
        use std::sync::{
            atomic::{AtomicUsize, Ordering as AtomicOrdering},
            Arc,
        };
        struct CountWarnings(Arc<AtomicUsize>);
        impl tracing::Subscriber for CountWarnings {
            fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
                *metadata.level() <= tracing::Level::WARN
            }
            fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
                tracing::span::Id::from_u64(1)
            }
            fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
            fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
            fn event(&self, event: &tracing::Event<'_>) {
                if *event.metadata().level() == tracing::Level::WARN {
                    self.0.fetch_add(1, AtomicOrdering::SeqCst);
                }
            }
            fn enter(&self, _: &tracing::span::Id) {}
            fn exit(&self, _: &tracing::span::Id) {}
        }

        let mut bytes = v7_opaque_bytes();
        // Bump expiry_height (100 -> 101) so this test txid is unique across parallel tests.
        bytes[12] = 0x65;
        let tx = Transaction::read(&mut &bytes[..], BranchId::Nu8).expect("wire read");

        let count = Arc::new(AtomicUsize::new(0));
        let subscriber = CountWarnings(Arc::clone(&count));
        tracing::subscriber::with_default(subscriber, || {
            assert!(warn_if_uninterpreted(&tx, "mempool"));
            assert!(warn_if_uninterpreted(&tx, "mempool"));
            assert!(warn_if_uninterpreted(&tx, "mempool"));
        });
        assert_eq!(count.load(AtomicOrdering::SeqCst), 1);

        // Verify bounded eviction allows re-warning once older entries age out.
        let mut ring = VecDeque::new();
        let first = zcash_primitives::transaction::TxId::from_bytes([1; 32]);
        let second = zcash_primitives::transaction::TxId::from_bytes([2; 32]);
        let third = zcash_primitives::transaction::TxId::from_bytes([3; 32]);
        assert!(record_uninterpreted_warn(&mut ring, first, 2));
        assert!(!record_uninterpreted_warn(&mut ring, first, 2));
        assert!(record_uninterpreted_warn(&mut ring, second, 2));
        assert!(record_uninterpreted_warn(&mut ring, third, 2));
        assert!(record_uninterpreted_warn(&mut ring, first, 2));
    }

    #[test]
    fn compact_issuances_decode_on_zsa_regtest_only() {
        let network = |coin| crate::api::coin::Coin::new(Some(coin)).network();
        let issuance = CompactIssuance {
            asset_desc_hash: vec![7; 32],
            finalize: true,
            ik: vec![8; 33],
            issued_amount: 500,
            notes: vec![],
        };
        let mut tx = CompactTx {
            issuances: vec![issuance.encode_to_vec()],
            ..Default::default()
        };
        assert_eq!(compact_issuances(&network(3), &tx).unwrap(), [issuance]);
        tx.issuances = vec![vec![0xff; 36]];
        assert!(compact_issuances(&network(3), &tx).is_err());
        for coin in [0, 1, 2] {
            assert!(compact_issuances(&network(coin), &tx).unwrap().is_empty());
        }
    }

    pub(crate) fn zsa_test_asset_base() -> orchard::note::AssetBase {
        use orchard::{
            issuance::auth::{IssueAuthKey, IssueValidatingKey, ZSASchnorr},
            note::{AssetBase, AssetId},
        };
        let isk = IssueAuthKey::<ZSASchnorr>::from_zip32_seed(&[0x42u8; 64], 1, 0).expect("isk");
        let ik = IssueValidatingKey::from(&isk);
        let asset_id = AssetId::new_v0(&ik, &[0x99u8; 32]);
        AssetBase::custom(&asset_id)
    }

    pub(crate) fn v6_zsa_tx_with_orchard_note(
        fvk: Option<&orchard::keys::FullViewingKey>,
        value: u64,
    ) -> (Vec<u8>, Vec<u8>) {
        v6_zsa_tx_with_options(fvk, None, zsa_test_asset_base(), value)
    }

    pub(crate) fn v6_zsa_tx_with_options(
        recipient_fvk: Option<&orchard::keys::FullViewingKey>,
        ovk: Option<orchard::keys::OutgoingViewingKey>,
        asset: orchard::note::AssetBase,
        value: u64,
    ) -> (Vec<u8>, Vec<u8>) {
        use orchard::{
            keys::{FullViewingKey, Scope, SpendingKey},
            note::{ExtractedNoteCommitment, RandomSeed, Rho},
            value::NoteValue,
            zsa::OrchardZSADomain,
            Note, NoteVersion,
        };
        use proptest::{
            strategy::{Strategy, ValueTree},
            test_runner::TestRunner,
        };
        use zcash_encoding::CompactSize;
        use zcash_note_encryption::{Domain as _, NoteEncryption};
        use zcash_primitives::transaction::{
            components::orchard::testing as orchard_testing, TxVersion,
        };

        let mut runner = TestRunner::deterministic();
        let strategy = orchard_testing::arb_bundle_for_version(TxVersion::V6);
        let b = loop {
            let tree = strategy.new_tree(&mut runner).expect("tree");
            if let Some(bundle) = tree.current() {
                if bundle.flags().spends_enabled() {
                    break bundle;
                }
            }
        };
        let a0 = &b.actions()[0];
        let mut cmx = *a0.cmx();
        let mut epk_bytes = a0.encrypted_note().epk_bytes;
        let nf = *a0.nullifier();
        let mut zsa_enc = [0u8; 612];
        let mut out_ciphertext = a0.encrypted_note().out_ciphertext;
        if recipient_fvk.is_some() || ovk.is_some() {
            let recipient = match recipient_fvk {
                Some(fvk) => fvk.address_at(0u32, Scope::External),
                None => {
                    let ext_sk = SpendingKey::from_bytes([0x77; 32]).expect("external sk");
                    FullViewingKey::from(&ext_sk).address_at(0u32, Scope::External)
                }
            };
            let rho = Rho::from_bytes(&nf.to_bytes()).expect("rho");
            let rseed = RandomSeed::from_bytes([7u8; 32], &rho).expect("rseed");
            let note = Note::from_parts(
                recipient,
                NoteValue::from_raw(value),
                asset,
                rho,
                rseed,
                NoteVersion::V3ZSA,
            )
            .expect("zsa v3 note");
            cmx = ExtractedNoteCommitment::from(note.commitment());
            let mut memo = [0u8; 512];
            memo[0] = 0xF6;
            let enc = NoteEncryption::<OrchardZSADomain>::new(ovk, note, memo);
            epk_bytes = OrchardZSADomain::epk_bytes(enc.epk()).0;
            zsa_enc.copy_from_slice(enc.encrypt_note_plaintext().as_ref());
            out_ciphertext = enc.encrypt_outgoing_plaintext(a0.cv_net(), &cmx, &mut rand::rng());
        } else {
            let vanilla_enc = a0.encrypted_note().enc_ciphertext.0;
            let asset_bytes = orchard::note::AssetBase::zatoshi().to_bytes();
            zsa_enc[..52].copy_from_slice(&vanilla_enc[..52]);
            zsa_enc[52..84].copy_from_slice(&asset_bytes);
            zsa_enc[84..].copy_from_slice(&vanilla_enc[52..]);
        }

        // Encode ZSA v6 transaction directly per `zsa.rs` + `orchard_zsa.rs`.
        let mut wire = Vec::new();
        wire.extend_from_slice(&((1u32 << 31) | 6u32).to_le_bytes()); // ZSA header
        wire.extend_from_slice(&0x7777_7777u32.to_le_bytes()); // ZSA_V6_VERSION_GROUP_ID
        wire.extend_from_slice(&u32::from(BranchId::Zsa).to_le_bytes());
        wire.extend_from_slice(&0u32.to_le_bytes()); // lock_time
        wire.extend_from_slice(&1u32.to_le_bytes()); // expiry_height
        wire.extend_from_slice(&0u64.to_le_bytes()); // zip233_amount
        wire.extend_from_slice(&[0u8, 0u8]); // empty transparent
        wire.extend_from_slice(&[0u8, 0u8]); // empty sapling
        wire.push(1); // nActionGroups = 1
        wire.push(1); // 1 action
        wire.extend_from_slice(&a0.cv_net().to_bytes());
        wire.extend_from_slice(&nf.to_bytes());
        wire.extend_from_slice(&<[u8; 32]>::from(a0.rk()));
        wire.extend_from_slice(&cmx.to_bytes());
        wire.extend_from_slice(&epk_bytes);
        wire.extend_from_slice(&zsa_enc);
        wire.extend_from_slice(&out_ciphertext);
        wire.push(0x03); // flags: spends_enabled | outputs_enabled
        wire.extend_from_slice(&b.anchor().to_bytes());
        wire.extend_from_slice(&0u32.to_le_bytes()); // nAGExpiryHeight
        wire.push(0); // 0 burn entries
        let proof = b.authorization().proof().as_ref();
        CompactSize::write(&mut wire, proof.len()).expect("proof len");
        wire.extend_from_slice(proof);
        wire.extend_from_slice(&[1u8, 0u8]); // sighash info V0
        wire.extend_from_slice(&<[u8; 64]>::from(a0.authorization()));
        wire.extend_from_slice(&b.value_balance().to_i64_le_bytes());
        wire.extend_from_slice(&[1u8, 0u8]); // sighash info V0
        wire.extend_from_slice(&<[u8; 64]>::from(b.authorization().binding_signature()));
        wire.extend_from_slice(&[0u8, 0u8]); // empty issue bundle (empty issuer + 0 actions)
        (wire, cmx.to_bytes().to_vec())
    }
}
