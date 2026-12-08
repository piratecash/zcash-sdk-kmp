use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::Result;
use futures::{pin_mut, Stream, StreamExt};
use tokio::sync::mpsc::Sender;
use zcash_primitives::transaction::Transaction;

use tonic::async_trait;

use crate::{api::coin::Network, lwd::*, Client, Hash32};

pub mod lwd;
pub mod zebra;

pub const NYM_URL_SCHEME: &str = "nym://";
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
        BroadcastOutcome {
            error_code,
            message,
            inputs_released: false,
            status,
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
mod tests {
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
}
