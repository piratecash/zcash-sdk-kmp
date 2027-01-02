use anyhow::Result;
use futures::{Stream, StreamExt};
use tracing::debug;
use zcash_primitives::transaction::Transaction;

use tokio_stream::wrappers::ReceiverStream;
use tonic::{async_trait, Request};
use zcash_protocol::consensus::{BlockHeight, BranchId};

use crate::{
    api::{coin::Network, network::LWDInfo},
    lwd::*,
    net::{
        bounded, forward_stream_with_idle, BroadcastOutcome, CompletedSubtree, LwdServer,
        MAX_SUBTREE_ROOTS, STREAM_IDLE, UNARY_DEADLINE,
    },
    Client, GRPCClient,
};

#[async_trait]
impl LwdServer for GRPCClient {
    fn duplicate(&self) -> Client {
        Box::new(self.clone())
    }

    async fn latest_height(&mut self) -> Result<u32> {
        let block_id = bounded(
            "get_latest_block",
            UNARY_DEADLINE,
            self.get_latest_block(Request::new(ChainSpec {})),
        )
        .await?
        .into_inner();
        Ok(block_id.height as u32)
    }

    async fn block(&mut self, _network: &Network, height: u32) -> Result<CompactBlock> {
        let block = bounded(
            "get_block",
            UNARY_DEADLINE,
            self.get_block(Request::new(BlockId {
                height: height as u64,
                hash: vec![],
            })),
        )
        .await?
        .into_inner();
        Ok(block)
    }

    type CompactBlockStream = ReceiverStream<Result<CompactBlock>>;
    async fn block_range(
        &mut self,
        _network: &Network,
        start: u32,
        end: u32,
    ) -> Result<Self::CompactBlockStream> {
        debug!("Fetching block range from {} to {}", start, end);
        let blocks = bounded(
            "get_block_range open",
            UNARY_DEADLINE,
            self.get_block_range(Request::new(BlockRange {
                start: Some(BlockId {
                    height: start as u64,
                    hash: vec![],
                }),
                end: Some(BlockId {
                    height: end as u64,
                    hash: vec![],
                }),
                spam_filter_threshold: 0,
            })),
        )
        .await?
        .into_inner();
        let (tx, rx) = tokio::sync::mpsc::channel::<Result<CompactBlock>>(10);
        tokio::spawn(forward_stream_with_idle(
            blocks.map(|block| block.map_err(anyhow::Error::new)),
            tx,
            Some(STREAM_IDLE),
        ));
        Ok(ReceiverStream::new(rx))
    }

    async fn transaction(&mut self, network: &Network, txid: &[u8]) -> Result<(u32, Transaction)> {
        let rtx = bounded(
            "get_transaction",
            UNARY_DEADLINE,
            self.get_transaction(Request::new(TxFilter {
                hash: txid.to_vec(),
                ..Default::default()
            })),
        )
        .await?
        .into_inner();
        let height = rtx.height as u32;
        let branch_id = BranchId::for_height(network, BlockHeight::from_u32(height));
        let tx = crate::net::read_transaction(&rtx.data[..], branch_id)?;
        Ok((height, tx))
    }

    async fn post_transaction(&mut self, height: u32, tx: &[u8]) -> Result<BroadcastOutcome> {
        let rep = bounded(
            "send_transaction",
            UNARY_DEADLINE,
            self.send_transaction(Request::new(RawTransaction {
                data: tx.to_vec(),
                height: height as u64,
            })),
        )
        .await?
        .into_inner();
        let message = if rep.error_code == 0 {
            rep.error_message.trim_matches('"').to_string()
        } else {
            rep.error_message
        };
        Ok(BroadcastOutcome::verdict(rep.error_code, message))
    }

    type TransactionStream = ReceiverStream<Result<(u32, Transaction, usize)>>;
    async fn taddress_txs(
        &mut self,
        network: &Network,
        taddress: &str,
        start: u32,
        end: u32,
    ) -> Result<Self::TransactionStream> {
        let txs = bounded(
            "get_taddress_txids open",
            UNARY_DEADLINE,
            self.get_taddress_txids(Request::new(TransparentAddressBlockFilter {
                address: taddress.to_string(),
                range: Some(BlockRange {
                    start: Some(BlockId {
                        height: start as u64,
                        hash: vec![],
                    }),
                    end: Some(BlockId {
                        height: end as u64,
                        hash: vec![],
                    }),
                    spam_filter_threshold: 0,
                }),
            })),
        )
        .await?
        .into_inner();
        let network = *network;
        let (sender, rx) = tokio::sync::mpsc::channel::<Result<(u32, Transaction, usize)>>(10);
        tokio::spawn(forward_stream_with_idle(
            txs.map(move |rtx| {
                let rtx = rtx.map_err(anyhow::Error::new)?;
                let len = rtx.data.len();
                let branch_id =
                    BranchId::for_height(&network, BlockHeight::from_u32(rtx.height as u32));
                let tx = crate::net::read_transaction(&rtx.data[..], branch_id)?;
                let txid = tx.txid();
                let has_tb = tx.transparent_bundle().is_some();
                let (n_vin, n_vout) = tx
                    .transparent_bundle()
                    .map(|tb| (tb.vin().len(), tb.vout().len()))
                    .unwrap_or((0, 0));
                debug!(
                    "LWD raw_tx: height={} branch_id={:?} txid={} size={} has_transparent={} n_vin={} n_vout={} raw_hex_first120={}",
                    rtx.height,
                    branch_id,
                    txid,
                    len,
                    has_tb,
                    n_vin,
                    n_vout,
                    hex::encode(&rtx.data[..rtx.data.len().min(120)]),
                );
                Ok((rtx.height as u32, tx, len))
            }),
            sender,
            Some(STREAM_IDLE),
        ));
        Ok(ReceiverStream::new(rx))
    }

    type MempoolStream = ReceiverStream<Result<(u32, Transaction, usize)>>;
    async fn mempool_stream(&mut self, network: &Network) -> Result<Self::MempoolStream> {
        let txs = self
            .get_mempool_stream(Request::new(Empty {}))
            .await?
            .into_inner();
        let network = *network;
        let (sender, rx) = tokio::sync::mpsc::channel::<Result<(u32, Transaction, usize)>>(10);
        tokio::spawn(forward_stream_with_idle(
            txs.filter_map(move |rtx| {
                futures::future::ready(match rtx {
                    Err(e) => Some(Err(anyhow::Error::new(e))),
                    Ok(rtx) => parse_mempool_raw_tx(&network, rtx).transpose(),
                })
            }),
            sender,
            // lightwalletd sends headers with the first tx, so a quiet, healthy mempool must time out
            // neither at the open nor here; the subscription ends through its cancel token instead.
            None,
        ));
        Ok(ReceiverStream::new(rx))
    }

    async fn tree_state(&mut self, height: u32) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
        let state = bounded(
            "get_tree_state",
            UNARY_DEADLINE,
            self.get_tree_state(Request::new(BlockId {
                height: height as u64,
                hash: vec![],
            })),
        )
        .await?
        .into_inner();
        let sapling_tree =
            hex::decode(&state.sapling_tree).expect("Failed to decode sapling tree hex");
        let orchard_tree =
            hex::decode(&state.orchard_tree).expect("Failed to decode sapling tree hex");
        let ironwood_tree = hex::decode(&state.ironwood_tree).unwrap_or_default();
        Ok((sapling_tree, orchard_tree, ironwood_tree))
    }

    async fn chain_anchor(&mut self, height: u32) -> Result<Vec<u8>> {
        let state = bounded(
            "get_tree_state",
            UNARY_DEADLINE,
            self.get_tree_state(Request::new(BlockId {
                height: height as u64,
                hash: vec![],
            })),
        )
        .await?
        .into_inner();
        anyhow::ensure!(
            !state.hash.is_empty(),
            "tree state at {height} carries no block hash"
        );
        Ok(hex::decode(&state.hash)?)
    }

    async fn subtree_roots(&mut self, protocol: i32, start: u32) -> Result<Vec<CompletedSubtree>> {
        let fetch = async {
            let stream = self
                .get_subtree_roots(Request::new(GetSubtreeRootsArg {
                    start_index: start,
                    shielded_protocol: protocol,
                    max_entries: MAX_SUBTREE_ROOTS,
                }))
                .await?
                .into_inner();
            read_subtree_roots(stream).await
        };
        bounded("get_subtree_roots", UNARY_DEADLINE, fetch).await
    }

    async fn lightd_info(&mut self) -> Result<LightdInfo> {
        let info = bounded(
            "get_lightd_info",
            UNARY_DEADLINE,
            self.get_lightd_info(Request::new(Empty {})),
        )
        .await?
        .into_inner();
        Ok(info)
    }
}

fn parse_mempool_raw_tx(
    network: &Network,
    rtx: RawTransaction,
) -> Result<Option<(u32, Transaction, usize)>> {
    let len = rtx.data.len();
    let branch_id = BranchId::for_height(network, BlockHeight::from_u32(rtx.height as u32));
    let tx = Transaction::read(&mut &rtx.data[..], branch_id)?;
    if crate::net::warn_if_uninterpreted(&tx, "mempool_stream") {
        return Ok(None);
    }
    Ok(Some((rtx.height as u32, tx, len)))
}

/// Each root is checked as it arrives and at most `MAX_SUBTREE_ROOTS` are read, whatever the server sends.
async fn read_subtree_roots(
    stream: impl Stream<Item = Result<SubtreeRoot, tonic::Status>>,
) -> Result<Vec<CompletedSubtree>> {
    let mut stream = std::pin::pin!(stream.take(MAX_SUBTREE_ROOTS as usize));
    let mut roots = vec![];
    while let Some(root) = stream.next().await {
        roots.push(completed_subtree(&root?)?);
    }
    Ok(roots)
}

fn completed_subtree(root: &SubtreeRoot) -> Result<CompletedSubtree> {
    let bytes = |field: &[u8], what: &str| {
        <[u8; 32]>::try_from(field)
            .map_err(|_| anyhow::anyhow!("a subtree {what} of {} bytes", field.len()))
    };
    Ok(CompletedSubtree {
        root: bytes(&root.root_hash, "root")?,
        height: u32::try_from(root.completing_block_height)?,
        hash: bytes(&root.completing_block_hash, "block hash")?,
    })
}

pub async fn query_lwd_list(coin: u8) -> Result<Vec<LWDInfo>> {
    // 0 = mainnet, 1 = testnet, 2 = regtest
    if coin == 2 {
        return Ok(Vec::new());
    }
    let chain = if coin == 1 { "test" } else { "main" };
    let url = format!("https://hosh.zec.rocks/api/v0/zec.json?chain={chain}");
    let rep = reqwest::get(&url)
        .await?
        .error_for_status()?
        .json::<serde_json::Value>()
        .await?;

    // Parse the JSON response and convert it to Vec<LWDInfo>
    let servers = rep["servers"].as_array().cloned().unwrap_or_default();
    let mut lwd_list = Vec::new();
    for item in servers {
        let hostname = item["hostname"].as_str().unwrap_or_default();
        let port = item["port"].as_u64().unwrap_or(9067);
        let scheme = if hostname.ends_with(".onion") {
            "http"
        } else {
            "https"
        };
        let url = format!("{}://{}:{}", scheme, hostname, port);
        let is_tor = hostname.ends_with(".onion");
        let height = item["height"].as_u64().unwrap_or(0) as u32;
        let status = if item["online"].as_bool().unwrap_or(false) {
            "online"
        } else {
            "offline"
        };
        let uptime = (item["uptime_30d"].as_f64().unwrap_or(0.0) * 100.0) as u32;
        let ping = item["ping"].as_f64().unwrap_or(0.0) as u32;
        // These fields are not present in the API response, use defaults
        let version = item["node_version"]
            .as_str()
            .unwrap_or_default()
            .to_string();

        let lwd_info = LWDInfo {
            url,
            is_tor,
            height,
            status: status.to_string(),
            uptime,
            version,
            ping,
        };
        lwd_list.push(lwd_info);
    }

    Ok(lwd_list)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tonic::transport::{ClientTlsConfig, Endpoint};

    fn root(i: u8) -> SubtreeRoot {
        SubtreeRoot {
            root_hash: vec![i; 32],
            completing_block_hash: vec![i + 1; 32],
            completing_block_height: 1_000 + u64::from(i),
        }
    }

    async fn read(roots: Vec<SubtreeRoot>) -> Result<Vec<CompletedSubtree>> {
        read_subtree_roots(futures::stream::iter(roots.into_iter().map(Ok))).await
    }

    #[tokio::test]
    async fn read_subtree_roots_well_formed_keeps_order_and_fields() {
        let roots = read(vec![root(1), root(2)]).await.unwrap();
        let first = CompletedSubtree {
            root: [1; 32],
            height: 1_001,
            hash: [2; 32],
        };
        assert_eq!(
            roots,
            [
                first,
                CompletedSubtree {
                    root: [2; 32],
                    height: 1_002,
                    hash: [3; 32]
                }
            ]
        );
    }

    #[tokio::test]
    async fn read_subtree_roots_malformed_root_fails_the_call() {
        let short_root = SubtreeRoot {
            root_hash: vec![0; 31],
            ..root(1)
        };
        let long_hash = SubtreeRoot {
            completing_block_hash: vec![0; 33],
            ..root(1)
        };
        let high = SubtreeRoot {
            completing_block_height: u64::from(u32::MAX) + 1,
            ..root(1)
        };
        for bad in [short_root, long_hash, high] {
            assert!(read(vec![root(0), bad, root(2)]).await.is_err());
        }
    }

    #[tokio::test]
    async fn read_subtree_roots_server_ignores_the_limit_stops_at_it() {
        let many = vec![root(1); MAX_SUBTREE_ROOTS as usize + 5];
        assert_eq!(read(many).await.unwrap().len(), MAX_SUBTREE_ROOTS as usize);
    }

    #[tokio::test]
    async fn read_subtree_roots_stream_error_fails_the_call() {
        let stream = futures::stream::iter([Ok(root(1)), Err(tonic::Status::unimplemented("no"))]);
        assert!(read_subtree_roots(stream).await.is_err());
    }

    #[tokio::test]
    async fn mempool_stream_skips_uninterpreted_v7_without_ending_stream() {
        let opaque = crate::net::tests::v7_opaque_bytes();
        let clean = crate::net::tests::v7_clean_bytes();
        let source = futures::stream::iter([
            Ok(RawTransaction {
                data: opaque,
                height: 4_726_000,
            }),
            Ok(RawTransaction {
                data: clean.clone(),
                height: 4_726_001,
            }),
        ])
        .filter_map(|rtx| {
            futures::future::ready(match rtx {
                Err(e) => Some(Err::<_, anyhow::Error>(e)),
                Ok(rtx) => parse_mempool_raw_tx(&Network::Test, rtx).transpose(),
            })
        });
        let (sender, rx) = tokio::sync::mpsc::channel(4);
        forward_stream_with_idle(source, sender, None).await;
        let items = ReceiverStream::new(rx).collect::<Vec<_>>().await;
        assert_eq!(items.len(), 1);
        let (height, tx, len) = items[0].as_ref().expect("clean tx forwarded");
        assert_eq!(*height, 4_726_001);
        assert_eq!(*len, clean.len());
        assert_eq!(tx.consensus_branch_id(), BranchId::Nu8);
    }

    #[tokio::test]
    #[ignore = "live: needs mainnet lightwalletd servers"]
    async fn subtree_roots_live_servers_name_the_block_that_completed_each_subtree() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        for url in ["https://zec.rocks:443", "https://ap.zec.rocks:443"] {
            let channel = Endpoint::from_static(url)
                .tls_config(ClientTlsConfig::new().with_enabled_roots())
                .unwrap()
                .connect()
                .await
                .unwrap();
            let mut client = GRPCClient::new(channel);
            for protocol in 0..3 {
                let roots = client.subtree_roots(protocol, 0).await.unwrap();
                let last = roots.last().expect("roots");
                let block = client.block(&Network::Main, last.height).await.unwrap();
                assert_eq!(block.hash, last.block_hash(), "{url} pool {protocol}");
            }
        }
    }

    #[tokio::test]
    #[ignore = "live: connects to testnet lightwalletd"]
    async fn nu8_live_testnet_unfunded() {
        use crate::account::new_account;
        use crate::api::account::{address_kind, derive_unified_address, AddressKind, NewAccount};
        use crate::api::key::generate_seed;
        use crate::db::tests::memory_db;
        use crate::pay::error::Error as PayError;
        use crate::pay::plan::plan_transaction;
        use crate::pay::pool::ALL_POOLS;
        use crate::pay::Recipient;
        use zcash_address::unified::{PqP2shReceiver, PqScheme};
        use zcash_keys::address::UnifiedAddress;

        let _ = rustls::crypto::ring::default_provider().install_default();
        let mut client = None;
        for url in [
            "https://testnet.zec.rocks:443",
            "https://zaino.testnet.unsafe.zec.rocks:443",
        ] {
            if let Ok(ep) = Endpoint::from_shared(url.to_string()) {
                if let Ok(tls) = ep.tls_config(ClientTlsConfig::new().with_enabled_roots()) {
                    if let Ok(channel) = tls.connect().await {
                        client = Some(GRPCClient::new(channel));
                        break;
                    }
                }
            }
        }
        let mut client = client.expect("connect to testnet lightwalletd");

        // 1. lightd_info & NU8 consensus branch id.
        let info = client.lightd_info().await.expect("lightd_info");
        println!(
            "  lightd_info: vendor={:?} version={:?} chain={} height={} branch={}",
            info.vendor, info.version, info.chain_name, info.block_height, info.consensus_branch_id
        );
        assert_eq!(info.chain_name, "test");
        let height = u32::try_from(info.block_height).expect("u32 block_height");
        assert!(
            height >= 4_726_000,
            "testnet tip {height} must be >= NU8 activation"
        );
        assert_eq!(info.consensus_branch_id, "42e13092");
        assert_eq!(
            BranchId::for_height(&Network::Test, BlockHeight::from_u32(height)),
            BranchId::Nu8
        );

        // 2. Compact blocks >= 4_726_000 decode tag-10 pqVin bytes cleanly, and full tx reads work.
        let mut tag10_txs = 0usize;
        let mut v7_txs = 0usize;
        let mut pq_bundle_txs = 0usize;
        let mut checked_full_txs = 0usize;
        for (start, end) in [
            (4_726_000u32, 4_726_025u32.min(height)),
            (height.saturating_sub(150).max(4_726_000), height),
        ] {
            let mut stream = client
                .block_range(&Network::Test, start, end)
                .await
                .expect("block_range");
            while let Some(block) = stream.next().await {
                let block = block.expect("compact block");
                for ctx in &block.vtx {
                    let issuances = crate::net::compact_issuances(&Network::Test, ctx)
                        .expect("compact_issuances ignores tag-10 on Testnet");
                    assert!(issuances.is_empty());
                    if !ctx.issuances.is_empty() {
                        tag10_txs += 1;
                    }
                    if checked_full_txs < 10 {
                        let (tx_h, tx) = client
                            .transaction(&Network::Test, &ctx.hash)
                            .await
                            .expect("full tx read");
                        if matches!(tx.version(), zcash_primitives::transaction::TxVersion::V7) {
                            v7_txs += 1;
                        }
                        if tx.transparent_bundle().is_some_and(|b| b.has_pq()) {
                            pq_bundle_txs += 1;
                        }
                        println!(
                            "  NU8 full tx: h={tx_h} txid={} version={:?} branch={:?} tag10={}",
                            tx.txid(),
                            tx.version(),
                            tx.consensus_branch_id(),
                            !ctx.issuances.is_empty()
                        );
                        checked_full_txs += 1;
                    }
                }
            }
        }
        assert!(
            checked_full_txs > 0,
            "expected at least one testnet NU8 tx in scanned ranges"
        );
        assert!(
            v7_txs > 0,
            "expected at least one v7 NU8 tx on live Testnet (tag10_txs={tag10_txs})"
        );
        println!(
            "NU8 testnet verified: tip={height}, tag10_txs={tag10_txs}, v7_txs={v7_txs}, pq_bundle_txs={pq_bundle_txs}, checked_full_txs={checked_full_txs}"
        );

        // 3. Mempool stream continuity across a real block/epoch transition (all RPCs bounded by deadline).
        async fn open_mempool_within(
            client: &mut GRPCClient,
            deadline: tokio::time::Instant,
            label: &str,
        ) -> tokio_stream::wrappers::ReceiverStream<Result<(u32, Transaction, usize)>> {
            let remaining = deadline
                .checked_duration_since(tokio::time::Instant::now())
                .unwrap_or_else(|| {
                    panic!("{label}: deadline expired before opening mempool_stream")
                });
            tokio::time::timeout(remaining, client.mempool_stream(&Network::Test))
                .await
                .unwrap_or_else(|_| {
                    panic!("{label}: mempool_stream open timed out after {remaining:?}")
                })
                .expect("mempool_stream")
        }

        async fn latest_height_within(
            client: &mut GRPCClient,
            deadline: tokio::time::Instant,
            label: &str,
        ) -> u32 {
            let remaining = deadline
                .checked_duration_since(tokio::time::Instant::now())
                .unwrap_or_else(|| panic!("{label}: deadline expired before lightd_info"));
            let info = tokio::time::timeout(remaining, client.lightd_info())
                .await
                .unwrap_or_else(|_| panic!("{label}: lightd_info timed out after {remaining:?}"))
                .expect("lightd_info");
            u32::try_from(info.block_height).expect("u32 block_height")
        }

        let epoch_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(180);
        let start_height =
            latest_height_within(&mut client, epoch_deadline, "initial-height").await;
        let tick = std::time::Duration::from_secs(5);
        let mut epoch_advanced_to: Option<u32> = None;
        let mut same_height_eofs = 0usize;
        let mut mempool = open_mempool_within(&mut client, epoch_deadline, "initial").await;
        let mut stream_opened = std::time::Instant::now();

        while tokio::time::Instant::now() < epoch_deadline {
            let remaining = epoch_deadline
                .checked_duration_since(tokio::time::Instant::now())
                .unwrap_or_default();
            match tokio::time::timeout(tick.min(remaining), mempool.next()).await {
                Ok(Some(Ok((h, tx, _len)))) => {
                    println!(
                        "  mempool tx: h={h} txid={} version={:?} branch={:?}",
                        tx.txid(),
                        tx.version(),
                        tx.consensus_branch_id(),
                    );
                }
                Ok(Some(Err(err))) => panic!("mempool stream failed: {err}"),
                Ok(None) => {
                    let elapsed = stream_opened.elapsed();
                    let latest =
                        latest_height_within(&mut client, epoch_deadline, "epoch-eof-height").await;
                    if latest > start_height {
                        println!(
                            "  mempool epoch transition observed on EOF: {start_height} -> {latest}"
                        );
                        epoch_advanced_to = Some(latest);
                        break;
                    }
                    same_height_eofs += 1;
                    assert!(
                        same_height_eofs <= 5,
                        "mempool stream ended repeatedly ({same_height_eofs} times, last after {elapsed:?}) at height {start_height}"
                    );
                    println!(
                        "  mempool stream ended cleanly after {elapsed:?} at height {start_height} (eof {same_height_eofs}/5); reopening"
                    );
                    mempool =
                        open_mempool_within(&mut client, epoch_deadline, "epoch-reopen").await;
                    stream_opened = std::time::Instant::now();
                }
                Err(_) => {
                    let latest =
                        latest_height_within(&mut client, epoch_deadline, "epoch-tick-height")
                            .await;
                    if latest > start_height {
                        println!(
                            "  chain height advanced while mempool stream stayed open: {start_height} -> {latest}"
                        );
                        epoch_advanced_to = Some(latest);
                        break;
                    }
                }
            }
        }
        let mut next_epoch = epoch_advanced_to.unwrap_or_else(|| {
            panic!("testnet height did not advance beyond {start_height} within 180s")
        });
        drop(mempool);

        // Reopen mempool stream on the new epoch and observe the ENTIRE 3s post-open window.
        let post_window = std::time::Duration::from_secs(3);
        let open_budget = std::time::Duration::from_secs(8);
        let mut next_mp = open_mempool_within(
            &mut client,
            tokio::time::Instant::now() + open_budget,
            "post-epoch",
        )
        .await;
        let mut post_end = tokio::time::Instant::now() + post_window;
        let mut post_txs = 0usize;
        let mut post_transitions = 0usize;
        while let Some(remaining) = post_end.checked_duration_since(tokio::time::Instant::now()) {
            match tokio::time::timeout(remaining, next_mp.next()).await {
                Ok(Some(Ok((h, tx, _len)))) => {
                    post_txs += 1;
                    println!(
                        "  new-epoch mempool tx #{post_txs}: h={h} txid={} version={:?} branch={:?}",
                        tx.txid(),
                        tx.version(),
                        tx.consensus_branch_id(),
                    );
                }
                Ok(Some(Err(err))) => panic!("new-epoch mempool stream failed: {err}"),
                Ok(None) => {
                    let check_deadline = tokio::time::Instant::now() + open_budget;
                    let latest =
                        latest_height_within(&mut client, check_deadline, "post-epoch-eof-height")
                            .await;
                    if latest > next_epoch {
                        post_transitions += 1;
                        assert!(
                            post_transitions <= 3,
                            "too many consecutive post-epoch transitions without stabilizing ({next_epoch} -> {latest})"
                        );
                        println!(
                            "  post-epoch stream transitioned again on new block {next_epoch} -> {latest}; reopening"
                        );
                        next_epoch = latest;
                        next_mp = open_mempool_within(
                            &mut client,
                            tokio::time::Instant::now() + open_budget,
                            "post-epoch-next",
                        )
                        .await;
                        post_end = tokio::time::Instant::now() + post_window;
                    } else {
                        panic!(
                            "new-epoch mempool stream ended unexpectedly with EOF at height {next_epoch} within {post_window:?}"
                        );
                    }
                }
                Err(_) => break,
            }
        }
        println!(
            "  new-epoch mempool stream held cleanly across full {post_window:?} at height {next_epoch} (txs_observed={post_txs})"
        );

        // 4. Fresh random Testnet seed (never public seed phrase) + PQ-only vs combined UA checks.
        let phrase = generate_seed().expect("fresh random seed");
        let (ua_str, _) = derive_unified_address(1, &phrase, None, 0).expect("derive testnet ua");
        let ua = UnifiedAddress::decode(&Network::Test, &ua_str).expect("decode testnet ua");
        let pq = PqP2shReceiver::from_parts(PqScheme::BONSAI, [0x42; 32]);
        let pq_only =
            UnifiedAddress::from_pq_p2sh_receiver(None, pq, None, None).encode(&Network::Test);
        let orchard_pq =
            UnifiedAddress::from_pq_p2sh_receiver(ua.orchard().copied(), pq, None, None)
                .encode(&Network::Test);

        assert_eq!(address_kind(1, &pq_only), Some(AddressKind::PostQuantum));
        assert_eq!(address_kind(1, &orchard_pq), Some(AddressKind::Unified));

        let mut connection = memory_db().await;
        let account = new_account(
            &Network::Test,
            &mut connection,
            &NewAccount {
                icon: None,
                name: "live-testnet-nu8".to_string(),
                restore: true,
                key: phrase,
                passphrase: None,
                fingerprint: None,
                aindex: 0,
                birth: Some(height),
                folder: String::new(),
                pools: None,
                use_internal: false,
                internal: false,
                ledger: false,
            },
        )
        .await
        .expect("new_account");
        let mut boxed_client = client.duplicate();

        let pq_err = plan_transaction(
            &Network::Test,
            &mut connection,
            &mut boxed_client,
            account,
            ALL_POOLS,
            &[Recipient {
                address: pq_only,
                amount: 10_000,
                ..Recipient::default()
            }],
            false,
            Some(10),
            false,
            None,
            None,
            false,
            None,
            None,
            false,
            false,
        )
        .await
        .err()
        .expect("unfunded PQ-only UA reaches NoFeasibleSelection");
        assert!(matches!(
            pq_err.downcast_ref::<PayError>(),
            Some(PayError::NoFeasibleSelection)
        ));

        let combined_err = plan_transaction(
            &Network::Test,
            &mut connection,
            &mut boxed_client,
            account,
            ALL_POOLS,
            &[Recipient {
                address: orchard_pq,
                amount: 10_000,
                ..Recipient::default()
            }],
            false,
            Some(10),
            false,
            None,
            None,
            false,
            None,
            None,
            false,
            false,
        )
        .await
        .err()
        .expect("unfunded combined UA reaches NoFeasibleSelection");
        assert!(matches!(
            combined_err.downcast_ref::<PayError>(),
            Some(PayError::NoFeasibleSelection)
        ));
    }

    #[tokio::test]
    #[ignore = "live: funded testnet wallet"]
    async fn nu8_live_testnet_funded() {
        use crate::api::account::{
            derive_unified_address, list_memos, new_account, sapling_only_address, NewAccount,
        };
        use crate::api::coin::{close_pool, release_pool, Coin};
        use crate::api::key::{derive_spending_key, generate_seed};
        use crate::api::pay::{
            broadcast, extract_transaction, prepare, sign_transaction_with_key, PaymentOptions,
        };
        use crate::api::sync::{balance_breakdown, fetch_tx_details, SyncProgress};
        use crate::net::{read_transaction, BroadcastStatus};
        use crate::pay::error::Error as PayError;
        use crate::pay::pool::ALL_POOLS;
        use crate::pay::reserve::OwnInputs;
        use crate::pay::Recipient;
        use crate::sync::{fetch::BlockDownload, synchronize_with};
        use crate::Sink;
        use futures::FutureExt as _;
        use pczt::Pczt;
        use rand::rngs::SysRng;
        use rand_core::{Rng as _, UnwrapErr};
        use zcash_address::unified::{PqP2shReceiver, PqScheme};
        use zcash_keys::address::UnifiedAddress;
        use zcash_keys::encoding::AddressCodec as _;

        struct TempDbGuard {
            path: String,
            cleaned: bool,
        }
        impl TempDbGuard {
            fn new(path: String) -> Self {
                Self {
                    path,
                    cleaned: false,
                }
            }
            fn artifacts(&self) -> [String; 3] {
                [
                    self.path.clone(),
                    format!("{}-wal", self.path),
                    format!("{}-shm", self.path),
                ]
            }
            fn remove_files(&self) -> Result<()> {
                for artifact in self.artifacts() {
                    if let Err(err) = std::fs::remove_file(&artifact) {
                        if err.kind() != std::io::ErrorKind::NotFound {
                            anyhow::bail!("failed to remove temp DB file {artifact}: {err}");
                        }
                    }
                }
                Ok(())
            }
            async fn release_and_remove(&mut self) -> Result<()> {
                let released = release_pool(&self.path, std::time::Duration::from_secs(5)).await;
                close_pool(&self.path);
                let removed = self.remove_files();
                if released && removed.is_ok() {
                    self.cleaned = true;
                }
                removed?;
                anyhow::ensure!(
                    released,
                    "timed out closing SQLCipher pool for {}",
                    self.path
                );
                Ok(())
            }
        }
        impl Drop for TempDbGuard {
            fn drop(&mut self) {
                if self.cleaned {
                    return;
                }
                close_pool(&self.path);
                if let Err(err) = self.remove_files() {
                    eprintln!("TempDbGuard drop cleanup failed: {err:#}");
                }
            }
        }

        #[derive(Clone, Default)]
        struct LiveSyncSink(std::sync::Arc<std::sync::Mutex<Vec<String>>>);
        impl Sink<SyncProgress> for LiveSyncSink {
            async fn send(&self, _value: SyncProgress) {}
            async fn send_error(&self, e: anyhow::Error) {
                self.0
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .push(format!("{e:#}"));
            }
        }
        impl LiveSyncSink {
            fn take_errors(&self) -> Vec<String> {
                std::mem::take(&mut *self.0.lock().unwrap_or_else(|p| p.into_inner()))
            }
        }

        let seed =
            std::env::var("NU8_TESTNET_SEED").expect("set NU8_TESTNET_SEED for live funded test");
        let birthday: u32 = std::env::var("NU8_TESTNET_BIRTHDAY")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(4_726_000);
        let usk = derive_spending_key(1, &seed, None, 0).expect("derive spending key");

        let _ = rustls::crypto::ring::default_provider().install_default();
        let mut connected = None;
        for url in [
            "https://testnet.zec.rocks:443",
            "https://zaino.testnet.unsafe.zec.rocks:443",
        ] {
            if let Ok(ep) = Endpoint::from_shared(url.to_string()) {
                if let Ok(tls) = ep.tls_config(ClientTlsConfig::new().with_enabled_roots()) {
                    if let Ok(channel) = tls.connect().await {
                        connected = Some((url.to_string(), GRPCClient::new(channel)));
                        break;
                    }
                }
            }
        }
        let (url, mut client) = connected.expect("connect to testnet lightwalletd");
        let info = client.lightd_info().await.expect("lightd_info");
        assert_eq!(info.chain_name, "test");
        let tip = u32::try_from(info.block_height).expect("u32 block_height");
        assert!(tip >= 4_726_000, "testnet tip {tip} must be >= NU8");

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock")
            .as_nanos();
        let temp_db_path = |tag: &str| {
            std::env::temp_dir()
                .join(format!(
                    "rlz-nu8-live-{tag}-{}-{nanos}.sqlite",
                    std::process::id()
                ))
                .to_string_lossy()
                .into_owned()
        };
        let random_db_password = || {
            let mut key_bytes = [0u8; 32];
            UnwrapErr(SysRng).fill_bytes(&mut key_bytes);
            hex::encode(key_bytes)
        };

        async fn open_restored_test_wallet(
            db_path: String,
            password: String,
            url: String,
            name: &str,
            key: String,
            birth: u32,
        ) -> (Coin, u32) {
            let coin = Coin {
                coin: 1,
                account: 0,
                db_filepath: db_path.clone(),
                url,
                server_type: 0,
                transport: 0,
                ..Coin::new(None)
            }
            .open_database(db_path, Some(password))
            .await
            .expect("open encrypted temp testnet db");

            let account = new_account(
                &NewAccount {
                    icon: None,
                    name: name.to_string(),
                    restore: true,
                    key,
                    passphrase: None,
                    fingerprint: None,
                    aindex: 0,
                    birth: Some(birth),
                    folder: String::new(),
                    pools: None,
                    use_internal: false,
                    internal: false,
                    ledger: false,
                },
                &coin,
            )
            .await
            .expect("restore testnet account");
            let coin = coin.set_account(account).await.expect("select account");
            (coin, account)
        }

        async fn sync_checked(
            coin: &Coin,
            account: u32,
            target_height: u32,
            sink: &LiveSyncSink,
        ) -> u32 {
            let synced = synchronize_with(
                sink.clone(),
                vec![account],
                target_height,
                10_000,
                100,
                100,
                false,
                coin,
                BlockDownload::default(),
                None,
            )
            .await
            .expect("sync testnet account");
            assert!(
                sink.take_errors().is_empty(),
                "sync must finish without worker errors"
            );
            synced
        }

        let db_path = temp_db_path("funded");
        let sibling_db_path = temp_db_path("sibling");
        let mut db_guard = TempDbGuard::new(db_path.clone());
        let mut sibling_guard = TempDbGuard::new(sibling_db_path.clone());

        let run_result = std::panic::AssertUnwindSafe(async {
            let (coin, account) = open_restored_test_wallet(
                db_path.clone(),
                random_db_password(),
                url.clone(),
                "nu8-live-funded",
                seed.clone(),
                birthday,
            )
            .await;

            let sink = LiveSyncSink::default();
            let tip = sync_checked(&coin, account, tip, &sink).await;
            fetch_tx_details(account, &coin)
                .await
                .expect("fetch_tx_details");

            let bd = balance_breakdown(1, &coin)
                .await
                .expect("balance_breakdown");
            let spendable: u64 = bd.0.iter().map(|b| b.available).sum();
            assert!(
                spendable > 0,
                "NU8_TESTNET_SEED wallet must hold >= 1 confirmed spendable zatoshi"
            );
            let memos = list_memos(&coin).await.expect("list_memos");
            let non_empty_memo_bytes: Vec<(u32, u8, usize)> = memos
                .iter()
                .filter_map(|m| m.memo.as_ref().map(|t| (m.height, m.pool, t.len())))
                .collect();
            println!(
                "Funded NU8 testnet synced to {tip}: spendable={spendable}, pools={:?}, total_memos={}, non_empty_memos={:?}",
                bd.0,
                memos.len(),
                non_empty_memo_bytes
            );

            // Sapling-closed refusal from non-Sapling funds -> Sapling address.
            let (self_ua_str, _) =
                derive_unified_address(1, &seed, None, 0).expect("derive self ua");
            let ztestsapling =
                sapling_only_address(1, &self_ua_str).expect("extract ztestsapling from UA");
            let sapling_opts = PaymentOptions {
                src_pools: ALL_POOLS & !2,
                recipient_pays_fee: false,
                smart_transparent: false,
                confirmations: 1,
                category: None,
                hardware_signing: false,
                external_pczt_signing: false,
            };
            let sapling_err = prepare(
                &[Recipient {
                    address: ztestsapling,
                    amount: 10_000,
                    ..Recipient::default()
                }],
                sapling_opts,
                &coin,
            )
            .await
            .err()
            .expect("non-Sapling -> Sapling at NU8 must fail with SaplingPoolClosed");
            assert!(matches!(
                sapling_err.downcast_ref::<PayError>(),
                Some(PayError::SaplingPoolClosed)
            ));

            // Sibling fresh random Testnet wallet (never a public seed phrase), restored in its
            // own DB to verify real incoming memo decryption on an NU8 Ironwood transaction.
            let sibling_seed = generate_seed().expect("fresh sibling seed");
            let sibling_birth = tip.saturating_sub(2);
            let (sibling_ua_str, _) =
                derive_unified_address(1, &sibling_seed, None, 0).expect("derive sibling ua");
            let sibling_ua = UnifiedAddress::decode(&Network::Test, &sibling_ua_str)
                .expect("decode sibling ua");
            let sibling_taddr = sibling_ua
                .transparent()
                .and_then(|r| r.legacy())
                .expect("sibling UA has legacy transparent receiver")
                .encode(&Network::Test);
            let pq = PqP2shReceiver::from_parts(PqScheme::BONSAI, [0x42; 32]);
            let sibling_orchard_pq = UnifiedAddress::from_pq_p2sh_receiver(
                sibling_ua.orchard().copied(),
                pq,
                None,
                None,
            )
            .encode(&Network::Test);

            let (sibling_coin, sibling_account) = open_restored_test_wallet(
                sibling_db_path.clone(),
                random_db_password(),
                url,
                "nu8-live-sibling",
                sibling_seed,
                sibling_birth,
            )
            .await;

            let send_opts = || PaymentOptions {
                src_pools: ALL_POOLS,
                recipient_pays_fee: false,
                smart_transparent: false,
                confirmations: 1,
                category: None,
                hardware_signing: false,
                external_pczt_signing: false,
            };

            async fn send_and_confirm(
                label: &str,
                address: String,
                user_memo: Option<String>,
                account: u32,
                coin: &Coin,
                usk: &[u8],
                client: &mut GRPCClient,
                sink: &LiveSyncSink,
                send_opts: &impl Fn() -> PaymentOptions,
            ) -> u32 {
                let pkg = {
                    let mut attempts = 0usize;
                    loop {
                        match prepare(
                            &[Recipient {
                                address: address.clone(),
                                amount: 10_000,
                                user_memo: user_memo.clone(),
                                ..Recipient::default()
                            }],
                            send_opts(),
                            coin,
                        )
                        .await
                        {
                            Ok(pkg) => break pkg,
                            Err(e)
                                if attempts < 20
                                    && matches!(
                                        e.downcast_ref::<PayError>(),
                                        Some(PayError::NoFeasibleSelection)
                                    ) =>
                            {
                                attempts += 1;
                                tokio::time::sleep(std::time::Duration::from_secs(15)).await;
                                let latest = client.latest_height().await.expect("latest_height");
                                let _ = sync_checked(coin, account, latest, sink).await;
                            }
                            Err(e) => panic!("{label}: prepare failed: {e:?}"),
                        }
                    }
                };
                let pczt = Pczt::parse(&pkg.pczt).expect("parse pczt");
                assert_eq!(*pczt.global().tx_version(), 6);
                assert_eq!(*pczt.global().consensus_branch_id(), 0x42e1_3092);
                let signed = sign_transaction_with_key(&pkg, coin, usk, None)
                    .await
                    .expect("sign_transaction_with_key");
                let raw = extract_transaction(&signed).await.expect("extract");
                let tx = read_transaction(&raw[..], BranchId::Nu8).expect("read_transaction raw");
                let expected_txid = tx.txid();
                let tip_now = client.latest_height().await.expect("latest_height");
                let out = broadcast(tip_now, &raw, coin, OwnInputs::Required)
                    .await
                    .expect("broadcast");
                assert_eq!(
                    out.status,
                    BroadcastStatus::Accepted,
                    "{label} rejected: {}",
                    out.message
                );
                println!("Broadcast NU8 {label}: txid={expected_txid} msg={}", out.message);

                let mut mined_height = None;
                for _ in 0..24 {
                    if let Ok((h, found_tx)) = client
                        .transaction(&Network::Test, expected_txid.as_ref())
                        .await
                    {
                        if h >= 4_726_000 && h != u32::MAX && found_tx.txid() == expected_txid {
                            mined_height = Some(h);
                            break;
                        }
                    }
                    tokio::time::sleep(std::time::Duration::from_secs(15)).await;
                }
                let mined = mined_height.expect("broadcast tx must confirm on live Testnet");
                println!("Confirmed NU8 {label}: height={mined} txid={expected_txid}");
                mined
            }

            // 1. Live v6 Orchard/Ironwood send on NU8 + incoming memo verification on sibling wallet.
            let expected_memo = format!("NU8 live Ironwood {nanos}");
            let mined1 = send_and_confirm(
                "v6 Ironwood UA",
                sibling_ua_str,
                Some(expected_memo.clone()),
                account,
                &coin,
                &usk,
                &mut client,
                &sink,
                &send_opts,
            )
            .await;

            let _ = sync_checked(&sibling_coin, sibling_account, mined1, &sink).await;
            fetch_tx_details(sibling_account, &sibling_coin)
                .await
                .expect("fetch sibling tx details");
            let sibling_memos = list_memos(&sibling_coin).await.expect("list sibling memos");
            assert!(
                sibling_memos.iter().any(|m| {
                    m.height == mined1
                        && !m.is_user_memo
                        && m.memo.as_deref() == Some(expected_memo.as_str())
                }),
                "expected decrypted incoming NU8 memo at confirmed height {mined1} (count={})",
                sibling_memos.len()
            );

            // 2. Live v6 payment to transparent address on NU8.
            let _ = send_and_confirm(
                "v6 transparent output",
                sibling_taddr,
                None,
                account,
                &coin,
                &usk,
                &mut client,
                &sink,
                &send_opts,
            )
            .await;

            // 3. Live v6 payment to combined UA(Orchard + PQ).
            let _ = send_and_confirm(
                "v6 combined UA(Orchard+PQ)",
                sibling_orchard_pq,
                Some("NU8 combined Orchard+PQ".to_string()),
                account,
                &coin,
                &usk,
                &mut client,
                &sink,
                &send_opts,
            )
            .await;
        })
        .catch_unwind()
        .await;

        let cleanup_sibling = sibling_guard.release_and_remove().await;
        let cleanup_funded = db_guard.release_and_remove().await;
        if let Err(payload) = run_result {
            if let Err(err) = cleanup_sibling {
                eprintln!("sibling temp DB cleanup failed during unwind: {err:#}");
            }
            if let Err(err) = cleanup_funded {
                eprintln!("funded temp DB cleanup failed during unwind: {err:#}");
            }
            std::panic::resume_unwind(payload);
        }
        cleanup_sibling.expect("clean up sibling temp encrypted db");
        cleanup_funded.expect("clean up funded temp encrypted db");
    }
}
