use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, OnceLock};
use std::time::Duration;

use anyhow::Result;
use arti_client::config::TorClientConfigBuilder;
use arti_client::TorClient;
#[cfg(feature = "flutter")]
use flutter_rust_bridge::frb;
use hyper_util::rt::TokioIo;
use sha2::{Digest, Sha256};
use sqlx::pool::PoolConnection;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use sqlx::{ConnectOptions, Sqlite, SqlitePool};
use tokio::sync::{Mutex, OnceCell};
use tonic::transport::{Channel, ClientTlsConfig, Endpoint, Uri};
use tor_rtcompat::PreferredRuntime;
use tower::service_fn;
use zcash_protocol::consensus::{BlockHeight, NetworkUpgrade};
use zcash_protocol::local_consensus::LocalNetwork;

use crate::api::sqlite_log::{self, SQLITE_CANTOPEN};
use crate::db::{
    backfill_diversifier_index, create_schema, migrate_sapling_addresses, put_prop,
    scrub_spending_keys,
};
use crate::lwd::compact_tx_streamer_client::CompactTxStreamerClient;
use crate::net::pir::{PirMode, PrivateLookup};
use crate::net::zebra::ZebraClient;
use crate::net::{bounded, CONNECT_TIMEOUT, TRANSPORT_2_UNSUPPORTED};
use crate::Client;

/// Pings make a connection that went dark fail within the keepalive window instead of waiting
/// out TCP's retransmit backoff. Request/response channels ping fast; `MEMPOOL_KEEP_ALIVE_INTERVAL`
/// is for the long-lived mempool subscription, kept slower than a stock lightwalletd's
/// (grpc-go) 5-minute strike window so a quiet stream is never cut for pinging too often.
#[cfg(not(test))]
const KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(30);
#[cfg(test)]
const KEEP_ALIVE_INTERVAL: Duration = Duration::from_millis(200);

#[cfg(not(test))]
const MEMPOOL_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(310);
#[cfg(test)]
const MEMPOOL_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(2);

#[cfg(not(test))]
const KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(20);
#[cfg(test)]
const KEEP_ALIVE_TIMEOUT: Duration = Duration::from_millis(300);

const TCP_KEEPALIVE: Duration = Duration::from_secs(30);

/// Long enough that the 30 s sync keeps its connections warm instead of reopening them.
const POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(600);

/// Waits between acquire attempts after a code-14 open failure.
const CANTOPEN_RETRY_DELAYS: [Duration; 3] = [
    Duration::from_millis(100),
    Duration::from_millis(500),
    Duration::from_secs(2),
];

pub(crate) struct OpenStats {
    opens: AtomicU64,
    cantopen_failures: AtomicU64,
    recovered_by_retry: AtomicU64,
}

impl OpenStats {
    const fn new() -> Self {
        OpenStats {
            opens: AtomicU64::new(0),
            cantopen_failures: AtomicU64::new(0),
            recovered_by_retry: AtomicU64::new(0),
        }
    }
}

pub(crate) static DB_STATS: OpenStats = OpenStats::new();

/// Process-wide diagnostics of native database opens. `cantopen_failures` and
/// `recovered_by_retry` count acquire attempts; `native_cantopen` counts SQLite's own reports.
pub struct DatabaseStats {
    pub opens: u64,
    pub native_cantopen: u64,
    pub cantopen_failures: u64,
    pub recovered_by_retry: u64,
    pub last_error: Option<String>,
    pub recent: Vec<String>,
    /// Sequence number of the last entry of `recent`.
    pub last_seq: u64,
    pub pools: Vec<PoolStats>,
}

pub struct PoolStats {
    pub id: u64,
    /// The path the wallet was opened with: for the caller to map, never logged by the kit.
    pub path: String,
    pub size: u32,
    pub idle: usize,
}

pub fn database_stats() -> DatabaseStats {
    let (recent, last_seq) = sqlite_log::snapshot_with_seq();
    DatabaseStats {
        opens: DB_STATS.opens.load(Ordering::Relaxed),
        native_cantopen: sqlite_log::native_cantopen(),
        cantopen_failures: DB_STATS.cantopen_failures.load(Ordering::Relaxed),
        recovered_by_retry: DB_STATS.recovered_by_retry.load(Ordering::Relaxed),
        last_error: sqlite_log::last_error(),
        recent,
        last_seq,
        pools: pool_stats(),
    }
}

fn pool_stats() -> Vec<PoolStats> {
    POOLS
        .lock()
        .unwrap()
        .iter()
        .map(|(path, entry)| PoolStats {
            id: entry.id,
            path: path.clone(),
            size: entry.pool.size(),
            idle: entry.pool.num_idle(),
        })
        .collect()
}

/// Retries only `SQLITE_CANTOPEN`; any other error, and the last code-14 one, is returned as is.
pub(crate) async fn acquire_with_retry(
    pool: &SqlitePool,
    stats: &OpenStats,
) -> Result<PoolConnection<Sqlite>> {
    let attempts = CANTOPEN_RETRY_DELAYS.len() + 1;
    let mut failed = 0;
    loop {
        let error = match pool.acquire().await {
            Ok(connection) => {
                record_recovery(failed, stats);
                return Ok(connection);
            }
            Err(error) if is_cantopen(&error) => error,
            Err(error) => return Err(error.into()),
        };
        failed += 1;
        stats.cantopen_failures.fetch_add(1, Ordering::Relaxed);
        let options = pool.connect_options();
        sqlite_log::record(
            SQLITE_CANTOPEN,
            &format!(
                "acquire attempt {failed}/{attempts} failed pool={} size={} idle={}: {error}",
                pool_label(options.get_filename()),
                pool.size(),
                pool.num_idle()
            ),
        );
        match CANTOPEN_RETRY_DELAYS.get(failed - 1) {
            Some(delay) => tokio::time::sleep(*delay).await,
            None => return Err(error.into()),
        }
    }
}

fn record_recovery(failed: usize, stats: &OpenStats) {
    if failed == 0 {
        return;
    }
    stats.recovered_by_retry.fetch_add(1, Ordering::Relaxed);
    sqlite_log::record(
        SQLITE_CANTOPEN,
        &format!("acquire recovered after {failed} failed attempts"),
    );
}

fn is_cantopen(error: &sqlx::Error) -> bool {
    matches!(error, sqlx::Error::Database(e)
        if e.code().is_some_and(|code| code.parse() == Ok(SQLITE_CANTOPEN)))
}

#[cfg_attr(feature = "flutter", frb(dart_metadata = ("freezed")))]
#[derive(Clone)]
pub struct Coin {
    pub coin: u8,
    pub account: u32,
    pub db_filepath: String,
    pub url: String,
    pub server_type: u8,
    /// Transport: 0 = direct, 1 = Tor (arti), 3 = external proxy (uses `proxy`).
    /// 2 (formerly Nym) is rejected; nym support was removed.
    pub transport: u8,
    /// Optional external proxy URL: socks5://, socks5h://, http://, https://.
    /// Empty string means a direct connection.
    pub proxy: String,
    pub private_lookup: PrivateLookup,
}

pub(crate) fn network_from_coin(coin: u8) -> Network {
    match coin {
        0 => Network::Main,
        1 => Network::Test,
        2 => Network::Regtest(
            LocalNetwork::new(&[
                (NetworkUpgrade::Nu6_2, BlockHeight::from_u32(1)),
                (NetworkUpgrade::Nu6_3, BlockHeight::from_u32(250)),
            ])
            .expect("the heights are in activation order"),
        ),
        3 => {
            // ZSA regtest: the ZSA protocol active, no Ironwood (NU6.3 not active).
            // Orchard protocol V2 with cross-address transfers enabled.
            Network::ZsaRegtest(
                LocalNetwork::new(&[
                    (NetworkUpgrade::Nu6_2, BlockHeight::from_u32(1)),
                    (NetworkUpgrade::Zsa, BlockHeight::from_u32(1)),
                ])
                .expect("the heights are in activation order"),
            )
        }
        _ => Network::Main,
    }
}

impl Coin {
    pub async fn open_database(
        self,
        db_filepath: String,
        password: Option<String>,
    ) -> Result<Coin> {
        let key_pragma = password.as_deref().map(password_key_pragma);
        self.open_with_key_pragma(db_filepath, key_pragma).await
    }

    /// SQLCipher raw key: exactly 32 bytes, taken verbatim with no KDF.
    /// Any other length would be silently treated as a passphrase instead.
    pub async fn open_database_with_key(
        self,
        db_filepath: String,
        db_key: Option<Vec<u8>>,
    ) -> Result<Coin> {
        if let Some(key) = db_key.as_ref() {
            anyhow::ensure!(key.len() == 32, "database key must be 32 bytes");
        }
        // The blob literal must be quoted: PRAGMA takes a name or string here, and SQLCipher
        // matches `x'<hex>'` only after the quotes are stripped. Hex needs no escaping.
        let key_pragma = db_key.map(|k| format!("\"x'{}'\"", hex::encode(k)));
        self.open_with_key_pragma(db_filepath, key_pragma).await
    }

    async fn open_with_key_pragma(
        self,
        db_filepath: String,
        key_pragma: Option<String>,
    ) -> Result<Coin> {
        let network = self.network();

        let hint_coin = if self.coin != 0 {
            Some(self.coin)
        } else {
            None
        };
        let pool = open_pool(&db_filepath, &key_pragma, hint_coin).await?;
        let mut connection = acquire_with_retry(&pool, &DB_STATS).await?;

        let mut default_coin = self.coin;
        if default_coin == 2 && self.db_filepath.to_lowercase().contains("zsa") {
            default_coin = 3;
        }
        let coin = crate::db::get_prop(&mut connection, "coin")
            .await?
            .unwrap_or(default_coin.to_string());
        let coin = coin.parse::<u8>()?;
        self.private_lookup
            .check_network(&network_from_coin(coin))?;
        let account = crate::db::get_prop(&mut connection, "account")
            .await?
            .unwrap_or("0".to_string());
        let account = account.parse::<u32>()?;

        migrate_sapling_addresses(&network, &mut connection).await?;
        backfill_diversifier_index(&mut connection).await?;
        scrub_spending_keys(&mut connection).await?;

        Ok(Coin {
            coin,
            db_filepath,
            account,
            ..self
        })
    }

    pub fn get_name(&self) -> &'static str {
        match self.coin {
            0 => "mainnet",
            1 => "testnet",
            2 => "regnet",
            3 => "zsa",
            _ => unimplemented!(),
        }
    }

    pub(crate) fn network(&self) -> Network {
        network_from_coin(self.coin)
    }

    pub(crate) fn get_pool(&self) -> Result<SqlitePool> {
        let pools = POOLS.lock().unwrap();
        // Never panic here: the guard would poison `POOLS` for every wallet.
        let entry = pools
            .get(&self.db_filepath)
            .ok_or_else(|| anyhow::anyhow!("Database not opened"))?;
        Ok(entry.pool.clone())
    }

    pub(crate) async fn get_connection(&self) -> Result<PoolConnection<Sqlite>> {
        let pool = self.get_pool()?;
        let start = std::time::Instant::now();
        let result = acquire_with_retry(&pool, &DB_STATS).await;
        let elapsed = start.elapsed();
        if elapsed > std::time::Duration::from_secs(2) {
            tracing::warn!(
                "slow pool acquire took {:?} (size={}, idle={})",
                elapsed,
                pool.size(),
                pool.num_idle()
            );
        }
        result
    }

    #[cfg_attr(feature = "flutter", frb)]
    pub async fn set_account(self, account: u32) -> Result<Self> {
        let mut conn = self.get_connection().await?;
        put_prop(&mut *conn, "account", &account.to_string()).await?;
        Ok(Coin { account, ..self })
    }

    #[cfg_attr(feature = "flutter", frb(sync))]
    pub fn set_transport(self, transport: u8) -> Result<Coin> {
        if transport == 2 {
            anyhow::bail!(TRANSPORT_2_UNSUPPORTED);
        }
        Ok(Coin { transport, ..self })
    }

    #[cfg_attr(feature = "flutter", frb(sync))]
    pub fn set_lwd(self, server_type: u8, url: String) -> Result<Self> {
        Ok(Coin {
            url,
            server_type,
            ..self
        })
    }

    #[cfg_attr(feature = "flutter", frb(sync))]
    pub fn set_proxy(self, proxy: String) -> Result<Self> {
        Ok(Coin { proxy, ..self })
    }

    /// Ends every public lookup still running on another copy of this wallet.
    pub fn set_private_lookup(self, mode: PirMode, server: String) -> Result<Self> {
        let private_lookup = self
            .private_lookup
            .changed(&self.network(), mode, &server)?;
        Ok(Coin {
            private_lookup,
            ..self
        })
    }

    /// Rejects, without touching the network, every server configuration `connect` would reject.
    pub fn check_server(&self) -> Result<()> {
        self.server_target(KEEP_ALIVE_INTERVAL).map(|_| ())
    }

    pub(crate) async fn client(&self) -> Result<Client> {
        self.connect(KEEP_ALIVE_INTERVAL).await
    }

    /// Like `client()`, but pings at `MEMPOOL_KEEP_ALIVE_INTERVAL` — slow enough that a stock
    /// lightwalletd never strikes the long-lived, mostly-quiet mempool subscription for it.
    pub(crate) async fn mempool_client(&self) -> Result<Client> {
        self.connect(MEMPOOL_KEEP_ALIVE_INTERVAL).await
    }

    fn server_target(&self, ping_interval: Duration) -> Result<ServerTarget> {
        // Refused by scheme so a nym:// URL never reaches tonic, which would connect
        // in the clear. The URL stays out of the error: it may carry credentials.
        if crate::net::is_nym_url(&self.url) {
            anyhow::bail!("refusing nym service address: nym support was removed");
        }

        if self.transport == 2 {
            anyhow::bail!(TRANSPORT_2_UNSUPPORTED);
        }

        match self.server_type {
            0 => Ok(ServerTarget::Lightwalletd(lightwalletd_endpoint(
                &self.url,
                ping_interval,
            )?)),
            1 => Ok(ServerTarget::Zebra(ZebraClient::new(
                &self.network(),
                &self.url,
                self.transport,
                &self.proxy,
            )?)),
            other => anyhow::bail!("unknown server type {other}"),
        }
    }

    async fn connect(&self, ping_interval: Duration) -> Result<Client> {
        match self.server_target(ping_interval)? {
            // lightwalletd (gRPC): transport chosen explicitly by the enum.
            ServerTarget::Lightwalletd(endpoint) => {
                let connect = async {
                    Ok::<_, anyhow::Error>(match self.transport {
                        1 => connect_over_tor(endpoint, &self.url).await?,
                        3 if !self.proxy.is_empty() => {
                            connect_over_proxy(endpoint, &self.url, &self.proxy).await?
                        }
                        _ => endpoint.connect().await?,
                    })
                };
                let channel = bounded("connect", CONNECT_TIMEOUT, connect).await?;
                let client = CompactTxStreamerClient::new(channel);
                Ok(Box::new(client) as Client)
            }
            ServerTarget::Zebra(client) => Ok(Box::new(client) as Client),
        }
    }
}

/// What `connect` dials, resolved from the configuration alone.
enum ServerTarget {
    Lightwalletd(Endpoint),
    Zebra(ZebraClient),
}

/// Pings make a connection that went dark fail within the keepalive window instead of TCP's
/// retransmit backoff. The interval is the caller's: a stock lightwalletd (grpc-go) cuts a client
/// that pings faster than every 5 min on a stream it is not writing to.
fn lightwalletd_endpoint(url: &str, ping_interval: Duration) -> Result<Endpoint> {
    let mut endpoint = Endpoint::from_shared(url.to_string())?
        .http2_keep_alive_interval(ping_interval)
        .keep_alive_timeout(KEEP_ALIVE_TIMEOUT)
        .tcp_keepalive(Some(TCP_KEEPALIVE));
    if url.starts_with("https") {
        endpoint = endpoint.tls_config(ClientTlsConfig::new().with_enabled_roots())?;
    }
    Ok(endpoint)
}

/// `min_connections` stays 0: with 1 the reaper reopens the last idle connection on its own,
/// outside any retry and uncounted.
fn pool_options(stats: &'static OpenStats) -> SqlitePoolOptions {
    SqlitePoolOptions::new()
        .max_connections(5)
        .idle_timeout(POOL_IDLE_TIMEOUT)
        .max_lifetime(None)
        .after_connect(move |_, _| {
            Box::pin(async move {
                stats.opens.fetch_add(1, Ordering::Relaxed);
                Ok(())
            })
        })
}

#[cfg(unix)]
type FileId = (u64, u64);
#[cfg(not(unix))]
type FileId = std::time::SystemTime;

fn file_id(path: &str) -> Option<FileId> {
    let metadata = std::fs::metadata(path).ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some((metadata.dev(), metadata.ino()))
    }
    #[cfg(not(unix))]
    {
        metadata.created().ok()
    }
}

fn key_digest(key_pragma: &Option<String>) -> [u8; 32] {
    Sha256::digest(key_pragma.as_deref().unwrap_or("").as_bytes()).into()
}

struct OpenPool {
    pool: SqlitePool,
    key_digest: [u8; 32],
    file_id: Option<FileId>,
    /// Names the pool in log entries in place of its path.
    id: u64,
    /// Exactly what SQLite was handed, so its own messages map back to the pool.
    sqlite_path: PathBuf,
}

impl OpenPool {
    fn new(pool: SqlitePool, key_digest: [u8; 32], db_filepath: &str) -> Self {
        OpenPool {
            sqlite_path: pool.connect_options().get_filename().to_path_buf(),
            pool,
            key_digest,
            file_id: file_id(db_filepath),
            id: POOL_SEQ.fetch_add(1, Ordering::Relaxed),
        }
    }

    /// Never serves a pool bound to a deleted or replaced file, or opened with another key.
    fn serves(&self, key_digest: &[u8; 32], db_filepath: &str) -> bool {
        !self.pool.is_closed()
            && self.key_digest == *key_digest
            && self.file_id.is_some()
            && file_id(db_filepath) == self.file_id
    }
}

static OPEN_LOCK: Mutex<()> = Mutex::const_new(());
static POOL_SEQ: AtomicU64 = AtomicU64::new(0);

/// Serialised, so parallel opens of one file share a pool instead of each building its own.
async fn open_pool(
    db_filepath: &str,
    key_pragma: &Option<String>,
    hint_coin: Option<u8>,
) -> Result<SqlitePool> {
    let _open = OPEN_LOCK.lock().await;
    let key_digest = key_digest(key_pragma);
    if let Some(pool) = reusable_pool(db_filepath, &key_digest) {
        return Ok(pool);
    }
    let pool = try_open(db_filepath, key_pragma, hint_coin).await?;
    let entry = OpenPool::new(pool.clone(), key_digest, db_filepath);
    POOLS.lock().unwrap().insert(db_filepath.to_string(), entry);
    Ok(pool)
}

/// Never blocks: SQLite's log callback reaches it.
pub(crate) fn pool_label(path: &Path) -> String {
    pool_match(path).0
}

/// The pool label and, for a matched pool, the path SQLite was handed. Never blocks.
pub(crate) fn pool_match(path: &Path) -> (String, Option<PathBuf>) {
    let Ok(pools) = POOLS.try_lock() else {
        return ("busy".to_string(), None);
    };
    let same_file = |(key, entry): &(&String, &OpenPool)| {
        Path::new(key.as_str()) == path || entry.sqlite_path == path
    };
    let same_name = |(key, _): &(&String, &OpenPool)| {
        path.file_name().is_some() && Path::new(key.as_str()).file_name() == path.file_name()
    };
    let found = pools
        .iter()
        .find(same_file)
        .map(|(_, e)| (e, ""))
        .or_else(|| pools.iter().find(same_name).map(|(_, e)| (e, "-otherdir")));
    match found {
        Some((entry, suffix)) => (
            format!("pool{}{suffix}", entry.id),
            Some(entry.sqlite_path.clone()),
        ),
        None => ("unregistered".to_string(), None),
    }
}

fn reusable_pool(db_filepath: &str, key_digest: &[u8; 32]) -> Option<SqlitePool> {
    let pools = POOLS.lock().unwrap();
    let entry = pools.get(db_filepath)?;
    entry
        .serves(key_digest, db_filepath)
        .then(|| entry.pool.clone())
}

async fn try_open(
    db_filepath: &str,
    key_pragma: &Option<String>,
    hint_coin: Option<u8>,
) -> Result<SqlitePool> {
    let options = get_connect_options(sqlite_path(db_filepath), key_pragma);
    let pool = pool_options(&DB_STATS).connect_lazy_with(options);

    let mut connection = acquire_with_retry(&pool, &DB_STATS).await?;
    create_schema(&mut connection).await?;
    if sqlx::query("SELECT 1 FROM sqlite_master WHERE type='table' AND name='props'")
        .fetch_optional(&mut *connection)
        .await?
        .is_some()
    {
        let coin_value = if let Some(coin) = hint_coin {
            coin.to_string()
        } else {
            let testnet = db_filepath.contains("testnet");
            let zsa = db_filepath.contains("zsa");
            let regtest = db_filepath.contains("regtest");
            if testnet {
                "1"
            } else if zsa {
                "3"
            } else if regtest {
                "2"
            } else {
                "0"
            }
            .to_string()
        };
        crate::db::put_prop(&mut connection, "coin", &coin_value).await?;
    }

    Ok(pool)
}

async fn build_tor(directory: &str) -> anyhow::Result<Arc<TorClient<PreferredRuntime>>> {
    let config = TorClientConfigBuilder::from_directories(directory, directory).build()?;
    let tor_client = TorClient::create_bootstrapped(config).await?;
    Ok(tor_client)
}

async fn connect_over_tor(endpoint: Endpoint, url: &str) -> anyhow::Result<Channel> {
    let uri = url.parse::<Uri>()?;

    let host = uri
        .host()
        .ok_or_else(|| anyhow::anyhow!("no host"))?
        .to_string();
    let port = uri.port_u16().unwrap_or_else(|| {
        if uri.scheme_str() == Some("https") {
            443
        } else {
            80
        }
    });

    let connector = service_fn(move |_dst| {
        let host = host.clone();
        async move {
            let tor_client = get_tor_client().await?;

            let stream = tor_client
                .connect((host.as_str(), port))
                .await
                .map_err(std::io::Error::other)?;
            // Convert to a type that implements hyper::rt::Read + Write
            let compat_stream = TokioIo::new(stream);
            Ok::<_, anyhow::Error>(compat_stream)
        }
    });

    Ok(endpoint.connect_with_connector(connector).await?)
}

/// Build a tonic Channel to `url` whose TCP connection is established through an
/// external proxy. Supports socks5://, socks5h://, http:// and https:// proxies.
async fn connect_over_proxy(endpoint: Endpoint, url: &str, proxy: &str) -> anyhow::Result<Channel> {
    let uri = url.parse::<Uri>()?;
    let host = uri
        .host()
        .ok_or_else(|| anyhow::anyhow!("no host"))?
        .to_string();
    let port = uri.port_u16().unwrap_or_else(|| {
        if uri.scheme_str() == Some("https") {
            443
        } else {
            80
        }
    });

    let proxy = proxy.to_string();
    let connector = service_fn(move |_dst| {
        let host = host.clone();
        let proxy = proxy.clone();
        async move {
            let stream = open_proxied_stream(&proxy, &host, port).await?;
            let compat_stream = TokioIo::new(stream);
            Ok::<_, anyhow::Error>(compat_stream)
        }
    });

    Ok(endpoint.connect_with_connector(connector).await?)
}

/// Open a TCP stream to (`target_host`, `target_port`) through `proxy`.
/// Returns a tokio stream usable as the transport for a single connection.
pub(crate) async fn open_proxied_stream(
    proxy: &str,
    target_host: &str,
    target_port: u16,
) -> anyhow::Result<tokio::net::TcpStream> {
    let puri = proxy.parse::<Uri>()?;
    let scheme = puri.scheme_str().unwrap_or("").to_lowercase();
    let phost = puri
        .host()
        .ok_or_else(|| anyhow::anyhow!("proxy has no host"))?;
    let pport = puri.port_u16().unwrap_or(match scheme.as_str() {
        "socks5" | "socks5h" => 1080,
        "https" => 443,
        _ => 8080,
    });

    match scheme.as_str() {
        // socks5h => resolve the target hostname *at the proxy* (remote DNS).
        // This is what allows .onion addresses to work and prevents DNS leaks,
        // so it is the recommended scheme for Tor.
        "socks5h" => {
            let stream = tokio_socks::tcp::Socks5Stream::connect(
                (phost, pport),
                // Passing a &str target makes tokio-socks send the hostname to
                // the proxy as a SOCKS5 DOMAINNAME request (proxy-side DNS).
                (target_host, target_port),
            )
            .await?;
            Ok(stream.into_inner())
        }
        // socks5 => resolve the target hostname locally and send the IP to the
        // proxy. We resolve here explicitly so the distinction from socks5h is
        // honoured even though tokio-socks would otherwise defer to the proxy.
        "socks5" => {
            let mut addrs = tokio::net::lookup_host((target_host, target_port)).await?;
            let target_addr = addrs
                .next()
                .ok_or_else(|| anyhow::anyhow!("could not resolve {target_host}"))?;
            let stream =
                tokio_socks::tcp::Socks5Stream::connect((phost, pport), target_addr).await?;
            Ok(stream.into_inner())
        }
        "http" | "https" => http_connect_tunnel(phost, pport, target_host, target_port).await,
        other => anyhow::bail!("unsupported proxy scheme: {other}"),
    }
}

/// Establish an HTTP CONNECT tunnel through an http(s) proxy and return the
/// raw TCP stream (post-handshake) ready for TLS/HTTP2 to run over.
async fn http_connect_tunnel(
    proxy_host: &str,
    proxy_port: u16,
    target_host: &str,
    target_port: u16,
) -> anyhow::Result<tokio::net::TcpStream> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut stream = tokio::net::TcpStream::connect((proxy_host, proxy_port)).await?;
    let req = format!(
        "CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n",
        host = target_host,
        port = target_port
    );
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    // Read until we have the full status line + headers (terminated by \r\n\r\n).
    let mut buf = Vec::with_capacity(256);
    let mut tmp = [0u8; 256];
    loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            anyhow::bail!("proxy closed connection during CONNECT");
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        if buf.len() > 8192 {
            anyhow::bail!("CONNECT response headers too large");
        }
    }

    let head = String::from_utf8_lossy(&buf);
    let status_line = head.lines().next().unwrap_or("");
    // Expect "HTTP/1.1 200 ..." (any 2xx is acceptable).
    let ok = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse::<u16>().ok())
        .map(|c| (200..300).contains(&c))
        .unwrap_or(false);
    if !ok {
        anyhow::bail!("proxy CONNECT failed: {status_line}");
    }
    Ok(stream)
}

#[cfg(test)]
pub(crate) fn local_network_with_nu8(nu8: u32) -> Network {
    Network::Regtest(
        LocalNetwork::new(&[
            (NetworkUpgrade::Nu6_2, BlockHeight::from_u32(1)),
            (NetworkUpgrade::Nu6_3, BlockHeight::from_u32(250)),
            (NetworkUpgrade::Nu8, BlockHeight::from_u32(nu8)),
        ])
        .expect("the heights are in activation order"),
    )
}

impl Coin {
    #[cfg_attr(feature = "flutter", frb(sync))]
    pub fn new(default_coin: Option<u8>) -> Self {
        Coin {
            coin: default_coin.unwrap_or(0),
            account: 0,
            db_filepath: String::new(),
            server_type: 0,
            url: String::new(),
            transport: 0,
            proxy: String::new(),
            private_lookup: PrivateLookup::default(),
        }
    }
}

/// SQLite resolves every symlink in the path itself (lstat+readlink); a resolved path skips that walk.
#[cfg(unix)]
fn sqlite_path(db_filepath: &str) -> PathBuf {
    let input = Path::new(db_filepath);
    let (Some(parent), Some(name)) = (input.parent(), input.file_name()) else {
        return PathBuf::from(db_filepath);
    };
    match std::fs::canonicalize(parent) {
        Ok(directory) => resolved_or_input(directory.join(name), db_filepath),
        Err(_) => PathBuf::from(db_filepath),
    }
}

#[cfg(not(unix))]
fn sqlite_path(db_filepath: &str) -> PathBuf {
    PathBuf::from(db_filepath)
}

/// sqlx refuses a filename that is not UTF-8.
#[cfg(unix)]
fn resolved_or_input(resolved: PathBuf, input: &str) -> PathBuf {
    if resolved.to_str().is_some() {
        resolved
    } else {
        PathBuf::from(input)
    }
}

pub(crate) fn password_key_pragma(password: &str) -> String {
    format!("'{}'", password.replace('\'', "''"))
}

pub(crate) fn get_connect_options(
    db_filepath: impl AsRef<Path>,
    key_pragma: &Option<String>,
) -> SqliteConnectOptions {
    let options = SqliteConnectOptions::new()
        .filename(db_filepath)
        .create_if_missing(true)
        .disable_statement_logging();
    match key_pragma {
        Some(key) => options.pragma("key", key.clone()),
        None => options,
    }
}

pub(crate) use zcash_trees::network::Network;

pub async fn init_datadir(directory: &str) -> Result<()> {
    let _ = DATADIR.set(directory.to_string());

    // Set the Sapling parameters directory relative to the data directory.
    // On mobile platforms (Android, iOS) the HOME env var is not set,
    // which breaks zcash_proofs::default_params_folder().  Doing it
    // unconditionally keeps the path consistent across all platforms.
    {
        let sapling_dir = std::path::PathBuf::from(directory).join(".zcash-params");
        crate::api::sapling::set_sapling_params_dir(sapling_dir);
    }

    Ok(())
}

pub async fn get_tor_client() -> anyhow::Result<Arc<TorClient<PreferredRuntime>>> {
    let data_dir = {
        let data_dir = DATADIR.get().expect("Data dir should have been set");
        data_dir.clone()
    };
    let tor = TOR.get_or_try_init(|| build_tor(&data_dir)).await?;
    Ok(tor.clone())
}

pub static TOR: OnceCell<Arc<TorClient<PreferredRuntime>>> = OnceCell::const_new();
pub static DATADIR: OnceLock<String> = OnceLock::new();
static POOLS: LazyLock<std::sync::Mutex<HashMap<String, OpenPool>>> =
    LazyLock::new(|| std::sync::Mutex::new(HashMap::new()));

pub fn close_pool(db_filepath: &str) {
    let mut pools = POOLS.lock().unwrap();
    pools.remove(db_filepath);
    // Dropping the SqlitePool closes all connections, releasing file handles
}

/// Closes the pool of `db_filepath` so its files can be deleted; false when connections were still in
/// use after `timeout`. The entry stays: a late call finds a closed pool and fails, and the next open
/// replaces it.
pub async fn release_pool(db_filepath: &str, timeout: Duration) -> bool {
    let Some(pool) = POOLS
        .lock()
        .unwrap()
        .get(db_filepath)
        .map(|entry| entry.pool.clone())
    else {
        return true;
    };
    tokio::time::timeout(timeout, pool.close()).await.is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::sqlite_probe;
    use sqlx::sqlite::SqliteJournalMode;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    /// TEST-NET-3: unroutable, so a regressed guard fails with a connection
    /// error whose text lacks the sentinel instead of quietly passing.
    const UNROUTABLE: &str = "https://203.0.113.1:9067";

    /// Reads one HTTP/2 frame header + payload, returning the frame type. `None` once the
    /// connection is closed.
    async fn read_h2_frame(stream: &mut TcpStream) -> Option<u8> {
        let mut header = [0u8; 9];
        stream.read_exact(&mut header).await.ok()?;
        let len = ((header[0] as usize) << 16) | ((header[1] as usize) << 8) | header[2] as usize;
        let frame_type = header[3];
        let mut payload = vec![0u8; len];
        stream.read_exact(&mut payload).await.ok()?;
        Some(frame_type)
    }

    /// A loopback HTTP/2 server that completes the preface/SETTINGS handshake and then goes
    /// silent forever, counting PING frames (type 0x6) it receives afterwards. Simulates a
    /// connection that established fine and then went dark mid-stream.
    async fn silent_h2_server() -> (String, Arc<AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback listener");
        let port = listener.local_addr().expect("local addr").port();
        let pings = Arc::new(AtomicUsize::new(0));
        let pings_for_server = pings.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let pings = pings_for_server.clone();
                tokio::spawn(async move {
                    let mut preface = [0u8; 24];
                    if stream.read_exact(&mut preface).await.is_err() {
                        return;
                    }
                    if read_h2_frame(&mut stream).await.is_none() {
                        return; // client SETTINGS
                    }
                    // Empty SETTINGS frame, then a SETTINGS ACK — completes the handshake.
                    if stream
                        .write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0])
                        .await
                        .is_err()
                    {
                        return;
                    }
                    if stream
                        .write_all(&[0, 0, 0, 4, 1, 0, 0, 0, 0])
                        .await
                        .is_err()
                    {
                        return;
                    }
                    while let Some(frame_type) = read_h2_frame(&mut stream).await {
                        if frame_type == 0x6 {
                            pings.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                });
            }
        });
        (format!("http://127.0.0.1:{port}"), pings)
    }

    fn coin_with(url: &str, transport: u8) -> Coin {
        Coin {
            coin: 0,
            account: 0,
            db_filepath: String::new(),
            url: url.to_string(),
            server_type: 0,
            transport,
            ..Coin::new(None)
        }
    }

    fn coin_on(server_type: u8, url: &str) -> Coin {
        Coin {
            server_type,
            ..coin_with(url, 0)
        }
    }

    #[test]
    fn check_server_well_formed_urls_accepts_both_server_types() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        for server_type in [0, 1] {
            coin_on(server_type, "https://zec.rocks:443")
                .check_server()
                .expect("a well-formed URL");
        }
    }

    #[test]
    fn check_server_malformed_url_rejects_both_server_types() {
        for server_type in [0, 1] {
            assert!(
                coin_on(server_type, "not a url").check_server().is_err(),
                "server type {server_type}"
            );
        }
    }

    #[test]
    fn check_server_unknown_server_type_is_rejected() {
        let err = coin_on(2, "https://zec.rocks:443")
            .check_server()
            .expect_err("server type 2")
            .to_string();
        assert!(err.contains("server type 2"), "{err}");
    }

    #[test]
    fn check_server_malformed_nym_url_is_rejected() {
        assert!(coin_on(0, "nym://not-a-recipient").check_server().is_err());
    }

    #[test]
    fn check_server_well_formed_nym_url_is_rejected_on_direct_and_tor() {
        const ADDR: &str = "BbTPrU1gNTsPiieXdC58xkp5QFSHhUUM98BP1Rm2adf9.GKiGLNQB116YszFwbuweeL2GsrfpHpuUzq6JuqFQ8EEE@ZXSDhRTKU5HgMpH8ma78FftvLiKyZ6jWL1e2U7GD7gQ";
        for transport in [0, 1] {
            let err = coin_with(UNROUTABLE, 0)
                .set_lwd(0, format!("nym://{ADDR}"))
                .and_then(|coin| coin.set_transport(transport))
                .expect("set_lwd and set_transport accept these values")
                .check_server()
                .expect_err("a nym:// URL must be rejected")
                .to_string();
            assert!(
                err.contains("refusing nym service address"),
                "transport {transport}: {err}"
            );
        }
    }

    #[tokio::test]
    async fn client_refuses_malformed_nym_url_instead_of_handing_it_to_tonic() {
        for url in [
            "nym://not-a-recipient/path?api_key=SECRET",
            "NYM://user:SECRET@not-a-recipient",
            "NyM://not-a-recipient/SECRET",
        ] {
            let err = coin_with(url, 0)
                .client()
                .await
                .err()
                .expect("a malformed nym address must be rejected");
            let err = format!("{err:#}");
            assert!(err.contains("nym"), "{url}: {err}");
            assert!(!err.contains("SECRET"), "{url}: {err}");
        }
    }

    #[tokio::test]
    async fn client_rejects_transport_2_when_nym_is_off() {
        let err = coin_with(UNROUTABLE, 2)
            .client()
            .await
            .err()
            .expect("transport 2 must be rejected")
            .to_string();
        assert!(err.contains("nym"), "{err}");
        assert!(err.contains("transport 2"), "{err}");
    }

    #[test]
    fn set_transport_rejects_2_when_nym_is_off() {
        let err = coin_with(UNROUTABLE, 0)
            .set_transport(2)
            .err()
            .expect("transport 2 must be rejected")
            .to_string();
        assert!(err.contains("nym"), "{err}");
        assert!(err.contains("transport 2"), "{err}");
    }

    #[tokio::test]
    async fn client_fails_within_the_keepalive_window_when_the_server_goes_silent_mid_stream() {
        let (url, pings) = silent_h2_server().await;
        let mut client = coin_with(&url, 0)
            .client()
            .await
            .expect("connecting to a live (if silent) server must succeed");

        let result = tokio::time::timeout(Duration::from_secs(5), client.latest_height())
            .await
            .expect(
                "the RPC must fail on its own within the keepalive window, nothing else aborts it",
            );

        assert!(
            result.is_err(),
            "a connection that never answers must not succeed"
        );
        assert!(
            pings.load(Ordering::SeqCst) >= 1,
            "the client must have pinged the silent server"
        );
    }

    /// `()` already implements `Sink<T>`, but only for `T: Debug` — `MempoolMsg` is not, so a
    /// minimal no-op stands in here instead of widening that derive elsewhere.
    #[derive(Clone)]
    struct NoopMempoolSink;

    impl crate::Sink<crate::api::mempool::MempoolMsg> for NoopMempoolSink {
        async fn send(&self, _value: crate::api::mempool::MempoolMsg) {}
        async fn send_error(&self, _error: anyhow::Error) {}
    }

    #[tokio::test]
    async fn observe_mempool_keeps_a_quiet_stream_unpinged_within_the_keepalive_window() {
        use crate::api::mempool::observe_mempool;
        use crate::api::sync::file_backed_coin;
        use tokio_util::sync::CancellationToken;

        let (url, pings) = silent_h2_server().await;
        let coin = Coin {
            url,
            transport: 0,
            ..file_backed_coin().await
        };
        let token = CancellationToken::new();

        let result = tokio::time::timeout(
            Duration::from_millis(700),
            observe_mempool(NoopMempoolSink, token.clone(), &coin),
        )
        .await;

        assert!(
            result.is_err(),
            "a quiet mempool stream must still be waiting, not pinged off within the window"
        );
        assert_eq!(
            pings.load(Ordering::SeqCst),
            0,
            "the mempool channel must not have pinged yet"
        );
    }

    fn unique_temp_path(tag: &str) -> std::path::PathBuf {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock before epoch")
            .as_nanos();
        std::env::temp_dir().join(format!(
            "rlz-pool-{tag}-{}-{nanos}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ))
    }

    fn unique_db_path(tag: &str) -> String {
        format!("{}.sqlite3", unique_temp_path(tag).display())
    }

    fn pool_id(path: &str) -> Option<u64> {
        POOLS.lock().unwrap().get(path).map(|entry| entry.id)
    }

    async fn open_with_key(path: &str, key: u8) -> Result<Coin> {
        Coin::new(None)
            .open_database_with_key(path.to_string(), Some(vec![key; 32]))
            .await
    }

    fn lazy_pool(path: &str, stats: &'static OpenStats) -> SqlitePool {
        pool_options(stats).connect_lazy_with(get_connect_options(path, &None))
    }

    /// `busy` only means another test holds the registry right now, so sample again.
    fn settled_label(path: &Path) -> String {
        for _ in 0..5000 {
            let label = pool_label(path);
            if label != "busy" {
                return label;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        panic!("the pool registry stayed locked")
    }

    fn register(path: &str, pool: &SqlitePool) -> u64 {
        let entry = OpenPool::new(pool.clone(), key_digest(&None), path);
        let id = entry.id;
        POOLS.lock().unwrap().insert(path.to_string(), entry);
        id
    }

    fn database_code(error: &anyhow::Error) -> Option<String> {
        match error.downcast_ref::<sqlx::Error>() {
            Some(sqlx::Error::Database(e)) => e.code().map(|code| code.into_owned()),
            _ => None,
        }
    }

    #[tokio::test]
    async fn open_database_private_lookup_on_a_testnet_database_is_refused() {
        let path = unique_db_path("private_lookup_testnet");
        Coin::new(Some(1))
            .open_database(path.clone(), None)
            .await
            .expect("create a testnet database");
        // The caller believes it is Mainnet; the database knows better.
        let mainnet = Coin::new(Some(0));
        let private = mainnet
            .clone()
            .set_private_lookup(PirMode::Always, "https://pir.example".to_string())
            .expect("valid on Mainnet");

        assert!(private.open_database(path.clone(), None).await.is_err());
        assert!(mainnet.open_database(path, None).await.is_ok());
    }

    #[tokio::test]
    async fn open_with_key_pragma_same_path_and_key_reuses_the_pool() {
        let path = unique_db_path("reuse");
        open_with_key(&path, 1).await.expect("first open");
        let first = pool_id(&path);

        open_with_key(&path, 1).await.expect("second open");

        assert!(first.is_some());
        assert_eq!(first, pool_id(&path));
    }

    #[tokio::test]
    async fn open_with_key_pragma_different_key_does_not_reuse_the_pool() {
        let path = unique_db_path("rekey");
        open_with_key(&path, 1)
            .await
            .expect("open with the first key");
        let stored = pool_id(&path);

        let Err(error) = open_with_key(&path, 2).await else {
            panic!("another key must not be served the open pool")
        };

        assert_eq!(Some("26".to_string()), database_code(&error), "{error:#}");
        assert_eq!(stored, pool_id(&path));

        // Same file, no content yet: the other key opens it, so only the key check can refuse.
        std::fs::File::create(&path).expect("truncate the database file");
        open_with_key(&path, 2)
            .await
            .expect("an empty database opens with any key");
        assert_ne!(stored, pool_id(&path));
    }

    // Windows cannot delete a database a pool holds open, and its FileId is the creation time.
    #[cfg(unix)]
    #[tokio::test]
    async fn open_with_key_pragma_file_deleted_and_recreated_builds_a_new_pool() {
        let path = unique_db_path("recreate");
        let coin = open_with_key(&path, 1).await.expect("first open");
        put_prop(
            &mut *coin.get_connection().await.expect("connection"),
            "marker",
            "old",
        )
        .await
        .expect("write the marker");
        let first = pool_id(&path);

        std::fs::remove_file(&path).expect("delete the database file");
        std::fs::File::create(&path).expect("recreate the database file");
        let coin = open_with_key(&path, 1).await.expect("reopen");

        assert_ne!(first, pool_id(&path));
        let marker = crate::db::get_prop(
            &mut *coin.get_connection().await.expect("connection"),
            "marker",
        )
        .await
        .expect("read the marker");
        assert_eq!(None, marker, "the new pool must read the new file");
    }

    #[tokio::test]
    async fn open_with_key_pragma_after_close_pool_builds_a_new_pool() {
        let path = unique_db_path("close");
        open_with_key(&path, 1).await.expect("first open");
        let first = pool_id(&path);

        close_pool(&path);
        open_with_key(&path, 1).await.expect("reopen");

        assert!(first.is_some());
        assert_ne!(first, pool_id(&path));
    }

    #[tokio::test]
    async fn get_pool_without_entry_returns_an_error() {
        let path = unique_db_path("no-entry");
        let coin = open_with_key(&path, 1).await.expect("open");

        close_pool(&path);

        assert!(coin.get_pool().is_err());
    }

    #[tokio::test]
    async fn release_pool_unknown_path_reports_released() {
        let path = unique_db_path("never-opened");

        assert!(release_pool(&path, Duration::from_secs(1)).await);
    }

    #[tokio::test]
    async fn release_pool_open_database_closes_in_place_and_late_calls_fail_without_panic() {
        let path = unique_db_path("release");
        let coin = open_with_key(&path, 1).await.expect("open");
        let first = pool_id(&path);

        assert!(release_pool(&path, Duration::from_secs(5)).await);

        assert_eq!(
            first,
            pool_id(&path),
            "the entry stays, so late calls find a closed pool"
        );
        assert!(coin.get_connection().await.is_err());
        let reopened = open_with_key(&path, 1).await.expect("reopen");
        assert_ne!(first, pool_id(&path));
        reopened
            .get_connection()
            .await
            .expect("the new pool serves the file");
    }

    #[tokio::test]
    async fn release_pool_connection_in_use_reports_not_released_after_the_timeout() {
        let path = unique_db_path("release-busy");
        let coin = open_with_key(&path, 1).await.expect("open");
        let held = coin.get_connection().await.expect("acquire");

        assert!(!release_pool(&path, Duration::from_millis(100)).await);
        assert!(!release_pool(&path, Duration::ZERO).await);

        drop(held);
        let reopened = open_with_key(&path, 1).await.expect("reopen");
        reopened
            .get_connection()
            .await
            .expect("the new pool serves the file");
    }

    #[tokio::test]
    async fn open_with_key_pragma_parallel_opens_share_one_pool() {
        let path = unique_db_path("parallel");

        let ids: std::collections::HashSet<_> = futures::future::join_all((0..5).map(|_| async {
            open_with_key(&path, 1).await.expect("open");
            pool_id(&path)
        }))
        .await
        .into_iter()
        .collect();

        assert_eq!(1, ids.len(), "{ids:?}");
    }

    #[tokio::test]
    async fn acquire_with_retry_cantopen_then_directory_appears_recovers() {
        static STATS: OpenStats = OpenStats::new();
        let directory = unique_temp_path("late-dir");
        let path = directory.join("wallet.sqlite3");
        let pool = lazy_pool(&path.to_string_lossy(), &STATS);
        let creator = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            std::fs::create_dir_all(&directory)
        });

        let connection = acquire_with_retry(&pool, &STATS).await;

        creator.await.expect("join").expect("create the directory");
        assert!(connection.is_ok(), "{:#}", connection.err().expect("error"));
        assert_eq!(1, STATS.recovered_by_retry.load(Ordering::Relaxed));
        assert!(STATS.cantopen_failures.load(Ordering::Relaxed) >= 1);
        let log = sqlite_log::snapshot();
        assert!(
            log.iter().any(|e| e.contains("acquire attempt 1/4 failed")),
            "{log:?}"
        );
        assert!(
            log.iter().any(|e| e.contains("acquire recovered after")),
            "{log:?}"
        );
    }

    #[tokio::test]
    async fn acquire_with_retry_cantopen_persists_returns_error_after_four_attempts() {
        static STATS: OpenStats = OpenStats::new();
        let path = unique_temp_path("missing-dir").join("wallet.sqlite3");
        let pool = lazy_pool(&path.to_string_lossy(), &STATS);

        let error = acquire_with_retry(&pool, &STATS)
            .await
            .expect_err("a missing directory never opens");

        assert_eq!(Some("14".to_string()), database_code(&error), "{error:#}");
        assert_eq!(4, STATS.cantopen_failures.load(Ordering::Relaxed));
        assert_eq!(0, STATS.recovered_by_retry.load(Ordering::Relaxed));
    }

    #[tokio::test]
    async fn acquire_with_retry_non_cantopen_error_is_not_retried() {
        static STATS: OpenStats = OpenStats::new();
        let path = unique_db_path("not-a-database");
        std::fs::write(&path, [0x5a; 4096]).expect("write a non-database file");
        // Plain connect pragmas never read a page; this one does, so the open itself fails.
        let options = get_connect_options(&path, &None).journal_mode(SqliteJournalMode::Delete);
        let pool = pool_options(&STATS).connect_lazy_with(options);

        let error = acquire_with_retry(&pool, &STATS)
            .await
            .expect_err("a non-database file never opens");

        assert_eq!(Some("26".to_string()), database_code(&error), "{error:#}");
        assert_eq!(0, STATS.cantopen_failures.load(Ordering::Relaxed));
        assert_eq!(0, STATS.recovered_by_retry.load(Ordering::Relaxed));
    }

    #[tokio::test]
    async fn acquire_with_retry_cantopen_entry_names_the_pool_and_its_size() {
        static STATS: OpenStats = OpenStats::new();
        let path = unique_temp_path("label-missing-dir")
            .join("label-acquire.sqlite3")
            .to_string_lossy()
            .into_owned();
        let pool = lazy_pool(&path, &STATS);
        let id = register(&path, &pool);

        let result = acquire_with_retry(&pool, &STATS).await;
        close_pool(&path);

        assert!(result.is_err(), "a missing directory never opens");
        // Any attempt: a parallel test holding the registry turns one label into `busy`.
        let named = format!(" failed pool=pool{id} size=0 idle=0: error returned from database");
        let log = sqlite_log::snapshot();
        assert!(
            log.iter()
                .any(|e| e.starts_with("14: acquire attempt ") && e.contains(&named)),
            "{log:?}"
        );
    }

    // rlz tests never install SQLite's log callback, so only the caller could have probed.
    #[tokio::test]
    async fn acquire_with_retry_cantopen_does_not_probe_the_caller() {
        static STATS: OpenStats = OpenStats::new();
        let path = unique_temp_path("no-caller-probe").join("wallet.sqlite3");
        let pool = lazy_pool(&path.to_string_lossy(), &STATS);

        let result = acquire_with_retry(&pool, &STATS).await;

        assert!(result.is_err(), "a missing directory never opens");
        assert!(!sqlite_probe::throttled(&path));
    }

    #[cfg(unix)]
    #[test]
    fn sqlite_path_symlinked_directory_resolves_the_directory_keeps_the_file_name() {
        let real = unique_temp_path("sqlite-path-real");
        std::fs::create_dir_all(&real).expect("create the directory");
        let link = unique_temp_path("sqlite-path-link");
        std::os::unix::fs::symlink(&real, &link).expect("link the directory");

        let resolved = sqlite_path(&link.join("wallet.sqlite3").to_string_lossy());

        let expected = std::fs::canonicalize(&real)
            .expect("canonicalize")
            .join("wallet.sqlite3");
        assert_eq!(expected, resolved);
    }

    #[test]
    fn sqlite_path_missing_directory_returns_the_input() {
        let path = unique_temp_path("sqlite-path-missing").join("wallet.sqlite3");
        let input = path.to_string_lossy();

        assert_eq!(PathBuf::from(input.as_ref()), sqlite_path(&input));
    }

    #[cfg(unix)]
    #[test]
    fn resolved_or_input_non_utf8_resolution_keeps_the_input() {
        use std::os::unix::ffi::OsStrExt;
        let resolved = PathBuf::from(std::ffi::OsStr::from_bytes(b"/real/\xFF/wallet.sqlite3"));

        let kept = resolved_or_input(resolved, "/link/wallet.sqlite3");

        assert_eq!(PathBuf::from("/link/wallet.sqlite3"), kept);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn open_pool_symlinked_directory_hands_sqlite_the_resolved_path() {
        let real = unique_temp_path("open-real");
        std::fs::create_dir_all(&real).expect("create the directory");
        let link = unique_temp_path("open-link");
        std::os::unix::fs::symlink(&real, &link).expect("link the directory");
        let path = link
            .join("open-resolved.sqlite3")
            .to_string_lossy()
            .into_owned();

        let pool = open_pool(&path, &None, None)
            .await
            .expect("open through the link");
        let filename = pool.connect_options().get_filename().to_path_buf();
        close_pool(&path);

        let real_file = std::fs::canonicalize(&real)
            .expect("canonicalize")
            .join("open-resolved.sqlite3");
        assert_eq!(real_file, filename);
        assert!(real_file.exists());
    }

    #[tokio::test]
    async fn pool_label_registered_path_names_the_pool() {
        let path = unique_db_path("label-exact");
        open_with_key(&path, 1).await.expect("open");
        let id = pool_id(&path).expect("registered");

        assert_eq!(format!("pool{id}"), settled_label(Path::new(&path)));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn pool_label_canonical_path_names_the_pool() {
        let real = unique_temp_path("label-real");
        std::fs::create_dir_all(&real).expect("create the directory");
        let link = unique_temp_path("label-link");
        std::os::unix::fs::symlink(&real, &link).expect("link the directory");
        let path = link.join("label-canonical.sqlite3");
        open_with_key(&path.to_string_lossy(), 1)
            .await
            .expect("open through the link");
        let id = pool_id(&path.to_string_lossy()).expect("registered");

        let canonical =
            std::fs::canonicalize(real.join("label-canonical.sqlite3")).expect("canonicalize");
        assert_eq!(format!("pool{id}"), settled_label(&canonical));
    }

    #[tokio::test]
    async fn pool_label_same_file_name_in_another_directory_is_otherdir() {
        let path = unique_db_path("label-otherdir");
        open_with_key(&path, 1).await.expect("open");
        let id = pool_id(&path).expect("registered");
        let name = Path::new(&path).file_name().expect("file name");

        let elsewhere = unique_temp_path("label-elsewhere").join(name);

        assert_eq!(format!("pool{id}-otherdir"), settled_label(&elsewhere));
    }

    #[test]
    fn pool_label_unknown_path_is_unregistered() {
        let path = unique_db_path("label-unknown");

        assert_eq!("unregistered", settled_label(Path::new(&path)));
    }

    #[test]
    fn pool_label_registry_locked_is_busy() {
        let path = unique_db_path("label-busy");

        // Asserting while holding the lock would poison it for every other test.
        let label = {
            let _pools = POOLS.lock().unwrap();
            pool_label(Path::new(&path))
        };

        assert_eq!("busy", label);
    }

    #[tokio::test]
    async fn database_stats_lists_an_opened_pool_with_its_size() {
        let path = unique_db_path("stats");
        let coin = open_with_key(&path, 1).await.expect("open");
        let live = coin.get_pool().expect("pool");
        // A released connection returns to the pool on a spawned task.
        for _ in 0..100 {
            if live.num_idle() == live.size() as usize {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let stats = database_stats();

        let listed = stats.pools.iter().find(|p| p.path == path);
        let listed = listed.expect("the opened pool is listed");
        assert_eq!(pool_id(&path), Some(listed.id));
        assert!(listed.idle > 0);
        assert_eq!((live.size(), live.num_idle()), (listed.size, listed.idle));
    }

    #[test]
    fn database_stats_after_a_record_last_seq_counts_it() {
        let (_, before) = sqlite_log::snapshot_with_seq();
        sqlite_log::record(14, "stats-seq-marker");

        assert!(database_stats().last_seq > before);
    }

    #[tokio::test]
    async fn pool_options_idle_pool_never_reconnects_in_background() {
        static STATS: OpenStats = OpenStats::new();
        let path = unique_db_path("idle");
        let pool = pool_options(&STATS)
            .idle_timeout(Duration::from_millis(100))
            .connect_lazy_with(get_connect_options(&path, &None));
        drop(pool.acquire().await.expect("acquire"));
        assert_eq!(1, STATS.opens.load(Ordering::Relaxed));

        tokio::time::sleep(Duration::from_millis(600)).await;

        assert_eq!(0, pool.size());
        assert_eq!(1, STATS.opens.load(Ordering::Relaxed));
    }

    #[test]
    fn local_network_with_nu8_activates_nu8_and_sapling_closure() {
        use zcash_protocol::consensus::BranchId;
        let nu8 = 500;
        let net = local_network_with_nu8(nu8);
        assert_eq!(
            BranchId::for_height(&net, BlockHeight::from_u32(nu8 - 1)),
            BranchId::Nu6_3
        );
        assert_eq!(
            BranchId::for_height(&net, BlockHeight::from_u32(nu8)),
            BranchId::Nu8
        );
        assert!(!crate::pay::plan::is_sapling_closed(&net, nu8 - 1));
        assert!(crate::pay::plan::is_sapling_closed(&net, nu8));
    }
}
