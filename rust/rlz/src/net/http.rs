//! HTTP requests of the private lookup, over the transport the wallet uses for its own server.

use std::error::Error;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context as _, Result};
use futures::future::BoxFuture;
use http_body_util::{BodyExt as _, Full, LengthLimitError, Limited};
use hyper::body::{Body, Bytes};
use hyper::client::conn::http1::{self, SendRequest};
use hyper::header::{HeaderMap, HOST};
use hyper::{Method, Request, Response, Uri};
use hyper_util::rt::TokioIo;
use reqwest::Url;
use rustls::client::Resumption;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Mutex;
use tokio::task::JoinSet;
use tokio_rustls::TlsConnector;
use webpki_roots::TLS_SERVER_ROOTS;

use crate::api::coin::get_tor_client;
use crate::net::{bounded, CONNECT_TIMEOUT, TRANSPORT_2_UNSUPPORTED};

/// One request with its whole reply.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);

/// One Tor circuit up to the end of the TLS handshake.
const CIRCUIT_TIMEOUT: Duration = Duration::from_secs(20);

const CIRCUITS_AHEAD: usize = 3;

/// Circuits lost while one request waits for its own. Three may be leftovers the server closed.
const MAX_LOST_CIRCUITS: usize = 6;

#[derive(Debug, thiserror::Error)]
pub(crate) enum RouteError {
    #[error("the reply is larger than allowed")]
    TooLarge,
    #[error("the request timed out")]
    Timeout,
    #[error("{0}")]
    Unreachable(String),
}

impl RouteError {
    fn unreachable(error: impl Into<anyhow::Error>) -> Self {
        Self::Unreachable(format!("{:#}", error.into()))
    }
}

#[derive(Debug)]
pub(crate) struct HttpReply {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

/// The way to one server. It never follows a redirect and never repeats a request it sent.
pub(crate) enum Route {
    /// Directly or through the external proxy.
    Direct(reqwest::Client),
    Tor(Circuits),
}

impl Route {
    /// `transport` and `proxy` as in [`Coin`](crate::api::coin::Coin); every request must go to `server`.
    pub(crate) async fn new(transport: u8, proxy: &str, server: &str) -> Result<Self, RouteError> {
        match transport {
            0 => direct(""),
            1 => tor(server).await,
            3 => direct(proxy),
            2 => Err(anyhow!(TRANSPORT_2_UNSUPPORTED)),
            other => Err(anyhow!("unknown transport {other}")),
        }
        .map_err(RouteError::unreachable)
    }

    pub(crate) async fn request(
        &self,
        method: Method,
        url: &str,
        body: Vec<u8>,
        max_reply: usize,
    ) -> Result<HttpReply, RouteError> {
        match self {
            Self::Direct(client) => {
                let request = client.request(method, url).body(body);
                let reply = async {
                    let response = request
                        .send()
                        .await
                        .map_err(|error| RouteError::unreachable(error.without_url()))?;
                    read_reply(Response::<reqwest::Body>::from(response), max_reply).await
                };
                within_deadline(reply).await
            }
            Self::Tor(circuits) => {
                let request =
                    circuit_request(method, url, body).map_err(RouteError::unreachable)?;
                let mut connection = circuits.next().await?;
                let reply = async {
                    let response = connection
                        .send_request(request)
                        .await
                        .map_err(RouteError::unreachable)?;
                    read_reply(response, max_reply).await
                };
                within_deadline(reply).await
            }
        }
    }
}

fn direct(proxy: &str) -> Result<Route> {
    let mut builder = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none());
    if !proxy.is_empty() {
        builder = builder.proxy(reqwest::Proxy::all(proxy)?);
    }
    Ok(Route::Direct(builder.build()?))
}

async fn tor(server: &str) -> Result<Route> {
    let server = Url::parse(server)?;
    let host = server
        .host_str()
        .context("the server has no host")?
        .to_string();
    let port = server
        .port_or_known_default()
        .context("the server has no port")?;
    let tls = TlsConnector::from(Arc::new(circuit_tls_config()));
    let tor = bounded("connect", CONNECT_TIMEOUT, get_tor_client()).await?;
    Ok(Route::Tor(Circuits::new(Arc::new(move || {
        let (host, tls, tor) = (host.clone(), tls.clone(), tor.isolated_client());
        Box::pin(async move {
            let stream = tor.connect((host.as_str(), port)).await?;
            handshake(tls.connect(ServerName::try_from(host)?, stream).await?).await
        })
    }))))
}

/// A resumed session would show the server that two circuits are of one wallet.
fn circuit_tls_config() -> ClientConfig {
    let mut config = webpki_tls_config();
    config.resumption = Resumption::disabled();
    config
}

fn circuit_request(method: Method, url: &str, body: Vec<u8>) -> Result<Request<Full<Bytes>>> {
    let uri: Uri = url.parse()?;
    let host = uri.authority().context("the request has no host")?.as_str();
    let path = uri.path_and_query().map_or("/", |path| path.as_str());
    Ok(Request::builder()
        .method(method)
        .uri(path)
        .header(HOST, host)
        .body(Full::new(Bytes::from(body)))?)
}

async fn within_deadline(
    reply: impl Future<Output = Result<HttpReply, RouteError>>,
) -> Result<HttpReply, RouteError> {
    tokio::time::timeout(REQUEST_TIMEOUT, reply)
        .await
        .unwrap_or(Err(RouteError::Timeout))
}

async fn read_reply<B>(response: Response<B>, max_reply: usize) -> Result<HttpReply, RouteError>
where
    B: Body<Error: Into<Box<dyn Error + Send + Sync>>>,
{
    let (head, body) = response.into_parts();
    let body = Limited::new(body, max_reply)
        .collect()
        .await
        .map_err(|error| match error.is::<LengthLimitError>() {
            true => RouteError::TooLarge,
            false => RouteError::Unreachable(format!("the reply broke off: {error}")),
        })?;
    Ok(HttpReply {
        status: head.status.as_u16(),
        headers: head.headers,
        body: body.to_bytes().to_vec(),
    })
}

type Connection = SendRequest<Full<Bytes>>;
type Connect = Arc<dyn Fn() -> BoxFuture<'static, Result<Connection>> + Send + Sync>;

/// Connections to one server, each over its own circuit and for a single request, so the server
/// cannot tell that two requests are of one wallet. The next ones are built in the background
/// while a request runs; dropping this stops them.
pub(crate) struct Circuits {
    connect: Connect,
    building: Mutex<JoinSet<Result<Connection>>>,
}

impl Circuits {
    fn new(connect: Connect) -> Self {
        Self {
            connect,
            building: Mutex::default(),
        }
    }

    async fn next(&self) -> Result<Connection, RouteError> {
        let mut building = self.building.lock().await;
        let mut lost = 0;
        loop {
            self.build_ahead(&mut building);
            let error = match building.join_next().await {
                Some(Ok(Ok(connection))) if !connection.is_closed() => {
                    self.build_ahead(&mut building);
                    return Ok(connection);
                }
                Some(Ok(Err(error))) => error,
                _ => anyhow!("the server closed the connection"),
            };
            lost += 1;
            if lost == MAX_LOST_CIRCUITS {
                return Err(RouteError::unreachable(
                    error.context("no Tor circuit to the server"),
                ));
            }
        }
    }

    fn build_ahead(&self, building: &mut JoinSet<Result<Connection>>) {
        while building.len() < CIRCUITS_AHEAD {
            building.spawn(bounded("Tor circuit", CIRCUIT_TIMEOUT, (self.connect)()));
        }
    }
}

async fn handshake(
    stream: impl AsyncRead + AsyncWrite + Send + Unpin + 'static,
) -> Result<Connection> {
    let (sender, connection) = http1::handshake(TokioIo::new(stream)).await?;
    // Ends with the sender. Its failure reaches the request through the sender.
    tokio::spawn(connection);
    Ok(sender)
}

/// Roots built into the app: on Android the system's are not where rustls looks for them.
pub(crate) fn webpki_tls_config() -> ClientConfig {
    ClientConfig::builder()
        .with_root_certificates(RootCertStore::from_iter(TLS_SERVER_ROOTS.iter().cloned()))
        .with_no_client_auth()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::HandshakeKind;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::{TcpListener, TcpStream};

    const OK: &str = "HTTP/1.1 200 OK\r\nRetry-After: 7\r\nContent-Length: 5\r\n\r\nhello";

    /// Reads one request, headers and `Content-Length` body, and returns it as text.
    async fn read_request(stream: &mut (impl AsyncRead + Unpin)) -> String {
        let mut request = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let read = stream.read(&mut chunk).await.expect("read request");
            request.extend_from_slice(&chunk[..read]);
            let text = String::from_utf8_lossy(&request).to_string();
            if let Some((head, body)) = text.split_once("\r\n\r\n") {
                let length = head
                    .lines()
                    .filter_map(|line| line.split_once(": "))
                    .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                    .map_or(0, |(_, value)| value.parse().expect("content length"));
                if body.len() >= length {
                    return text;
                }
            }
            assert_ne!(read, 0, "the connection closed inside a request");
        }
    }

    /// A loopback server giving every connection the same reply; it counts them.
    async fn server(reply: &'static str) -> (String, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("address"));
        let served = Arc::new(AtomicUsize::new(0));
        let counter = served.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                counter.fetch_add(1, Ordering::SeqCst);
                read_request(&mut stream).await;
                stream.write_all(reply.as_bytes()).await.expect("reply");
            }
        });
        (url, served)
    }

    async fn direct(url: &str) -> Route {
        let _ = rustls::crypto::ring::default_provider().install_default();
        Route::new(0, "", url).await.expect("direct route")
    }

    async fn get(route: &Route, url: &str) -> Result<HttpReply, RouteError> {
        route.request(Method::GET, url, vec![], 1024).await
    }

    /// What the far end of a circuit saw.
    #[derive(Default)]
    struct Seen {
        built: AtomicUsize,
        requests: std::sync::Mutex<Vec<String>>,
    }

    /// Circuits to a server in this process. `fate` decides by its number what a circuit does.
    fn circuits(fate: fn(usize) -> Fate) -> (Route, Arc<Seen>) {
        let seen = Arc::new(Seen::default());
        let far_end = seen.clone();
        let connect: Connect = Arc::new(move || {
            let seen = far_end.clone();
            let fate = fate(seen.built.fetch_add(1, Ordering::SeqCst));
            Box::pin(async move {
                match fate {
                    Fate::Fails => return Err(anyhow!("circuit failed")),
                    Fate::Hangs => std::future::pending::<()>().await,
                    _ => {}
                }
                let (near, mut far) = tokio::io::duplex(1 << 16);
                if matches!(fate, Fate::ClosedWhileIdle) {
                    drop(far);
                    let connection = handshake(near).await?;
                    while !connection.is_closed() {
                        tokio::task::yield_now().await;
                    }
                    return Ok(connection);
                }
                tokio::spawn(async move {
                    let request = read_request(&mut far).await;
                    seen.requests.lock().unwrap().push(request);
                    if matches!(fate, Fate::Serves) {
                        far.write_all(OK.as_bytes()).await.expect("reply");
                        std::future::pending::<()>().await;
                    }
                });
                handshake(near).await
            })
        });
        (Route::Tor(Circuits::new(connect)), seen)
    }

    enum Fate {
        Serves,
        Fails,
        Hangs,
        ClosedWhileIdle,
        BreaksAfterTheRequest,
    }

    #[tokio::test]
    async fn direct_request_returns_status_headers_and_body() {
        let (url, _) = server(OK).await;

        let reply = get(&direct(&url).await, &url).await.expect("reply");

        assert_eq!(reply.status, 200);
        assert_eq!(reply.headers["retry-after"], "7");
        assert_eq!(reply.body, b"hello");
    }

    #[tokio::test]
    async fn direct_request_error_status_is_a_reply() {
        let (url, _) = server("HTTP/1.1 409 Conflict\r\nContent-Length: 2\r\n\r\n{}").await;

        let reply = get(&direct(&url).await, &url).await.expect("reply");

        assert_eq!(
            (reply.status, reply.body.as_slice()),
            (409, b"{}".as_slice())
        );
    }

    #[tokio::test]
    async fn direct_request_does_not_follow_a_redirect() {
        let (target, reached) = server(OK).await;
        let redirect =
            format!("HTTP/1.1 302 Found\r\nLocation: {target}\r\nContent-Length: 0\r\n\r\n");
        let (url, _) = server(redirect.leak()).await;

        let reply = get(&direct(&url).await, &url).await.expect("reply");

        assert_eq!(reply.status, 302);
        assert_eq!(reached.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn request_reply_over_the_limit_fails_as_too_large() {
        let (url, _) = server(OK).await;
        let (tor, _) = circuits(|_| Fate::Serves);

        for route in [direct(&url).await, tor] {
            let error = route.request(Method::GET, &url, vec![], 4).await;
            assert!(matches!(error, Err(RouteError::TooLarge)), "{error:?}");
            let whole = route.request(Method::GET, &url, vec![], 5).await;
            assert_eq!(whole.expect("fits").body, b"hello");
        }
    }

    #[tokio::test]
    async fn direct_request_refused_connection_is_unreachable_and_hides_the_url() {
        let url = "http://127.0.0.1:1/enhance/v1/row/77";

        let error = get(&direct(url).await, url).await.expect_err("refused");

        assert!(matches!(error, RouteError::Unreachable(_)), "{error:?}");
        assert!(!error.to_string().contains("row/77"), "{error}");
    }

    #[tokio::test(start_paused = true)]
    async fn request_without_a_reply_times_out() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let url = format!("http://{}", listener.local_addr().expect("address"));

        let error = get(&direct(&url).await, &url).await.expect_err("silent");

        assert!(matches!(error, RouteError::Timeout), "{error:?}");
    }

    #[tokio::test]
    async fn new_unsupported_transport_is_refused() {
        assert!(Route::new(2, "", "https://example.org").await.is_err());
        assert!(Route::new(4, "", "https://example.org").await.is_err());
    }

    #[tokio::test]
    async fn proxy_transport_sends_the_request_to_the_proxy() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let (proxy, proxied) = server(OK).await;
        let (url, reached) = server(OK).await;

        let route = Route::new(3, &proxy, &url).await.expect("route");
        get(&route, &url).await.expect("reply");

        assert_eq!(proxied.load(Ordering::SeqCst), 1);
        assert_eq!(reached.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn tor_request_carries_method_path_host_and_body() {
        let (route, seen) = circuits(|_| Fate::Serves);

        let reply = route
            .request(
                Method::POST,
                "https://pir.example:8443/v1/query?a=1",
                b"body".to_vec(),
                1024,
            )
            .await
            .expect("reply");

        assert_eq!(
            (reply.status, reply.body.as_slice()),
            (200, b"hello".as_slice())
        );
        let requests = seen.requests.lock().unwrap();
        assert!(
            requests[0].starts_with("POST /v1/query?a=1 HTTP/1.1\r\n"),
            "{}",
            requests[0]
        );
        assert!(
            requests[0].contains("host: pir.example:8443\r\n"),
            "{}",
            requests[0]
        );
        assert!(requests[0].ends_with("\r\n\r\nbody"), "{}", requests[0]);
    }

    #[tokio::test]
    async fn tor_requests_never_share_a_circuit() {
        let (route, seen) = circuits(|_| Fate::Serves);

        for path in ["/a", "/b", "/c"] {
            get(&route, &format!("https://pir.example{path}"))
                .await
                .expect("reply");
        }

        // The far end of a circuit reads one request, so a second one on it would hang.
        assert_eq!(seen.requests.lock().unwrap().len(), 3);
        assert_eq!(seen.built.load(Ordering::SeqCst), 3 + CIRCUITS_AHEAD);
    }

    #[tokio::test]
    async fn tor_lost_circuit_is_replaced_before_the_request_is_sent() {
        let (route, seen) = circuits(|n| match n {
            0 | 1 => Fate::Fails,
            2 => Fate::ClosedWhileIdle,
            _ => Fate::Serves,
        });

        get(&route, "https://pir.example/a").await.expect("reply");

        assert_eq!(seen.requests.lock().unwrap().len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn tor_hanging_circuit_does_not_hold_the_request() {
        let (route, _) = circuits(|n| {
            if n < CIRCUITS_AHEAD {
                Fate::Hangs
            } else {
                Fate::Serves
            }
        });
        let start = tokio::time::Instant::now();

        get(&route, "https://pir.example/a").await.expect("reply");

        assert_eq!(start.elapsed().as_secs(), CIRCUIT_TIMEOUT.as_secs());
    }

    #[tokio::test]
    async fn tor_every_circuit_lost_ends_as_unreachable() {
        for fate in [|_| Fate::Fails, |_| Fate::ClosedWhileIdle] {
            let (route, seen) = circuits(fate);

            let error = get(&route, "https://pir.example/a")
                .await
                .expect_err("no circuit");

            assert!(matches!(error, RouteError::Unreachable(_)), "{error:?}");
            assert!(seen.built.load(Ordering::SeqCst) <= MAX_LOST_CIRCUITS + CIRCUITS_AHEAD);
        }
    }

    #[tokio::test]
    async fn tor_request_that_was_sent_is_not_repeated() {
        let (route, seen) = circuits(|_| Fate::BreaksAfterTheRequest);

        let error = get(&route, "https://pir.example/a")
            .await
            .expect_err("broke");

        assert!(matches!(error, RouteError::Unreachable(_)), "{error:?}");
        assert_eq!(seen.requests.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn tor_dropped_route_stops_building_circuits() {
        struct Building(Arc<AtomicUsize>);
        impl Drop for Building {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::SeqCst);
            }
        }
        let running = Arc::new(AtomicUsize::new(0));
        let counter = running.clone();
        let route = Circuits::new(Arc::new(move || {
            counter.fetch_add(1, Ordering::SeqCst);
            let building = Building(counter.clone());
            Box::pin(async move {
                let _building = building;
                std::future::pending().await
            })
        }));
        assert!(futures::poll!(Box::pin(route.next())).is_pending());
        assert_eq!(running.load(Ordering::SeqCst), CIRCUITS_AHEAD);

        drop(route);
        while running.load(Ordering::SeqCst) > 0 {
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test]
    #[ignore = "live: reaches the search server over Tor"]
    async fn tor_live_server_passes_the_built_in_roots() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = std::env::temp_dir().join(format!("pir_tor_{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("data dir");
        crate::api::coin::init_datadir(dir.to_str().expect("utf-8"))
            .await
            .expect("data dir");
        let server = "https://rpc.fastz.cash";

        let route = Route::new(1, "", server).await.expect("route");
        for _ in 0..2 {
            let reply = get(&route, &format!("{server}/enhance/v1/init")).await;
            assert!(
                !matches!(reply, Err(RouteError::Unreachable(_))),
                "{reply:?}"
            );
        }
    }

    /// Whether the second of two connections with `config` resumed the session of the first.
    async fn second_connection_resumes(config: ClientConfig) -> bool {
        let host = "rpc.fastz.cash";
        let tls = TlsConnector::from(Arc::new(config));
        let mut kind = None;
        for _ in 0..2 {
            let stream = TcpStream::connect((host, 443)).await.expect("connect");
            let name = ServerName::try_from(host).expect("name");
            let mut stream = tls.connect(name, stream).await.expect("handshake");
            let request = format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
            stream.write_all(request.as_bytes()).await.expect("request");
            // The server hands out its session tickets along with the reply.
            let _ = stream.read_to_end(&mut Vec::new()).await;
            kind = stream.get_ref().1.handshake_kind();
        }
        matches!(kind, Some(HandshakeKind::Resumed))
    }

    #[tokio::test]
    #[ignore = "live: asks the default search server for its front page"]
    async fn circuit_tls_config_live_connections_are_not_resumed() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        assert!(second_connection_resumes(webpki_tls_config()).await);
        assert!(!second_connection_resumes(circuit_tls_config()).await);
    }
}
