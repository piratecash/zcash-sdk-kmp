use std::sync::Arc;

use anyhow::Result;
use clap::Parser;
use figment::providers::{Format, Serialized, Toml};
use figment::Figment;
use jsonwebtoken::{DecodingKey, Validation};
use juniper::RootNode;
use juniper_graphql_ws::ConnectionConfig;
use rlz::api::coin::Coin;
use rlz::graphql::jwt::{AuthError, Claims};
use rlz::graphql::mutation::run_mempool;
use rlz::graphql::{mutation::Mutation, query::Query, subs::Subscription, Context};
use serde::{Deserialize, Serialize};
use warp::Filter;

type Schema = RootNode<Query, Mutation, Subscription>;

/// Formats `raw` URL for startup logging with scheme and host[:port] only, dropping
/// embedded credentials, paths, queries, and fragments.
fn sanitize_url_for_log(raw: &str) -> String {
    let Ok(url) = reqwest::Url::parse(raw) else {
        return "[redacted]".to_string();
    };
    let scheme = url.scheme();
    let Some(host) = url.host_str() else {
        return "[redacted]".to_string();
    };
    match url.port() {
        Some(port) => format!("{scheme}://{host}:{port}"),
        None => format!("{scheme}://{host}"),
    }
}

fn format_decoded_tx(
    tx: &zcash_primitives::transaction::Transaction,
    branch: zcash_protocol::consensus::BranchId,
) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    let txid = tx.txid();
    let _ = writeln!(out, "TXID: {}", hex::encode(txid.as_ref()));
    let _ = writeln!(out, "Branch: {branch:?}");
    let _ = writeln!(out, "Version: {:?}", tx.version());
    let _ = writeln!(out, "Consensus branch: {:?}", tx.consensus_branch_id());
    let _ = writeln!(out, "Transparent: {}", tx.transparent_bundle().is_some());
    let _ = writeln!(out, "Sapling: {}", tx.sapling_bundle().is_some());
    let oa = tx.orchard_bundle().map(|b| b.actions().len()).unwrap_or(0);
    let iw = tx
        .ironwood_bundle()
        .map(|b| (b.actions().iter().count(), b.flags().clone()));
    let _ = writeln!(out, "Orchard actions: {oa}");
    if let Some((count, flags)) = iw {
        let _ = writeln!(out, "Ironwood actions: {count}, flags: {flags:?}");
    } else {
        let _ = writeln!(out, "Ironwood: none");
    }
    if !tx.uninterpreted_bundles().is_empty() {
        let _ = writeln!(
            out,
            "Uninterpreted bundles: {}",
            tx.uninterpreted_bundles().len()
        );
    }
    out
}

/// Validate JWT token and return claims, or AuthError if invalid
fn validate_jwt(token: &str, decoding_key: &DecodingKey) -> Result<Claims, AuthError> {
    let mut validation = Validation::new(jsonwebtoken::Algorithm::ES256);
    validation.validate_exp = true;
    jsonwebtoken::decode::<Claims>(token, decoding_key, &validation)
        .map(|data| data.claims)
        .map_err(|_| AuthError)
}

#[serde_with::skip_serializing_none]
#[derive(Parser, Serialize, Deserialize, Debug)]
pub struct Config {
    #[clap(short, long, value_parser)]
    pub config_path: Option<String>,
    #[clap(short, long, value_parser)]
    pub db_path: Option<String>,
    #[clap(short, long, value_parser)]
    pub lwd_url: Option<String>,
    #[clap(short, long, value_parser)]
    pub port: Option<u16>,
    #[clap(short, long, value_parser, default_missing_value = "true", num_args = 0..=1, require_equals = false)]
    pub no_mempool: Option<bool>,
    /// Use zebrad/zcashd JSON-RPC backend instead of lightwalletd gRPC.
    /// When set, the --lwd-url should point to the zebra RPC endpoint.
    #[clap(short = 'Z', long, value_parser, default_missing_value = "true", num_args = 0..=1, require_equals = false)]
    pub zebra: Option<bool>,
    // Note: Once set in a config file, jwt_public_key_file
    // cannot be unset by a later config source because
    // None means skip
    /// Coin type: 0=mainnet, 1=testnet, 2=regtest, 3=ZSA regtest.
    /// Overrides auto-detection from database filename.
    #[clap(short = 'C', long, value_parser)]
    pub coin: Option<u8>,
    #[clap(short, long, value_parser)]
    pub jwt_public_key_file: Option<String>,
    #[clap(long, value_parser)]
    pub decode_tx: Option<String>,
}

#[tokio::main]
async fn main() -> Result<()> {
    rustls::crypto::ring::default_provider()
        .install_default()
        .unwrap();
    // Without an EnvFilter the subscriber is pinned at INFO and RUST_LOG is
    // silently ignored, so no debug! output from the sync path is ever visible.
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .compact()
        .finish();
    let c = Config::parse();
    let config_path = c.config_path.clone().unwrap_or("zkool.toml".to_string());
    let _ = tracing::subscriber::set_global_default(subscriber);
    let config: Config = Figment::new()
        .merge(Toml::file(&config_path))
        .merge(Serialized::defaults(c))
        .extract()?;
    let Config {
        db_path,
        lwd_url,
        port,
        jwt_public_key_file,
        no_mempool,
        zebra,
        coin,
        decode_tx,
        ..
    } = config;

    if let Some(hex) = decode_tx {
        use zcash_primitives::transaction::Transaction;
        use zcash_protocol::consensus::BranchId;
        let bytes = hex::decode(hex.trim())?;
        for branch in [
            BranchId::Nu8,
            BranchId::Zsa,
            BranchId::Nu7,
            BranchId::Nu6_3,
            BranchId::Nu6_2,
            BranchId::Nu6,
            BranchId::Nu5,
        ] {
            if let Ok(tx) = Transaction::read(&mut &bytes[..], branch) {
                eprint!("{}", format_decoded_tx(&tx, branch));
                break;
            }
        }
        return Ok(());
    }
    let db_path = db_path.unwrap_or("zkool.db".to_string());
    let lwd_url = lwd_url.unwrap_or("https://zec.rocks".to_string());
    let port = port.unwrap_or(8000);
    let no_mempool = no_mempool.unwrap_or_default();
    let zebra = zebra.unwrap_or_default();

    let decoding_key = jwt_public_key_file
        .map(|path| {
            let pem = std::fs::read_to_string(&path)?;
            Ok::<_, anyhow::Error>(DecodingKey::from_ec_pem(pem.as_bytes())?)
        })
        .transpose()?;
    if decoding_key.is_none() {
        tracing::warn!("Server is running WITHOUT authentication. Everyone has full access.");
    }
    let decoding_key = Arc::new(decoding_key);

    // Note: To generate a pk/sk pair
    // sk: openssl ecparam -name prime256v1 -genkey -noout -out private.pem
    // pk: openssl ec -in private.pem -pubout -out public.pem
    // convert key format: openssl pkcs8 -topk8 -nocrypt -in private.pem -out private_p8.pem
    // issue jwt: jwt encode --secret @private_p8.pem --alg ES256 --exp=<epoch secs> --sub=<account id> '{"write": true}'

    // Download Sapling proving parameters to the default location
    // (typically $HOME/.zcash-params/) if they are not already on disk.
    let sapling_status = rlz::api::sapling::check_sapling_params();
    if !sapling_status.downloaded {
        tracing::info!("Sapling parameters not found, downloading …");
        rlz::api::sapling::download_sapling_params().await?;
        tracing::info!("Sapling parameters downloaded successfully");
    }

    let server_type: u8 = if zebra { 1 } else { 0 };
    tracing::info!(
        "lwd_url {} port {port} zebra {zebra}",
        sanitize_url_for_log(&lwd_url)
    );
    let coin = Coin::new(coin)
        .open_database(db_path, None)
        .await?
        .set_lwd(server_type, lwd_url)?;

    let context = Context::new(coin);
    if !no_mempool {
        tokio::spawn(run_mempool(context.clone()));
    }

    let schema = Schema::new(Query {}, Mutation {}, Subscription {});

    let ctx = context.clone();
    let dk = Arc::clone(&decoding_key); // For HTTP
    let context_extractor = warp::header::optional::<String>("authorization").and_then(
        move |auth_header: Option<String>| {
            let decoding_key = Arc::clone(&dk);
            let base_ctx = ctx.clone();
            async move {
                let token = auth_header
                    .and_then(|h| h.strip_prefix("Bearer ").map(str::trim).map(String::from));
                let ctx = match (&*decoding_key, token) {
                    (Some(key), Some(t)) => Context {
                        auth: Some(validate_jwt(&t, key).map_err(warp::reject::custom)?),
                        ..base_ctx
                    },
                    (Some(_), None) => return Err(warp::reject::custom(AuthError)),
                    (None, _) => base_ctx,
                };
                Ok::<_, warp::reject::Rejection>(ctx)
            }
        },
    );

    let schema = Arc::new(schema);

    let routes = (warp::post()
        .and(warp::path("graphql"))
        .and(juniper_warp::make_graphql_filter(
            schema.clone(),
            context_extractor.clone(),
        )))
    .or(
        warp::path("subscriptions").and(juniper_warp::subscriptions::make_ws_filter(
            schema,
            move |variables: juniper::Variables| {
                let base_ctx = context.clone();
                let decoding_key = Arc::clone(&decoding_key);
                async move {
                    let auth_token = variables
                        .get("authToken")
                        .and_then(|v| v.convert::<String>().ok());

                    let ctx = match (&*decoding_key, auth_token) {
                        (Some(key), Some(token)) => Context {
                            auth: Some(validate_jwt(&token, key)?),
                            ..base_ctx
                        },
                        (Some(_), None) => return Err(AuthError),
                        (None, _) => base_ctx,
                    };

                    Ok::<_, AuthError>(ConnectionConfig::new(ctx))
                }
            },
        )),
    )
    .or(warp::get()
        .and(warp::path("graphiql"))
        .and(juniper_warp::graphiql_filter(
            "/graphql",
            Some("/subscriptions"),
        )));

    tracing::info!("Listening on 0.0.0.0:{port}");
    warp::serve(routes).run(([0, 0, 0, 0], port)).await;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use zcash_primitives::transaction::Transaction;
    use zcash_protocol::consensus::BranchId;

    #[test]
    fn sanitize_url_for_log_strips_userinfo_path_and_query() {
        assert_eq!(
            sanitize_url_for_log(
                "https://user:secret@lwd.example.com:9067/private/path?token=abc#frag"
            ),
            "https://lwd.example.com:9067"
        );
        assert_eq!(
            sanitize_url_for_log("https://zec.rocks/subpath?api_key=123"),
            "https://zec.rocks"
        );
        assert_eq!(
            sanitize_url_for_log("not a valid url /secret"),
            "[redacted]"
        );
    }

    #[test]
    fn format_decoded_tx_reports_uninterpreted_bundles_on_opaque_v7() {
        let mut opaque_v7 = hex::decode(
            "0700008020a387879230e142c1c62d0000000000ffffffff01008813000000000000010000\
             8401010101010101010101010101010101010101010101010101010101010101010100000000ffff\
             ffff00000290010000000000000155555555555555555555555555555555555555555555555555\
             5555555555555555f401000000000000016666666666666666666666666666666666666666666666\
             66666666666666666666b6c62d000100000401000151",
        )
        .expect("hex");
        let at = opaque_v7.len() - 3;
        assert_eq!(opaque_v7[at - 1..], [1, 0, 1, 0x51]);
        opaque_v7[at] = 1;
        let tx = Transaction::read(&mut &opaque_v7[..], BranchId::Nu8).expect("opaque v7 parses");
        let output = format_decoded_tx(&tx, BranchId::Nu8);
        assert!(output.contains("Transparent: false"), "{output}");
        assert!(output.contains("Uninterpreted bundles: 1"), "{output}");
    }
}
