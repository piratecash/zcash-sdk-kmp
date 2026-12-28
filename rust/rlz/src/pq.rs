//! The account's ZIP 333 post-quantum key: one address, external index 0, derived from the seed.
//! Only its public key and address are stored; the seed never is.

use anyhow::{anyhow, Result};
use secrecy::SecretVec;
use sqlx::SqliteConnection;
use std::collections::HashSet;
use std::sync::{LazyLock, Mutex, MutexGuard, PoisonError};
use zcash_address::unified::{PqP2shReceiver, PqScheme};
use zcash_keys::{
    address::{TransparentReceiver, UnifiedAddress},
    encoding::AddressCodec as _,
    keys::transparent::pq::{pq_receiver, PqKeyIndex, PqKeyOrigin, SeedPqSigner},
};
use zcash_protocol::{
    consensus::{NetworkUpgrade, Parameters},
    value::Zatoshis,
};
use zcash_script::script;
use zcash_transparent::{
    address::TransparentAddress,
    builder::PqInputInfo,
    bundle::{
        pq::{
            self as pq_bundle,
            bonsai::{KeyMode, PublicKey},
            Commitment, Scheme,
        },
        Authorization, Bundle, OutputRef,
    },
};
use zip32::{fingerprint::SeedFingerprint, AccountId, Scope};

use crate::{
    api::coin::Network,
    db::{
        get_account_aindex, get_account_fingerprint, store_account_transparent_addr,
        transparent_address_row,
    },
};

/// The transparent scope of the post-quantum address: scope 2 holds ZIP 320 ephemeral addresses.
pub const PQ_SCOPE: u32 = 3;

#[derive(thiserror::Error, Debug, PartialEq)]
pub enum PqKeyError {
    #[error("[seed-mismatch] The seed does not belong to this account")]
    SeedMismatch,
    #[error("[post-quantum-key-required] Post-quantum inputs need the seed of this account")]
    PostQuantumKeyRequired,
}

/// The seed's signer with the account's key registered, and that key; `None` on a network
/// without NU8.
fn key(network: &Network, seed: &[u8], aindex: u32) -> Result<Option<(SeedPqSigner, PublicKey)>> {
    if history_start(network).is_none() {
        return Ok(None);
    }
    let account = AccountId::try_from(aindex).map_err(|_| anyhow!("account index out of range"))?;
    let origin = PqKeyOrigin::zip333(
        network.network_type(),
        account,
        Scope::External,
        PqKeyIndex::ZERO,
        Scheme::BONSAI,
        KeyMode::default(),
    );
    let mut signer =
        SeedPqSigner::new(SecretVec::new(seed.to_vec())).map_err(|e| anyhow!("{e}"))?;
    let public_key = signer.public_key(&origin).map_err(|e| anyhow!("{e}"))?;
    signer.register(origin, public_key);
    Ok(Some((signer, public_key)))
}

fn address(network: &Network, public_key: &PublicKey) -> String {
    receiver_address(network, pq_receiver(public_key))
}

/// The PQ-only unified address of `receiver`.
pub(crate) fn receiver_address(network: &Network, receiver: PqP2shReceiver) -> String {
    UnifiedAddress::from_pq_p2sh_receiver(None, receiver, None, None).encode(network)
}

/// The receiver a post-quantum output pays.
pub(crate) fn output_receiver(scheme: Scheme, commitment: &Commitment) -> PqP2shReceiver {
    PqP2shReceiver::from_parts(PqScheme::from_u8(scheme.to_byte()), *commitment.as_bytes())
}

/// The post-quantum receiver of `ua`, if any. One of a scheme the PCZT builder cannot build an
/// output for (it builds Bonsai only) is refused, so the address is never offered as payable.
pub(crate) fn payable_receiver(ua: &UnifiedAddress) -> Result<Option<&PqP2shReceiver>> {
    match ua.pq_p2sh() {
        Some(receiver) if Scheme::from_byte(receiver.scheme().to_u8()) != Scheme::BONSAI => {
            Err(anyhow!(
                "unsupported post-quantum scheme {}",
                receiver.scheme().to_u8()
            ))
        }
        receiver => Ok(receiver),
    }
}

/// The receiver a stored transparent or post-quantum address stands for.
pub(crate) fn stored_receiver(network: &Network, address: &str) -> Result<TransparentReceiver> {
    if let Ok(address) = TransparentAddress::decode(network, address) {
        return Ok(TransparentReceiver::Legacy(address));
    }
    let ua = UnifiedAddress::decode(network, address).map_err(|e| anyhow!("{e}"))?;
    let receiver = ua
        .pq_p2sh()
        .ok_or_else(|| anyhow!("neither a transparent nor a post-quantum address"))?;
    Ok(TransparentReceiver::PqP2sh(*receiver))
}

/// The output paying `value` to the post-quantum receiver of `address`.
pub(crate) fn output_to(
    network: &Network,
    address: &str,
    value: Zatoshis,
) -> Result<pq_bundle::Output<Zatoshis>> {
    let TransparentReceiver::PqP2sh(receiver) = stored_receiver(network, address)? else {
        anyhow::bail!("not a post-quantum address: {address}");
    };
    Ok(pq_bundle::Output::new(
        value,
        Scheme::from_byte(receiver.scheme().to_u8()),
        Commitment::from_bytes(*receiver.commitment()),
    ))
}

/// The input spending the coin at `outpoint`, worth `value`, that pays `public_key`.
pub(crate) fn input(
    outpoint: &[u8],
    public_key: &[u8],
    value: Zatoshis,
) -> Result<PqInputInfo<Zatoshis>> {
    let public_key = PublicKey::from_bytes(public_key)
        .map_err(|e| anyhow!("invalid post-quantum public key: {e:?}"))?;
    let body = public_key.single_key_body();
    let coin = pq_bundle::Output::new(value, Scheme::BONSAI, Commitment::from_body(&body));
    PqInputInfo::from_parts(
        crate::keys::outpoint_from_bytes(outpoint)?,
        coin,
        script::Code(body.to_vec()),
    )
    .map_err(|e| anyhow!("post-quantum input: {e}"))
}

/// The outputs of `bundle` that pay a receiver, with their outpoint index, value and receiver:
/// legacy first, then post-quantum (ZIP 273).
pub(crate) fn transparent_outputs<A: Authorization>(
    bundle: &Bundle<A, Zatoshis>,
) -> impl Iterator<Item = (u32, u64, TransparentReceiver)> + '_ {
    bundle.outputs_with_index().filter_map(|(index, output)| {
        let receiver = match output {
            OutputRef::Legacy(output) => TransparentReceiver::Legacy(output.recipient_address()?),
            OutputRef::Pq(output) => {
                TransparentReceiver::PqP2sh(output_receiver(output.scheme(), output.commitment()))
            }
        };
        Some((index, output.value().into_u64(), receiver))
    })
}

/// The first height a post-quantum address can hold coins at; `None` on a network without NU8.
pub(crate) fn history_start(network: &Network) -> Option<u32> {
    network
        .activation_height(NetworkUpgrade::Nu8)
        .map(u32::from)
}

/// The post-quantum address of the account `aindex` of `seed`; `None` on a network without NU8.
pub(crate) fn derive_address(
    network: &Network,
    seed: &[u8],
    aindex: u32,
) -> Result<Option<String>> {
    Ok(key(network, seed, aindex)?.map(|(_, public_key)| address(network, &public_key)))
}

/// Stores the post-quantum address of `account`, the account `aindex` of `seed`, with no
/// coverage yet. Storing it again changes nothing.
pub(crate) async fn store_address(
    connection: &mut SqliteConnection,
    network: &Network,
    account: u32,
    seed: &[u8],
    aindex: u32,
) -> Result<Option<String>> {
    let Some((_, public_key)) = key(network, seed, aindex)? else {
        return Ok(None);
    };
    let address = address(network, &public_key);
    store_account_transparent_addr(
        connection,
        account,
        PQ_SCOPE,
        0,
        None,
        public_key.as_bytes(),
        &address,
        false,
    )
    .await?;
    Ok(Some(address))
}

/// The stored post-quantum address of `account`, if it has one.
pub async fn stored_address(
    connection: &mut SqliteConnection,
    account: u32,
) -> Result<Option<String>> {
    let row = transparent_address_row(connection, account, PQ_SCOPE, 0).await?;
    Ok(row.map(|(_, address)| address))
}

/// Servers that refused a post-quantum history lookup, until set again: lightwalletd without
/// post-quantum support answers one with `InvalidArgument`.
static REFUSING_SERVERS: LazyLock<Mutex<HashSet<String>>> = LazyLock::new(Default::default);

pub(crate) fn refusing_servers() -> MutexGuard<'static, HashSet<String>> {
    REFUSING_SERVERS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

/// Whether `server` can show payments to post-quantum addresses, as far as a sync found.
pub fn history_available(server: &str) -> bool {
    !refusing_servers().contains(server)
}

/// Lets the next sync ask `server` about post-quantum addresses again.
pub fn reset_server(server: &str) {
    refusing_servers().remove(server);
}

/// A history request the server refused with `InvalidArgument`, as one without post-quantum
/// support does. Only the request itself is marked: the same status from a read the walk makes
/// beside it says nothing about that support.
#[derive(Debug)]
struct HistoryRefused;

impl std::fmt::Display for HistoryRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("history request refused")
    }
}

/// `error` of a history request, marked when the server refused the request.
pub(crate) fn mark_refusal(error: anyhow::Error) -> anyhow::Error {
    let refused = error.chain().any(|cause| {
        cause
            .downcast_ref::<tonic::Status>()
            .is_some_and(|status| status.code() == tonic::Code::InvalidArgument)
    });
    if refused {
        error.context(HistoryRefused)
    } else {
        error
    }
}

/// Records `error` as `server` refusing post-quantum lookups, if it is one; `false` otherwise.
pub(crate) fn record_refusal(server: &str, error: &anyhow::Error) -> bool {
    let refused = error.downcast_ref::<HistoryRefused>().is_some();
    if refused {
        refusing_servers().insert(server.to_string());
    }
    refused
}

enum SeedOwnership {
    /// The account was not created from a seed.
    NoSeed,
    Foreign,
    Own {
        aindex: u32,
    },
}

async fn seed_ownership(
    connection: &mut SqliteConnection,
    account: u32,
    seed: &[u8],
) -> Result<SeedOwnership> {
    let Some(stored) = get_account_fingerprint(connection, account).await? else {
        return Ok(SeedOwnership::NoSeed);
    };
    let matches = SeedFingerprint::from_seed(seed)
        .is_some_and(|fingerprint| fingerprint.to_bytes().as_slice() == stored.as_slice());
    if !matches {
        return Ok(SeedOwnership::Foreign);
    }
    let aindex = get_account_aindex(connection, account).await?;
    Ok(SeedOwnership::Own { aindex })
}

/// The signer of `account`'s post-quantum inputs; a missing or foreign `seed`, or an account
/// without one, is [`PqKeyError::PostQuantumKeyRequired`].
pub(crate) async fn account_signer(
    connection: &mut SqliteConnection,
    network: &Network,
    account: u32,
    seed: Option<&[u8]>,
) -> Result<SeedPqSigner> {
    let seed = seed.ok_or(PqKeyError::PostQuantumKeyRequired)?;
    let SeedOwnership::Own { aindex } = seed_ownership(connection, account, seed).await? else {
        return Err(PqKeyError::PostQuantumKeyRequired.into());
    };
    let (signer, _) = key(network, seed, aindex)?.ok_or(PqKeyError::PostQuantumKeyRequired)?;
    Ok(signer)
}

/// Gives an account restored before post-quantum addresses existed its address. `None` when the
/// account has no seed, or the network no NU8; nothing is written then, nor for a foreign seed.
pub async fn register_pq_key(
    connection: &mut SqliteConnection,
    network: &Network,
    account: u32,
    seed: &[u8],
) -> Result<Option<String>> {
    match seed_ownership(connection, account, seed).await? {
        SeedOwnership::NoSeed => Ok(None),
        SeedOwnership::Foreign => Err(PqKeyError::SeedMismatch.into()),
        SeedOwnership::Own { aindex } => {
            store_address(connection, network, account, seed, aindex).await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account::tests::{restore, watch_only_keys, WatchOnlyKey, TEST_PHRASE};
    use crate::account::{derive_spending_key, has_pool};
    use crate::api::pay::PcztPackage;
    use crate::db::tests::memory_db;
    use crate::db::{
        count_used_transparent_addresses, ephemeral_high_water, highest_used_receive_dindex,
        transparent_addresses_to_scan,
    };
    use crate::pay::fee::{cost_per_action, fee_rule, revision_3};
    use crate::pay::plan::sign_transaction_with_seed;
    use crate::pay::pool::PQ_SOURCE;
    use pczt::{
        roles::{creator::Creator, io_finalizer::IoFinalizer, tx_extractor::TransactionExtractor},
        Pczt,
    };
    use rand::rngs::SysRng;
    use rand_core::UnwrapErr;
    use std::convert::Infallible;
    use zcash_keys::address::Address;
    use zcash_primitives::transaction::{
        builder::{BuildConfig, Builder, BundlePadding, PcztParts},
        fees::zip317::FeeRule,
        TxVersion,
    };
    use zcash_protocol::memo::MemoBytes;
    use zcash_protocol::value::Zatoshis;
    use zcash_script::script;
    use zcash_transparent::{
        address::TransparentAddress,
        builder::PqInputInfo,
        bundle::{pq, OutPoint},
    };

    /// ZIP 333 test vector: mainnet, account 0, external scope, index 0, Bonsai, regular mode.
    const VECTOR_SEED: [u8; 32] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
        0x1e, 0x1f,
    ];
    const VECTOR_PUBLIC_KEY: [u8; 40] = [
        0x46, 0x8f, 0x0d, 0x04, 0x79, 0x3e, 0x87, 0x6e, 0xf4, 0xa9, 0x9d, 0x54, 0xf0, 0x9a, 0x65,
        0xbb, 0x83, 0x44, 0x69, 0x20, 0x8b, 0x12, 0x59, 0xaf, 0x35, 0xc2, 0xd2, 0xfb, 0x51, 0xf3,
        0x2a, 0x37, 0x99, 0xb1, 0x1e, 0xf9, 0x46, 0x93, 0x40, 0x69,
    ];
    const VECTOR_RECEIVER: [u8; 33] = [
        0x01, 0x19, 0x8a, 0xcb, 0xcf, 0xdd, 0xe7, 0x1d, 0xd5, 0xf7, 0x5d, 0xe9, 0x31, 0x81, 0xae,
        0x31, 0xf6, 0x14, 0x87, 0x25, 0x22, 0x64, 0x65, 0x23, 0xa1, 0x0c, 0xce, 0xd7, 0xed, 0xfb,
        0xb8, 0x5f, 0x40,
    ];

    #[test]
    fn key_zip333_mainnet_vector_matches_the_published_public_key() {
        let (_, public_key) = key(&Network::Main, &VECTOR_SEED, 0)
            .expect("derive")
            .expect("mainnet has NU8");

        assert_eq!(public_key.as_bytes(), &VECTOR_PUBLIC_KEY);
    }

    #[test]
    fn derive_address_zip333_mainnet_vector_is_a_pq_only_address_with_the_published_receiver() {
        let encoded = derive_address(&Network::Main, &VECTOR_SEED, 0)
            .expect("derive")
            .expect("mainnet has NU8");

        let Some(Address::Unified(ua)) = Address::decode(&Network::Main, &encoded) else {
            panic!("not a unified address: {encoded}");
        };
        assert!(!ua.has_orchard() && !ua.has_sapling());
        assert_eq!(
            ua.pq_p2sh().expect("pq receiver").to_bytes(),
            VECTOR_RECEIVER
        );
    }

    fn phrase_seed(phrase: &str) -> [u8; 64] {
        crate::key::parse_mnemonic(phrase)
            .expect("phrase")
            .to_seed("")
    }

    fn test_seed() -> [u8; 64] {
        phrase_seed(TEST_PHRASE)
    }

    /// A phrase account as a database from before post-quantum addresses holds it.
    async fn account_without_pq_address(connection: &mut SqliteConnection) -> u32 {
        let account = restore(connection, TEST_PHRASE, 0, None)
            .await
            .expect("restore");
        sqlx::query("DELETE FROM transparent_address_accounts WHERE scope = ?")
            .bind(PQ_SCOPE)
            .execute(&mut *connection)
            .await
            .expect("delete");
        account
    }

    async fn pq_rows(connection: &mut SqliteConnection) -> u32 {
        sqlx::query_scalar("SELECT COUNT(*) FROM transparent_address_accounts WHERE scope = ?")
            .bind(PQ_SCOPE)
            .fetch_one(connection)
            .await
            .expect("count")
    }

    #[tokio::test]
    async fn new_account_from_phrase_stores_the_address_of_its_account_index() {
        let mut connection = memory_db().await;

        let account = restore(&mut connection, TEST_PHRASE, 1, None)
            .await
            .expect("restore");

        let expected = derive_address(&Network::Main, &test_seed(), 1).expect("derive");
        assert!(expected.is_some());
        assert_eq!(
            stored_address(&mut connection, account)
                .await
                .expect("read"),
            expected
        );
    }

    #[tokio::test]
    async fn register_pq_key_own_seed_stores_index_0_without_coverage() {
        let mut connection = memory_db().await;
        let account = account_without_pq_address(&mut connection).await;

        let registered = register_pq_key(&mut connection, &Network::Main, account, &test_seed())
            .await
            .expect("register");

        let expected = derive_address(&Network::Main, &test_seed(), 0).expect("derive");
        assert_eq!(registered, expected);
        let row: (u32, Option<Vec<u8>>, Option<u32>, String) = sqlx::query_as(
            "SELECT dindex, sk, backfilled_height, address FROM transparent_address_accounts
            WHERE account = ? AND scope = ?",
        )
        .bind(account)
        .bind(PQ_SCOPE)
        .fetch_one(&mut connection)
        .await
        .expect("row");
        assert_eq!(row, (0, None, None, expected.expect("address")));
    }

    #[tokio::test]
    async fn register_pq_key_repeated_keeps_one_row() {
        let mut connection = memory_db().await;
        let account = account_without_pq_address(&mut connection).await;

        let first = register_pq_key(&mut connection, &Network::Main, account, &test_seed())
            .await
            .expect("first");
        let second = register_pq_key(&mut connection, &Network::Main, account, &test_seed())
            .await
            .expect("second");

        assert_eq!(first, second);
        assert_eq!(pq_rows(&mut connection).await, 1);
    }

    #[tokio::test]
    async fn register_pq_key_foreign_seed_is_seed_mismatch_and_writes_nothing() {
        let mut connection = memory_db().await;
        let account = account_without_pq_address(&mut connection).await;
        let foreign = phrase_seed(
            "legal winner thank year wave sausage worth useful legal winner thank yellow",
        );

        let error = register_pq_key(&mut connection, &Network::Main, account, &foreign)
            .await
            .expect_err("foreign seed");

        assert_eq!(
            error.downcast_ref::<PqKeyError>(),
            Some(&PqKeyError::SeedMismatch)
        );
        assert_eq!(pq_rows(&mut connection).await, 0);
    }

    #[tokio::test]
    async fn register_pq_key_account_without_seed_is_none_and_writes_nothing() {
        for WatchOnlyKey { label, key, .. } in watch_only_keys() {
            let mut connection = memory_db().await;
            let account = restore(&mut connection, &key, 0, None)
                .await
                .unwrap_or_else(|error| panic!("{label}: {error}"));

            let registered =
                register_pq_key(&mut connection, &Network::Main, account, &test_seed())
                    .await
                    .unwrap_or_else(|error| panic!("{label}: {error}"));

            assert_eq!(registered, None, "{label}");
            assert_eq!(pq_rows(&mut connection).await, 0, "{label}");
        }
    }

    #[tokio::test]
    async fn register_pq_key_network_without_nu8_is_none_and_writes_nothing() {
        let mut connection = memory_db().await;
        let account = account_without_pq_address(&mut connection).await;

        let registered = register_pq_key(
            &mut connection,
            &crate::api::coin::network_from_coin(2),
            account,
            &test_seed(),
        )
        .await
        .expect("register");

        assert_eq!(registered, None);
        assert_eq!(pq_rows(&mut connection).await, 0);
    }

    #[tokio::test]
    async fn register_pq_key_leaves_neither_the_seed_nor_the_phrase_in_the_database() {
        let mut connection = memory_db().await;
        let account = account_without_pq_address(&mut connection).await;
        register_pq_key(&mut connection, &Network::Main, account, &test_seed())
            .await
            .expect("register");

        let tables: Vec<String> =
            sqlx::query_scalar("SELECT name FROM sqlite_master WHERE type = 'table'")
                .fetch_all(&mut connection)
                .await
                .expect("tables");
        let seed = test_seed();
        let needles: [(&str, Vec<u8>); 5] = [
            ("seed", seed.to_vec()),
            ("seed half", seed[..32].to_vec()),
            ("seed hex", hex::encode(seed).into_bytes()),
            ("seed HEX", hex::encode_upper(seed).into_bytes()),
            ("phrase", TEST_PHRASE.as_bytes().to_vec()),
        ];
        for table in tables {
            let columns: Vec<String> = sqlx::query_scalar("SELECT name FROM pragma_table_info(?)")
                .bind(&table)
                .fetch_all(&mut connection)
                .await
                .expect("columns");
            for column in columns {
                for (label, needle) in &needles {
                    let hits: u32 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                        "SELECT COUNT(*) FROM \"{table}\"
                        WHERE instr(CAST(\"{column}\" AS BLOB), ?) > 0"
                    )))
                    .bind(needle.as_slice())
                    .fetch_one(&mut connection)
                    .await
                    .expect("scan");
                    assert_eq!(hits, 0, "{label} in {table}.{column}");
                }
            }
        }
    }

    #[tokio::test]
    async fn pq_row_used_is_neither_a_scanned_nor_a_discovered_nor_an_ephemeral_address() {
        let mut connection = memory_db().await;
        let account = restore(&mut connection, TEST_PHRASE, 0, None)
            .await
            .expect("restore");
        let pq = stored_address(&mut connection, account)
            .await
            .expect("read")
            .expect("pq address");
        sqlx::query("UPDATE transparent_address_accounts SET seen_used = TRUE WHERE scope = ?")
            .bind(PQ_SCOPE)
            .execute(&mut connection)
            .await
            .expect("mark used");

        let scanned = transparent_addresses_to_scan(&mut connection, account, 100)
            .await
            .expect("scan set");
        assert!(scanned.iter().all(|(_, address)| *address != pq));
        assert_eq!(
            count_used_transparent_addresses(&mut connection, account, 0, 10)
                .await
                .expect("discovery"),
            0
        );
        assert_eq!(
            highest_used_receive_dindex(&mut connection, account)
                .await
                .expect("receive"),
            None
        );
        assert_eq!(
            ephemeral_high_water(&mut connection, account)
                .await
                .expect("ephemeral"),
            (None, None)
        );
    }

    const PQ_COIN: u64 = 1_000_000;

    fn test_public_key() -> PublicKey {
        key(&Network::Main, &test_seed(), 0)
            .expect("derive")
            .expect("mainnet has NU8")
            .1
    }

    fn pq_spend_builder(
        public_key: &PublicKey,
        paid: Zatoshis,
        pq_change: Zatoshis,
    ) -> Builder<&'static Network, ()> {
        let config = BuildConfig::Standard {
            sapling_anchor: None,
            orchard_anchor: None,
            ironwood_anchor: None,
            orchard_padding: BundlePadding::DEFAULT,
            ironwood_padding: BundlePadding::DEFAULT,
        };
        let nu8 = Network::Main
            .activation_height(NetworkUpgrade::Nu8)
            .expect("nu8");
        let mut builder = Builder::new(&Network::Main, nu8, config);
        builder
            .propose_version::<Infallible>(TxVersion::V7)
            .expect("v7");
        let body = public_key.single_key_body();
        let coin = pq::Output::new(
            Zatoshis::const_from_u64(PQ_COIN),
            Scheme::BONSAI,
            pq::Commitment::from_body(&body),
        );
        builder.add_transparent_pq_input(
            PqInputInfo::from_parts(OutPoint::new([9; 32], 0), coin, script::Code(body.to_vec()))
                .expect("pq input"),
        );
        builder
            .add_transparent_output(&TransparentAddress::PublicKeyHash([1; 20]), paid)
            .expect("output");
        if pq_change > Zatoshis::ZERO {
            builder.add_transparent_pq_output(pq::Output::new(
                pq_change,
                Scheme::BONSAI,
                pq::Commitment::from_body(&body),
            ));
        }
        builder
    }

    /// A v7 package spending one post-quantum coin of `public_key` to a transparent address,
    /// with `pq_change` back to `public_key` when non-zero.
    fn pq_spend_package(public_key: &PublicKey, pq_change: Zatoshis) -> PcztPackage {
        let fee = pq_spend_builder(public_key, Zatoshis::ZERO, pq_change)
            .get_fee(&FeeRule::standard())
            .expect("fee");
        let paid = ((Zatoshis::const_from_u64(PQ_COIN) - fee).expect("after fee") - pq_change)
            .expect("paid");
        let built = pq_spend_builder(public_key, paid, pq_change)
            .build_for_pczt(UnwrapErr(SysRng), &FeeRule::standard())
            .expect("build");
        package_of(built.pczt_parts)
    }

    fn package_of(parts: PcztParts<&'static Network>) -> PcztPackage {
        let pczt = Creator::build_from_parts(parts).expect("creator");
        let pczt = IoFinalizer::new(pczt)
            .finalize_io(UnwrapErr(SysRng))
            .expect("io finalized")
            .serialize()
            .expect("serialize");
        PcztPackage {
            pczt,
            n_spends: [0; 4],
            sapling_indices: vec![],
            orchard_indices: vec![],
            ironwood_indices: vec![],
            can_sign: true,
            can_broadcast: true,
            price: None,
            category: None,
            is_issuance: false,
            follow_up: None,
        }
    }

    #[test]
    fn pq_coin_to_a_shielded_output_from_nu8_costs_twelve_thousand_to_solver_and_tx_plan() {
        let public_key = test_public_key();
        let nu8: u32 = Network::Main
            .activation_height(NetworkUpgrade::Nu8)
            .expect("nu8")
            .into();
        let config = BuildConfig::Standard {
            sapling_anchor: None,
            orchard_anchor: None,
            ironwood_anchor: Some(orchard::Anchor::empty_tree()),
            orchard_padding: BundlePadding::DEFAULT,
            ironwood_padding: BundlePadding::DEFAULT,
        };
        let mut builder = Builder::new(&Network::Main, nu8.into(), config);
        builder
            .propose_version::<Infallible>(TxVersion::V7)
            .expect("v7");
        let body = public_key.single_key_body();
        let coin = pq::Output::new(
            Zatoshis::const_from_u64(PQ_COIN),
            Scheme::BONSAI,
            pq::Commitment::from_body(&body),
        );
        builder.add_transparent_pq_input(
            PqInputInfo::from_parts(OutPoint::new([9; 32], 0), coin, script::Code(body.to_vec()))
                .expect("pq input"),
        );
        let recipient = orchard::keys::FullViewingKey::from(
            &orchard::keys::SpendingKey::from_bytes([7; 32]).expect("sk"),
        )
        .address_at(0u32, orchard::keys::Scope::External);
        builder
            .add_ironwood_output::<Infallible>(
                None,
                recipient,
                Zatoshis::const_from_u64(PQ_COIN - 12_000),
                MemoBytes::empty(),
            )
            .expect("output");
        let built = builder
            .build_for_pczt(UnwrapErr(SysRng), &fee_rule(&Network::Main, nu8))
            .expect("build");

        let plan = crate::pay::TxPlan::from_package(&Network::Main, &package_of(built.pczt_parts))
            .expect("plan");
        let solver = crate::pay::solve::compute_fee(
            &[0, 0, 0, 0, 1],
            &[0, 0, 0, 1, 0],
            None,
            crate::pay::solve::Rules::new(
                cost_per_action(&Network::Main, nu8),
                revision_3(&Network::Main, nu8),
            ),
            false,
            None,
        );
        assert_eq!((plan.fee, solver), (12_000, 12_000));
    }

    #[test]
    fn tx_plan_from_package_pq_input_and_output_are_counted_and_the_fee_is_what_is_left() {
        let public_key = test_public_key();
        let change = Zatoshis::const_from_u64(100_000);

        let plan = crate::pay::TxPlan::from_package(
            &Network::Main,
            &pq_spend_package(&public_key, change),
        )
        .expect("plan");

        let inputs: Vec<(u8, Option<u64>)> =
            plan.inputs.iter().map(|i| (i.pool, i.amount)).collect();
        assert_eq!(inputs, vec![(PQ_SOURCE, Some(PQ_COIN))]);
        let outputs: Vec<(u8, u64, &str)> = plan
            .outputs
            .iter()
            .map(|o| (o.pool, o.amount, o.address.as_str()))
            .collect();
        let paid = PQ_COIN - plan.fee - 100_000;
        let legacy = TransparentAddress::PublicKeyHash([1; 20]).encode(&Network::Main);
        let pq_address = address(&Network::Main, &public_key);
        assert_eq!(
            outputs,
            vec![
                (0, paid, legacy.as_str()),
                (PQ_SOURCE, 100_000, pq_address.as_str())
            ]
        );
        assert!(plan.fee > 0 && plan.fee < 100_000, "fee {}", plan.fee);
    }

    async fn sign_pq_spend(seed: Option<&[u8]>) -> Result<PcztPackage> {
        let mut connection = memory_db().await;
        let account = restore(&mut connection, TEST_PHRASE, 0, None)
            .await
            .expect("restore");
        let usk = derive_spending_key(&Network::Main, TEST_PHRASE, None, 0).expect("usk");
        sign_transaction_with_seed(
            &mut connection,
            account,
            &Network::Main,
            &pq_spend_package(&test_public_key(), Zatoshis::ZERO),
            &usk,
            seed,
        )
        .await
    }

    fn assert_post_quantum_key_required(result: Result<PcztPackage>) {
        let error = result.err().expect("refused");
        assert_eq!(
            error.downcast_ref::<PqKeyError>(),
            Some(&PqKeyError::PostQuantumKeyRequired),
            "{error}"
        );
    }

    #[tokio::test]
    async fn sign_transaction_with_seed_pq_input_without_seed_is_post_quantum_key_required() {
        assert_post_quantum_key_required(sign_pq_spend(None).await);
    }

    #[tokio::test]
    async fn sign_transaction_with_seed_pq_input_with_foreign_seed_is_post_quantum_key_required() {
        let foreign = phrase_seed(
            "legal winner thank year wave sausage worth useful legal winner thank yellow",
        );

        assert_post_quantum_key_required(sign_pq_spend(Some(&foreign)).await);
    }

    #[tokio::test]
    async fn sign_transaction_with_seed_own_seed_signs_the_pq_input() {
        let signed = sign_pq_spend(Some(&test_seed())).await.expect("sign");

        let pczt = Pczt::parse(&signed.pczt).expect("pczt");
        let tx = TransactionExtractor::new(pczt)
            .extract(UnwrapErr(SysRng))
            .expect("a fully signed transaction");
        assert_eq!(tx.version(), TxVersion::V7);
        assert_eq!(
            tx.transparent_bundle().expect("bundle").pq_inputs().len(),
            1
        );
    }

    #[tokio::test]
    async fn account_signer_account_without_seed_is_post_quantum_key_required() {
        for WatchOnlyKey { label, key, .. } in watch_only_keys() {
            let mut connection = memory_db().await;
            let account = restore(&mut connection, &key, 0, None)
                .await
                .unwrap_or_else(|error| panic!("{label}: {error}"));

            let error =
                account_signer(&mut connection, &Network::Main, account, Some(&test_seed()))
                    .await
                    .err()
                    .unwrap_or_else(|| panic!("{label}: signed"));

            assert_eq!(
                error.downcast_ref::<PqKeyError>(),
                Some(&PqKeyError::PostQuantumKeyRequired),
                "{label}"
            );
        }
    }

    #[tokio::test]
    async fn has_pool_pq_source_is_whether_the_account_has_a_pq_address() {
        let mut connection = memory_db().await;
        let account = restore(&mut connection, TEST_PHRASE, 0, None)
            .await
            .expect("restore");
        assert!(has_pool(&mut connection, account, PQ_SOURCE)
            .await
            .expect("registered"));

        let account = account_without_pq_address(&mut connection).await;
        assert!(!has_pool(&mut connection, account, PQ_SOURCE)
            .await
            .expect("unregistered"));
    }

    #[test]
    fn derive_address_network_without_nu8_is_none() {
        let regtest = crate::api::coin::network_from_coin(2);

        assert_eq!(
            derive_address(&regtest, &VECTOR_SEED, 0).expect("derive"),
            None
        );
    }
}
