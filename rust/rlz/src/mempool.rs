use crate::api::coin::Network;
use crate::api::mempool::{MempoolAmount, MempoolMsg, MempoolNote, MempoolTx};
use crate::keys::{orchard_scope_to_u8, scope_to_u8};
use anyhow::{Context as _, Result};
use itertools::Itertools;
use orchard::{
    keys::Scope,
    note_encryption::{IronwoodDomain, OrchardDomain},
};
use sapling_crypto::{
    keys::PreparedIncomingViewingKey, note_encryption::SaplingDomain,
    zip32::DiversifiableFullViewingKey,
};
use sqlx::SqliteConnection;
use sqlx::{sqlite::SqliteRow, Row};
use tokio_stream::StreamExt;
use tokio_util::sync::CancellationToken;
use zcash_keys::{
    address::{TransparentReceiver, UnifiedAddress},
    encoding::AddressCodec as _,
};
use zcash_note_encryption::try_note_decryption;
use zcash_primitives::transaction::{
    components::sapling::zip212_enforcement, Authorized, Transaction, TransactionData,
};
use zcash_protocol::memo::Memo;

use crate::db::logical_pool;
use crate::pay::pool::PQ_SOURCE;
use crate::pq::{stored_receiver, transparent_outputs};
use crate::{Client, Sink};

pub async fn run_mempool_impl<S: Sink<MempoolMsg> + Send + 'static>(
    mempool_tx: S,
    network: &Network,
    connection: &mut SqliteConnection,
    client: &mut Client,
    cancel_token: CancellationToken,
) -> Result<()> {
    'outer: loop {
        let keys = viewing_keys(network, connection, None).await?;

        let height = client.latest_height().await?;
        mempool_tx.send(MempoolMsg::BlockHeight(height)).await;

        // lightwalletd sends the open's headers only with the first tx, so a quiet mempool would
        // hold the open, and with it stop(), until something arrives.
        let mut mempool_txs = tokio::select! {
            _ = cancel_token.cancelled() => break 'outer,
            opened = client.mempool_stream(network) => opened?,
        };

        loop {
            tokio::select! {
                _ = cancel_token.cancelled() => {
                    break 'outer;
                }
                r = mempool_txs.next() => {
                    match r {
                        Some(Err(e)) => return Err(e).context("mempool_stream"),
                        Some(Ok((_, tx, len))) => {
                            if crate::net::warn_if_uninterpreted(&tx, "mempool") {
                                continue;
                            }
                            let txid = tx.txid();
                            let tx_hash = txid.to_string();
                            tracing::debug!("MP {tx_hash}");

                            let tx_data = tx.into_data();

                            let notes = decode_raw_transaction(
                                network,
                                connection,
                                height,
                                &keys.transparent,
                                &keys.sapling,
                                &keys.orchard,
                                &tx_data,
                            ).await?;
                            let amounts = notes
                                .iter()
                                .map(|n| ((n.account, n.name.clone()), n.value))
                                .into_group_map()
                                .into_iter()
                                .map(|((account, name), values)| MempoolAmount {
                                    account,
                                    name,
                                    value: values.iter().sum(),
                                })
                                .collect::<Vec<_>>();
                            mempool_tx.send(MempoolMsg::TxId(MempoolTx {
                                txid: tx_hash,
                                amounts,
                                notes,
                                size: len as u32,
                            })).await;
                        }
                        None => {
                            break;
                        }
                    }
                }

            }
        }
    }
    Ok(())
}

pub type SaplingKey = (u32, String, DiversifiableFullViewingKey);
pub type OrchardKey = (u32, String, orchard::keys::FullViewingKey);

pub(crate) struct ViewingKeys {
    pub transparent: Vec<TransparentKey>,
    pub sapling: Vec<SaplingKey>,
    pub orchard: Vec<OrchardKey>,
}

/// The keys of every account, or of `account` alone, that recognize what a transaction pays it.
pub(crate) async fn viewing_keys(
    network: &Network,
    connection: &mut SqliteConnection,
    account: Option<u32>,
) -> Result<ViewingKeys> {
    let transparent = incoming_transparent_addresses(network, connection, account).await?;

    let sapling = sqlx::query(
        r#"SELECT account, name, xvk FROM accounts a JOIN sapling_accounts s
        ON a.id_account = s.account WHERE ?1 IS NULL OR a.id_account = ?1"#,
    )
    .bind(account)
    .map(|row: SqliteRow| {
        let account: u32 = row.get(0);
        let name: String = row.get(1);
        let xvk: Vec<u8> = row.get(2);
        let fvk = <[u8; 128]>::try_from(xvk.as_slice())
            .ok()
            .and_then(|xvk| DiversifiableFullViewingKey::from_bytes(&xvk))
            .with_context(|| format!("Sapling viewing key of account {account} is not valid"))?;
        Ok((account, name, fvk))
    })
    .fetch_all(&mut *connection)
    .await
    .context("sapling_accounts")?
    .into_iter()
    .collect::<Result<_>>()?;

    let orchard = sqlx::query(
        r#"SELECT account, name, xvk FROM accounts a JOIN orchard_accounts o
        ON a.id_account = o.account WHERE ?1 IS NULL OR a.id_account = ?1"#,
    )
    .bind(account)
    .map(|row: SqliteRow| {
        let account: u32 = row.get(0);
        let name: String = row.get(1);
        let xvk: Vec<u8> = row.get(2);
        let fvk = orchard::keys::FullViewingKey::read(&*xvk)
            .ok()
            .with_context(|| format!("Orchard viewing key of account {account} is not valid"))?;
        Ok((account, name, fvk))
    })
    .fetch_all(&mut *connection)
    .await
    .context("orchard_accounts")?
    .into_iter()
    .collect::<Result<_>>()?;

    Ok(ViewingKeys {
        transparent,
        sapling,
        orchard,
    })
}

/// An ephemeral address receives only what the wallet's own ZIP 320 payment passes through it.
async fn incoming_transparent_addresses(
    network: &Network,
    connection: &mut SqliteConnection,
    account: Option<u32>,
) -> Result<Vec<TransparentKey>> {
    let rows: Vec<(u32, String, String)> = sqlx::query_as(
        r#"SELECT a.id_account, a.name, ta.address FROM accounts a
        JOIN transparent_address_accounts ta
        ON a.id_account = ta.account AND ta.scope <> 2
        WHERE ?1 IS NULL OR a.id_account = ?1"#,
    )
    .bind(account)
    .fetch_all(&mut *connection)
    .await
    .context("transparent_accounts")?;
    rows.into_iter()
        .map(|(account, name, address)| {
            let receiver = stored_receiver(network, &address)?;
            Ok((account, name, address, receiver))
        })
        .collect()
}

/// Account, account name, stored address and the receiver it decodes to.
pub type TransparentKey = (u32, String, String, TransparentReceiver);

fn memo_bytes_to_text(bytes: &[u8]) -> Option<String> {
    Memo::from_bytes(bytes).ok().and_then(|m| match m {
        Memo::Text(t) => Some(t.to_string()),
        _ => None,
    })
}

pub async fn decode_raw_transaction(
    network: &Network,
    connection: &mut SqliteConnection,
    height: u32,
    tkeys: &[TransparentKey],
    zkeys: &[SaplingKey],
    okeys: &[OrchardKey],
    tx_data: &TransactionData<Authorized>,
) -> Result<Vec<MempoolNote>> {
    let mut notes = spent_notes(connection, tx_data).await?;
    notes.extend(received_notes(
        network, height, tkeys, zkeys, okeys, tx_data,
    ));
    Ok(notes)
}

/// The outputs of `tx_data` the keys recognize, as notes of the accounts they pay.
pub(crate) fn received_notes(
    network: &Network,
    height: u32,
    tkeys: &[TransparentKey],
    zkeys: &[SaplingKey],
    okeys: &[OrchardKey],
    tx_data: &TransactionData<Authorized>,
) -> Vec<MempoolNote> {
    let mut notes = vec![];

    if let Some(tbundle) = tx_data.transparent_bundle() {
        for (_, value, receiver) in transparent_outputs(tbundle) {
            if let Some((account, name, address, _)) = tkeys.iter().find(|key| key.3 == receiver) {
                let pq = matches!(receiver, TransparentReceiver::PqP2sh(_));
                notes.push(MempoolNote {
                    account: *account,
                    name: name.clone(),
                    value: value as i64,
                    pool: if pq { PQ_SOURCE } else { 0 },
                    scope: 0,
                    diversifier: None,
                    diversifier_index: None,
                    address: Some(address.clone()),
                    memo: None,
                });
            }
        }
    }

    if let Some(sbundle) = tx_data.sapling_bundle() {
        let domain = SaplingDomain::new(zip212_enforcement(network, height.into()));
        for v in sbundle.shielded_outputs().iter() {
            for (account, name, dfvk) in zkeys.iter() {
                for scope in [zip32::Scope::External, zip32::Scope::Internal] {
                    let ivk = dfvk.to_ivk(scope);
                    let pivk = PreparedIncomingViewingKey::new(&ivk);
                    if let Some((note, recipient, memo_bytes)) =
                        try_note_decryption(&domain, &pivk, v)
                    {
                        let diversifier = recipient.diversifier().0.to_vec();
                        let address = recipient.encode(network);
                        let diversifier_index = dfvk
                            .decrypt_diversifier(&recipient)
                            .and_then(|(di, _)| di.try_into().ok())
                            .map(|d: u64| d as i64);
                        notes.push(MempoolNote {
                            account: *account,
                            name: name.clone(),
                            value: note.value().inner() as i64,
                            pool: 1,
                            scope: scope_to_u8(scope),
                            diversifier: Some(diversifier),
                            diversifier_index,
                            address: Some(address),
                            memo: memo_bytes_to_text(&memo_bytes),
                        });
                        break;
                    }
                }
            }
        }
    }

    macro_rules! process_orchard_bundle {
        ($bundle:expr, $pool:expr, $domain:ident, $zsa_ciphers:expr) => {{
            let bundle = $bundle;
            let pool: u8 = $pool;
            let zsa_ciphers: Option<&[Vec<u8>]> = $zsa_ciphers;
            for (vout, v) in bundle.actions().iter().enumerate() {
                let domain = $domain::for_action(v);
                for (account, name, fvk) in okeys.iter() {
                    for scope in [Scope::External, Scope::Internal] {
                        let ivk = fvk.to_ivk(scope);
                        let pivk = orchard::keys::PreparedIncomingViewingKey::new(&ivk);
                        let decrypted = try_note_decryption(&domain, &pivk, v).or_else(|| {
                            zsa_ciphers.and_then(|ciphers| {
                                let raw_enc = ciphers.get(vout)?;
                                crate::memo::try_zsa_incoming_decrypt(v, raw_enc, &pivk)
                            })
                        });
                        if let Some((note, recipient, memo_bytes)) = decrypted {
                            // Pending MempoolAmount.value is denominated in zatoshis only;
                            // exclude custom non-ZEC ZSA assets until asset-aware pending sums exist.
                            if bool::from(note.asset().is_zatoshi()) {
                                let diversifier = recipient.diversifier().as_array().to_vec();
                                let ua = UnifiedAddress::from_receivers(
                                    Some(recipient),
                                    None,
                                    None,
                                    None,
                                    None,
                                )
                                .unwrap();
                                let address = ua.encode(network);
                                let diversifier_index = ivk
                                    .diversifier_index(&recipient)
                                    .and_then(|di| di.try_into().ok())
                                    .map(|d: u64| d as i64);
                                notes.push(MempoolNote {
                                    account: *account,
                                    name: name.clone(),
                                    value: note.value().inner() as i64,
                                    pool,
                                    scope: orchard_scope_to_u8(scope),
                                    diversifier: Some(diversifier),
                                    diversifier_index,
                                    address: Some(address),
                                    memo: memo_bytes_to_text(&memo_bytes),
                                });
                            }
                            break;
                        }
                    }
                }
            }
        }};
    }

    if let Some(b) = tx_data.orchard_bundle() {
        let zsa_ciphers = tx_data
            .is_zsa()
            .then(|| tx_data.zsa_action_enc_ciphertexts());
        process_orchard_bundle!(b, 2, OrchardDomain, zsa_ciphers);
    }
    if let Some(iwbundle) = tx_data.ironwood_bundle() {
        process_orchard_bundle!(iwbundle, 3, IronwoodDomain, None);
    }
    notes
}

async fn spent_notes(
    connection: &mut SqliteConnection,
    tx_data: &TransactionData<Authorized>,
) -> Result<Vec<MempoolNote>> {
    let mut notes = Vec::new();
    let query = format!(
        "SELECT a.id_account, a.name, n.value,
            {}, n.scope, n.diversifier, m.memo_text
        FROM notes n
        JOIN accounts a ON n.account = a.id_account
        LEFT JOIN memos m ON m.note = n.id_note
        WHERE n.nullifier = ? AND n.id_asset IS NULL",
        logical_pool()
    );
    for input in crate::pay::reserve::transaction_inputs(tx_data) {
        // Interpolates only the SQL constants above; values are bound.
        let spent = sqlx::query(sqlx::AssertSqlSafe(query.clone()))
            .bind(input)
            .map(|row: SqliteRow| MempoolNote {
                account: row.get(0),
                name: row.get(1),
                value: -row.get::<i64, _>(2),
                pool: row.get(3),
                scope: row.get::<Option<u8>, _>(4).unwrap_or(0),
                diversifier: row.get(5),
                diversifier_index: None,
                address: None,
                memo: row.get(6),
            })
            .fetch_all(&mut *connection)
            .await?;
        notes.extend(spent);
    }
    Ok(notes)
}

pub async fn get_mempool_tx(
    network: &Network,
    client: &mut Client,
    tx_id: &str,
) -> Result<Transaction> {
    let mut tx_id = hex::decode(tx_id)?;
    tx_id.reverse();
    let (_, tx) = client.transaction(network, &tx_id).await?;
    Ok(tx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account::tests::{restore, TEST_PHRASE};
    use crate::db::tests::memory_db;

    #[tokio::test]
    async fn incoming_transparent_addresses_leaves_out_ephemeral_addresses() {
        let mut connection = memory_db().await;
        let account = restore(&mut connection, TEST_PHRASE, 0, None)
            .await
            .expect("restore");
        let receive: Vec<String> = sqlx::query_scalar(
            "SELECT address FROM transparent_address_accounts WHERE scope <> 2 ORDER BY id_taddress",
        )
        .fetch_all(&mut connection)
        .await
        .expect("receive addresses");

        let watched = incoming_transparent_addresses(&Network::Main, &mut connection, None)
            .await
            .expect("addresses");

        let watched: Vec<String> = watched
            .into_iter()
            .map(|(id, _, address, _)| {
                assert_eq!(id, account);
                address
            })
            .collect();
        assert_eq!(watched, receive);
    }

    #[tokio::test]
    async fn decode_raw_transaction_payment_to_the_pq_address_is_a_pq_note() {
        let mut connection = memory_db().await;
        let account = restore(&mut connection, TEST_PHRASE, 0, None)
            .await
            .expect("restore");
        let pq_address = crate::pq::stored_address(&mut connection, account)
            .await
            .expect("query")
            .expect("pq address");
        let tx = crate::sync::tests::transaction_paying_pq(&pq_address, 70_000);
        let tkeys = incoming_transparent_addresses(&Network::Main, &mut connection, None)
            .await
            .expect("addresses");

        let notes = decode_raw_transaction(
            &Network::Main,
            &mut connection,
            0,
            &tkeys,
            &[],
            &[],
            &tx.into_data(),
        )
        .await
        .expect("decode");

        assert_eq!(notes.len(), 1);
        assert_eq!(notes[0].pool, crate::pay::pool::PQ_SOURCE);
        assert_eq!(notes[0].value, 70_000);
        assert_eq!(notes[0].address.as_deref(), Some(pq_address.as_str()));
    }

    #[tokio::test]
    async fn decode_raw_transaction_spend_of_a_pq_coin_debits_the_pq_source() {
        let mut connection = memory_db().await;
        let account = restore(&mut connection, TEST_PHRASE, 0, None)
            .await
            .expect("restore");
        let funding = [5u8; 32];
        let mut nullifier = funding.to_vec();
        nullifier.extend_from_slice(&1u32.to_le_bytes());
        sqlx::query(
            "INSERT INTO notes(height, account, pool, nullifier, tx, value, taddress)
             SELECT 10, ?1, 0, ?2, 1, 80_000, id_taddress FROM transparent_address_accounts
             WHERE account = ?1 AND scope = 3",
        )
        .bind(account)
        .bind(&nullifier)
        .execute(&mut connection)
        .await
        .expect("pq coin");
        let tx = crate::sync::tests::transaction_spending_pq(&funding, 1, 80_000);

        let notes = decode_raw_transaction(
            &Network::Main,
            &mut connection,
            0,
            &[],
            &[],
            &[],
            &tx.into_data(),
        )
        .await
        .expect("decode");

        assert_eq!(notes.len(), 1);
        assert_eq!(notes[0].pool, crate::pay::pool::PQ_SOURCE);
        assert_eq!(notes[0].value, -80_000);
    }

    #[derive(Clone)]
    struct TestSink {
        seen_txids: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
        cancel: CancellationToken,
    }

    impl Sink<MempoolMsg> for TestSink {
        async fn send(&self, value: MempoolMsg) {
            if let MempoolMsg::TxId(tx) = value {
                self.seen_txids.lock().unwrap().push(tx.txid);
                self.cancel.cancel();
            }
        }
        async fn send_error(&self, _e: anyhow::Error) {
            self.cancel.cancel();
        }
    }

    struct MempoolMockServer {
        txs: std::sync::Arc<std::sync::Mutex<Option<Vec<Result<(u32, Transaction, usize)>>>>>,
    }

    #[tonic::async_trait]
    impl crate::net::LwdServer for MempoolMockServer {
        fn duplicate(&self) -> Client {
            Box::new(MempoolMockServer {
                txs: self.txs.clone(),
            })
        }
        async fn latest_height(&mut self) -> Result<u32> {
            Ok(4_726_001)
        }
        async fn block(&mut self, _: &Network, _: u32) -> Result<crate::lwd::CompactBlock> {
            anyhow::bail!("unused")
        }
        type CompactBlockStream =
            tokio_stream::wrappers::ReceiverStream<Result<crate::lwd::CompactBlock>>;
        async fn block_range(
            &mut self,
            _: &Network,
            _: u32,
            _: u32,
        ) -> Result<Self::CompactBlockStream> {
            anyhow::bail!("unused")
        }
        async fn transaction(&mut self, _: &Network, _: &[u8]) -> Result<(u32, Transaction)> {
            anyhow::bail!("unused")
        }
        async fn post_transaction(
            &mut self,
            _: u32,
            _: &[u8],
        ) -> Result<crate::net::BroadcastOutcome> {
            anyhow::bail!("unused")
        }
        type TransactionStream =
            tokio_stream::wrappers::ReceiverStream<Result<(u32, Transaction, usize)>>;
        async fn taddress_txs(
            &mut self,
            _: &Network,
            _: &str,
            _: u32,
            _: u32,
        ) -> Result<Self::TransactionStream> {
            anyhow::bail!("unused")
        }
        type MempoolStream =
            tokio_stream::wrappers::ReceiverStream<Result<(u32, Transaction, usize)>>;
        async fn mempool_stream(&mut self, _: &Network) -> Result<Self::MempoolStream> {
            let items = self.txs.lock().unwrap().take().unwrap_or_default();
            let (tx, rx) = tokio::sync::mpsc::channel(4);
            for item in items {
                let _ = tx.send(item).await;
            }
            Ok(tokio_stream::wrappers::ReceiverStream::new(rx))
        }
        async fn tree_state(&mut self, _: u32) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
            anyhow::bail!("unused")
        }
        async fn chain_anchor(&mut self, _: u32) -> Result<Vec<u8>> {
            anyhow::bail!("unused")
        }
    }

    #[tokio::test]
    async fn run_mempool_impl_skips_uninterpreted_v7_and_continues() {
        let mut connection = memory_db().await;
        let opaque_bytes = crate::net::tests::v7_opaque_bytes();
        let clean_bytes = crate::net::tests::v7_clean_bytes();
        let opaque_tx = Transaction::read(
            &mut &opaque_bytes[..],
            zcash_protocol::consensus::BranchId::Nu8,
        )
        .expect("wire opaque v7");
        let clean_tx = Transaction::read(
            &mut &clean_bytes[..],
            zcash_protocol::consensus::BranchId::Nu8,
        )
        .expect("wire clean v7");
        let clean_txid = clean_tx.txid().to_string();

        let mut client: Client = Box::new(MempoolMockServer {
            txs: std::sync::Arc::new(std::sync::Mutex::new(Some(vec![
                Ok((4_726_000, opaque_tx, opaque_bytes.len())),
                Ok((4_726_001, clean_tx, clean_bytes.len())),
            ]))),
        });
        let seen_txids = std::sync::Arc::new(std::sync::Mutex::new(vec![]));
        let cancel = CancellationToken::new();
        let sink = TestSink {
            seen_txids: seen_txids.clone(),
            cancel: cancel.clone(),
        };

        run_mempool_impl(sink, &Network::Test, &mut connection, &mut client, cancel)
            .await
            .expect("mempool run should skip uninterpreted v7 without error");

        assert_eq!(*seen_txids.lock().unwrap(), vec![clean_txid]);
    }

    #[tokio::test]
    async fn decode_raw_transaction_excludes_non_zec_zsa_notes_from_pending_zec() {
        let mut connection = memory_db().await;
        let usk = crate::account::tests::test_usk(0);
        let fvk = orchard::keys::FullViewingKey::from(usk.orchard().expect("orchard"));
        let (zsa_wire, _) = crate::net::tests::v6_zsa_tx_with_orchard_note(Some(&fvk), 42_000);
        let zsa_network = crate::api::coin::Coin::new(Some(3)).network();
        let tx =
            crate::net::read_transaction(&zsa_wire[..], zcash_protocol::consensus::BranchId::Zsa)
                .expect("read zsa tx");
        assert!(tx.is_zsa());

        let notes = decode_raw_transaction(
            &zsa_network,
            &mut connection,
            10,
            &[],
            &[],
            &[(1, "zsa".to_string(), fvk)],
            &tx,
        )
        .await
        .expect("decode zsa mempool tx");
        assert!(
            notes.is_empty(),
            "non-ZEC custom ZSA note must not be credited as pending ZEC zatoshis"
        );
    }

    #[tokio::test]
    async fn decode_raw_transaction_ignores_outgoing_ovk_and_credits_incoming_zec_zsa() {
        let mut connection = memory_db().await;
        let usk = crate::account::tests::test_usk(0);
        let fvk = orchard::keys::FullViewingKey::from(usk.orchard().expect("orchard"));
        let zsa_network = crate::api::coin::Coin::new(Some(3)).network();

        // Outgoing ZEC V3ZSA note to external recipient encrypted with sender's external OVK.
        let (outgoing_wire, _) = crate::net::tests::v6_zsa_tx_with_options(
            None,
            Some(fvk.to_ovk(Scope::External)),
            orchard::note::AssetBase::zatoshi(),
            33_000,
        );
        let outgoing_tx = crate::net::read_transaction(
            &outgoing_wire[..],
            zcash_protocol::consensus::BranchId::Zsa,
        )
        .expect("read outgoing zsa tx");
        let outgoing_notes = decode_raw_transaction(
            &zsa_network,
            &mut connection,
            10,
            &[],
            &[],
            &[(1, "zsa".to_string(), fvk.clone())],
            &outgoing_tx,
        )
        .await
        .expect("decode outgoing zsa tx");
        assert!(
            outgoing_notes.is_empty(),
            "outgoing OVK-recovered note must not be credited back to sender"
        );

        // Incoming native-ZEC V3ZSA note addressed to `fvk` must be credited in zatoshis.
        let (incoming_wire, _) = crate::net::tests::v6_zsa_tx_with_options(
            Some(&fvk),
            None,
            orchard::note::AssetBase::zatoshi(),
            42_000,
        );
        let incoming_tx = crate::net::read_transaction(
            &incoming_wire[..],
            zcash_protocol::consensus::BranchId::Zsa,
        )
        .expect("read incoming zsa tx");
        let incoming_notes = decode_raw_transaction(
            &zsa_network,
            &mut connection,
            10,
            &[],
            &[],
            &[(1, "zsa".to_string(), fvk)],
            &incoming_tx,
        )
        .await
        .expect("decode incoming zsa tx");
        assert_eq!(incoming_notes.len(), 1);
        assert_eq!(incoming_notes[0].pool, 2);
        assert_eq!(incoming_notes[0].value, 42_000);
    }

    #[tokio::test]
    async fn spent_notes_excludes_custom_asset_notes_and_debits_native_zec() {
        let mut connection = memory_db().await;
        let account = restore(&mut connection, TEST_PHRASE, 0, None)
            .await
            .expect("restore");

        let (raw, _) = crate::pay::reserve::tests::padded_spend_transaction(7, 10);
        let tx = crate::net::read_transaction(&raw[..], zcash_protocol::consensus::BranchId::Nu6_3)
            .expect("read spend tx");
        let tx_inputs = crate::pay::reserve::transaction_inputs(&tx);
        assert!(tx_inputs.len() >= 2, "expected >= 2 input nullifiers");

        sqlx::query(
            "INSERT INTO assets(id_asset, asset_desc_hash, ik, asset_base, first_seen_height)
             VALUES (1, X'01', X'02', X'03', 10)",
        )
        .execute(&mut connection)
        .await
        .expect("insert asset");

        // Confirmed custom non-ZEC asset note (`id_asset = 1`) -> must NOT debit pending ZEC.
        sqlx::query(
            "INSERT INTO notes(height, account, pool, scope, nullifier, tx, value, id_asset)
             VALUES (10, ?1, 2, 0, ?2, 1, 50_000, 1)",
        )
        .bind(account)
        .bind(&tx_inputs[0])
        .execute(&mut connection)
        .await
        .expect("insert custom asset note");

        // Confirmed native ZEC note (`id_asset IS NULL`) -> MUST debit `-12_345` pending ZEC.
        sqlx::query(
            "INSERT INTO notes(height, account, pool, scope, nullifier, tx, value, id_asset)
             VALUES (10, ?1, 2, 0, ?2, 2, 12_345, NULL)",
        )
        .bind(account)
        .bind(&tx_inputs[1])
        .execute(&mut connection)
        .await
        .expect("insert native zec note");

        let notes = decode_raw_transaction(&Network::Main, &mut connection, 10, &[], &[], &[], &tx)
            .await
            .expect("decode_raw_transaction");
        assert_eq!(
            notes.len(),
            1,
            "custom non-ZEC spent note must not produce a pending ZEC debit"
        );
        assert_eq!(notes[0].value, -12_345);
    }
}
