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
use zcash_keys::{address::UnifiedAddress, encoding::AddressCodec as _};
use zcash_note_encryption::try_note_decryption;
use zcash_primitives::transaction::{
    components::sapling::zip212_enforcement, Authorized, OrchardBundle, Transaction,
    TransactionData,
};
use zcash_protocol::memo::Memo;
use zcash_transparent::address::TransparentAddress;

use crate::{Client, Sink};

pub async fn run_mempool_impl<S: Sink<MempoolMsg> + Send + 'static>(
    mempool_tx: S,
    network: &Network,
    connection: &mut SqliteConnection,
    client: &mut Client,
    cancel_token: CancellationToken,
) -> Result<()> {
    'outer: loop {
        let transparent_accounts = incoming_transparent_addresses(network, connection).await?;

        let sapling_accounts = sqlx::query(
            r#"SELECT account, name, xvk FROM accounts a JOIN sapling_accounts s
            ON a.id_account = s.account"#,
        )
        .map(|row: SqliteRow| {
            let account: u32 = row.get(0);
            let name: String = row.get(1);
            let xvk: Vec<u8> = row.get(2);
            let fvk = DiversifiableFullViewingKey::from_bytes(&xvk.try_into().unwrap()).unwrap();
            (account, name, fvk)
        })
        .fetch_all(&mut *connection)
        .await
        .context("sapling_accounts")?;

        let orchard_accounts = sqlx::query(
            r#"SELECT account, name, xvk FROM accounts a JOIN orchard_accounts o
            ON a.id_account = o.account"#,
        )
        .map(|row: SqliteRow| {
            let account: u32 = row.get(0);
            let name: String = row.get(1);
            let xvk: Vec<u8> = row.get(2);
            let fvk = orchard::keys::FullViewingKey::read(&*xvk).unwrap();
            (account, name, fvk)
        })
        .fetch_all(&mut *connection)
        .await
        .context("orchard_accounts")?;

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
                            let txid = tx.txid();
                            let tx_hash = txid.to_string();
                            tracing::debug!("MP {tx_hash}");

                            let tx_data = tx.into_data();

                            let notes = decode_raw_transaction(
                                network,
                                connection,
                                height,
                                &transparent_accounts,
                                &sapling_accounts,
                                &orchard_accounts,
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

/// An ephemeral address receives only what the wallet's own ZIP 320 payment passes through it.
async fn incoming_transparent_addresses(
    network: &Network,
    connection: &mut SqliteConnection,
) -> Result<Vec<(u32, String, TransparentAddress)>> {
    sqlx::query(
        r#"SELECT a.id_account, a.name, ta.address FROM accounts a
        JOIN transparent_address_accounts ta
        ON a.id_account = ta.account AND ta.scope < 2"#,
    )
    .map(|row: SqliteRow| {
        let account: u32 = row.get(0);
        let name: String = row.get(1);
        let address: String = row.get(2);
        let address = TransparentAddress::decode(network, &address).unwrap();
        (account, name, address)
    })
    .fetch_all(&mut *connection)
    .await
    .context("transparent_accounts")
}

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
    tkeys: &[(u32, String, TransparentAddress)],
    zkeys: &[(u32, String, DiversifiableFullViewingKey)],
    okeys: &[(u32, String, orchard::keys::FullViewingKey)],
    tx_data: &TransactionData<Authorized>,
) -> Result<Vec<MempoolNote>> {
    let mut notes = spent_notes(connection, tx_data).await?;

    if let Some(tbundle) = tx_data.transparent_bundle() {
        for v in tbundle.vout.iter() {
            if let Some(vout_address) = v.recipient_address() {
                if let Some((account, name, _)) = tkeys.iter().find(|(_, _, a)| a == &vout_address)
                {
                    notes.push(MempoolNote {
                        account: *account,
                        name: name.clone(),
                        value: v.value().into_u64() as i64,
                        pool: 0,
                        scope: 0,
                        diversifier: None,
                        diversifier_index: None,
                        address: Some(vout_address.encode(network)),
                        memo: None,
                    });
                }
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
        ($bundle:expr, $pool:expr, $domain:ident) => {{
            let bundle = $bundle;
            let pool: u8 = $pool;
            for v in bundle.actions().iter() {
                let domain = $domain::for_action(v);
                for (account, name, fvk) in okeys.iter() {
                    for scope in [Scope::External, Scope::Internal] {
                        let ivk = fvk.to_ivk(scope);
                        let pivk = orchard::keys::PreparedIncomingViewingKey::new(&ivk);
                        if let Some((note, recipient, memo_bytes)) =
                            try_note_decryption(&domain, &pivk, v)
                        {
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
                            break;
                        }
                    }
                }
            }
        }};
    }

    if let Some(obundle) = tx_data.orchard_bundle() {
        match obundle {
            OrchardBundle::OrchardVanilla(b) => {
                process_orchard_bundle!(b, 2, OrchardDomain);
            }
            OrchardBundle::OrchardZSA(_b) => {
                // TODO: ZSA mempool processing
            }
        }
    }
    if let Some(iwbundle) = tx_data.ironwood_bundle() {
        process_orchard_bundle!(iwbundle, 3, IronwoodDomain);
    }
    Ok(notes)
}

async fn spent_notes(
    connection: &mut SqliteConnection,
    tx_data: &TransactionData<Authorized>,
) -> Result<Vec<MempoolNote>> {
    let mut notes = Vec::new();
    for input in crate::pay::reserve::transaction_inputs(tx_data) {
        let spent = sqlx::query(
            "SELECT a.id_account, a.name, n.value, n.pool, n.scope, n.diversifier, m.memo_text
            FROM notes n
            JOIN accounts a ON n.account = a.id_account
            LEFT JOIN memos m ON m.note = n.id_note
            WHERE n.nullifier = ?",
        )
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
            "SELECT address FROM transparent_address_accounts WHERE scope < 2 ORDER BY id_taddress",
        )
        .fetch_all(&mut connection)
        .await
        .expect("receive addresses");

        let watched = incoming_transparent_addresses(&Network::Main, &mut connection)
            .await
            .expect("addresses");

        let watched: Vec<String> = watched
            .into_iter()
            .map(|(id, _, address)| {
                assert_eq!(id, account);
                address.encode(&Network::Main)
            })
            .collect();
        assert_eq!(watched, receive);
    }
}
