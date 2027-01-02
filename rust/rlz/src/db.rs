use std::{collections::HashMap, fs::File};

use crate::keys::{SaplingDiversifiedAddress, ScopeExt};
use anyhow::{anyhow, Result};
use csv_async::AsyncWriter;
use futures::TryStreamExt;
use orchard::keys::{FullViewingKey, SpendingKey};
use sapling_crypto::PaymentAddress;
use sqlx::{sqlite::SqliteRow, Column, Connection, Row, SqliteConnection, TypeInfo};
use tracing::debug;
use zcash_keys::{
    encoding::AddressCodec,
    keys::{
        sapling::{DiversifiableFullViewingKey, ExtendedSpendingKey},
        transparent::{AccountPrivKey, AccountPubKey},
    },
};
use zcash_protocol::consensus::Parameters;
use zcash_protocol::consensus::{
    target_time_between, BlockHeight, NetworkUpgrade, COINBASE_MATURITY_BLOCKS,
};

use crate::api::account::Folder;
use crate::api::account::TAddressTxCount;
use crate::api::account::{Account, Memo, Tx};
use crate::api::coin::{get_connect_options, password_key_pragma, Network};
use crate::api::sync::{Balance, PoolBalance, PoolBalanceBreakdown};
use crate::pay::fee::{cost_per_action, revision_3, TransparentCounts, MAX_PQ_INPUTS};
use crate::pay::pool::{PoolMask, PQ_SOURCE};
use crate::pay::solve::{self, best_pq_prefix, Rules, N_POOLS};
use crate::sync::BlockHeader;
use crate::{api::account::TxNote, tiu};

/// Schema version. Bump only when the export format changes (IOAccount or any
/// embedded struct gains/removes/changes a field). Do NOT bump for runtime-only
/// changes (queries, PoolBalance, solve mode, etc.).
pub const DB_VERSION: u16 = 10;

pub async fn create_schema(connection: &mut SqliteConnection) -> Result<()> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS props(
        key TEXT PRIMARY KEY,
        VALUE TEXT NOT NULL)",
    )
    .execute(&mut *connection)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS accounts(
        id_account INTEGER PRIMARY KEY,
        name TEXT NOT NULL,
        seed TEXT,
        passphrase TEXT NOT NULL DEFAULT '',
        seed_fingerprint BLOB,
        aindex INTEGER NOT NULL,
        dindex INTEGER NOT NULL,
        def_dindex INTEGER NOT NULL,
        icon BLOB,
        birth INTEGER NOT NULL,
        position INTEGER NOT NULL,
        use_internal BOOL NOT NULL,
        hidden BOOL NOT NULL,
        saved BOOL NOT NULL,
        enabled BOOL NOT NULL DEFAULT TRUE,
        internal BOOL NOT NULL DEFAULT FALSE,
        can_sign INTEGER NOT NULL DEFAULT(0)
        )",
    )
    .execute(&mut *connection)
    .await?;

    // `create_schema` runs on every open (api/coin.rs), so a swallowed error here would
    // silently leave existing databases without the column and `can_sign` permanently false.
    if !has_can_sign_column(&mut *connection).await? {
        migrate_can_sign(connection).await?;
    }

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS transparent_accounts(
        account INTEGER PRIMARY KEY,
        xsk BLOB,
        xvk BLOB)",
    )
    .execute(&mut *connection)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS transparent_address_accounts(
        id_taddress INTEGER PRIMARY KEY,
        account INTEGER NOT NULL,
        scope INTEGER NOT NULL,
        dindex INTEGER NOT NULL,
        sk BLOB,
        pk BLOB NOT NULL,
        address TEXT NOT NULL,
        UNIQUE (account, scope, dindex))",
    )
    .execute(&mut *connection)
    .await?;

    let _ =
        sqlx::query("ALTER TABLE transparent_address_accounts ADD COLUMN uncompressed BOOL NOT NULL DEFAULT FALSE")
            .execute(&mut *connection)
            .await;

    // `create_schema` runs on every open (api/coin.rs), so a swallowed failure here would leave
    // an existing database without the columns and make every later query referencing them fail.
    migrate_columns(
        connection,
        "transparent_address_accounts",
        &TRANSPARENT_ADDRESS_COLUMNS,
    )
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS sapling_accounts(
        account INTEGER PRIMARY KEY,
        xsk BLOB,
        xvk BLOB NOT NULL)",
    )
    .execute(&mut *connection)
    .await?;

    let _ =
        sqlx::query("ALTER TABLE sapling_accounts ADD COLUMN address BLOB NOT NULL DEFAULT('')")
            .execute(&mut *connection)
            .await;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS orchard_accounts(
        account INTEGER PRIMARY KEY,
        xsk BLOB,
        xvk BLOB NOT NULL)",
    )
    .execute(&mut *connection)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS sync_heights(
        account INTEGER,
        pool INTEGER NOT NULL,
        height INTEGER NOT NULL,
        PRIMARY KEY (account, pool))",
    )
    .execute(&mut *connection)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS headers(
        height INTEGER PRIMARY KEY,
        hash BLOB NOT NULL,
        time INTEGER NOT NULL)",
    )
    .execute(&mut *connection)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS notes(
        id_note INTEGER PRIMARY KEY,
        height INTEGER NOT NULL,
        account INTEGER NOT NULL,
        pool INTEGER NOT NULL,
        scope INTEGER,
        nullifier BLOB NOT NULL,
        tx INTEGER NOT NULL,
        value INTEGER NOT NULL,
        cmx BLOB,
        taddress INTEGER,
        position INTEGER,
        diversifier BLOB,
        rcm BLOB,
        rho BLOB,
        locked BOOL NOT NULL DEFAULT FALSE,
        id_asset INTEGER,
        diversifier_index INTEGER,
        UNIQUE(account, nullifier))",
    )
    .execute(&mut *connection)
    .await?;
    migrate_columns(connection, "notes", &NOTE_COLUMNS).await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS spends(
        id_note INTEGER PRIMARY KEY,
        height INTEGER NOT NULL,
        account INTEGER NOT NULL,
        pool INTEGER NOT NULL,
        tx INTEGER NOT NULL,
        value INTEGER NOT NULL)",
    )
    .execute(&mut *connection)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS transactions(
        id_tx INTEGER PRIMARY KEY,
        txid BLOB NOT NULL,
        height INTEGER NOT NULL,
        account INTEGER NOT NULL,
        time INTEGER,
        details BOOL NOT NULL DEFAULT FALSE,
        tpe INTEGER,
        value INTEGER NOT NULL DEFAULT 0,
        fee INTEGER NOT NULL DEFAULT 0,
        UNIQUE (account, txid))",
    )
    .execute(&mut *connection)
    .await?;
    migrate_columns(connection, "transactions", &TRANSACTION_COLUMNS).await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS witnesses(
        id_witness INTEGER PRIMARY KEY,
        account INTEGER NOT NULL,
        note INTEGER NOT NULL,
        height INTEGER NOT NULL,
        witness BLOB NOT NULL,
        UNIQUE (note, height))",
    )
    .execute(&mut *connection)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS outputs (
        id_output INTEGER PRIMARY KEY,
        account INTEGER NOT NULL,
        height INTEGER NOT NULL,
        tx INTEGER NOT NULL,
        pool INTEGER NOT NULL,
        vout INTEGER NOT NULL,
        value INTEGER NOT NULL,
        address TEXT NOT NULL,
        UNIQUE (tx, pool, vout))",
    )
    .execute(&mut *connection)
    .await?;

    // What a private lookup of an output's details needs, for outputs not in `outputs` yet.
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS pending_outputs(
        account INTEGER NOT NULL,
        tx INTEGER NOT NULL,
        pool INTEGER NOT NULL,
        vout INTEGER NOT NULL,
        data BLOB NOT NULL,
        UNIQUE (tx, pool, vout))",
    )
    .execute(&mut *connection)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS memos(
        id_memo INTEGER PRIMARY KEY,
        account INTEGER NOT NULL,
        height INTEGER NOT NULL,
        tx INTEGER NOT NULL,
        pool INTEGER NOT NULL,
        vout INTEGER NOT NULL,
        note INTEGER,
        output INTEGER,
        memo_text TEXT,
        memo_bytes BLOB NOT NULL,
        UNIQUE (tx, pool, vout))",
    )
    .execute(&mut *connection)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS user_memos(
        account INTEGER NOT NULL,
        id_tx INTEGER NOT NULL,
        user_memo TEXT NOT NULL,
        UNIQUE(account, id_tx))",
    )
    .execute(&mut *connection)
    .await?;
    tracing::debug!("create_schema: user_memos table ready");

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS assets(
        id_asset INTEGER PRIMARY KEY,
        asset_desc_hash BLOB NOT NULL,
        ik BLOB NOT NULL,
        asset_base BLOB NOT NULL,
        finalized BOOL NOT NULL DEFAULT FALSE,
        first_seen_height INTEGER NOT NULL,
        UNIQUE (asset_desc_hash, ik),
        UNIQUE (asset_base))",
    )
    .execute(&mut *connection)
    .await?;

    // Migration: add id_asset to notes for ZSA note→asset linking
    let _ =
        sqlx::query("ALTER TABLE notes ADD COLUMN id_asset INTEGER REFERENCES assets(id_asset)")
            .execute(&mut *connection)
            .await;

    // Migration: add diversifier_index to notes for per-address shielded tx counts
    let _ = sqlx::query("ALTER TABLE notes ADD COLUMN diversifier_index INTEGER")
        .execute(&mut *connection)
        .await;

    // Migration: add asset_name to assets for human-readable naming
    let _ = sqlx::query("ALTER TABLE assets ADD COLUMN asset_name TEXT")
        .execute(&mut *connection)
        .await;

    // Migration: ensure asset_base is unique to prevent duplicate note inserts
    // caused by duplicate issuances with the same asset_base.
    let _ = sqlx::query(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_assets_asset_base ON assets(asset_base)",
    )
    .execute(&mut *connection)
    .await;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS dkg_params (
        account INTEGER PRIMARY KEY,
        id INTEGER NOT NULL,
        n INTEGER NOT NULL,
        t INTEGER NOT NULL,
        seed TEXT NOT NULL,
        birth_height INTEGER NOT NULL,
        name TEXT NOT NULL DEFAULT('')
    )",
    )
    .execute(&mut *connection)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS dkg_packages (
        id_dkg_package INTEGER PRIMARY KEY,
        account INTEGER NOT NULL,
        public BOOL NOT NULL,
        round INTEGER NOT NULL,
        from_id INTEGER NOT NULL,
        data BLOB NOT NULL,
        UNIQUE (account, public, round, from_id)
    )",
    )
    .execute(&mut *connection)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS dkg_addresses (
        account INTEGER NOT NULL,
        from_id INTEGER NOT NULL,
        address TEXT NOT NULL,
        PRIMARY KEY (account, from_id)
    )",
    )
    .execute(&mut *connection)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS dkg_state (
        account INTEGER PRIMARY KEY,
        spkg1 BLOB,
        spkg2 BLOB,
        key_pkg BLOB
    )",
    )
    .execute(&mut *connection)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS dkg_peers (
        account INTEGER NOT NULL,
        round INTEGER NOT NULL,
        from_id INTEGER NOT NULL,
        data BLOB NOT NULL,
        PRIMARY KEY (account, round, from_id)
    )",
    )
    .execute(&mut *connection)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS frost_signatures (
        id_signature INTEGER PRIMARY KEY,
        account INTEGER NOT NULL,
        sighash BLOB NOT NULL,
        idx INTEGER NOT NULL,
        nonce BLOB NOT NULL,
        sigpackage BLOB,
        randomizer BLOB,
        sigshare BLOB,
        signature BLOB,
        UNIQUE (account, sighash, idx))",
    )
    .execute(&mut *connection)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS frost_commitments (
        id_nonce INTEGER PRIMARY KEY,
        account INTEGER NOT NULL,
        sighash BLOB NOT NULL,
        idx INTEGER NOT NULL,
        from_id INTEGER NOT NULL,
        commitment BLOB NOT NULL,
        sigshare BLOB,
        UNIQUE (account, sighash, idx, from_id))",
    )
    .execute(&mut *connection)
    .await?;

    // V5
    let _ = sqlx::query("ALTER TABLE accounts ADD COLUMN folder INTEGER")
        .execute(&mut *connection)
        .await;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS folders (
        id_folder INTEGER PRIMARY KEY,
        name TEXT NOT NULL)",
    )
    .execute(&mut *connection)
    .await?;

    let _ = sqlx::query("ALTER TABLE transactions ADD COLUMN category INTEGER")
        .execute(&mut *connection)
        .await;
    let _ = sqlx::query("ALTER TABLE transactions ADD COLUMN price REAL")
        .execute(&mut *connection)
        .await;
    let _ = sqlx::query("ALTER TABLE transactions ADD COLUMN zsa_value INTEGER NOT NULL DEFAULT 0")
        .execute(&mut *connection)
        .await;
    let _ = sqlx::query(
        "ALTER TABLE transactions ADD COLUMN asset_id INTEGER REFERENCES assets(id_asset)",
    )
    .execute(&mut *connection)
    .await;
    if sqlx::query("SELECT 1 FROM sqlite_master WHERE type='table' AND name='categories'")
        .fetch_optional(&mut *connection)
        .await?
        .is_none()
    {
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS categories (
                id_category INTEGER PRIMARY KEY,
                name TEXT NOT NULL,
                income BOOL NOT NULL,
                UNIQUE (name))",
        )
        .execute(&mut *connection)
        .await?;

        for (c, i) in vec![
            ("Salary", true),
            ("Investment Income/Mining", true),
            ("Rental/Property Income", true),
            ("Other Income", true),
            ("Housing & Utilities", false),
            ("Food & Groceries", false),
            ("Restaurants & Coffee", false),
            ("Transportation & Hotels", false),
            ("Health & Insurance", false),
            ("Debt & Financial Obligations", false),
            ("Education & Training", false),
            ("Entertainment & Lifestyle", false),
            ("Personal & Family Care", false),
            ("Savings & Investments", false),
            ("Other Expenses", false),
        ] {
            sqlx::query(
                "INSERT OR REPLACE INTO categories(name, income)
            VALUES (?, ?)",
            )
            .bind(c)
            .bind(i)
            .execute(&mut *connection)
            .await?;
        }
    }

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS pending_txs (
        id_pending_tx INTEGER PRIMARY KEY,
        account INTEGER NOT NULL,
        txid BLOB NOT NULL,
        height INTEGER NOT NULL,
        price REAL,
        category INTEGER,
        expiry_height INTEGER,
        UNIQUE (account, txid))",
    )
    .execute(&mut *connection)
    .await?;

    let _ = sqlx::query("ALTER TABLE pending_txs ADD COLUMN expiry_height INTEGER")
        .execute(&mut *connection)
        .await;
    migrate_columns(connection, "pending_txs", &PENDING_TX_COLUMNS).await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS failed_sends (
        account INTEGER NOT NULL,
        txid BLOB NOT NULL,
        height INTEGER NOT NULL,
        time INTEGER NOT NULL,
        recipients TEXT NOT NULL,
        amount INTEGER NOT NULL,
        source_pool INTEGER NOT NULL,
        UNIQUE (account, txid))",
    )
    .execute(&mut *connection)
    .await?;

    // A payment to a TEX address sent in two steps: the parent pays `amount + fee` to output
    // `vout` at ephemeral address `ephemeral_index`, the child forwards `amount` to `recipient`.
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS zip320_payments (
        account INTEGER NOT NULL,
        parent_txid BLOB NOT NULL,
        child_txid BLOB NOT NULL,
        vout INTEGER NOT NULL,
        recipient TEXT NOT NULL,
        ephemeral_index INTEGER NOT NULL,
        amount INTEGER NOT NULL,
        fee INTEGER NOT NULL,
        expiry INTEGER NOT NULL,
        state TEXT NOT NULL CHECK (state IN ('pending', 'delivered', 'failed')),
        UNIQUE (account, parent_txid))",
    )
    .execute(&mut *connection)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS sent_addresses (
        account INTEGER NOT NULL,
        txid BLOB NOT NULL,
        address TEXT NOT NULL,
        receiver TEXT NOT NULL,
        UNIQUE (account, txid, receiver))",
    )
    .execute(&mut *connection)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS pending_spend_inputs (
        account INTEGER NOT NULL,
        nullifier BLOB NOT NULL,
        owner_txid BLOB NOT NULL,
        expiry_height INTEGER NOT NULL,
        PRIMARY KEY (account, nullifier))",
    )
    .execute(&mut *connection)
    .await?;

    // What an own unconfirmed send `txid` pays back to the account, per pool. `owner_txid` is the
    // send whose reservation holds the inputs: a ZIP 320 child's is its parent.
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS pending_send_returns (
        account INTEGER NOT NULL,
        owner_txid BLOB NOT NULL,
        txid BLOB NOT NULL,
        pool INTEGER NOT NULL,
        value INTEGER NOT NULL,
        PRIMARY KEY (account, txid, pool))",
    )
    .execute(&mut *connection)
    .await?;

    // Both views are recreated on every open, so an edit reaches databases that already hold them. A send
    // spending a post-quantum coin holds its inputs until that address's own walk passed the
    // margin `never_mined` waits for: the sync height says nothing about it.
    let mut db_tx = connection.begin().await?;
    sqlx::query("DROP VIEW IF EXISTS active_pending_spend_inputs")
        .execute(&mut *db_tx)
        .await?;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "CREATE VIEW active_pending_spend_inputs AS
        SELECT p.account, p.nullifier, p.owner_txid, p.expiry_height
        FROM pending_spend_inputs p
        WHERE p.expiry_height = 0
            OR p.expiry_height > COALESCE((
                SELECT MIN(s.height)
                FROM sync_heights s
                WHERE s.account = p.account
            ), 0)
            OR EXISTS (SELECT 1 FROM pending_spend_inputs q
                JOIN notes n ON n.account = q.account AND n.nullifier = q.nullifier
                JOIN transparent_address_accounts ta ON ta.id_taddress = n.taddress AND ta.scope = 3
                WHERE q.account = p.account AND q.owner_txid = p.owner_txid
                    AND COALESCE(ta.backfilled_height, 0) < p.expiry_height + {})",
        crate::api::pay::DEFAULT_CONFIRMATIONS
    )))
    .execute(&mut *db_tx)
    .await?;

    // An ephemeral output of an own payment belongs to its ZIP 320 child until a check past the
    // pair's shared expiry found it unspent, or a node answered that the child can never be mined.
    sqlx::query("DROP VIEW IF EXISTS hidden_ephemeral_notes")
        .execute(&mut *db_tx)
        .await?;
    // Without its details the parent's expiry is unknown, and no pair is built to live longer.
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "CREATE VIEW hidden_ephemeral_notes AS
        SELECT n.id_note
        FROM notes n
        JOIN transparent_address_accounts ta ON ta.id_taddress = n.taddress AND ta.scope = 2
        JOIN transactions t ON t.id_tx = n.tx
        WHERE NOT ta.released
            AND EXISTS (SELECT 1 FROM spends s WHERE s.tx = n.tx AND s.account = n.account)
            AND NOT COALESCE(ta.checked_height > COALESCE(t.expiry_height, t.height + {}), FALSE)",
        crate::pay::reserve::MAX_RESERVATION_BLOCKS
    )))
    .execute(&mut *db_tx)
    .await?;
    db_tx.commit().await?;

    // V9 — contacts
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS contacts (
        id_contact INTEGER PRIMARY KEY,
        name TEXT NOT NULL UNIQUE,
        notes TEXT NOT NULL DEFAULT '')",
    )
    .execute(&mut *connection)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS contact_addresses (
        id_address INTEGER PRIMARY KEY,
        contact_id INTEGER NOT NULL REFERENCES contacts(id_contact) ON DELETE CASCADE,
        address TEXT NOT NULL,
        receiver TEXT NOT NULL,
        pool INTEGER NOT NULL,
        ordinal INTEGER NOT NULL DEFAULT 0)",
    )
    .execute(&mut *connection)
    .await?;

    let _ = sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_contact_receiver ON contact_addresses(receiver, pool)",
    )
    .execute(&mut *connection)
    .await;

    // Plugins
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS plugins(
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            version TEXT NOT NULL,
            author TEXT,
            description TEXT,
            min_app_version TEXT NOT NULL,
            types TEXT NOT NULL,
            enabled INTEGER NOT NULL DEFAULT 1,
            install_dir TEXT NOT NULL,
            script TEXT NOT NULL,
            manifest_json TEXT NOT NULL)",
    )
    .execute(&mut *connection)
    .await?;

    // V7
    let _ = sqlx::query("ALTER TABLE accounts ADD COLUMN hw INTEGER NOT NULL DEFAULT(0)")
        .execute(&mut *connection)
        .await;
    let _ = sqlx::query("ALTER TABLE dkg_params ADD COLUMN name TEXT NOT NULL DEFAULT('')")
        .execute(&mut *connection)
        .await;

    // V8 — signing key for FROST message authentication
    let _ = sqlx::query("ALTER TABLE dkg_state ADD COLUMN signing_keypair BLOB")
        .execute(&mut *connection)
        .await;

    // V9 — migrate dkg_packages into dkg_addresses / dkg_state / dkg_peers
    // dkg_packages round=0, public=1  → dkg_addresses
    sqlx::query(
        "INSERT OR IGNORE INTO dkg_addresses (account, from_id, address)
        SELECT account, from_id, CAST(data AS TEXT)
        FROM dkg_packages WHERE round = 0 AND public = 1",
    )
    .execute(&mut *connection)
    .await?;

    // dkg_packages round=1/2/3, public=0 → dkg_state columns
    // Insert a stub row for any account that has secrets, then fill each column.
    sqlx::query(
        "INSERT OR IGNORE INTO dkg_state (account)
        SELECT DISTINCT account FROM dkg_packages WHERE public = 0 AND round IN (1, 2, 3)",
    )
    .execute(&mut *connection)
    .await?;

    sqlx::query(
        "UPDATE dkg_state SET spkg1 = (
            SELECT data FROM dkg_packages
            WHERE dkg_packages.account = dkg_state.account AND round = 1 AND public = 0
        ) WHERE spkg1 IS NULL",
    )
    .execute(&mut *connection)
    .await?;

    sqlx::query(
        "UPDATE dkg_state SET spkg2 = (
            SELECT data FROM dkg_packages
            WHERE dkg_packages.account = dkg_state.account AND round = 2 AND public = 0
        ) WHERE spkg2 IS NULL",
    )
    .execute(&mut *connection)
    .await?;

    sqlx::query(
        "UPDATE dkg_state SET key_pkg = (
            SELECT data FROM dkg_packages
            WHERE dkg_packages.account = dkg_state.account AND round = 3 AND public = 0
        ) WHERE key_pkg IS NULL",
    )
    .execute(&mut *connection)
    .await?;

    // dkg_packages round=1/2/3, public=1 → dkg_peers
    sqlx::query(
        "INSERT OR IGNORE INTO dkg_peers (account, round, from_id, data)
        SELECT account, round, from_id, data
        FROM dkg_packages WHERE public = 1 AND round IN (1, 2, 3)",
    )
    .execute(&mut *connection)
    .await?;

    let version = get_prop(connection, "version").await?;
    match version {
        Some(version) if version.parse::<u16>()? > DB_VERSION => {
            anyhow::bail!("This app version only supports up to db version {DB_VERSION}");
        }
        _ => {
            put_prop(connection, "version", &DB_VERSION.to_string()).await?;
        }
    }

    // V10 — the bridge now always scans and spends on the Internal scope. Runs after the version
    // check so a database rejected as too new is left untouched.
    sqlx::query("UPDATE accounts SET use_internal = 1 WHERE use_internal <> 1")
        .execute(&mut *connection)
        .await?;

    Ok(())
}

async fn has_can_sign_column(connection: &mut SqliteConnection) -> Result<bool> {
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM pragma_table_info('accounts') WHERE name = 'can_sign'",
    )
    .fetch_one(&mut *connection)
    .await?;

    Ok(count > 0)
}

/// One transaction: a column added without its backfill would leave every phrase account unable
/// to spend, and the existence check in [`create_schema`] would never retry it.
async fn migrate_can_sign(connection: &mut SqliteConnection) -> Result<()> {
    // `BEGIN IMMEDIATE` serializes concurrent openers; the loser then sees the winner's column
    // and skips an `ALTER TABLE` that would fail an otherwise valid wallet open.
    let mut tx = connection.begin_with("BEGIN IMMEDIATE").await?;
    if has_can_sign_column(&mut tx).await? {
        return Ok(());
    }
    sqlx::query("ALTER TABLE accounts ADD COLUMN can_sign INTEGER NOT NULL DEFAULT(0)")
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE accounts SET can_sign = 1 WHERE seed_fingerprint IS NOT NULL")
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;

    Ok(())
}

async fn has_column(connection: &mut SqliteConnection, table: &str, name: &str) -> Result<bool> {
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM pragma_table_info(?) WHERE name = ?")
        .bind(table)
        .bind(name)
        .fetch_one(&mut *connection)
        .await?;

    Ok(count > 0)
}

/// `backfilled_height`: NULL means "history never fetched for this address" — every pre-existing
/// row gets that value, which is what makes an upgraded database self-heal on the next discovery
/// walk. `seen_used`: whether any window ever proved the address used; existing rows are
/// classified by their notes and spends alone. `catch_up_owed_through`: the highest height at
/// which the row is known to have history the database does not hold, NULL when nothing is owed.
/// The rest serve ephemeral (scope 2) rows: `exposed_height`, `next_check_time` (epoch seconds of
/// the next scheduled check), `checked_height` (tip of the last completed check) and `released`
/// (a node answered that the ZIP 320 child spending the address's output can never be mined).
const TRANSPARENT_ADDRESS_COLUMNS: [(&str, &str); 7] = [
    ("backfilled_height", "INTEGER"),
    ("seen_used", "BOOL NOT NULL DEFAULT FALSE"),
    ("catch_up_owed_through", "INTEGER"),
    ("exposed_height", "INTEGER"),
    ("next_check_time", "INTEGER"),
    ("checked_height", "INTEGER"),
    ("released", "BOOL NOT NULL DEFAULT FALSE"),
];

/// `coinbase`: outputs of a coinbase transaction, which mature after `COINBASE_MATURITY_BLOCKS`.
/// `output_index`: the note's output in its transaction, NULL for notes stored before it was kept.
const NOTE_COLUMNS: [(&str, &str); 2] = [
    ("coinbase", "BOOL NOT NULL DEFAULT FALSE"),
    ("output_index", "INTEGER"),
];

/// `expiry_height`: NULL until the transaction's details are stored. `details_error`: why the last
/// attempt to load them failed.
const TRANSACTION_COLUMNS: [(&str, &str); 2] =
    [("expiry_height", "INTEGER"), ("details_error", "TEXT")];

/// A `deliver` send is resent until mined; the rest is its summary, kept for a failed record:
/// `recipients` (JSON array), the `amount` they receive, the pool it spent most from, and the
/// reservation `time`.
const PENDING_TX_COLUMNS: [(&str, &str); 6] = [
    ("raw", "BLOB"),
    ("deliver", "BOOL NOT NULL DEFAULT FALSE"),
    ("recipients", "TEXT"),
    ("amount", "INTEGER"),
    ("source_pool", "INTEGER"),
    ("time", "INTEGER"),
];

async fn migrate_columns(
    connection: &mut SqliteConnection,
    table: &str,
    columns: &[(&str, &str)],
) -> Result<()> {
    for (name, definition) in columns {
        if !has_column(&mut *connection, table, name).await? {
            add_column(&mut *connection, table, name, definition).await?;
        }
    }

    Ok(())
}

/// `BEGIN IMMEDIATE` serializes concurrent openers; the loser then sees the winner's column and
/// skips an `ALTER TABLE` that would fail an otherwise valid wallet open.
async fn add_column(
    connection: &mut SqliteConnection,
    table: &str,
    name: &str,
    definition: &str,
) -> Result<()> {
    let mut tx = connection.begin_with("BEGIN IMMEDIATE").await?;
    if has_column(&mut tx, table, name).await? {
        return Ok(());
    }
    // All three are literals at the call sites; ALTER TABLE takes no bind parameters.
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "ALTER TABLE {table} ADD COLUMN {name} {definition}"
    )))
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    Ok(())
}

pub async fn migrate_sapling_addresses(
    network: &Network,
    connection: &mut SqliteConnection,
) -> Result<()> {
    let accounts: Vec<(u32, u32, Vec<u8>)> = sqlx::query_as(
        "SELECT id_account, dindex, xvk FROM accounts a
            JOIN sapling_accounts s ON a.id_account = s.account
            WHERE address = ''",
    )
    .fetch_all(&mut *connection)
    .await?;

    for (account, dindex, xvk) in accounts {
        let fvk: [u8; 128] = tiu!(xvk);
        let fvk = DiversifiableFullViewingKey::from_bytes(&fvk).unwrap();
        let address = fvk.address((dindex as u64).into()).unwrap();
        let address = address.encode(network);
        sqlx::query("UPDATE sapling_accounts SET address = ?2 WHERE account = ?1")
            .bind(account)
            .bind(&address)
            .execute(&mut *connection)
            .await?;
    }
    Ok(())
}

/// Resolve a Sapling diversifier index from raw diversifier bytes and the DFVK.
/// Returns None if the diversifier was not derived from this viewing key.
pub fn resolve_sapling_diversifier_index(
    dfvk: &DiversifiableFullViewingKey,
    scope: u8,
    diversifier: &[u8],
) -> Option<i64> {
    let d = sapling_crypto::keys::Diversifier(diversifier.try_into().ok()?);
    let address = dfvk.diversified_address_for_scope(scope, d)?;
    dfvk.decrypt_diversifier(&address)
        .and_then(|(di, _)| di.try_into().ok())
        .map(|d: u64| d as i64)
}

/// Resolve an Orchard diversifier index from raw diversifier bytes and the FVK.
/// Returns None if the diversifier was not derived from this viewing key.
pub fn resolve_orchard_diversifier_index(
    fvk: &FullViewingKey,
    scope: u8,
    diversifier: &[u8],
) -> Option<i64> {
    let d = orchard::keys::Diversifier::from_bytes(diversifier.try_into().ok()?);
    let scope = scope.orchard_scope();
    let address = fvk.address(d, scope);
    fvk.to_ivk(scope)
        .diversifier_index(&address)
        .and_then(|di| di.try_into().ok())
        .map(|d: u64| d as i64)
}

/// Pre-ECC databases stored spending keys; only viewing keys survive. Runs on every open.
pub async fn scrub_spending_keys(connection: &mut SqliteConnection) -> Result<()> {
    for statement in [
        "UPDATE transparent_accounts SET xsk = NULL",
        "UPDATE sapling_accounts SET xsk = NULL",
        "UPDATE orchard_accounts SET xsk = NULL",
        "UPDATE transparent_address_accounts SET sk = NULL",
    ] {
        sqlx::query(statement).execute(&mut *connection).await?;
    }

    Ok(())
}

pub async fn backfill_diversifier_index(connection: &mut SqliteConnection) -> Result<()> {
    // Skip if backfill was already completed
    if get_prop(connection, "backfilled_diversifier_index")
        .await?
        .is_some()
    {
        return Ok(());
    }

    // Check if any notes need backfilling
    let count: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM notes WHERE pool IN (1, 2) AND diversifier IS NOT NULL AND diversifier_index IS NULL",
    )
    .fetch_one(&mut *connection)
    .await?;

    if count.0 == 0 {
        // Nothing to backfill, mark as done
        put_prop(connection, "backfilled_diversifier_index", "1").await?;
        return Ok(());
    }

    debug!("Backfilling diversifier_index for {} notes", count.0);

    // Fetch distinct accounts with unbackfilled notes
    let accounts: Vec<(u32,)> = sqlx::query_as(
        "SELECT DISTINCT account FROM notes WHERE pool IN (1, 2) AND diversifier IS NOT NULL AND diversifier_index IS NULL",
    )
    .fetch_all(&mut *connection)
    .await?;

    for (account,) in accounts {
        // Load Sapling DFVK for this account
        let sapling_dfvk: Option<DiversifiableFullViewingKey> =
            sqlx::query_as("SELECT xvk FROM sapling_accounts WHERE account = ?")
                .bind(account)
                .fetch_optional(&mut *connection)
                .await?
                .map(|(xvk,): (Vec<u8>,)| {
                    DiversifiableFullViewingKey::from_bytes(&xvk.try_into().unwrap()).unwrap()
                });

        // Load Orchard FVK for this account
        let orchard_fvk: Option<FullViewingKey> =
            sqlx::query_as("SELECT xvk FROM orchard_accounts WHERE account = ?")
                .bind(account)
                .fetch_optional(&mut *connection)
                .await?
                .map(|(xvk,): (Vec<u8>,)| {
                    FullViewingKey::from_bytes(&xvk.try_into().unwrap()).unwrap()
                });

        // Fetch unbackfilled notes for this account
        let notes: Vec<(u32, u8, u8, Vec<u8>)> = sqlx::query_as(
            "SELECT id_note, pool, scope, diversifier FROM notes WHERE account = ? AND pool IN (1, 2) AND diversifier IS NOT NULL AND diversifier_index IS NULL",
        )
        .bind(account)
        .fetch_all(&mut *connection)
        .await?;

        for (id_note, pool, scope, diversifier) in notes {
            let di: Option<i64> = match pool {
                1 => sapling_dfvk
                    .as_ref()
                    .and_then(|dfvk| resolve_sapling_diversifier_index(dfvk, scope, &diversifier)),
                2 => orchard_fvk
                    .as_ref()
                    .and_then(|fvk| resolve_orchard_diversifier_index(fvk, scope, &diversifier)),
                _ => None,
            };

            if let Some(di) = di {
                sqlx::query("UPDATE notes SET diversifier_index = ? WHERE id_note = ?")
                    .bind(di)
                    .bind(id_note)
                    .execute(&mut *connection)
                    .await?;
            }
        }
    }

    debug!("Backfill diversifier_index complete");
    put_prop(connection, "backfilled_diversifier_index", "1").await?;
    Ok(())
}

pub async fn put_prop(connection: &mut SqliteConnection, key: &str, value: &str) -> Result<()> {
    sqlx::query("INSERT OR REPLACE INTO props(key, value) VALUES (?, ?)")
        .bind(key)
        .bind(value)
        .execute(&mut *connection)
        .await?;

    Ok(())
}

pub async fn get_prop(connection: &mut SqliteConnection, key: &str) -> Result<Option<String>> {
    let value: Option<(String,)> = sqlx::query_as("SELECT value FROM props WHERE key = ?")
        .bind(key)
        .fetch_optional(&mut *connection)
        .await?;

    Ok(value.map(|v| v.0))
}

pub async fn delete_prop_prefix(connection: &mut SqliteConnection, prefix: &str) -> Result<()> {
    sqlx::query("DELETE FROM props WHERE key LIKE ?")
        .bind(format!("{prefix}%"))
        .execute(&mut *connection)
        .await?;
    Ok(())
}

/// How far `account`'s transparent address space has been swept, and whether that sweep still
/// describes the database. `certified` means no trim has landed since the walk that wrote the
/// record and no announced transaction is still owed; `gap` is the widest gap limit any walk has
/// ever used; `trim` is the live counter itself, which is what tells a caller "a trim invalidated
/// the walk" from "trims keep landing".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransparentCoverage {
    pub certified: bool,
    pub gap: u32,
    pub trim: i64,
}

fn coverage_keys(account: u32) -> (String, String) {
    (
        format!("tcov_trim:{account}"),
        format!("tcov_certified:{account}"),
    )
}

fn incarnation_key(account: u32) -> String {
    format!("tcov_life:{account}")
}

/// Tells an account apart from its replacement at the same numeric id. Everything else a restored
/// account carries — seed fingerprint, index, birthday, key — is reproduced exactly, so this
/// counter is the only thing a walk can compare to notice that its account is gone. It deliberately
/// outlives the account it counts.
pub(crate) async fn transparent_incarnation(
    connection: &mut SqliteConnection,
    account: u32,
) -> Result<u32> {
    let counter = get_prop(connection, &incarnation_key(account))
        .await?
        .and_then(|value| value.parse().ok())
        .unwrap_or(0);

    Ok(counter)
}

fn parse_coverage(stored: &str) -> Option<(i64, u32)> {
    let (trim, gap) = stored.split_once(':')?;
    Some((trim.parse().ok()?, gap.parse().ok()?))
}

pub(crate) async fn transparent_trim_counter(
    connection: &mut SqliteConnection,
    account: u32,
) -> Result<i64> {
    let (trim_key, _) = coverage_keys(account);
    let counter = get_prop(connection, &trim_key)
        .await?
        .and_then(|value| value.parse().ok())
        .unwrap_or(0);

    Ok(counter)
}

/// Absent keys mean no walk has ever completed: `certified = false`, `gap = 0`.
pub async fn read_transparent_coverage(
    connection: &mut SqliteConnection,
    account: u32,
) -> Result<TransparentCoverage> {
    let trim = transparent_trim_counter(&mut *connection, account).await?;
    let (_, certified_key) = coverage_keys(account);
    let stored = get_prop(&mut *connection, &certified_key).await?;

    Ok(match stored.as_deref().and_then(parse_coverage) {
        Some((stored_trim, gap)) => TransparentCoverage {
            certified: stored_trim == trim,
            gap,
            trim,
        },
        None => TransparentCoverage {
            certified: false,
            gap: 0,
            trim,
        },
    })
}

/// Stamps a completed walk with the trim counter it finished under.
///
/// The gap half is a high-water mark, unlike the trim half: a walk never un-discovers an
/// address, so a later narrower walk must not lower it. Stored plainly, the deep-sweep
/// obligation would oscillate for the life of the wallet — read 500, walk 20, write 20, and the
/// next read owes the deep pass again.
pub async fn write_transparent_coverage(
    connection: &mut SqliteConnection,
    account: u32,
    gap: u32,
) -> Result<()> {
    let trim = transparent_trim_counter(&mut *connection, account).await?;
    let (_, certified_key) = coverage_keys(account);
    let recorded = get_prop(&mut *connection, &certified_key)
        .await?
        .as_deref()
        .and_then(parse_coverage)
        .map_or(0, |(_, gap)| gap);

    put_prop(
        connection,
        &certified_key,
        &format!("{trim}:{}", recorded.max(gap)),
    )
    .await
}

/// Retires every walk already in flight: what they hold in memory belongs to the account as it
/// was before this call, so their next window is refused and the ledger they carry is never
/// published.
pub(crate) async fn retire_transparent_walks(
    connection: &mut SqliteConnection,
    account: u32,
) -> Result<()> {
    let incarnation = transparent_incarnation(&mut *connection, account).await?;
    put_prop(
        connection,
        &incarnation_key(account),
        &incarnation.wrapping_add(1).to_string(),
    )
    .await
}

/// Account ids are reused, so a record left behind by a deleted account would certify a
/// brand-new one that has never been walked.
pub async fn clear_transparent_coverage(
    connection: &mut SqliteConnection,
    account: u32,
) -> Result<()> {
    let (trim_key, certified_key) = coverage_keys(account);
    sqlx::query("DELETE FROM props WHERE key IN (?, ?)")
        .bind(trim_key)
        .bind(certified_key)
        .execute(&mut *connection)
        .await?;
    retire_transparent_walks(connection, account).await
}

/// Raises the catch-up an address owes `transparent_sync` to `through`: history at that height
/// is known to exist and is not in the database. Never lowered here; only a marker reaching it
/// pays it.
pub(crate) async fn raise_catch_up_debt(
    connection: &mut SqliteConnection,
    id_taddress: u32,
    through: u32,
) -> Result<()> {
    sqlx::query(
        "UPDATE transparent_address_accounts
        SET catch_up_owed_through = MAX(COALESCE(catch_up_owed_through, 0), ?)
        WHERE id_taddress = ?",
    )
    .bind(through)
    .bind(id_taddress)
    .execute(&mut *connection)
    .await?;

    Ok(())
}

/// Only for a reset that rescans the whole history from birth: the new walk re-derives every debt
/// from what it drops, so nothing is owed against markers at 0.
pub(crate) async fn clear_catch_up_debts(
    connection: &mut SqliteConnection,
    account: u32,
) -> Result<()> {
    sqlx::query(
        "UPDATE transparent_address_accounts SET catch_up_owed_through = NULL WHERE account = ?",
    )
    .bind(account)
    .execute(&mut *connection)
    .await?;

    Ok(())
}

#[cfg(test)]
pub(crate) async fn catch_up_owed_through(
    connection: &mut SqliteConnection,
    id_taddress: u32,
) -> Result<Option<u32>> {
    let owed: Option<u32> = sqlx::query_scalar(
        "SELECT catch_up_owed_through FROM transparent_address_accounts WHERE id_taddress = ?",
    )
    .bind(id_taddress)
    .fetch_one(&mut *connection)
    .await?;

    Ok(owed)
}

pub async fn store_account_metadata(
    connection: &mut SqliteConnection,
    name: &str,
    icon: &Option<Vec<u8>>,
    fingerprint: &Option<Vec<u8>>,
    birth: u32,
    use_internal: bool,
    internal: bool,
    can_sign: bool,
) -> Result<u32> {
    let (last_position,): (u32,) = sqlx::query_as("SELECT MAX(position) FROM accounts")
        .fetch_optional(&mut *connection)
        .await?
        .unwrap_or_default();

    let (id,): (u32,) = sqlx::query_as(
        "INSERT INTO accounts(name, icon, seed_fingerprint, birth,
        aindex, dindex, def_dindex, position, use_internal, saved, hidden, internal, can_sign)
        VALUES (?, ?, ?, ?, 0, 0, 0, ?, ?, FALSE, FALSE, ?, ?)
        ON CONFLICT(id_account) DO UPDATE SET
            name = excluded.name
        RETURNING id_account",
    )
    .bind(name)
    .bind(icon)
    .bind(fingerprint)
    .bind(birth)
    .bind(last_position + 1)
    .bind(use_internal)
    .bind(internal)
    .bind(can_sign)
    .fetch_one(&mut *connection)
    .await?;

    Ok(id)
}

pub async fn store_block_header(
    connection: &mut SqliteConnection,
    block_header: &BlockHeader,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO headers (height, hash, time)
                    VALUES (?, ?, ?) ON CONFLICT DO NOTHING",
    )
    .bind(block_header.height)
    .bind(&block_header.hash)
    .bind(block_header.time)
    .execute(&mut *connection)
    .await?;
    Ok(())
}

pub async fn store_synced_height(
    connection: &mut SqliteConnection,
    account: u32,
    pool: u8,
    height: u32,
) -> Result<()> {
    sqlx::query(
        "INSERT OR REPLACE INTO sync_heights(account, pool, height)
        VALUES (?, ?, ?)",
    )
    .bind(account)
    .bind(pool)
    .bind(height)
    .execute(&mut *connection)
    .await?;

    Ok(())
}

pub async fn store_account_seed_fingerprint(
    connection: &mut SqliteConnection,
    account: u32,
    fingerprint: &[u8],
    aindex: u32,
) -> Result<()> {
    sqlx::query(
        "UPDATE accounts
         SET seed_fingerprint = ?,
             aindex = ?
         WHERE id_account = ?",
    )
    .bind(fingerprint)
    .bind(aindex)
    .bind(account)
    .execute(&mut *connection)
    .await?;

    Ok(())
}

pub async fn init_account_transparent(
    connection: &mut SqliteConnection,
    account: u32,
    birth: u32,
) -> Result<()> {
    sqlx::query("INSERT INTO transparent_accounts(account) VALUES (?)")
        .bind(account)
        .execute(&mut *connection)
        .await?;
    store_synced_height(connection, account, 0, birth).await?;

    Ok(())
}

pub const LEDGER_CODE: u32 = 1;

pub async fn store_account_hw(
    connection: &mut SqliteConnection,
    account: u32,
    hw_code: u32,
    aindex: u32,
) -> Result<()> {
    sqlx::query("UPDATE accounts SET hw = ?2, aindex = ?3 WHERE id_account = ?1")
        .bind(account)
        .bind(hw_code)
        .bind(aindex)
        .execute(connection)
        .await?;
    Ok(())
}

pub async fn store_account_transparent_vk(
    connection: &mut SqliteConnection,
    account: u32,
    xvk: &AccountPubKey,
) -> Result<()> {
    sqlx::query(
        "UPDATE transparent_accounts
        SET xvk = ? WHERE account = ?",
    )
    .bind(xvk.serialize())
    .bind(account)
    .execute(&mut *connection)
    .await?;

    Ok(())
}

pub async fn store_account_transparent_addr(
    connection: &mut SqliteConnection,
    account: u32,
    scope: u32,
    dindex: u32,
    sk: Option<Vec<u8>>,
    pk: &[u8],
    address: &str,
    uncompressed: bool,
) -> Result<bool> {
    let r = sqlx::query(
        "INSERT INTO transparent_address_accounts(account, scope, dindex, sk, pk, address, uncompressed)
        VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
    )
    .bind(account)
    .bind(scope)
    .bind(dindex)
    .bind(sk)
    .bind(pk)
    .bind(address)
    .bind(uncompressed)
    .execute(&mut *connection)
    .await?;

    Ok(r.rows_affected() > 0)
}

/// The stored address at a given account/scope/dindex, if one has been created.
/// `UNIQUE(account, scope, dindex)` makes the answer unambiguous.
pub async fn transparent_address_row(
    connection: &mut SqliteConnection,
    account: u32,
    scope: u32,
    dindex: u32,
) -> Result<Option<(u32, String)>> {
    let row = sqlx::query(
        "SELECT id_taddress, address FROM transparent_address_accounts
        WHERE account = ? AND scope = ? AND dindex = ?",
    )
    .bind(account)
    .bind(scope)
    .bind(dindex)
    .map(|row: SqliteRow| {
        let id_taddress: u32 = row.get(0);
        let address: String = row.get(1);
        (id_taddress, address)
    })
    .fetch_optional(&mut *connection)
    .await?;

    Ok(row)
}

/// The furthest derivation index the wallet has ever stored for a scope, if any. Discovery walks
/// through it before its trailing-gap stop applies, so a row an earlier wider walk left behind
/// cannot sit outside a later narrower walk's reach.
pub async fn highest_stored_dindex(
    connection: &mut SqliteConnection,
    account: u32,
    scope: u32,
) -> Result<Option<u32>> {
    let highest: Option<u32> = sqlx::query_scalar(
        "SELECT MAX(dindex) FROM transparent_address_accounts WHERE account = ? AND scope = ?",
    )
    .bind(account)
    .bind(scope)
    .fetch_one(&mut *connection)
    .await?;

    Ok(highest)
}

/// The transparent scope of ZIP 320 ephemeral addresses.
pub const EPHEMERAL_SCOPE: u32 = 2;
/// Unexposed ephemeral indices kept past the last used one (the reference wallet's gap limit).
pub const EPHEMERAL_GAP: u32 = 10;

/// The highest ephemeral index an account may hand out, given its highest used one.
pub fn ephemeral_gap_end(last_used: Option<u32>) -> u32 {
    last_used.map_or(EPHEMERAL_GAP - 1, |used| used + EPHEMERAL_GAP)
}

/// The highest used and the highest exposed-or-used ephemeral index of `account`.
pub async fn ephemeral_high_water(
    connection: &mut SqliteConnection,
    account: u32,
) -> Result<(Option<u32>, Option<u32>)> {
    let high_water = sqlx::query_as(
        "SELECT MAX(CASE WHEN seen_used THEN dindex END),
            MAX(CASE WHEN seen_used OR exposed_height IS NOT NULL THEN dindex END)
        FROM transparent_address_accounts WHERE account = ? AND scope = 2",
    )
    .bind(account)
    .fetch_one(&mut *connection)
    .await?;

    Ok(high_water)
}

/// Marks every ephemeral row of `account` that an own transaction's output or a check's note
/// reached as used and exposed. Reads the whole history, so the order in which details arrive
/// does not matter. `true` when a row changed.
pub async fn mark_ephemeral_addresses_used(
    connection: &mut SqliteConnection,
    account: u32,
) -> Result<bool> {
    let marked = sqlx::query(
        "WITH seen AS (
            SELECT ta.id_taddress, MIN(activity.height) AS height
            FROM transparent_address_accounts ta
            JOIN (SELECT o.address, NULL AS taddress, o.height FROM outputs o WHERE o.account = ?1
                UNION ALL SELECT NULL, n.taddress, n.height FROM notes n WHERE n.account = ?1)
                activity ON activity.address = ta.address OR activity.taddress = ta.id_taddress
            WHERE ta.account = ?1 AND ta.scope = 2
            GROUP BY ta.id_taddress)
        UPDATE transparent_address_accounts
        SET seen_used = TRUE,
            exposed_height = COALESCE(exposed_height, (SELECT height FROM seen
                WHERE seen.id_taddress = transparent_address_accounts.id_taddress))
        WHERE id_taddress IN (SELECT id_taddress FROM seen)
            AND (NOT seen_used OR exposed_height IS NULL)",
    )
    .bind(account)
    .execute(&mut *connection)
    .await?;

    Ok(marked.rows_affected() > 0)
}

/// The scope and derivation index of a stored address, given its id — the two coordinates
/// `advance_backfilled_height`'s uniqueness key needs, for callers that only kept the id.
pub async fn taddress_scope_dindex(
    connection: &mut SqliteConnection,
    id_taddress: u32,
) -> Result<(u32, u32)> {
    let row: (u32, u32) = sqlx::query_as(
        "SELECT scope, dindex FROM transparent_address_accounts WHERE id_taddress = ?",
    )
    .bind(id_taddress)
    .fetch_one(&mut *connection)
    .await?;

    Ok(row)
}

/// Records coverage of `[covered_from, through]` for one address's transparent history.
///
/// Lands only where `covered_from` is contiguous with what the row already proves — at or
/// below `MAX(marker + 1, birth_height)`, `MAX` rather than `COALESCE` so a marker clamped to
/// `0` (e.g. by `reset_sync`) still floors at `birth_height` instead of getting stuck below it
/// forever — and never lowers an existing marker. Both are silent no-ops, not errors: the
/// caller re-covers the same range on its next pass.
pub async fn advance_backfilled_height(
    connection: &mut SqliteConnection,
    account: u32,
    birth_height: u32,
    scope: u32,
    dindex: u32,
    covered_from: u32,
    through: u32,
) -> Result<()> {
    sqlx::query(
        "UPDATE transparent_address_accounts SET backfilled_height = ?
        WHERE account = ? AND scope = ? AND dindex = ?
        AND ? <= MAX(COALESCE(backfilled_height + 1, 0), ?)
        AND (backfilled_height IS NULL OR backfilled_height < ?)",
    )
    .bind(through)
    .bind(account)
    .bind(scope)
    .bind(dindex)
    .bind(covered_from)
    .bind(birth_height)
    .bind(through)
    .execute(&mut *connection)
    .await?;

    Ok(())
}

/// The backfill coverage marker for a stored address, by row id.
pub async fn transparent_backfilled_height(
    connection: &mut SqliteConnection,
    id_taddress: u32,
) -> Result<Option<u32>> {
    let height: Option<u32> = sqlx::query_scalar(
        "SELECT backfilled_height FROM transparent_address_accounts WHERE id_taddress = ?",
    )
    .bind(id_taddress)
    .fetch_one(&mut *connection)
    .await?;

    Ok(height)
}

pub async fn init_account_sapling(
    network: &Network,
    connection: &mut SqliteConnection,
    account: u32,
    birth: u32,
) -> Result<()> {
    sqlx::query("INSERT INTO sapling_accounts(account, xvk) VALUES (?, '')")
        .bind(account)
        .execute(&mut *connection)
        .await?;
    let activation_height: u32 = network
        .activation_height(NetworkUpgrade::Sapling)
        .unwrap()
        .into();
    store_synced_height(connection, account, 1, birth.max(activation_height)).await?;

    Ok(())
}

pub async fn store_account_sapling_vk(
    connection: &mut SqliteConnection,
    account: u32,
    xvk: &DiversifiableFullViewingKey,
    address: &str,
) -> Result<()> {
    sqlx::query(
        "UPDATE sapling_accounts
        SET xvk = ?2, address = ?3 WHERE account = ?1",
    )
    .bind(account)
    .bind(xvk.to_bytes().as_slice())
    .bind(address)
    .execute(&mut *connection)
    .await?;

    Ok(())
}

pub async fn init_account_orchard(
    network: &Network,
    connection: &mut SqliteConnection,
    account: u32,
    birth: u32,
) -> Result<()> {
    sqlx::query("INSERT INTO orchard_accounts(account, xvk) VALUES (?, '')")
        .bind(account)
        .execute(&mut *connection)
        .await?;
    let activation_height = network
        .activation_height(NetworkUpgrade::Nu5)
        .unwrap()
        .into();
    store_synced_height(connection, account, 2, birth.max(activation_height)).await?;

    Ok(())
}

pub async fn store_account_orchard_vk(
    connection: &mut SqliteConnection,
    account: u32,
    xvk: &orchard::keys::FullViewingKey,
) -> Result<()> {
    sqlx::query(
        "UPDATE orchard_accounts
        SET xvk = ? WHERE account = ?",
    )
    .bind(xvk.to_bytes().as_slice())
    .bind(account)
    .execute(&mut *connection)
    .await?;

    Ok(())
}

pub async fn update_dindex(
    connection: &mut SqliteConnection,
    account: u32,
    dindex: u32,
    update_default: bool,
) -> Result<()> {
    sqlx::query("UPDATE accounts SET dindex = ? WHERE id_account = ?")
        .bind(dindex)
        .bind(account)
        .execute(&mut *connection)
        .await?;
    if update_default {
        sqlx::query("UPDATE accounts SET def_dindex = ? WHERE id_account = ?")
            .bind(dindex)
            .bind(account)
            .execute(&mut *connection)
            .await?;
    }

    Ok(())
}

pub async fn select_account_transparent(
    connection: &mut SqliteConnection,
    account: u32,
    dindex: u32,
) -> Result<TransparentKeys> {
    #[allow(clippy::type_complexity)]
    let r: Option<(Option<Vec<u8>>, Option<Vec<u8>>)> =
        sqlx::query_as("SELECT xsk, xvk FROM transparent_accounts WHERE account = ?")
            .bind(account)
            .fetch_optional(&mut *connection)
            .await?;

    let (xsk, xvk, taddress) = match r {
        Some((None, None)) => {
            // no xprv, no xpub => get the address imported as bip38
            let taddress =
                sqlx::query("SELECT address FROM transparent_address_accounts WHERE account = ?1 AND dindex = ?2 AND scope = 0")
                    .bind(account)
                    .bind(dindex)
                    .map(|row: SqliteRow| row.get::<String, _>(0))
                    .fetch_optional(&mut *connection)
                    .await?;
            (None, None, taddress)
        }
        Some((xsk, xvk)) => (xsk, xvk, None),
        None => (None, None, None),
    };

    let keys = TransparentKeys {
        xsk: xsk.map(|xsk| AccountPrivKey::from_bytes(&xsk).unwrap()),
        xvk: xvk.map(|xvk| AccountPubKey::deserialize(&xvk.try_into().unwrap()).unwrap()),
        address: taddress,
    };

    Ok(keys)
}

pub async fn select_account_sapling(
    network: &Network,
    connection: &mut SqliteConnection,
    account: u32,
) -> Result<SaplingKeys> {
    let r: Option<(Option<Vec<u8>>, Vec<u8>, String)> =
        sqlx::query_as("SELECT xsk, xvk, address FROM sapling_accounts WHERE account = ?")
            .bind(account)
            .fetch_optional(&mut *connection)
            .await?;

    let (xsk, xvk, address) = match r {
        Some((xsk, xvk, address)) => (xsk, Some(xvk), Some(address)),
        None => (None, None, None),
    };

    let keys = SaplingKeys {
        xsk: xsk.map(|xsk| {
            ExtendedSpendingKey::from_bytes(&xsk)
                .map_err(|_| anyhow!("Invalid sdk"))
                .unwrap()
        }),
        xvk: xvk
            .map(|xvk| DiversifiableFullViewingKey::from_bytes(&xvk.try_into().unwrap()).unwrap()),
        address: address.map(|a| PaymentAddress::decode(network, &a).unwrap()),
    };

    Ok(keys)
}

pub async fn select_account_orchard(
    connection: &mut SqliteConnection,
    account: u32,
) -> Result<OrchardKeys> {
    let r: Option<(Option<Vec<u8>>, Vec<u8>)> =
        sqlx::query_as("SELECT xsk, xvk FROM orchard_accounts WHERE account = ?")
            .bind(account)
            .fetch_optional(&mut *connection)
            .await?;

    let (xsk, xvk) = match r {
        Some((xsk, xvk)) => (xsk, Some(xvk)),
        None => (None, None),
    };

    let keys = OrchardKeys {
        xsk: xsk.map(|xsk| SpendingKey::from_bytes(xsk.try_into().unwrap()).unwrap()),
        xvk: xvk.map(|xvk| FullViewingKey::from_bytes(&xvk.try_into().unwrap()).unwrap()),
    };

    Ok(keys)
}

pub struct TransparentKeys {
    pub xsk: Option<AccountPrivKey>,
    pub xvk: Option<AccountPubKey>,
    pub address: Option<String>,
}

pub struct SaplingKeys {
    pub xsk: Option<ExtendedSpendingKey>,
    pub xvk: Option<DiversifiableFullViewingKey>,
    pub address: Option<PaymentAddress>,
}

pub struct OrchardKeys {
    pub xsk: Option<SpendingKey>,
    pub xvk: Option<FullViewingKey>,
}

pub async fn list_accounts(connection: &mut SqliteConnection, coin: u8) -> Result<Vec<Account>> {
    let mut rows = sqlx::query(
        "WITH sh AS (SELECT account, MIN(height) AS height FROM sync_heights GROUP BY account),
        unspent AS (SELECT a.*
                FROM notes a
                LEFT JOIN spends b ON a.id_note = b.id_note
                WHERE b.id_note IS NULL AND a.id_asset IS NULL
                    AND a.id_note NOT IN (SELECT id_note FROM hidden_ephemeral_notes))
        SELECT id_account, a.name, seed, passphrase, aindex, dindex,
        icon, birth, use_internal, a.position, hidden, saved, enabled, internal,
        sh.height, COALESCE(hdr.time, 0), COALESCE(SUM(unspent.value), 0) AS balance,
        COALESCE(f.id_folder, 0), COALESCE(f.name, '') AS folder_name,
        hw
        FROM accounts a
        JOIN sh ON a.id_account = sh.account
        LEFT JOIN headers hdr ON sh.height = hdr.height
        LEFT JOIN unspent ON a.id_account = unspent.account
        LEFT JOIN folders f ON a.folder = f.id_folder
        GROUP BY id_account
        ORDER by a.position",
    )
    .map(|row: SqliteRow| {
        let folder = Folder {
            id: row.get(17),
            name: row.get(18),
        };
        Account {
            coin,
            id: row.get(0),
            name: row.get(1),
            seed: row.get(2),
            passphrase: row.get(3),
            aindex: row.get(4),
            dindex: row.get(5),
            icon: row.get(6),
            birth: row.get(7),
            use_internal: row.get(8),
            position: row.get(9),
            hidden: row.get(10),
            saved: row.get(11),
            enabled: row.get(12),
            internal: row.get(13),
            height: row.get(14),
            time: row.get(15),
            balance: row.get::<i64, _>(16) as u64,
            folder,
            hw: row.get::<u8, _>(19),
        }
    })
    .fetch(&mut *connection);

    let mut accounts = vec![];
    while let Some(row) = rows.try_next().await? {
        accounts.push(row);
    }

    Ok(accounts)
}

pub async fn get_account_fingerprint(
    connection: &mut SqliteConnection,
    account: u32,
) -> Result<Option<Vec<u8>>> {
    let (fingerprint,): (Option<Vec<u8>>,) =
        sqlx::query_as("SELECT seed_fingerprint FROM accounts WHERE id_account = ?")
            .bind(account)
            .fetch_one(&mut *connection)
            .await?;

    Ok(fingerprint)
}

pub async fn get_account_can_sign(connection: &mut SqliteConnection, account: u32) -> Result<bool> {
    let (can_sign,): (bool,) = sqlx::query_as("SELECT can_sign FROM accounts WHERE id_account = ?")
        .bind(account)
        .fetch_one(&mut *connection)
        .await?;

    Ok(can_sign)
}

pub async fn delete_account(connection: &mut SqliteConnection, account: u32) -> Result<()> {
    let mut tx = connection.begin().await?;

    sqlx::query("DELETE FROM pending_spend_inputs WHERE account = ?")
        .bind(account)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM pending_txs WHERE account = ?")
        .bind(account)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM pending_send_returns WHERE account = ?")
        .bind(account)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM failed_sends WHERE account = ?")
        .bind(account)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM zip320_payments WHERE account = ?")
        .bind(account)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM sent_addresses WHERE account = ?")
        .bind(account)
        .execute(&mut *tx)
        .await?;

    sqlx::query("DELETE FROM dkg_params WHERE account = ?")
        .bind(account)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM dkg_packages WHERE account = ?")
        .bind(account)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM dkg_addresses WHERE account = ?")
        .bind(account)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM dkg_state WHERE account = ?")
        .bind(account)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM dkg_peers WHERE account = ?")
        .bind(account)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM frost_signatures WHERE account = ?")
        .bind(account)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM frost_commitments WHERE account = ?")
        .bind(account)
        .execute(&mut *tx)
        .await?;

    sqlx::query("DELETE FROM outputs WHERE account = ?")
        .bind(account)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM pending_outputs WHERE account = ?")
        .bind(account)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM memos WHERE account = ?")
        .bind(account)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM witnesses WHERE account = ?")
        .bind(account)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM notes WHERE account = ?")
        .bind(account)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM spends WHERE account = ?")
        .bind(account)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM transactions WHERE account = ?")
        .bind(account)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM sync_heights WHERE account = ?")
        .bind(account)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM transparent_accounts WHERE account = ?")
        .bind(account)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM transparent_address_accounts WHERE account = ?")
        .bind(account)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM sapling_accounts WHERE account = ?")
        .bind(account)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM orchard_accounts WHERE account = ?")
        .bind(account)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM accounts WHERE id_account = ?")
        .bind(account)
        .execute(&mut *tx)
        .await?;
    clear_transparent_coverage(&mut tx, account).await?;
    tx.commit().await?;

    Ok(())
}

pub async fn reorder_account(
    connection: &mut SqliteConnection,
    old_position: u32,
    new_position: u32,
) -> Result<()> {
    debug!(
        "Reordering account from {} to {}",
        old_position, new_position
    );
    let mut tx = connection.begin().await?;
    let (id,): (u32,) = sqlx::query_as("SELECT id_account FROM accounts WHERE position = ?")
        .bind(old_position)
        .fetch_one(&mut *tx)
        .await?;
    if old_position < new_position {
        sqlx::query(
            "UPDATE accounts
            SET position = position - 1
            WHERE position > ? AND position <= ?",
        )
        .bind(old_position)
        .bind(new_position)
        .execute(&mut *tx)
        .await?;
    }
    if old_position > new_position {
        sqlx::query(
            "UPDATE accounts
            SET position = position + 1
            WHERE position >= ? AND position < ?",
        )
        .bind(new_position)
        .bind(old_position)
        .execute(&mut *tx)
        .await?;
    }
    sqlx::query(
        "UPDATE accounts
        SET position = ?
        WHERE id_account = ?",
    )
    .bind(new_position)
    .bind(id)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(())
}

pub async fn get_sync_height(conn: &mut SqliteConnection, account: u32) -> Result<Option<u32>> {
    let (h,): (Option<u32>,) = sqlx::query_as(
        "SELECT MIN(height) FROM sync_heights
    WHERE account = ?1",
    )
    .bind(account)
    .fetch_one(conn)
    .await?;
    Ok(h)
}

/// Every unspent ZEC note the account owns, joined to its pending-spend reservation.
/// `?1` is the account.
const OWNED_UNSPENT_ZEC_NOTES: &str = "FROM notes n
        LEFT JOIN spends s ON s.id_note = n.id_note
        LEFT JOIN active_pending_spend_inputs p
            ON p.account = n.account
            AND p.nullifier = n.nullifier
        WHERE n.account = ?1 AND n.id_asset IS NULL AND s.id_note IS NULL
            AND n.id_note NOT IN (SELECT id_note FROM hidden_ephemeral_notes)";

/// Own unconfirmed sends the database still fully backs: every input their active reservation
/// holds is an unspent note, no step of the package is mined, and no more is paid back than those
/// inputs hold, which an expired reservation's empty input set never does. `?1` is the account.
const WHOLE_SENDS: &str = "SELECT r.owner_txid FROM pending_send_returns r
        WHERE r.account = ?1
        GROUP BY r.owner_txid
        HAVING NOT EXISTS (SELECT 1 FROM active_pending_spend_inputs i
                LEFT JOIN notes n ON n.account = i.account AND n.nullifier = i.nullifier
                LEFT JOIN spends s ON s.id_note = n.id_note
                WHERE i.account = ?1 AND i.owner_txid = r.owner_txid
                    AND (n.id_note IS NULL OR s.id_note IS NOT NULL))
            AND NOT EXISTS (SELECT 1 FROM transactions t
                WHERE t.account = ?1 AND (t.txid = r.owner_txid OR t.txid IN (
                    SELECT q.txid FROM pending_send_returns q
                    WHERE q.account = ?1 AND q.owner_txid = r.owner_txid)))
            AND SUM(r.value) <= (SELECT COALESCE(SUM(n.value), 0)
                FROM active_pending_spend_inputs i
                JOIN notes n ON n.account = i.account AND n.nullifier = i.nullifier
                WHERE i.account = ?1 AND i.owner_txid = r.owner_txid AND n.id_asset IS NULL)";

/// A post-quantum coin: a pool 0 note of the account's scope-3 address.
pub(crate) const PQ_NOTE: &str = "EXISTS (SELECT 1 FROM transparent_address_accounts ta
        WHERE ta.id_taddress = n.taddress AND ta.scope = 3)";

/// The pool of note `n` as balances and history report it: a post-quantum coin under its own.
pub(crate) fn logical_pool() -> String {
    format!("CASE WHEN {PQ_NOTE} THEN {PQ_SOURCE} ELSE n.pool END")
}

/// The ephemeral address id of a note's address, NULL for any other address: a transparent
/// input set may hold one ephemeral address or only non-ephemeral ones.
const LINKABILITY_GROUP: &str = "(SELECT ta.id_taddress FROM transparent_address_accounts ta
        WHERE ta.id_taddress = n.taddress AND ta.scope = 2)";

/// Keeps only the transparent items of the most valuable linkability group (`None` = every
/// non-ephemeral address, `Some(id)` = one ephemeral address); a tie keeps the non-ephemeral group.
pub(crate) fn keep_largest_transparent_group<T>(
    items: &mut Vec<T>,
    group: impl Fn(&T) -> Option<u32>,
    value: impl Fn(&T) -> u64,
) {
    let mut totals = HashMap::<Option<u32>, u64>::new();
    for item in items.iter() {
        *totals.entry(group(item)).or_default() += value(item);
    }
    let largest = totals
        .into_iter()
        .max_by_key(|(group, total)| (*total, group.is_none(), *group))
        .map(|(group, _)| group);
    items.retain(|item| Some(group(item)) == largest);
}

/// Available ZEC notes as (pool, transparent linkability group, value) at or above `min_value`.
async fn available_zec_by_group(
    connection: &mut SqliteConnection,
    account: u32,
    confirmed_height: u32,
    min_value: u64,
) -> Result<Vec<(u8, Option<u32>, i64)>> {
    let query = format!(
        "SELECT n.pool, CASE WHEN n.pool = 0 THEN {LINKABILITY_GROUP} END AS grp, n.value
        {OWNED_UNSPENT_ZEC_NOTES} AND {AVAILABLE_NOTE} AND n.value >= ?3 AND NOT {PQ_NOTE}"
    );
    // Interpolates only the SQL constants above; values are bound.
    let rows = sqlx::query_as(sqlx::AssertSqlSafe(query))
        .bind(account)
        .bind(confirmed_height)
        .bind(min_value as i64)
        .fetch_all(connection)
        .await?;
    Ok(rows)
}

/// How many transparent linkability groups hold available ZEC: more than one once released
/// ephemeral funds sit beside the account's other transparent funds.
pub async fn transparent_groups(
    connection: &mut SqliteConnection,
    account: u32,
    confirmations: u32,
) -> Result<u32> {
    let confirmed_height = confirmed_height(&mut *connection, account, confirmations).await?;
    let notes = available_zec_by_group(connection, account, confirmed_height, 0).await?;
    let groups: std::collections::HashSet<Option<u32>> = notes
        .iter()
        .filter(|(pool, ..)| *pool == 0)
        .map(|(_, group, _)| *group)
        .collect();
    Ok(groups.len() as u32)
}

/// Available ZEC notes as (pool, value) at or above `min_value`, the transparent pool narrowed
/// to its largest linkability group.
async fn available_zec_notes(
    connection: &mut SqliteConnection,
    account: u32,
    confirmed_height: u32,
    min_value: u64,
) -> Result<Vec<(u8, u64)>> {
    let rows = available_zec_by_group(connection, account, confirmed_height, min_value).await?;
    let (mut transparent, shielded): (Vec<_>, Vec<_>) =
        rows.into_iter().partition(|(pool, ..)| *pool == 0);
    keep_largest_transparent_group(&mut transparent, |row| row.1, |row| row.2 as u64);
    Ok(transparent
        .into_iter()
        .chain(shielded)
        .map(|(pool, _, value)| (pool, value as u64))
        .collect())
}

/// Confirmed against `?2`, and a coinbase output only once mature: see `is_mature`.
macro_rules! confirmed_note {
    () => {
        "(n.height <= ?2 AND (NOT n.coinbase OR n.height + 100 <= ?2 + 1))"
    };
}
const _: () = assert!(COINBASE_MATURITY_BLOCKS == 100);
const CONFIRMED_NOTE: &str = confirmed_note!();

/// A note counts as available only when confirmed, unlocked and unreserved.
const AVAILABLE_NOTE: &str = concat!(
    confirmed_note!(),
    " AND NOT n.locked AND p.nullifier IS NULL"
);

/// Whether a note at `height` may be spent by a transaction built on `confirmed_height`: a
/// coinbase output only from `COINBASE_MATURITY_BLOCKS` after its block.
pub(crate) fn is_mature(coinbase: bool, height: u32, confirmed_height: u32) -> bool {
    !coinbase
        || height.saturating_add(COINBASE_MATURITY_BLOCKS) <= confirmed_height.saturating_add(1)
}

pub async fn confirmed_height(
    connection: &mut SqliteConnection,
    account: u32,
    confirmations: u32,
) -> Result<u32> {
    Ok(get_sync_height(connection, account)
        .await?
        .unwrap_or_default()
        .saturating_sub(confirmations))
}

pub async fn calculate_balance(
    pool: &mut SqliteConnection,
    account: u32,
    height: Option<u32>,
) -> Result<PoolBalance> {
    let mut balance = PoolBalance(vec![0, 0, 0, 0]);
    let height = height.unwrap_or(u32::MAX);

    // A hidden ephemeral note and its child's spend of it both stay out.
    let mut rows = sqlx::query("
    WITH visible AS (SELECT * FROM notes WHERE account = ?1 AND id_asset IS NULL
        AND id_note NOT IN (SELECT id_note FROM hidden_ephemeral_notes)),
    N AS (SELECT value, pool, height FROM visible UNION ALL SELECT s.value, s.pool, s.height FROM spends s JOIN visible n ON s.id_note = n.id_note WHERE s.account = ?1)
    SELECT pool, SUM(value) FROM N WHERE height <= ?2 GROUP BY pool")
        .bind(account)
        .bind(height)
        .map(|row: SqliteRow| (row.get::<u8, _>(0), row.get::<i64, _>(1)))
        .fetch(pool);
    while let Some((pool, value)) = rows.try_next().await? {
        balance.0[pool as usize] += value as u64;
    }

    Ok(balance)
}

/// Splits each pool's unspent notes into spendable and still-maturing value.
///
/// The cutoff is the locally scanned height minus `confirmations`, matching what
/// `plan_transaction` will accept as an input. Pending value is split by note scope:
/// internal notes are change coming back, external ones are incoming payments.
pub async fn calculate_balance_breakdown(
    connection: &mut SqliteConnection,
    account: u32,
    confirmations: u32,
) -> Result<PoolBalanceBreakdown> {
    let confirmed_height = confirmed_height(&mut *connection, account, confirmations).await?;

    let mut balance = PoolBalanceBreakdown(vec![Balance::default(); PQ_SOURCE as usize + 1]);
    let logical_pool = logical_pool();
    let query = format!(
        "SELECT {logical_pool} AS logical_pool,
            SUM(CASE WHEN {AVAILABLE_NOTE} THEN n.value ELSE 0 END),
            SUM(CASE WHEN {CONFIRMED_NOTE} AND (n.locked OR p.nullifier IS NOT NULL) THEN n.value ELSE 0 END),
            SUM(CASE WHEN NOT {CONFIRMED_NOTE} AND n.scope = 1 THEN n.value ELSE 0 END),
            SUM(CASE WHEN NOT {CONFIRMED_NOTE} AND (n.scope IS NULL OR n.scope <> 1) THEN n.value ELSE 0 END)
        {OWNED_UNSPENT_ZEC_NOTES}
            AND (p.owner_txid IS NULL OR p.owner_txid NOT IN ({WHOLE_SENDS}))
        GROUP BY logical_pool"
    );
    // Interpolates only the SQL constants above; values are bound.
    let mut rows = sqlx::query(sqlx::AssertSqlSafe(query))
        .bind(account)
        .bind(confirmed_height)
        .map(|row: SqliteRow| {
            (
                row.get::<u8, _>(0),
                row.get::<i64, _>(1),
                row.get::<i64, _>(2),
                row.get::<i64, _>(3),
                row.get::<i64, _>(4),
            )
        })
        .fetch(&mut *connection);
    while let Some((pool, available, locked, change_pending, value_pending)) =
        rows.try_next().await?
    {
        balance.0[pool as usize] = Balance {
            available: available as u64,
            locked: locked as u64,
            change_pending: change_pending as u64,
            value_pending: value_pending as u64,
        };
    }
    drop(rows);

    // What a whole send pays back stands in for its inputs until a block shows the real notes.
    let returns: Vec<(u8, i64)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT pool, SUM(value) FROM pending_send_returns
        WHERE account = ?1 AND owner_txid IN ({WHOLE_SENDS})
        GROUP BY pool"
    )))
    .bind(account)
    .fetch_all(connection)
    .await?;
    for (pool, value) in returns {
        balance.0[pool as usize].change_pending += value as u64;
    }

    Ok(balance)
}

pub async fn fetch_txs(connection: &mut SqliteConnection, account: u32) -> Result<Vec<Tx>> {
    // union notes and spends, then sum value by tx into v to get tx value
    // join transactions with v by id_tx and filter by account
    // order by height desc to get latest transactions first
    tracing::debug!("fetch_txs: starting for account {}", account);
    let mut transactions = sqlx::query(
        "SELECT t.id_tx, t.txid, t.height, t.time, t.value, t.tpe, c.name, t.zsa_value, t.price, t.asset_id,
            a.asset_name, a.asset_desc_hash,
            COALESCE(NULLIF(um.user_memo, ''), (SELECT m.memo_text FROM memos m
                WHERE m.account = t.account AND m.tx = t.id_tx AND m.memo_text IS NOT NULL
                ORDER BY m.pool, m.vout LIMIT 1)) as memo,
            (um.user_memo IS NOT NULL AND um.user_memo != '') as is_user_memo,
            oc.contact_name,
            t.fee,
            (SELECT COALESCE(SUM(n.value), 0) FROM notes n
                WHERE n.account = t.account AND n.tx = t.id_tx AND n.id_asset IS NULL) as total_received,
            (SELECT COUNT(*) FROM notes n
                WHERE n.account = t.account AND n.tx = t.id_tx AND n.id_asset IS NULL) as received_count,
            (SELECT COUNT(*) FROM notes n
                WHERE n.account = t.account AND n.tx = t.id_tx AND n.id_asset IS NULL AND n.scope = 1) as change_count,
            (SELECT COALESCE(sa.address, o.address) FROM outputs o
                LEFT JOIN sent_addresses sa ON sa.account = o.account AND sa.txid = t.txid
                    AND sa.receiver = o.address
                WHERE o.account = t.account AND o.tx = t.id_tx AND NOT EXISTS (
                    SELECT 1 FROM notes n
                    WHERE n.account = o.account AND n.tx = o.tx AND n.pool = o.pool AND n.value = o.value)
                ORDER BY o.value DESC LIMIT 1) as recipient
            FROM transactions t
            LEFT JOIN categories c ON c.id_category = t.category
            LEFT JOIN assets a ON t.asset_id = a.id_asset
            LEFT JOIN user_memos um ON um.id_tx = t.id_tx AND um.account = t.account
            LEFT JOIN (
                SELECT DISTINCT o.tx, ct.name as contact_name
                FROM outputs o
                JOIN contact_addresses ca ON o.address = ca.receiver AND o.pool = ca.pool
                JOIN contacts ct ON ca.contact_id = ct.id_contact
            ) oc ON oc.tx = t.id_tx
            WHERE t.account = ?
            ORDER BY t.height DESC",
    )
    .bind(account)
    .map(|row: SqliteRow| {
        let id: u32 = row.get(0);
        let txid: Vec<u8> = row.get(1);
        let height: u32 = row.get(2);
        let time: u32 = row.get(3);
        let value: i64 = row.get(4);
        let tpe: Option<u8> = row.get(5);
        let category: Option<String> = row.get(6);
        let zsa_value: i64 = row.get(7);
        let price: Option<f64> = row.get(8);
        let asset_id: Option<i32> = row.get(9);
        let asset_name: Option<String> = row.get(10);
        let asset_desc_hash: Option<Vec<u8>> = row.get(11);
        let memo: Option<String> = row.get(12);
        let is_user_memo: bool = row.get(13);
        let contact_name: Option<String> = row.get(14);
        let fee: i64 = row.get(15);
        let total_received: i64 = row.get(16);
        let received_count: i64 = row.get(17);
        let change_count: i64 = row.get(18);
        let recipient: Option<String> = row.get(19);
        Tx {
            id,
            txid,
            height,
            time,
            value,
            tpe,
            category,
            zsa_value,
            asset_id,
            asset_display: crate::account::asset_display(
                asset_id,
                asset_name,
                asset_desc_hash,
            ),
            price,
            memo,
            is_user_memo,
            contact_name,
            fee: fee as u64,
            total_received: total_received as u64,
            is_change: received_count > 0 && received_count == change_count,
            recipient,
            pool_values: Vec::new(),
            failed: false,
            missing_details: None,
        }
    })
    .fetch_all(&mut *connection)
    .await?;
    let mut pool_values = fetch_pool_values(connection, account).await?;
    for tx in transactions.iter_mut() {
        tx.pool_values = pool_values.remove(&tx.id).unwrap_or_default();
        if tx.time == 0 && tx.height > 0 {
            tx.time = estimated_time(connection, tx.height).await?;
        }
    }
    crate::pay::zip320::merge_payments(connection, account, &mut transactions).await?;
    let failed = crate::pay::delivery::failed_sends(connection, account).await?;
    transactions.extend(failed.into_iter().map(Tx::from));
    transactions.sort_by_key(|tx| std::cmp::Reverse(tx.height));
    tracing::debug!("fetch_txs: completed with {} txs", transactions.len());
    Ok(transactions)
}

/// The time of the block at `height` told from the nearest stored headers, 0 without any.
async fn estimated_time(connection: &mut SqliteConnection, height: u32) -> Result<u32> {
    let below: Option<(i64, i64)> = sqlx::query_as(
        "SELECT height, time FROM headers WHERE height <= ? AND time > 0
        ORDER BY height DESC LIMIT 1",
    )
    .bind(height)
    .fetch_optional(&mut *connection)
    .await?;
    let above: Option<(i64, i64)> = sqlx::query_as(
        "SELECT height, time FROM headers WHERE height > ? AND time > 0 ORDER BY height LIMIT 1",
    )
    .bind(height)
    .fetch_optional(connection)
    .await?;
    // Only Mainnet has private lookups, and only they leave a mined transaction undated.
    let between = |from: i64, to: i64| {
        let (from, to) = (BlockHeight::from(from as u32), BlockHeight::from(to as u32));
        target_time_between(&Network::Main, from, to).as_secs() as i64
    };
    let height = i64::from(height);
    let time = match (below, above) {
        (Some((h0, t0)), Some((h1, t1))) => t0 + (t1 - t0) * (height - h0) / (h1 - h0),
        (Some((h, t)), None) => t + between(h, height),
        (None, Some((h, t))) => t - between(height, h),
        (None, None) => 0,
    };
    Ok(time.try_into().unwrap_or_default())
}

/// The rows `summarize_tx` sums into `transactions.value`, split by pool.
async fn fetch_pool_values(
    connection: &mut SqliteConnection,
    account: u32,
) -> Result<HashMap<u32, Vec<(u8, i64)>>> {
    let logical_pool = logical_pool();
    let query = format!(
        "SELECT tx, pool, SUM(value) FROM (
            SELECT n.tx, {logical_pool} AS pool, n.value
                FROM notes n WHERE n.account = ?1 AND n.id_asset IS NULL
            UNION ALL
            SELECT s.tx, {logical_pool} AS pool, s.value
                FROM spends s JOIN notes n ON n.id_note = s.id_note
                WHERE s.account = ?1 AND n.id_asset IS NULL)
        GROUP BY tx, pool ORDER BY tx, pool"
    );
    // Interpolates only the SQL constants above; values are bound.
    let rows = sqlx::query(sqlx::AssertSqlSafe(query))
        .bind(account)
        .map(|row: SqliteRow| {
            (
                row.get::<u32, _>(0),
                row.get::<u8, _>(1),
                row.get::<i64, _>(2),
            )
        })
        .fetch_all(&mut *connection)
        .await?;
    let mut by_tx: HashMap<u32, Vec<(u8, i64)>> = HashMap::new();
    for (tx, pool, value) in rows {
        by_tx.entry(tx).or_default().push((pool, value));
    }
    Ok(by_tx)
}

pub async fn get_memos(pool: &mut SqliteConnection, account: u32) -> Result<Vec<Memo>> {
    let memos = sqlx::query(
        "SELECT COALESCE(m.id_memo, 0) as id_memo,
            t.height,
            t.id_tx as tx,
            COALESCE(m.pool, 0) as pool,
            COALESCE(m.vout, 0) as vout,
            COALESCE(m.note, CASE WHEN t.value + t.fee >= 0 THEN 0 ELSE NULL END) as note,
            t.time,
            COALESCE(NULLIF(um.user_memo, ''), m.memo_text) as memo_text,
            COALESCE(m.memo_bytes, X'') as memo_bytes,
            (um.user_memo IS NOT NULL AND um.user_memo != '') as is_user_memo
        FROM transactions t
        LEFT JOIN memos m ON m.tx = t.id_tx AND m.account = t.account
        LEFT JOIN user_memos um ON um.id_tx = t.id_tx AND um.account = t.account
        WHERE t.account = ?
          AND (m.id_memo IS NOT NULL OR (um.user_memo IS NOT NULL AND um.user_memo != ''))
        ORDER BY t.height DESC",
    )
    .bind(account)
    .map(row_to_memo)
    .fetch_all(pool)
    .await?;

    Ok(memos)
}

pub async fn get_memos_txid(
    pool: &mut SqliteConnection,
    account: u32,
    txid: &[u8],
) -> Result<Vec<Memo>> {
    let memos = sqlx::query(
        "SELECT COALESCE(m.id_memo, 0) as id_memo,
            t.height,
            t.id_tx as tx,
            COALESCE(m.pool, 0) as pool,
            COALESCE(m.vout, 0) as vout,
            COALESCE(m.note, CASE WHEN t.value + t.fee >= 0 THEN 0 ELSE NULL END) as note,
            t.time,
            COALESCE(NULLIF(um.user_memo, ''), m.memo_text) as memo_text,
            COALESCE(m.memo_bytes, X'') as memo_bytes,
            (um.user_memo IS NOT NULL AND um.user_memo != '') as is_user_memo
        FROM transactions t
        LEFT JOIN memos m ON m.tx = t.id_tx AND m.account = t.account
        LEFT JOIN user_memos um ON um.id_tx = t.id_tx AND um.account = t.account
        WHERE t.account = ?1 AND t.txid = ?2",
    )
    .bind(account)
    .bind(txid)
    .map(row_to_memo)
    .fetch_all(pool)
    .await?;

    Ok(memos)
}

fn row_to_memo(row: SqliteRow) -> Memo {
    let id: u32 = row.get(0);
    let height: u32 = row.get(1);
    let tx: u32 = row.get(2);
    let pool: u8 = row.get(3);
    let vout: u32 = row.get(4);
    let note: Option<u32> = row.get(5);
    let time: u32 = row.get(6);
    let memo_text: Option<String> = row.get(7);
    let memo_bytes: Vec<u8> = row.get(8);
    let is_user_memo: bool = row.get(9);
    Memo {
        id,
        id_tx: tx,
        id_note: note,
        height,
        pool,
        vout,
        time,
        memo: memo_text,
        memo_bytes,
        is_user_memo,
    }
}

pub async fn get_account_aindex(connection: &mut SqliteConnection, account: u32) -> Result<u32> {
    let (dindex,): (u32,) = sqlx::query_as("SELECT aindex FROM accounts WHERE id_account = ?")
        .bind(account)
        .fetch_one(&mut *connection)
        .await?;
    Ok(dindex)
}

pub async fn get_account_dindex(connection: &mut SqliteConnection, account: u32) -> Result<u32> {
    let (dindex,): (u32,) = sqlx::query_as("SELECT dindex FROM accounts WHERE id_account = ?")
        .bind(account)
        .fetch_one(&mut *connection)
        .await?;
    Ok(dindex)
}

pub async fn get_account_hw(connection: &mut SqliteConnection, account: u32) -> Result<u8> {
    let (hw,): (u8,) = sqlx::query_as("SELECT hw FROM accounts WHERE id_account = ?")
        .bind(account)
        .fetch_one(&mut *connection)
        .await?;
    Ok(hw)
}

pub async fn get_notes(connection: &mut SqliteConnection, account: u32) -> Result<Vec<TxNote>> {
    let notes = sqlx::query(
        "SELECT n.id_note, n.height, n.pool, n.tx, n.scope, n.diversifier, n.diversifier_index, n.value, n.locked,
        m.memo_text, n.id_asset, a.asset_name, a.asset_desc_hash
        FROM notes n LEFT JOIN spends s
	    ON n.id_note = s.id_note
        LEFT JOIN memos m ON n.id_note = m.note
        LEFT JOIN assets a ON n.id_asset = a.id_asset
	    WHERE n.account = ? AND s.id_note IS NULL ORDER BY n.height DESC",
    )
    .bind(account)
    .map(row_to_note)
    .fetch_all(&mut *connection)
    .await?;

    Ok(notes)
}

pub async fn get_notes_txid(
    connection: &mut SqliteConnection,
    account: u32,
    txid: &[u8],
) -> Result<Vec<TxNote>> {
    // Return all notes for a given transaction
    // including the ones that may be spent
    let notes = sqlx::query(
        "SELECT n.id_note, n.height, n.pool, n.tx, n.scope, n.diversifier, n.diversifier_index, n.value, n.locked,
        m.memo_text, n.id_asset, a.asset_name, a.asset_desc_hash
       FROM notes n
       JOIN transactions t ON n.tx = t.id_tx
       LEFT JOIN memos m ON n.id_note = m.note
       LEFT JOIN assets a ON n.id_asset = a.id_asset
	   WHERE n.account = ?1
       AND t.txid = ?2",
    )
    .bind(account)
    .bind(txid)
    .map(row_to_note)
    .fetch_all(&mut *connection)
    .await?;

    Ok(notes)
}

fn row_to_note(row: SqliteRow) -> TxNote {
    let id_note: u32 = row.get(0);
    let height: u32 = row.get(1);
    let pool: u8 = row.get(2);
    let tx: u32 = row.get(3);
    let scope: u8 = row.get(4);
    let diversifier: Option<Vec<u8>> = row.get(5);
    let diversifier_index: Option<i64> = row.get(6);
    let value: u64 = row.get(7);
    let locked: bool = row.get(8);
    let memo: Option<String> = row.get(9);
    let id_asset: Option<i64> = row.get(10);
    let asset_name: Option<String> = row.get(11);
    let asset_desc_hash: Option<Vec<u8>> = row.get(12);

    TxNote {
        id: id_note,
        height,
        pool,
        tx,
        scope,
        diversifier,
        diversifier_index,
        value,
        locked,
        id_asset: id_asset.map(|v| v as u32),
        memo,
        asset_display: crate::account::asset_display(
            id_asset.map(|v| v as i32),
            asset_name,
            asset_desc_hash,
        ),
    }
}

pub async fn lock_note(
    connection: &mut SqliteConnection,
    account: u32,
    id: u32,
    locked: bool,
) -> Result<()> {
    sqlx::query("UPDATE notes SET locked = ? WHERE account = ? AND id_note = ?")
        .bind(locked)
        .bind(account)
        .bind(id)
        .execute(&mut *connection)
        .await?;
    Ok(())
}

/// Raw row from the assets table joined with unspent note balances.
#[derive(Clone, Debug)]
pub struct ZsaAssetRow {
    pub id_asset: i64,
    pub asset_desc_hash: Vec<u8>,
    pub asset_name: Option<String>,
    pub ik: Vec<u8>,
    pub asset_base: Vec<u8>,
    pub finalized: bool,
    pub first_seen_height: i32,
    pub balance: i64,
}

pub async fn get_zsa_holdings(
    connection: &mut SqliteConnection,
    account: u32,
) -> Result<Vec<ZsaAssetRow>> {
    let holdings = sqlx::query(
        "SELECT a.id_asset, a.asset_desc_hash, a.asset_name, a.ik, a.asset_base,
                a.finalized, a.first_seen_height,
                COALESCE(SUM(n.value), 0) AS balance
         FROM assets a
         LEFT JOIN notes n ON n.id_asset = a.id_asset
           AND n.account = ?1
           AND n.id_note NOT IN (SELECT id_note FROM spends)
           AND n.locked = 0
         GROUP BY a.id_asset
         HAVING balance > 0
         ORDER BY a.asset_name, a.asset_desc_hash",
    )
    .bind(account)
    .map(|row: SqliteRow| {
        let id_asset: i64 = row.get(0);
        let asset_desc_hash: Vec<u8> = row.get(1);
        let asset_name: Option<String> = row.get(2);
        let ik: Vec<u8> = row.get(3);
        let asset_base: Vec<u8> = row.get(4);
        let finalized: bool = row.get(5);
        let first_seen_height: i32 = row.get(6);
        let balance: i64 = row.get(7);
        ZsaAssetRow {
            id_asset,
            asset_desc_hash,
            asset_name,
            ik,
            asset_base,
            finalized,
            first_seen_height,
            balance,
        }
    })
    .fetch_all(&mut *connection)
    .await?;

    Ok(holdings)
}

/// Unspent value at one transparent address of `account`, in zatoshi.
///
/// Reads only the local database, so it is exactly as fresh as the last sync.
pub async fn transparent_address_balance(
    connection: &mut SqliteConnection,
    account: u32,
    address: &str,
) -> Result<u64> {
    let balance: i64 = sqlx::query_scalar(
        "SELECT COALESCE(SUM(n.value), 0) FROM notes n
        JOIN transparent_address_accounts ta ON ta.id_taddress = n.taddress
        LEFT JOIN spends s ON s.id_note = n.id_note
        WHERE n.account = ?1 AND n.pool = 0 AND n.id_asset IS NULL
            AND s.id_note IS NULL AND ta.address = ?2
            AND n.id_note NOT IN (SELECT id_note FROM hidden_ephemeral_notes)",
    )
    .bind(account)
    .bind(address)
    .fetch_one(&mut *connection)
    .await?;

    Ok(balance.max(0) as u64)
}

/// Receive-scope derivation index of `address` when it is one of `account`'s own addresses.
pub async fn transparent_receive_index(
    connection: &mut SqliteConnection,
    account: u32,
    address: &str,
) -> Result<Option<u32>> {
    let dindex = sqlx::query_scalar(
        "SELECT dindex FROM transparent_address_accounts
        WHERE account = ?1 AND scope = 0 AND address = ?2",
    )
    .bind(account)
    .bind(address)
    .fetch_optional(&mut *connection)
    .await?;
    Ok(dindex)
}

/// The account's own default address first, then every other receive address, then the newest
/// `limit` change addresses, plus any older change address that still holds an unspent note —
/// otherwise a Suite-side spend on it would go unrecorded once it fell out of the window — plus
/// any change address that still owes a catch-up: discovery or a trim left history above the seam
/// unfetched for it, and only this scan fetches it. Receive addresses are handed to payers and can
/// be paid at any later time, so none of them may fall out of the scan set. The final `ORDER BY`
/// is what fixes the scan order — a bare `UNION ALL` promises none.
pub async fn transparent_addresses_to_scan(
    connection: &mut SqliteConnection,
    account: u32,
    limit: u32,
) -> Result<Vec<(u32, String)>> {
    let addresses = sqlx::query(
        "WITH change AS
        (SELECT * FROM transparent_address_accounts WHERE account = ?1 AND scope = 1 ORDER BY dindex DESC LIMIT ?2),
        funded_change AS
        (SELECT DISTINCT ta.* FROM transparent_address_accounts ta
            JOIN notes n ON n.taddress = ta.id_taddress
            LEFT JOIN spends s ON s.id_note = n.id_note
         WHERE ta.account = ?1 AND ta.scope = 1 AND n.pool = 0 AND n.id_asset IS NULL AND s.id_note IS NULL),
        owed AS
        (SELECT * FROM transparent_address_accounts
         WHERE account = ?1 AND scope = 1 AND catch_up_owed_through IS NOT NULL)
        SELECT ta.id_taddress, ta.address,
            CASE WHEN ta.dindex = a.dindex THEN 0 ELSE 1 END AS scan_order, ta.dindex
        FROM transparent_address_accounts ta
            LEFT JOIN accounts a ON a.id_account = ta.account
        WHERE ta.account = ?1 AND ta.scope = 0
        UNION ALL SELECT id_taddress, address, 2, dindex FROM change
        UNION SELECT id_taddress, address, 2, dindex FROM funded_change
        UNION SELECT id_taddress, address, 2, dindex FROM owed
        ORDER BY scan_order, dindex DESC",
    )
    .bind(account)
    .bind(limit)
    .map(|row: SqliteRow| {
        let id_taddress: u32 = row.get(0);
        let address: String = row.get(1);
        (id_taddress, address)
    })
    .fetch_all(&mut *connection)
    .await?;

    Ok(addresses)
}

/// Whether `account` has ever received or spent at `address` — the same notes-union-spends
/// definition of "used" [`fetch_transparent_address_tx_count`] reports over, or a window ever
/// proved it used (`seen_used`), which survives the trim that deletes the notes.
///
/// An address with no stored row cannot carry either, so it reads as unused.
pub async fn transparent_address_is_used(
    connection: &mut SqliteConnection,
    account: u32,
    address: &str,
) -> Result<bool> {
    let used: bool = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "{TRANSPARENT_ACTIVITY}
        SELECT EXISTS(
        SELECT 1 FROM transparent_address_accounts ta
        WHERE ta.account = ?1 AND ta.address = ?2 AND {TRANSPARENT_ROW_IS_USED})"
    )))
    .bind(account)
    .bind(address)
    .fetch_one(&mut *connection)
    .await?;

    Ok(used)
}

/// The notes-union-spends CTE `n` that [`TRANSPARENT_ROW_IS_USED`] reads.
const TRANSPARENT_ACTIVITY: &str = "WITH n AS (
        SELECT account, taddress FROM notes WHERE pool = 0 UNION ALL
        SELECT n.account, n.taddress FROM spends s JOIN notes n ON s.id_note = n.id_note AND s.account = n.account WHERE s.pool = 0)";

/// [`transparent_address_is_used`]'s definition of "used", for a row aliased `ta`.
const TRANSPARENT_ROW_IS_USED: &str = "(ta.seen_used OR EXISTS(
            SELECT 1 FROM n WHERE n.account = ta.account AND n.taddress = ta.id_taddress))";

/// The highest receive-scope index of `account` that [`transparent_address_is_used`] calls used.
pub async fn highest_used_receive_dindex(
    connection: &mut SqliteConnection,
    account: u32,
) -> Result<Option<u32>> {
    let highest: Option<u32> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "{TRANSPARENT_ACTIVITY}
        SELECT MAX(ta.dindex) FROM transparent_address_accounts ta
        WHERE ta.account = ?1 AND ta.scope = 0 AND {TRANSPARENT_ROW_IS_USED}"
    )))
    .bind(account)
    .fetch_one(&mut *connection)
    .await?;

    Ok(highest)
}

/// How many stored receive or change addresses of `account` with a dindex in `[from, to)` are
/// used. Ephemeral addresses are not part of discovery.
pub async fn count_used_transparent_addresses(
    connection: &mut SqliteConnection,
    account: u32,
    from: u32,
    to: u32,
) -> Result<u32> {
    let count: u32 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "{TRANSPARENT_ACTIVITY}
        SELECT COUNT(*) FROM transparent_address_accounts ta
        WHERE ta.account = ?1 AND ta.scope < 2 AND ta.dindex >= ?2 AND ta.dindex < ?3
        AND {TRANSPARENT_ROW_IS_USED}"
    )))
    .bind(account)
    .bind(from)
    .bind(to)
    .fetch_one(&mut *connection)
    .await?;

    Ok(count)
}

pub async fn fetch_transparent_address_tx_count(
    connection: &mut SqliteConnection,
    account: u32,
) -> Result<Vec<TAddressTxCount>> {
    let rows = sqlx::query(
        "WITH n AS (
        SELECT account, tx, value, taddress FROM notes n WHERE n.pool = 0 UNION ALL
        SELECT n.account, s.tx, s.value, n.taddress FROM spends s JOIN notes n ON s.id_note = n.id_note AND s.account = n.account WHERE s.pool = 0)
        SELECT address, scope, dindex, SUM(n.value), COUNT(tx), MAX(t.time) FROM n
        JOIN transparent_address_accounts ta ON ta.id_taddress = taddress
        JOIN transactions t ON t.id_tx = n.tx
        WHERE n.account = ?
        GROUP BY taddress
        ORDER BY ta.scope, ta.dindex",
    )
    .bind(account)
    .map(|row: SqliteRow| {
        let address: String = row.get(0);
        let scope: u8 = row.get(1);
        let dindex: u32 = row.get(2);
        let amount: u64 = row.get(3);
        let tx_count: u32 = row.get(4);
        let time: u32 = row.get(5);
        TAddressTxCount {
            pool: 0,
            address,
            scope,
            dindex,
            amount,
            tx_count,
            time,
        }
    })
    .fetch_all(&mut *connection)
    .await?;

    Ok(rows)
}

/// Raw tx stats for a transparent address slot, keyed by (scope, dindex).
pub struct TransparentSlotStats {
    pub scope: u8,
    pub dindex: u32,
    pub amount: u64,
    pub tx_count: u32,
    pub time: u32,
}

/// Batch query: tx stats for ALL transparent address slots for an account.
/// Returns rows keyed by (scope, dindex), including zero-tx slots (LEFT JOIN).
pub async fn fetch_transparent_slot_stats(
    connection: &mut SqliteConnection,
    account: u32,
) -> Result<Vec<TransparentSlotStats>> {
    let rows = sqlx::query(
        "WITH n AS (
        SELECT tx, value, taddress FROM notes WHERE pool = 0 AND account = ?1
        UNION ALL
        SELECT s.tx, s.value, n2.taddress FROM spends s
        JOIN notes n2 ON s.id_note = n2.id_note AND s.account = n2.account
        WHERE s.pool = 0 AND n2.account = ?1)
        SELECT ta.scope, ta.dindex,
               COALESCE(SUM(n.value), 0), COUNT(n.tx), COALESCE(MAX(t.time), 0)
        FROM transparent_address_accounts ta
        LEFT JOIN n ON ta.id_taddress = n.taddress
        LEFT JOIN transactions t ON t.id_tx = n.tx AND t.account = ?1
        WHERE ta.account = ?1
        GROUP BY ta.scope, ta.dindex
        ORDER BY ta.scope, ta.dindex",
    )
    .bind(account)
    .map(|row: SqliteRow| {
        let scope: u8 = row.get::<i64, _>(0) as u8;
        let dindex: u32 = row.get::<i64, _>(1) as u32;
        let amount: u64 = row.get::<i64, _>(2) as u64;
        let tx_count: u32 = row.get(3);
        let time: u32 = row.get::<Option<u32>, _>(4).unwrap_or(0);
        TransparentSlotStats {
            scope,
            dindex,
            amount,
            tx_count,
            time,
        }
    })
    .fetch_all(&mut *connection)
    .await?;

    Ok(rows)
}

/// Raw tx stats for a shielded address slot, keyed by (pool, scope, dindex).
pub struct ShieldedSlotStats {
    pub pool: u8,
    pub scope: u8,
    pub dindex: u32,
    pub amount: u64,
    pub tx_count: u32,
    pub time: u32,
}

/// Batch query: tx stats for ALL shielded address slots (Sapling + Orchard).
/// Groups notes+spends by (pool, scope, diversifier_index).
pub async fn fetch_shielded_slot_stats(
    connection: &mut SqliteConnection,
    account: u32,
) -> Result<Vec<ShieldedSlotStats>> {
    let rows = sqlx::query(
        "SELECT sub.pool, sub.scope, sub.diversifier_index,
                SUM(sub.value), COUNT(sub.tx), COALESCE(MAX(t.time), 0)
        FROM (
            SELECT pool, scope, diversifier_index, tx, value
            FROM notes WHERE account = ?1 AND pool IN (1, 2) AND id_asset IS NULL
            UNION ALL
            SELECT n.pool, n.scope, n.diversifier_index, s.tx, s.value
            FROM spends s
            JOIN notes n ON s.id_note = n.id_note AND s.account = n.account
            WHERE s.pool IN (1, 2) AND n.account = ?1 AND n.id_asset IS NULL
        ) sub
        JOIN transactions t ON t.id_tx = sub.tx AND t.account = ?1
        GROUP BY sub.pool, sub.scope, sub.diversifier_index
        ORDER BY sub.pool, sub.scope, sub.diversifier_index",
    )
    .bind(account)
    .map(|row: SqliteRow| {
        let pool: u8 = row.get::<i64, _>(0) as u8;
        let scope: u8 = row.get::<i64, _>(1) as u8;
        let dindex: u32 = row.get::<i64, _>(2) as u32;
        let amount: u64 = row.get::<i64, _>(3) as u64;
        let tx_count: u32 = row.get(4);
        let time: u32 = row.get::<Option<u32>, _>(5).unwrap_or(0);
        ShieldedSlotStats {
            pool,
            scope,
            dindex,
            amount,
            tx_count,
            time,
        }
    })
    .fetch_all(&mut *connection)
    .await?;

    Ok(rows)
}

pub async fn change_db_password(
    db_filepath: &str,
    tmp_dir: &str,
    old_password: &str,
    new_password: &str,
) -> Result<()> {
    let key_pragma = (!old_password.is_empty()).then(|| password_key_pragma(old_password));
    let options = get_connect_options(db_filepath, &key_pragma).create_if_missing(false);

    let tmp_db_filepath = format!("{tmp_dir}/__tmp.db");
    File::create(&tmp_db_filepath)?;

    let mut connection = SqliteConnection::connect_with(&options).await?;
    let escaped_password = new_password.replace('\'', "''");
    // ATTACH ... KEY takes no bind parameters: the path is built here, the password's quotes
    // are doubled directly above.
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "ATTACH DATABASE '{}' AS new_db KEY '{}'",
        tmp_db_filepath, escaped_password
    )))
    .execute(&mut connection)
    .await?;
    sqlx::query("SELECT sqlcipher_export('new_db')")
        .execute(&mut connection)
        .await?;
    sqlx::query("DETACH DATABASE new_db")
        .execute(&mut connection)
        .await?;

    // Explicitly close the connection before file operations to ensure Windows
    // file handles are fully released. Relying on Drop (sqlite3_close_v2) may not
    // be synchronous enough on Windows, causing remove_file/rename to fail.
    connection.close().await?;

    std::fs::remove_file(db_filepath)?;
    std::fs::rename(tmp_db_filepath, db_filepath)?;

    Ok(())
}

pub async fn store_pending_tx(
    connection: &mut SqliteConnection,
    account: u32,
    height: u32,
    txid: &[u8],
    price: Option<f64>,
    category: Option<u32>,
) -> Result<()> {
    let mut txid = txid.to_vec();
    txid.reverse();
    sqlx::query(
        "INSERT INTO pending_txs(account, height, txid, price, category)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(account, txid) DO UPDATE SET
            height = excluded.height,
            price = excluded.price,
            category = excluded.category",
    )
    .bind(account)
    .bind(height)
    .bind(&txid)
    .bind(price)
    .bind(category)
    .execute(connection)
    .await?;
    Ok(())
}

/// Remembers the addresses a transaction was sent to, keyed by the receivers its outputs are
/// stored under: the chain only reveals the receiver an output paid, not the address entered.
pub async fn store_sent_addresses(
    connection: &mut SqliteConnection,
    account: u32,
    network: &Network,
    txid: &[u8],
    addresses: &[String],
) -> Result<()> {
    let mut tx = connection.begin().await?;
    for address in addresses {
        let address = address.trim();
        for (receiver, _) in crate::memo::expand_address_to_receivers_with_pool(address, network)? {
            sqlx::query(
                "INSERT INTO sent_addresses(account, txid, address, receiver)
                VALUES (?1, ?2, ?3, ?4) ON CONFLICT DO NOTHING",
            )
            .bind(account)
            .bind(txid)
            .bind(address)
            .bind(receiver)
            .execute(&mut *tx)
            .await?;
        }
    }
    tx.commit().await?;
    Ok(())
}

pub async fn set_user_memo(
    connection: &mut SqliteConnection,
    account: u32,
    id_tx: u32,
    memo: Option<String>,
) -> Result<()> {
    match memo {
        Some(memo) if !memo.is_empty() => {
            sqlx::query(
                "INSERT INTO user_memos(account, id_tx, user_memo) VALUES (?1, ?2, ?3)
                ON CONFLICT(account, id_tx) DO UPDATE SET user_memo = excluded.user_memo",
            )
            .bind(account)
            .bind(id_tx)
            .bind(&memo)
            .execute(&mut *connection)
            .await?;
        }
        _ => {
            sqlx::query("DELETE FROM user_memos WHERE account = ?1 AND id_tx = ?2")
                .bind(account)
                .bind(id_tx)
                .execute(&mut *connection)
                .await?;
        }
    }
    Ok(())
}

pub async fn set_tx_category(
    connection: &mut SqliteConnection,
    id: u32,
    category: Option<u32>,
) -> Result<()> {
    sqlx::query("UPDATE transactions SET category = ?2 WHERE id_tx = ?1")
        .bind(id)
        .bind(category)
        .execute(&mut *connection)
        .await?;
    Ok(())
}

pub async fn set_tx_price(
    connection: &mut SqliteConnection,
    id: u32,
    price: Option<f64>,
) -> Result<()> {
    sqlx::query("UPDATE transactions SET price = ?2 WHERE id_tx = ?1")
        .bind(id)
        .bind(price)
        .execute(&mut *connection)
        .await?;
    Ok(())
}

pub async fn export_data(
    connection: &mut SqliteConnection,
    account: u32,
    tpe: u8,
    writer: &mut AsyncWriter<Vec<u8>>,
) -> Result<()> {
    let sql = match tpe {
        0 => "SELECT t.*, c.name FROM transactions t LEFT JOIN categories c ON c.id_category = t.category WHERE account = ?1 ORDER BY height",
        1 => "SELECT * FROM memos WHERE account = ?1 ORDER BY height",
        2 => "SELECT n.* FROM notes n LEFT JOIN spends s ON n.id_note = s.id_note WHERE n.account = ?1 AND s.id_note IS NULL ORDER BY height",
        3 => "WITH N AS (SELECT id_asset, value FROM notes WHERE account = ?1 AND id_asset IS NOT NULL UNION ALL SELECT n.id_asset, s.value FROM spends s JOIN notes n ON s.id_note = n.id_note WHERE s.account = ?1 AND n.id_asset IS NOT NULL) SELECT a.id_asset, hex(a.asset_desc_hash), a.asset_name, a.finalized, a.first_seen_height, COALESCE(SUM(N.value), 0) AS balance FROM assets a LEFT JOIN N ON N.id_asset = a.id_asset GROUP BY a.id_asset HAVING balance > 0 ORDER BY a.asset_name, a.asset_desc_hash",
        _ => anyhow::bail!("Invalid exported data type")
    };

    let mut rows = sqlx::query(sql)
        .bind(account)
        .map(|r: SqliteRow| {
            r.columns()
                .iter()
                .enumerate()
                .map(|(i, _)| get_sqlite_column_value(&r, i))
                .collect::<Result<Vec<_>>>()
        })
        .fetch(connection);

    while let Some(Ok(row)) = rows.try_next().await? {
        writer.write_record(row).await?;
    }
    Ok(())
}

fn get_sqlite_column_value(row: &SqliteRow, index: usize) -> Result<String> {
    let c = row.column(index);
    let t = c.type_info();
    let v = if let Ok(v) = row.try_get::<i64, _>(index) {
        v.to_string()
    } else if let Ok(v) = row.try_get::<f64, _>(index) {
        v.to_string()
    } else if let Ok(v) = row.try_get::<String, _>(index) {
        v
    } else if let Ok(mut v) = row.try_get::<Vec<u8>, _>(index) {
        if c.name() == "txid" {
            v.reverse();
        }
        hex::encode(&v)
    } else {
        unreachable!("{}", t.name())
    };

    Ok(v)
}

pub async fn lock_recent_notes(
    connection: &mut SqliteConnection,
    account: u32,
    height: u32,
    threshold: u32,
) -> Result<()> {
    let max_height = height.saturating_sub(threshold);
    sqlx::query("UPDATE notes SET locked = TRUE WHERE account = ?1 AND height > ?2")
        .bind(account)
        .bind(max_height)
        .execute(connection)
        .await?;
    Ok(())
}

pub async fn toggle_all_notes(connection: &mut SqliteConnection, account: u32) -> Result<()> {
    sqlx::query("UPDATE notes SET locked = NOT locked WHERE account = ?1")
        .bind(account)
        .execute(connection)
        .await?;
    Ok(())
}

pub async fn unlock_all_notes(connection: &mut SqliteConnection, account: u32) -> Result<()> {
    sqlx::query("UPDATE notes SET locked = FALSE WHERE account = ?1")
        .bind(account)
        .execute(connection)
        .await?;
    Ok(())
}

// TODO: Include pool filter
// Unfortunately, the current UI flow asks for the amount before
// the source pool selection. Therefore we don't know what the user
// wants to use yet
pub async fn max_spendable(connection: &mut SqliteConnection, account: u32) -> Result<u64> {
    let confirmed_height = confirmed_height(
        &mut *connection,
        account,
        crate::api::pay::DEFAULT_CONFIRMATIONS,
    )
    .await?;
    let available = available_zec_notes(connection, account, confirmed_height, 0).await?;
    Ok(available.iter().map(|(_, value)| value).sum())
}

/// The marginal fee a transaction built now pays, as far as this account has synced.
pub(crate) async fn next_block_cost(
    network: &Network,
    connection: &mut SqliteConnection,
    account: u32,
) -> Result<u64> {
    let sync_height = get_sync_height(connection, account)
        .await?
        .unwrap_or_default();
    Ok(cost_per_action(network, sync_height.saturating_add(1)))
}

/// A conservative lower bound on what one transaction can spend from `pools` to one recipient in
/// any pool but Sapling. A Sapling recipient is paid only from Sapling, so this may be more than it
/// can get: ask `max_sendable`. Not the exact maximum: a same-pool send can afford more.
///
/// Sapling beside other pools counts as closed at any height: the scanned one may lag behind NU8.
pub async fn max_spendable_from_pools(
    network: &Network,
    connection: &mut SqliteConnection,
    account: u32,
    pools: PoolMask,
    confirmations: u32,
) -> Result<u64> {
    let confirmed_height = confirmed_height(&mut *connection, account, confirmations).await?;
    let cost = next_block_cost(network, &mut *connection, account).await?;
    let revision_3 = revision_3(network, confirmed_height.saturating_add(1));
    let mut candidates = available_zec_notes(connection, account, confirmed_height, cost).await?;
    candidates.retain(|(pool, _)| pools.has_pool(*pool));
    if pools.has_pool(PQ_SOURCE) {
        let pq = available_pq_coins(connection, account, confirmed_height, cost).await?;
        candidates.extend(pq.into_iter().map(|value| (PQ_SOURCE, value)));
    }
    let rules = Rules::new(cost, revision_3);
    let spendable = solve::source_sets(true, false).iter().map(|set| {
        let mut candidates = candidates.clone();
        candidates.retain(|(pool, _)| PoolMask(*set).has_pool(*pool));
        spendable_from_one_set(&candidates, rules)
    });
    Ok(spendable.max().unwrap_or_default())
}

/// The value of `candidates` one transaction can carry, less the most it can cost.
fn spendable_from_one_set(candidates: &[(u8, u64)], rules: Rules) -> u64 {
    let spent = spendable_within_relay_size(candidates, rules);

    let mut available = 0u64;
    let mut counts = [0u64; N_POOLS];
    let mut pq_coins = vec![];
    for note in spent {
        if note.pool == PQ_SOURCE {
            pq_coins.push(note.amount);
        } else {
            available += note.amount;
            counts[note.pool as usize] += 1;
        }
    }
    // A shielded bundle is padded to two logical actions (ZIP-317);
    // transparent inputs are counted one by one.
    let actions: u64 = counts
        .iter()
        .enumerate()
        .map(|(pool, &count)| match (pool, count) {
            (_, 0) => 0,
            (0, count) => count,
            (_, count) => count.max(2),
        })
        .sum();

    // At most two outputs (recipient and change) can land in pools outside the mask,
    // and each such bundle costs at most two more actions.
    let fee_bound = (actions + 4).max(2) * rules.cost;
    let (_, pq_deliverable) = best_pq_prefix(&pq_coins, MAX_PQ_INPUTS, |pq_inputs| {
        let counts = TransparentCounts {
            pq_inputs: pq_inputs as u64,
            ..TransparentCounts::default()
        };
        Some(counts.logical_actions(rules.revision_3) * rules.cost)
    });
    let pq_deliverable = u64::try_from(pq_deliverable).unwrap_or(0);
    (available + pq_deliverable).saturating_sub(fee_bound)
}

/// The notes a Max payment to the recipient pool that fits the fewest of them spends.
fn spendable_within_relay_size(candidates: &[(u8, u64)], rules: Rules) -> Vec<solve::Note> {
    let notes: Vec<solve::Note> = candidates
        .iter()
        .enumerate()
        .map(|(pool_index, &(pool, amount))| solve::Note {
            pool,
            amount,
            pool_index,
            asset_index: 0,
        })
        .collect();
    (0..N_POOLS as u8)
        .map(|recipient_pool| solve::max_spend(&notes, recipient_pool, rules).notes)
        .min_by_key(|spent| spent.iter().map(|note| note.amount).sum::<u64>())
        .unwrap_or_default()
}

/// Available post-quantum coins at or above `min_value`, largest first.
async fn available_pq_coins(
    connection: &mut SqliteConnection,
    account: u32,
    confirmed_height: u32,
    min_value: u64,
) -> Result<Vec<u64>> {
    let query = format!(
        "SELECT n.value {OWNED_UNSPENT_ZEC_NOTES} AND {AVAILABLE_NOTE} AND n.value >= ?3
            AND {PQ_NOTE}
        ORDER BY n.value DESC"
    );
    // Interpolates only the SQL constants above; values are bound.
    let values: Vec<i64> = sqlx::query_scalar(sqlx::AssertSqlSafe(query))
        .bind(account)
        .bind(confirmed_height)
        .bind(min_value as i64)
        .fetch_all(connection)
        .await?;
    Ok(values.into_iter().map(|value| value as u64).collect())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::pay::fee::LEGACY_COST_PER_ACTION;
    use crate::pay::pool::{ALL_POOLS, NUM_POOLS};

    /// Every column a pre-ECC database used for spending secrets.
    pub(crate) const SECRET_COLUMNS: [(&str, &str); 4] = [
        ("transparent_accounts", "xsk"),
        ("sapling_accounts", "xsk"),
        ("orchard_accounts", "xsk"),
        ("transparent_address_accounts", "sk"),
    ];

    /// The viewing material that must survive every write path and the scrub.
    pub(crate) const VIEWING_COLUMNS: [(&str, &str); 4] = [
        ("transparent_accounts", "xvk"),
        ("sapling_accounts", "xvk"),
        ("orchard_accounts", "xvk"),
        ("transparent_address_accounts", "pk"),
    ];

    pub(crate) async fn memory_db() -> SqliteConnection {
        let mut connection = SqliteConnection::connect("sqlite::memory:")
            .await
            .expect("in-memory database");
        create_schema(&mut connection).await.expect("schema");

        connection
    }

    /// A transaction with one output still waiting for its details.
    pub(crate) async fn insert_pending_output(
        connection: &mut SqliteConnection,
        account: u32,
        id_tx: u32,
        height: u32,
    ) {
        sqlx::query(
            "INSERT INTO transactions(id_tx, txid, height, account) VALUES (?1, ?1, ?2, ?3)",
        )
        .bind(id_tx)
        .bind(height)
        .bind(account)
        .execute(&mut *connection)
        .await
        .expect("transaction");
        sqlx::query(
            "INSERT INTO pending_outputs(account, tx, pool, vout, data) VALUES (?, ?, 3, 0, x'01')",
        )
        .bind(account)
        .bind(id_tx)
        .execute(&mut *connection)
        .await
        .expect("pending output");
    }

    pub(crate) async fn pending_output_txs(connection: &mut SqliteConnection) -> Vec<u32> {
        sqlx::query_scalar("SELECT tx FROM pending_outputs ORDER BY tx")
            .fetch_all(connection)
            .await
            .expect("pending outputs")
    }

    #[tokio::test]
    async fn delete_account_drops_only_its_own_pending_outputs() {
        let mut connection = memory_db().await;
        insert_pending_output(&mut connection, 1, 1, 100).await;
        insert_pending_output(&mut connection, 2, 2, 100).await;

        delete_account(&mut connection, 1).await.expect("delete");

        assert_eq!(pending_output_txs(&mut connection).await, [2]);
    }

    #[tokio::test]
    async fn create_schema_database_from_before_private_lookup_gets_its_columns_unset() {
        let mut connection = memory_db().await;
        for statement in [
            "DROP TABLE pending_outputs",
            "ALTER TABLE notes DROP COLUMN output_index",
            "ALTER TABLE transactions DROP COLUMN details_error",
            "INSERT INTO transactions(id_tx, txid, height, account) VALUES (1, x'01', 100, 1)",
            "INSERT INTO notes(account, height, pool, tx, nullifier, value)
            VALUES (1, 100, 3, 1, x'02', 5)",
        ] {
            sqlx::query(statement)
                .execute(&mut connection)
                .await
                .expect(statement);
        }

        create_schema(&mut connection).await.expect("open");
        create_schema(&mut connection).await.expect("second open");

        let row: (i64, Option<i64>, Option<String>) = sqlx::query_as(
            "SELECT n.value, n.output_index, t.details_error
            FROM notes n JOIN transactions t ON t.id_tx = n.tx",
        )
        .fetch_one(&mut connection)
        .await
        .expect("the old rows with the new columns");
        assert_eq!(row, (5, None, None));
        assert!(pending_output_txs(&mut connection).await.is_empty());
    }

    #[tokio::test]
    async fn create_schema_replaces_an_ephemeral_view_with_an_old_rule() {
        let mut connection = memory_db().await;
        for statement in [
            "DROP VIEW hidden_ephemeral_notes",
            "CREATE VIEW hidden_ephemeral_notes AS SELECT id_note FROM notes",
        ] {
            sqlx::query(statement)
                .execute(&mut connection)
                .await
                .expect(statement);
        }

        create_schema(&mut connection).await.expect("reopen");

        let view: String = sqlx::query_scalar(
            "SELECT sql FROM sqlite_master WHERE type = 'view' AND name = 'hidden_ephemeral_notes'",
        )
        .fetch_one(&mut connection)
        .await
        .expect("view");
        assert!(view.contains("checked_height"), "{view}");
    }

    /// The single row's `column`, or `None` when it is NULL or the table is empty.
    pub(crate) async fn blob(
        connection: &mut SqliteConnection,
        table: &str,
        column: &str,
    ) -> Option<Vec<u8>> {
        sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT {column} FROM {table}")))
            .fetch_optional(&mut *connection)
            .await
            .expect("query")
            .flatten()
    }

    /// Rows still holding a value in `column` — a whole-column check [`blob`] cannot make.
    pub(crate) async fn non_null_rows(
        connection: &mut SqliteConnection,
        table: &str,
        column: &str,
    ) -> i64 {
        sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT COUNT(*) FROM {table} WHERE {column} IS NOT NULL"
        )))
        .fetch_one(&mut *connection)
        .await
        .expect("query")
    }

    async fn seed_pre_ecc_database(connection: &mut SqliteConnection) {
        for statement in [
            "INSERT INTO transparent_accounts(account, xsk, xvk) VALUES (1, x'aa', x'11')",
            "INSERT INTO sapling_accounts(account, xsk, xvk) VALUES (1, x'bb', x'22')",
            "INSERT INTO orchard_accounts(account, xsk, xvk) VALUES (1, x'cc', x'33')",
            "INSERT INTO transparent_address_accounts(account, scope, dindex, sk, pk, address)
             VALUES (1, 0, 0, x'dd', x'44', 't1example')",
        ] {
            sqlx::query(statement)
                .execute(&mut *connection)
                .await
                .expect("seed");
        }
    }

    pub(crate) const ACCOUNT: u32 = 1;

    /// `scope`: 0 external (incoming), 1 internal (change), NULL for transparent notes.
    pub(crate) async fn insert_note(
        connection: &mut SqliteConnection,
        id_note: u32,
        tx: u32,
        pool: u8,
        height: u32,
        value: u64,
        scope: Option<u8>,
    ) {
        sqlx::query(
            "INSERT INTO notes(id_note, height, account, pool, scope, nullifier, tx, value)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        )
        .bind(id_note)
        .bind(height)
        .bind(ACCOUNT)
        .bind(pool)
        .bind(scope)
        .bind(id_note.to_le_bytes().to_vec())
        .bind(tx)
        .bind(value as i64)
        .execute(connection)
        .await
        .expect("note");
    }

    async fn spend_note(connection: &mut SqliteConnection, id_note: u32, pool: u8, height: u32) {
        sqlx::query(
            "INSERT INTO spends(id_note, height, account, pool, tx, value)
             SELECT id_note, ?2, account, ?3, 0, -value FROM notes WHERE id_note = ?1",
        )
        .bind(id_note)
        .bind(height)
        .bind(pool)
        .execute(connection)
        .await
        .expect("spend");
    }

    pub(crate) async fn set_sync_height(connection: &mut SqliteConnection, height: u32) {
        for pool in 0..NUM_POOLS as u8 {
            set_pool_sync_height(&mut *connection, pool, height).await;
        }
    }

    pub(crate) async fn set_pool_sync_height(
        connection: &mut SqliteConnection,
        pool: u8,
        height: u32,
    ) {
        set_pool_sync_height_for_account(connection, ACCOUNT, pool, height).await;
    }

    pub(crate) async fn set_pool_sync_height_for_account(
        connection: &mut SqliteConnection,
        account: u32,
        pool: u8,
        height: u32,
    ) {
        sqlx::query(
            "INSERT OR REPLACE INTO sync_heights(account, pool, height) VALUES (?1, ?2, ?3)",
        )
        .bind(account)
        .bind(pool)
        .bind(height)
        .execute(&mut *connection)
        .await
        .expect("sync height");
    }

    #[tokio::test]
    async fn create_schema_legacy_pending_table_preserves_rows_and_adds_reservations() {
        let mut connection = SqliteConnection::connect("sqlite::memory:")
            .await
            .expect("database");
        sqlx::query(
            "CREATE TABLE pending_txs (
                id_pending_tx INTEGER PRIMARY KEY,
                account INTEGER NOT NULL,
                txid BLOB NOT NULL,
                height INTEGER NOT NULL,
                price REAL,
                category INTEGER,
                UNIQUE (account, txid))",
        )
        .execute(&mut connection)
        .await
        .expect("legacy table");
        sqlx::query(
            "INSERT INTO pending_txs(account, txid, height, price, category)
            VALUES (1, x'0102', 100, 2.5, 7)",
        )
        .execute(&mut connection)
        .await
        .expect("legacy row");

        create_schema(&mut connection).await.expect("upgrade");

        let row: (Vec<u8>, u32, f64, u32, Option<u32>) =
            sqlx::query_as("SELECT txid, height, price, category, expiry_height FROM pending_txs")
                .fetch_one(&mut connection)
                .await
                .expect("preserved row");
        assert_eq!(row, (vec![1, 2], 100, 2.5, 7, None));
        let columns: u32 =
            sqlx::query_scalar("SELECT COUNT(*) FROM pragma_table_info('pending_spend_inputs')")
                .fetch_one(&mut connection)
                .await
                .expect("reservation table");
        assert_eq!(columns, 4);
    }

    /// An `accounts` table as it existed before the `can_sign` column, so migration tests
    /// exercise the real `ALTER TABLE` path instead of the fresh-database `CREATE TABLE`.
    pub(crate) async fn pre_can_sign_migration_db() -> SqliteConnection {
        let mut connection = SqliteConnection::connect("sqlite::memory:")
            .await
            .expect("database");
        sqlx::query(
            "CREATE TABLE accounts(
                id_account INTEGER PRIMARY KEY,
                name TEXT NOT NULL,
                seed TEXT,
                passphrase TEXT NOT NULL DEFAULT '',
                seed_fingerprint BLOB,
                aindex INTEGER NOT NULL,
                dindex INTEGER NOT NULL,
                def_dindex INTEGER NOT NULL,
                icon BLOB,
                birth INTEGER NOT NULL,
                position INTEGER NOT NULL,
                use_internal BOOL NOT NULL,
                hidden BOOL NOT NULL,
                saved BOOL NOT NULL,
                enabled BOOL NOT NULL DEFAULT TRUE,
                internal BOOL NOT NULL DEFAULT FALSE
            )",
        )
        .execute(&mut connection)
        .await
        .expect("legacy accounts table (pre can_sign)");

        connection
    }

    #[tokio::test]
    async fn create_schema_migrates_existing_accounts_can_sign_from_seed_fingerprint() {
        let mut connection = pre_can_sign_migration_db().await;

        sqlx::query(
            "INSERT INTO accounts(id_account, name, seed_fingerprint, aindex, dindex, def_dindex, birth, position, use_internal, hidden, saved)
            VALUES (1, 'phrase', x'0102', 0, 0, 0, 100, 0, TRUE, FALSE, TRUE)",
        )
        .execute(&mut connection)
        .await
        .expect("phrase account");

        sqlx::query(
            "INSERT INTO accounts(id_account, name, seed_fingerprint, aindex, dindex, def_dindex, birth, position, use_internal, hidden, saved)
            VALUES (2, 'ufvk', NULL, 0, 0, 0, 100, 1, TRUE, FALSE, TRUE)",
        )
        .execute(&mut connection)
        .await
        .expect("ufvk account");

        create_schema(&mut connection).await.expect("migration");

        assert!(get_account_can_sign(&mut connection, 1)
            .await
            .expect("phrase can_sign"));
        assert!(!get_account_can_sign(&mut connection, 2)
            .await
            .expect("ufvk can_sign"));
    }

    #[tokio::test]
    async fn create_schema_can_sign_backfill_failure_leaves_no_half_migrated_column() {
        let mut connection = pre_can_sign_migration_db().await;
        sqlx::query(
            "INSERT INTO accounts(id_account, name, seed_fingerprint, aindex, dindex, def_dindex, birth, position, use_internal, hidden, saved)
            VALUES (1, 'phrase', x'0102', 0, 0, 0, 100, 0, TRUE, FALSE, TRUE)",
        )
        .execute(&mut connection)
        .await
        .expect("phrase account");
        // Stands in for losing the process between the ALTER TABLE and the backfill.
        sqlx::query(
            "CREATE TRIGGER fail_backfill BEFORE UPDATE ON accounts
            BEGIN SELECT RAISE(ABORT, 'interrupted'); END",
        )
        .execute(&mut connection)
        .await
        .expect("trigger");

        assert!(create_schema(&mut connection).await.is_err());

        let has_can_sign: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM pragma_table_info('accounts') WHERE name = 'can_sign'",
        )
        .fetch_one(&mut connection)
        .await
        .expect("column count");
        assert_eq!(
            0, has_can_sign,
            "the column must not outlive the backfill that fills it"
        );
    }

    #[tokio::test]
    async fn migrate_can_sign_after_a_concurrent_opener_migrated_succeeds() {
        let mut connection = pre_can_sign_migration_db().await;
        create_schema(&mut connection)
            .await
            .expect("winning opener");

        // The losing opener read the schema before the winner committed, so it still believes
        // the column is missing; its migration must find the column and give up quietly.
        migrate_can_sign(&mut connection)
            .await
            .expect("a losing opener must not fail the wallet open");
    }

    #[tokio::test]
    async fn create_schema_replaces_a_reservation_view_without_the_pq_guard() {
        let mut connection = memory_db().await;
        sqlx::query("DROP VIEW active_pending_spend_inputs")
            .execute(&mut connection)
            .await
            .expect("drop");
        sqlx::query(
            "CREATE VIEW active_pending_spend_inputs AS
            SELECT p.account, p.nullifier, p.owner_txid, p.expiry_height
            FROM pending_spend_inputs p WHERE p.expiry_height = 0",
        )
        .execute(&mut connection)
        .await
        .expect("old view");

        create_schema(&mut connection).await.expect("reopen");

        let view: String = sqlx::query_scalar(
            "SELECT sql FROM sqlite_master WHERE type = 'view' AND name = 'active_pending_spend_inputs'",
        )
        .fetch_one(&mut connection)
        .await
        .expect("view");
        assert!(view.contains("backfilled_height"), "{view}");
    }

    #[tokio::test]
    async fn create_schema_migration_is_idempotent() {
        let mut connection = pre_can_sign_migration_db().await;
        create_schema(&mut connection).await.expect("first open");
        // Re-opening an already-migrated database must not error (duplicate ALTER TABLE).
        create_schema(&mut connection).await.expect("second open");
    }

    /// A `transparent_address_accounts` table from before `backfilled_height` existed, with one
    /// stored row — matching what a wallet upgraded from an older release still holds on disk.
    pub(crate) async fn pre_backfilled_height_migration_db() -> SqliteConnection {
        let mut connection = SqliteConnection::connect("sqlite::memory:")
            .await
            .expect("database");
        sqlx::query(
            "CREATE TABLE transparent_address_accounts(
                id_taddress INTEGER PRIMARY KEY,
                account INTEGER NOT NULL,
                scope INTEGER NOT NULL,
                dindex INTEGER NOT NULL,
                sk BLOB,
                pk BLOB NOT NULL,
                address TEXT NOT NULL,
                UNIQUE (account, scope, dindex))",
        )
        .execute(&mut connection)
        .await
        .expect("legacy transparent_address_accounts (pre backfilled_height)");

        sqlx::query(
            "INSERT INTO transparent_address_accounts(id_taddress, account, scope, dindex, pk, address)
            VALUES (1, 1, 0, 0, x'0102', 'taddr')",
        )
        .execute(&mut connection)
        .await
        .expect("pre-existing row");

        connection
    }

    #[tokio::test]
    async fn create_schema_adds_backfilled_height_to_an_old_database() {
        let mut connection = pre_backfilled_height_migration_db().await;
        create_schema(&mut connection).await.expect("first open");

        let marker: Option<i64> = sqlx::query_scalar(
            "SELECT backfilled_height FROM transparent_address_accounts WHERE id_taddress = 1",
        )
        .fetch_one(&mut connection)
        .await
        .expect("column exists and the pre-existing row survives");
        // NULL is the correct default: it means "history never fetched for this address",
        // which is what makes an upgraded database self-heal on the first discovery walk.
        assert_eq!(marker, None);

        // Re-opening an already-migrated database must not error (duplicate ALTER TABLE).
        create_schema(&mut connection).await.expect("second open");
    }

    /// A database from a build that shipped `backfilled_height` alone gets the two later columns
    /// and keeps the one it has.
    #[tokio::test]
    async fn migrate_address_columns_adds_only_the_missing_columns() {
        let mut connection = pre_backfilled_height_migration_db().await;
        sqlx::query(
            "ALTER TABLE transparent_address_accounts ADD COLUMN backfilled_height INTEGER",
        )
        .execute(&mut connection)
        .await
        .expect("the older migration");
        sqlx::query("UPDATE transparent_address_accounts SET backfilled_height = 7")
            .execute(&mut connection)
            .await
            .expect("a marker the older build wrote");

        create_schema(&mut connection).await.expect("open");

        let (marker, used, owed): (Option<i64>, bool, Option<i64>) = sqlx::query_as(
            "SELECT backfilled_height, seen_used, catch_up_owed_through
            FROM transparent_address_accounts WHERE id_taddress = 1",
        )
        .fetch_one(&mut connection)
        .await
        .expect("all three columns");
        assert_eq!((marker, used, owed), (Some(7), false, None));
        create_schema(&mut connection).await.expect("second open");
    }

    #[tokio::test]
    async fn add_address_column_after_a_concurrent_opener_added_it_succeeds() {
        let mut connection = pre_backfilled_height_migration_db().await;
        create_schema(&mut connection)
            .await
            .expect("winning opener");

        // The losing opener read the schema before the winner committed, so it still believes
        // every column is missing; the locked step must find each one and give up quietly.
        for (name, definition) in TRANSPARENT_ADDRESS_COLUMNS {
            add_column(
                &mut connection,
                "transparent_address_accounts",
                name,
                definition,
            )
            .await
            .expect("a losing opener must not fail the wallet open");
        }
    }

    #[tokio::test]
    async fn create_schema_old_database_gets_the_ephemeral_columns_unset() {
        let mut connection = pre_backfilled_height_migration_db().await;
        sqlx::query(
            "CREATE TABLE transactions(id_tx INTEGER PRIMARY KEY, txid BLOB NOT NULL,
            height INTEGER NOT NULL, account INTEGER NOT NULL, time INTEGER,
            details BOOL NOT NULL DEFAULT FALSE, tpe INTEGER,
            value INTEGER NOT NULL DEFAULT 0, fee INTEGER NOT NULL DEFAULT 0,
            UNIQUE (account, txid))",
        )
        .execute(&mut connection)
        .await
        .expect("legacy transactions");
        sqlx::query("INSERT INTO transactions(txid, height, account) VALUES (x'01', 100, 1)")
            .execute(&mut connection)
            .await
            .expect("pre-existing transaction");

        create_schema(&mut connection).await.expect("open");

        let address: (Option<i64>, Option<i64>, Option<i64>, bool) = sqlx::query_as(
            "SELECT exposed_height, next_check_time, checked_height, released
            FROM transparent_address_accounts WHERE id_taddress = 1",
        )
        .fetch_one(&mut connection)
        .await
        .expect("ephemeral columns");
        let expiry: Option<i64> = sqlx::query_scalar("SELECT expiry_height FROM transactions")
            .fetch_one(&mut connection)
            .await
            .expect("expiry column");
        assert_eq!(address, (None, None, None, false));
        assert_eq!(expiry, None);
        create_schema(&mut connection).await.expect("second open");
    }

    #[tokio::test]
    async fn store_account_metadata_records_can_sign_false_for_dkg_accounts() {
        // Mirrors frost/dkg.rs's call shape (no fingerprint, no hw, can_sign: false) — a DKG
        // account cannot sign outside the multi-party ceremony that created it.
        let mut connection = memory_db().await;

        let account = store_account_metadata(
            &mut connection,
            "dkg",
            &None,
            &None,
            100,
            false,
            false,
            false,
        )
        .await
        .expect("dkg account");

        assert!(!get_account_can_sign(&mut connection, account)
            .await
            .expect("can sign"));
    }

    #[tokio::test]
    async fn calculate_balance_breakdown_splits_pending_by_note_scope() {
        let mut connection = memory_db().await;
        set_sync_height(&mut connection, 100).await;
        insert_note(&mut connection, 1, 0, 1, 80, 100, Some(0)).await;
        insert_note(&mut connection, 2, 0, 1, 95, 30, Some(0)).await;
        insert_note(&mut connection, 3, 0, 1, 96, 7, Some(1)).await;
        insert_note(&mut connection, 4, 0, 2, 80, 5, Some(0)).await;

        let breakdown = calculate_balance_breakdown(&mut connection, ACCOUNT, 10)
            .await
            .expect("breakdown");

        assert_eq!(
            breakdown.0[1],
            Balance {
                available: 100,
                locked: 0,
                change_pending: 7,
                value_pending: 30,
            }
        );
        assert_eq!(
            breakdown.0[2],
            Balance {
                available: 5,
                ..Balance::default()
            }
        );
    }

    #[tokio::test]
    async fn calculate_balance_breakdown_spent_note_is_excluded_everywhere() {
        let mut connection = memory_db().await;
        set_sync_height(&mut connection, 100).await;
        insert_note(&mut connection, 1, 0, 1, 80, 100, Some(0)).await;
        insert_note(&mut connection, 2, 0, 1, 95, 30, Some(0)).await;
        spend_note(&mut connection, 1, 1, 99).await;

        let breakdown = calculate_balance_breakdown(&mut connection, ACCOUNT, 10)
            .await
            .expect("breakdown");

        assert_eq!(
            breakdown.0[1],
            Balance {
                available: 0,
                locked: 0,
                change_pending: 0,
                value_pending: 30,
            }
        );
    }

    #[tokio::test]
    async fn calculate_balance_breakdown_zero_confirmations_totals_match_calculate_balance() {
        let mut connection = memory_db().await;
        set_sync_height(&mut connection, 100).await;
        insert_note(&mut connection, 1, 0, 1, 80, 100, Some(0)).await;
        insert_note(&mut connection, 2, 0, 1, 100, 30, Some(1)).await;
        insert_note(&mut connection, 3, 0, 2, 90, 5, Some(0)).await;
        spend_note(&mut connection, 1, 1, 99).await;

        let breakdown = calculate_balance_breakdown(&mut connection, ACCOUNT, 0)
            .await
            .expect("breakdown");
        let total = calculate_balance(&mut connection, ACCOUNT, None)
            .await
            .expect("balance");

        for pool in 0..NUM_POOLS {
            let b = breakdown.0[pool];
            assert_eq!(b.change_pending, 0, "pool {pool}");
            assert_eq!(b.value_pending, 0, "pool {pool}");
            assert_eq!(b.available, total.0[pool], "pool {pool}");
        }
    }

    #[tokio::test]
    async fn calculate_balance_breakdown_unsynced_account_reports_everything_pending() {
        let mut connection = memory_db().await;
        insert_note(&mut connection, 1, 0, 1, 80, 100, Some(0)).await;

        let breakdown = calculate_balance_breakdown(&mut connection, ACCOUNT, 10)
            .await
            .expect("breakdown");

        assert_eq!(
            breakdown.0[1],
            Balance {
                available: 0,
                locked: 0,
                change_pending: 0,
                value_pending: 100,
            }
        );
    }

    #[tokio::test]
    async fn calculate_balance_breakdown_transparent_note_without_scope_counts_as_incoming() {
        let mut connection = memory_db().await;
        set_sync_height(&mut connection, 100).await;
        insert_note(&mut connection, 1, 0, 0, 95, 42, None).await;

        let breakdown = calculate_balance_breakdown(&mut connection, ACCOUNT, 10)
            .await
            .expect("breakdown");

        assert_eq!(
            breakdown.0[0],
            Balance {
                available: 0,
                locked: 0,
                change_pending: 0,
                value_pending: 42,
            }
        );
    }

    /// One available transparent coin of 100 000 and one available post-quantum coin of 1 000 000.
    async fn transparent_and_pq_coins(connection: &mut SqliteConnection) {
        set_sync_height(connection, 100).await;
        insert_note(connection, 1, 0, 0, 50, 100_000, None).await;
        insert_note(connection, 2, 0, 0, 50, 1_000_000, None).await;
        insert_scoped_taddress(connection, 9, crate::pq::PQ_SCOPE, 0, "pq").await;
        sqlx::query("UPDATE notes SET taddress = 9 WHERE id_note = 2")
            .execute(connection)
            .await
            .expect("pq coin");
    }

    #[tokio::test]
    async fn calculate_balance_breakdown_pq_coin_is_its_own_entry_and_not_transparent() {
        let mut connection = memory_db().await;
        transparent_and_pq_coins(&mut connection).await;

        let breakdown = calculate_balance_breakdown(&mut connection, ACCOUNT, 10)
            .await
            .expect("breakdown");

        assert_eq!(breakdown.0.len(), NUM_POOLS + 1);
        assert_eq!(breakdown.0[0].available, 100_000);
        assert_eq!(breakdown.0[PQ_SOURCE as usize].available, 1_000_000);
    }

    async fn spendable(connection: &mut SqliteConnection, pools: u8) -> u64 {
        max_spendable_from_pools(&Network::Main, connection, ACCOUNT, PoolMask(pools), 10)
            .await
            .expect("max")
    }

    #[tokio::test]
    async fn max_spendable_from_pools_counts_a_pq_coin_only_with_the_pq_bit() {
        let mut connection = memory_db().await;
        transparent_and_pq_coins(&mut connection).await;
        let cost = next_block_cost(&Network::Main, &mut connection, ACCOUNT)
            .await
            .expect("cost");
        let pq_fee = TransparentCounts {
            pq_inputs: 1,
            ..TransparentCounts::default()
        }
        .logical_actions(false)
            * cost;

        assert_eq!(
            spendable(&mut connection, ALL_POOLS).await,
            100_000 - 5 * cost
        );
        assert_eq!(
            spendable(&mut connection, ALL_POOLS | 1 << PQ_SOURCE).await,
            100_000 - 5 * cost + 1_000_000 - pq_fee
        );
    }

    #[tokio::test]
    async fn max_spendable_from_pools_pq_coin_worth_less_than_its_fee_adds_nothing() {
        let mut connection = memory_db().await;
        transparent_and_pq_coins(&mut connection).await;
        sqlx::query("UPDATE notes SET value = 200000 WHERE id_note = 2")
            .execute(&mut connection)
            .await
            .expect("small pq coin");

        assert_eq!(
            spendable(&mut connection, ALL_POOLS | 1 << PQ_SOURCE).await,
            spendable(&mut connection, ALL_POOLS).await
        );
    }

    #[tokio::test]
    async fn fetch_unspent_notes_by_pool_pq_coin_is_its_own_group() {
        let mut connection = memory_db().await;
        transparent_and_pq_coins(&mut connection).await;

        let pools = crate::pay::plan::fetch_unspent_notes_by_pool(&mut connection, ACCOUNT)
            .await
            .expect("notes");

        let ids = |pool: usize| pools[pool].iter().map(|note| note.id).collect::<Vec<_>>();
        assert_eq!(ids(0), vec![1]);
        assert_eq!(ids(PQ_SOURCE as usize), vec![2]);
    }

    #[tokio::test]
    async fn calculate_balance_breakdown_confirmation_boundary_matches_spend_cutoff() {
        let mut connection = memory_db().await;
        set_sync_height(&mut connection, 100).await;
        insert_note(&mut connection, 1, 0, 1, 91, 42, Some(0)).await;

        let nine = calculate_balance_breakdown(&mut connection, ACCOUNT, 9)
            .await
            .expect("nine confirmations");
        let ten = calculate_balance_breakdown(&mut connection, ACCOUNT, 10)
            .await
            .expect("ten confirmations");

        assert_eq!(nine.0[1].available, 42);
        assert_eq!(ten.0[1].available, 0);
        assert_eq!(ten.0[1].value_pending, 42);
    }

    const TX: u32 = 7;

    async fn insert_tx(connection: &mut SqliteConnection, id_tx: u32, value: i64, fee: u64) {
        sqlx::query(
            "INSERT INTO transactions(id_tx, txid, height, account, time, value, fee)
             VALUES (?1, ?2, 100, ?3, 1700000000, ?4, ?5)",
        )
        .bind(id_tx)
        .bind(id_tx.to_le_bytes().to_vec())
        .bind(ACCOUNT)
        .bind(value)
        .bind(fee as i64)
        .execute(connection)
        .await
        .expect("transaction");
    }

    async fn insert_output(
        connection: &mut SqliteConnection,
        tx: u32,
        pool: u8,
        vout: u32,
        value: u64,
        address: &str,
    ) {
        sqlx::query(
            "INSERT INTO outputs(account, height, tx, pool, vout, value, address)
             VALUES (?1, 100, ?2, ?3, ?4, ?5, ?6)",
        )
        .bind(ACCOUNT)
        .bind(tx)
        .bind(pool)
        .bind(vout)
        .bind(value as i64)
        .bind(address)
        .execute(connection)
        .await
        .expect("output");
    }

    async fn insert_memo(
        connection: &mut SqliteConnection,
        tx: u32,
        pool: u8,
        vout: u32,
        text: &str,
    ) {
        sqlx::query(
            "INSERT INTO memos(account, height, tx, pool, vout, memo_text, memo_bytes)
             VALUES (?1, 100, ?2, ?3, ?4, ?5, x'00')",
        )
        .bind(ACCOUNT)
        .bind(tx)
        .bind(pool)
        .bind(vout)
        .bind(text)
        .execute(connection)
        .await
        .expect("memo");
    }

    async fn insert_user_memo(connection: &mut SqliteConnection, tx: u32, text: &str) {
        sqlx::query("INSERT INTO user_memos(account, id_tx, user_memo) VALUES (?1, ?2, ?3)")
            .bind(ACCOUNT)
            .bind(tx)
            .bind(text)
            .execute(connection)
            .await
            .expect("user memo");
    }

    async fn single_tx(connection: &mut SqliteConnection) -> Tx {
        fetch_txs(connection, ACCOUNT)
            .await
            .expect("transactions")
            .pop()
            .expect("one transaction")
    }

    #[tokio::test]
    async fn fetch_txs_on_chain_memo_is_reported_when_the_user_wrote_none() {
        let mut connection = memory_db().await;
        insert_tx(&mut connection, TX, -3_000, 1_000).await;
        insert_memo(&mut connection, TX, 3, 1, "second output").await;
        insert_memo(&mut connection, TX, 2, 0, "first output").await;

        let tx = single_tx(&mut connection).await;

        assert_eq!(Some("first output".to_string()), tx.memo);
        assert!(!tx.is_user_memo);
    }

    #[tokio::test]
    async fn fetch_txs_user_memo_overrides_the_on_chain_one() {
        let mut connection = memory_db().await;
        insert_tx(&mut connection, TX, -3_000, 1_000).await;
        insert_memo(&mut connection, TX, 2, 0, "on chain").await;
        insert_user_memo(&mut connection, TX, "my note").await;

        let tx = single_tx(&mut connection).await;

        assert_eq!(Some("my note".to_string()), tx.memo);
        assert!(tx.is_user_memo);
    }

    #[tokio::test]
    async fn fetch_txs_total_received_counts_only_notes_of_that_transaction() {
        let mut connection = memory_db().await;
        insert_tx(&mut connection, TX, -3_000, 1_000).await;
        insert_note(&mut connection, 1, TX, 2, 100, 600, Some(0)).await;
        insert_note(&mut connection, 2, TX, 3, 100, 400, Some(1)).await;
        insert_note(&mut connection, 3, TX + 1, 2, 100, 999, Some(0)).await;

        let tx = single_tx(&mut connection).await;

        assert_eq!(1_000, tx.total_received);
    }

    #[tokio::test]
    async fn fetch_txs_only_internal_notes_mark_the_transaction_as_change() {
        let mut connection = memory_db().await;
        insert_tx(&mut connection, TX, -1_000, 1_000).await;
        insert_note(&mut connection, 1, TX, 2, 100, 600, Some(1)).await;
        insert_note(&mut connection, 2, TX, 3, 100, 400, Some(1)).await;

        assert!(single_tx(&mut connection).await.is_change);
    }

    #[tokio::test]
    async fn fetch_txs_one_external_note_keeps_the_transaction_out_of_change() {
        let mut connection = memory_db().await;
        insert_tx(&mut connection, TX, -1_000, 1_000).await;
        insert_note(&mut connection, 1, TX, 2, 100, 600, Some(1)).await;
        insert_note(&mut connection, 2, TX, 3, 100, 400, Some(0)).await;

        assert!(!single_tx(&mut connection).await.is_change);
    }

    async fn spend_note_in(connection: &mut SqliteConnection, id_note: u32, tx: u32) {
        sqlx::query(
            "INSERT INTO spends(id_note, height, account, pool, tx, value)
             SELECT id_note, height, account, pool, ?2, -value FROM notes WHERE id_note = ?1",
        )
        .bind(id_note)
        .bind(tx)
        .execute(connection)
        .await
        .expect("spend");
    }

    #[tokio::test]
    async fn fetch_txs_pool_values_split_a_shielding_by_pool() {
        let mut connection = memory_db().await;
        insert_tx(&mut connection, TX, -6_000, 6_000).await;
        insert_note(&mut connection, 1, TX + 1, 0, 90, 153_400, Some(0)).await;
        spend_note_in(&mut connection, 1, TX).await;
        insert_note(&mut connection, 2, TX, 2, 100, 147_400, Some(0)).await;

        let tx = single_tx(&mut connection).await;

        assert_eq!(vec![(0, -153_400), (2, 147_400)], tx.pool_values);
        assert_eq!(tx.value, tx.pool_values.iter().map(|(_, v)| v).sum::<i64>());
    }

    #[tokio::test]
    async fn fetch_txs_own_transparent_to_pq_transfer_moves_value_between_pools() {
        let mut connection = memory_db().await;
        insert_scoped_taddress(&mut connection, 9, crate::pq::PQ_SCOPE, 0, "pq").await;
        insert_tx(&mut connection, TX, -10_000, 10_000).await;
        insert_note(&mut connection, 1, TX + 1, 0, 90, 500_000, Some(0)).await;
        spend_note_in(&mut connection, 1, TX).await;
        insert_note(&mut connection, 2, TX, 0, 100, 490_000, None).await;
        sqlx::query("UPDATE notes SET taddress = 9 WHERE id_note = 2")
            .execute(&mut connection)
            .await
            .expect("pq coin");

        let tx = single_tx(&mut connection).await;

        assert_eq!(vec![(0, -500_000), (PQ_SOURCE, 490_000)], tx.pool_values);
    }

    #[tokio::test]
    async fn fetch_txs_pool_values_leave_out_asset_notes() {
        let mut connection = memory_db().await;
        insert_tx(&mut connection, TX, 0, 0).await;
        insert_note(&mut connection, 1, TX, 2, 100, 500, Some(0)).await;
        sqlx::query("UPDATE notes SET id_asset = 1 WHERE id_note = 1")
            .execute(&mut connection)
            .await
            .expect("asset note");

        assert!(single_tx(&mut connection).await.pool_values.is_empty());
    }

    #[tokio::test]
    async fn fetch_txs_transaction_without_notes_is_not_change() {
        let mut connection = memory_db().await;
        insert_tx(&mut connection, TX, -1_000, 1_000).await;

        assert!(!single_tx(&mut connection).await.is_change);
    }

    #[tokio::test]
    async fn fetch_txs_recipient_skips_the_output_that_came_back_to_us() {
        let mut connection = memory_db().await;
        insert_tx(&mut connection, TX, -3_000, 1_000).await;
        insert_note(&mut connection, 1, TX, 2, 100, 6_000, Some(1)).await;
        insert_output(&mut connection, TX, 2, 0, 6_000, "own-change").await;
        insert_output(&mut connection, TX, 2, 1, 3_000, "recipient").await;

        let tx = single_tx(&mut connection).await;

        assert_eq!(Some("recipient".to_string()), tx.recipient);
        assert_eq!(1_000, tx.fee);
    }

    const ENTERED_UA: &str = "u1zf3u05gc5sptyarp4hv3wlxgpshr8zm73vxgd2pyzlytr82c7yldegnc546euxj49n69nxzd9djhyzyxjx6zzv8zur5p733f9v2mlnf2lzpucs88r5x6ljvh7aya8gpvs5krsrs7agkfp5zq8l3q0l8emn09rusl489494ez2pthuqdgthxzxdsrw8dheeq35y9yysl9l9ptce4pw30";

    fn orchard_receiver(address: &str) -> String {
        crate::memo::expand_address_to_receivers_with_pool(address, &Network::Main)
            .expect("receivers")
            .into_iter()
            .find(|(_, pool)| *pool == 2)
            .expect("orchard receiver")
            .0
    }

    async fn remember_sent(connection: &mut SqliteConnection, address: &str) {
        store_sent_addresses(
            connection,
            ACCOUNT,
            &Network::Main,
            &TX.to_le_bytes(),
            &[address.to_string()],
        )
        .await
        .expect("sent addresses");
    }

    async fn sent_address_rows(connection: &mut SqliteConnection) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM sent_addresses")
            .fetch_one(connection)
            .await
            .expect("count")
    }

    async fn recipient_of_entered_ua_paid_into(pool: u8) -> Option<String> {
        let mut connection = memory_db().await;
        insert_tx(&mut connection, TX, -3_000, 1_000).await;
        insert_output(
            &mut connection,
            TX,
            pool,
            0,
            2_000,
            &orchard_receiver(ENTERED_UA),
        )
        .await;
        remember_sent(&mut connection, ENTERED_UA).await;

        single_tx(&mut connection).await.recipient
    }

    #[tokio::test]
    async fn fetch_txs_recipient_orchard_output_shows_the_entered_address() {
        assert_eq!(
            Some(ENTERED_UA.to_string()),
            recipient_of_entered_ua_paid_into(2).await
        );
    }

    #[tokio::test]
    async fn fetch_txs_recipient_ironwood_output_shows_the_entered_address() {
        assert_eq!(
            Some(ENTERED_UA.to_string()),
            recipient_of_entered_ua_paid_into(3).await
        );
    }

    #[tokio::test]
    async fn fetch_txs_recipient_tex_paid_to_a_transparent_output_shows_the_entered_tex() {
        let hash = [7u8; 20];
        let tex = zcash_keys::address::Address::Tex(hash).encode(&Network::Main);
        let transparent = zcash_transparent::address::TransparentAddress::PublicKeyHash(hash)
            .encode(&Network::Main);
        let mut connection = memory_db().await;
        insert_tx(&mut connection, TX, -3_000, 1_000).await;
        insert_output(&mut connection, TX, 0, 0, 2_000, &transparent).await;
        remember_sent(&mut connection, &tex).await;

        assert_eq!(Some(tex), single_tx(&mut connection).await.recipient);
    }

    #[tokio::test]
    async fn fetch_txs_recipient_entered_address_of_another_receiver_keeps_the_output_address() {
        let mut connection = memory_db().await;
        insert_tx(&mut connection, TX, -3_000, 1_000).await;
        insert_output(&mut connection, TX, 2, 0, 2_000, "another-recipient").await;
        remember_sent(&mut connection, ENTERED_UA).await;

        assert_eq!(
            Some("another-recipient".to_string()),
            single_tx(&mut connection).await.recipient
        );
    }

    #[tokio::test]
    async fn store_sent_addresses_repeated_keeps_one_row_per_receiver() {
        let mut connection = memory_db().await;

        remember_sent(&mut connection, ENTERED_UA).await;
        remember_sent(&mut connection, ENTERED_UA).await;

        assert_eq!(3, sent_address_rows(&mut connection).await);
    }

    #[tokio::test]
    async fn delete_account_removes_the_send_returns() {
        let mut connection = memory_db().await;
        sqlx::query(
            "INSERT INTO pending_send_returns(account, owner_txid, txid, pool, value)
            VALUES (?1, x'01', x'01', 1, 30000)",
        )
        .bind(ACCOUNT)
        .execute(&mut connection)
        .await
        .expect("send return");

        delete_account(&mut connection, ACCOUNT)
            .await
            .expect("delete");

        let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM pending_send_returns")
            .fetch_one(&mut connection)
            .await
            .expect("count");
        assert_eq!(rows, 0);
    }

    #[tokio::test]
    async fn delete_account_removes_the_sent_addresses() {
        let mut connection = memory_db().await;
        remember_sent(&mut connection, ENTERED_UA).await;

        delete_account(&mut connection, ACCOUNT)
            .await
            .expect("delete");

        assert_eq!(0, sent_address_rows(&mut connection).await);
    }

    #[tokio::test]
    async fn fetch_txs_transaction_without_details_has_no_recipient_and_no_fee() {
        let mut connection = memory_db().await;
        insert_tx(&mut connection, TX, 5_000, 0).await;
        insert_note(&mut connection, 1, TX, 2, 100, 5_000, Some(0)).await;

        let tx = single_tx(&mut connection).await;

        assert_eq!(None, tx.recipient);
        assert_eq!(0, tx.fee);
        assert_eq!(5_000, tx.total_received);
    }

    const PARENT: u32 = 20;
    const CHILD: u32 = 21;
    const PAIR_EXPIRY: u32 = 150;
    const TEX_HASH: [u8; 20] = [4; 20];

    fn tex_address() -> String {
        zcash_keys::address::Address::Tex(TEX_HASH).encode(&Network::Main)
    }

    fn tex_output_address() -> String {
        zcash_transparent::address::TransparentAddress::PublicKeyHash(TEX_HASH)
            .encode(&Network::Main)
    }

    async fn place_tx(connection: &mut SqliteConnection, id_tx: u32, height: u32, expiry: u32) {
        sqlx::query(
            "UPDATE transactions SET height = ?2, time = ?2, expiry_height = ?3 WHERE id_tx = ?1",
        )
        .bind(id_tx)
        .bind(height)
        .bind(expiry)
        .execute(connection)
        .await
        .expect("placed");
    }

    /// The parent H of a TEX payment at height 100: spends a 150_000 Orchard note, keeps 87_000
    /// change and pays 60_000 to ephemeral address 5 (note 2), so its fee is 3_000.
    async fn tex_parent(connection: &mut SqliteConnection) {
        insert_scoped_taddress(&mut *connection, 5, 2, 0, "t1ephemeral").await;
        insert_tx(&mut *connection, PARENT, -3_000, 3_000).await;
        place_tx(&mut *connection, PARENT, 100, PAIR_EXPIRY).await;
        insert_note(&mut *connection, 1, 0, 2, 90, 150_000, Some(0)).await;
        spend_note_in(&mut *connection, 1, PARENT).await;
        insert_note(&mut *connection, 3, PARENT, 2, 100, 87_000, Some(1)).await;
        insert_note(&mut *connection, 2, PARENT, 0, 100, 60_000, None).await;
        sqlx::query("UPDATE notes SET taddress = 5 WHERE id_note = 2")
            .execute(&mut *connection)
            .await
            .expect("ephemeral note");
        insert_output(&mut *connection, PARENT, 0, 0, 60_000, "t1ephemeral").await;
    }

    /// A spend of the parent's ephemeral note at height 101 by `CHILD`, paying `paid` to the TEX
    /// output address and costing 10_000 when nothing comes back.
    async fn ephemeral_spend(connection: &mut SqliteConnection, expiry: u32, paid: Option<u64>) {
        insert_tx(&mut *connection, CHILD, -60_000, 10_000).await;
        place_tx(&mut *connection, CHILD, 101, expiry).await;
        spend_note_in(&mut *connection, 2, CHILD).await;
        if let Some(paid) = paid {
            insert_output(&mut *connection, CHILD, 0, 0, paid, &tex_output_address()).await;
        }
    }

    async fn insert_payment(connection: &mut SqliteConnection, child: u32) {
        sqlx::query(
            "INSERT INTO zip320_payments(account, parent_txid, child_txid, vout, recipient,
                ephemeral_index, amount, fee, expiry, state)
            VALUES (?1, ?2, ?3, 0, ?4, 0, 50000, 10000, ?5, 'pending')",
        )
        .bind(ACCOUNT)
        .bind(PARENT.to_le_bytes().to_vec())
        .bind(child.to_le_bytes().to_vec())
        .bind(tex_address())
        .bind(PAIR_EXPIRY)
        .execute(connection)
        .await
        .expect("payment");
    }

    async fn release_ephemeral(connection: &mut SqliteConnection) {
        sqlx::query(
            "UPDATE transparent_address_accounts SET released = TRUE WHERE id_taddress = 5",
        )
        .execute(connection)
        .await
        .expect("released");
    }

    async fn insert_failed_send(
        connection: &mut SqliteConnection,
        txid: u32,
        height: u32,
        recipient: &str,
        amount: u64,
    ) {
        sqlx::query(
            "INSERT INTO failed_sends(account, txid, height, time, recipients, amount, source_pool)
            VALUES (?1, ?2, ?3, 1700000500, ?4, ?5, 2)",
        )
        .bind(ACCOUNT)
        .bind(txid.to_le_bytes().to_vec())
        .bind(height)
        .bind(serde_json::to_string(&[recipient]).expect("recipients"))
        .bind(amount as i64)
        .execute(connection)
        .await
        .expect("failed send");
    }

    /// `(id, height, value, fee, recipient, pool values, failed)` of every listed record.
    async fn history(
        connection: &mut SqliteConnection,
    ) -> Vec<(u32, u32, i64, u64, Option<String>, Vec<(u8, i64)>, bool)> {
        fetch_txs(connection, ACCOUNT)
            .await
            .expect("transactions")
            .into_iter()
            .map(|tx| {
                (
                    tx.id,
                    tx.height,
                    tx.value,
                    tx.fee,
                    tx.recipient,
                    tx.pool_values,
                    tx.failed,
                )
            })
            .collect()
    }

    #[tokio::test]
    async fn fetch_txs_tex_child_and_its_parent_are_one_payment_to_the_tex_address() {
        for restored in [false, true] {
            let mut connection = memory_db().await;
            tex_parent(&mut connection).await;
            ephemeral_spend(&mut connection, PAIR_EXPIRY, Some(50_000)).await;
            if !restored {
                insert_payment(&mut connection, CHILD).await;
                store_sent_addresses(
                    &mut connection,
                    ACCOUNT,
                    &Network::Main,
                    &CHILD.to_le_bytes(),
                    &[tex_address()],
                )
                .await
                .expect("sent address");
            }

            assert_eq!(
                history(&mut connection).await,
                vec![(
                    CHILD,
                    101,
                    -63_000,
                    13_000,
                    Some(tex_address()),
                    vec![(2, -63_000)],
                    false
                )],
                "restored: {restored}"
            );
        }
    }

    #[tokio::test]
    async fn fetch_txs_tex_pair_without_details_is_one_payment_to_an_unknown_recipient() {
        for (height, merged) in [(220, true), (221, false)] {
            let mut connection = memory_db().await;
            tex_parent(&mut connection).await;
            release_ephemeral(&mut connection).await;
            ephemeral_spend(&mut connection, PAIR_EXPIRY, None).await;
            sqlx::query(
                "UPDATE transactions SET details = FALSE, expiry_height = NULL,
                    height = CASE id_tx WHEN ?1 THEN ?2 ELSE height END",
            )
            .bind(CHILD)
            .bind(height)
            .execute(&mut connection)
            .await
            .expect("no details");

            let listed: Vec<_> = history(&mut connection)
                .await
                .into_iter()
                .map(|(id, _, value, _, recipient, ..)| (id, value, recipient))
                .collect();

            let expected = if merged {
                vec![(CHILD, -63_000, None)]
            } else {
                vec![(CHILD, -60_000, None), (PARENT, -3_000, None)]
            };
            assert_eq!(listed, expected, "{height}");
        }
    }

    #[tokio::test]
    async fn fetch_txs_released_output_spent_to_a_shielded_address_is_a_record_of_its_own() {
        let mut connection = memory_db().await;
        tex_parent(&mut connection).await;
        release_ephemeral(&mut connection).await;
        ephemeral_spend(&mut connection, PAIR_EXPIRY + 60, None).await;
        insert_output(&mut connection, CHILD, 2, 0, 50_000, "u1friend").await;
        sqlx::query("UPDATE transactions SET expiry_height = NULL WHERE id_tx = ?")
            .bind(PARENT)
            .execute(&mut connection)
            .await
            .expect("no details");

        let listed: Vec<_> = history(&mut connection)
            .await
            .into_iter()
            .map(|(id, _, value, ..)| (id, value))
            .collect();

        assert_eq!(listed, [(CHILD, -60_000), (PARENT, -3_000)]);
    }

    #[tokio::test]
    async fn fetch_txs_undated_transaction_takes_its_time_from_the_nearest_blocks() {
        const LATER: u32 = 2_000_000;
        for (headers, time) in [
            (vec![], 0),
            (vec![(LATER - 10, 5_000)], 5_750),
            (vec![(LATER + 10, 5_000)], 4_250),
            (vec![(LATER - 10, 1_000), (LATER + 30, 5_000)], 2_000),
        ] {
            let mut connection = memory_db().await;
            insert_tx(&mut connection, TX, 5_000, 0).await;
            sqlx::query("UPDATE transactions SET height = ?, time = 0")
                .bind(LATER)
                .execute(&mut connection)
                .await
                .expect("undated");
            for (height, time) in &headers {
                sqlx::query("INSERT INTO headers(height, hash, time) VALUES (?, x'00', ?)")
                    .bind(height)
                    .bind(time)
                    .execute(&mut connection)
                    .await
                    .expect("header");
            }

            let txs = fetch_txs(&mut connection, ACCOUNT).await.expect("history");

            assert_eq!(txs[0].time, time, "{headers:?}");
        }
    }

    #[tokio::test]
    async fn fetch_txs_parent_whose_child_is_in_flight_is_not_listed() {
        let mut connection = memory_db().await;
        insert_tx(&mut connection, TX, 5_000, 0).await;
        tex_parent(&mut connection).await;
        insert_payment(&mut connection, CHILD).await;

        let listed: Vec<u32> = history(&mut connection)
            .await
            .iter()
            .map(|tx| tx.0)
            .collect();

        assert_eq!(listed, vec![TX]);
    }

    /// How a spend of the released ephemeral note differs from the payment's child.
    #[derive(Debug, Clone, Copy)]
    enum OtherSpend {
        ShieldFunds,
        ShieldedChange,
        SecondOutput,
        ScriptOutput,
        SecondInput,
        LaterExpiry,
        NotEphemeral,
        NotThePaymentsChild,
    }

    async fn spend_released_ephemeral(connection: &mut SqliteConnection, spend: OtherSpend) {
        ephemeral_spend(&mut *connection, PAIR_EXPIRY, Some(50_000)).await;
        if let OtherSpend::ShieldFunds | OtherSpend::ShieldedChange = spend {
            insert_note(&mut *connection, 4, CHILD, 2, 101, 20_000, Some(1)).await;
        }
        let script = zcash_transparent::address::TransparentAddress::ScriptHash(TEX_HASH)
            .encode(&Network::Main);
        let edit = match spend {
            OtherSpend::ShieldFunds => sqlx::query("DELETE FROM outputs WHERE tx = 21"),
            OtherSpend::ShieldedChange => {
                sqlx::query("UPDATE outputs SET value = 30000 WHERE tx = 21")
            }
            OtherSpend::SecondOutput => sqlx::query(
                "INSERT INTO outputs(account, height, tx, pool, vout, value, address)
                SELECT account, height, tx, pool, 1, 1000, address FROM outputs WHERE tx = 21",
            ),
            OtherSpend::ScriptOutput => {
                sqlx::query("UPDATE outputs SET address = ? WHERE tx = 21").bind(script)
            }
            OtherSpend::SecondInput => {
                insert_note(&mut *connection, 6, 0, 2, 90, 5_000, Some(0)).await;
                sqlx::query(
                    "INSERT INTO spends(id_note, height, account, pool, tx, value)
                    SELECT id_note, 101, account, pool, 21, -value FROM notes WHERE id_note = 6",
                )
            }
            OtherSpend::LaterExpiry => {
                sqlx::query("UPDATE transactions SET expiry_height = 300 WHERE id_tx = 21")
            }
            OtherSpend::NotEphemeral => {
                sqlx::query("UPDATE transparent_address_accounts SET scope = 0")
            }
            OtherSpend::NotThePaymentsChild => {
                insert_payment(&mut *connection, CHILD + 1).await;
                return;
            }
        };
        edit.execute(&mut *connection).await.expect("other spend");
    }

    #[tokio::test]
    async fn fetch_txs_other_spend_of_a_released_ephemeral_output_is_not_merged() {
        for spend in [
            OtherSpend::ShieldFunds,
            OtherSpend::ShieldedChange,
            OtherSpend::SecondOutput,
            OtherSpend::ScriptOutput,
            OtherSpend::SecondInput,
            OtherSpend::LaterExpiry,
            OtherSpend::NotEphemeral,
            OtherSpend::NotThePaymentsChild,
        ] {
            let mut connection = memory_db().await;
            tex_parent(&mut connection).await;
            release_ephemeral(&mut connection).await;
            spend_released_ephemeral(&mut connection, spend).await;

            let listed: Vec<(u32, i64)> = history(&mut connection)
                .await
                .iter()
                .map(|tx| (tx.0, tx.2))
                .collect();

            assert_eq!(
                listed,
                vec![(CHILD, -60_000), (PARENT, -3_000)],
                "{spend:?}"
            );
        }
    }

    /// History id of the first failed record: ids count down from the top of a JVM `Int`.
    const FIRST_FAILED_ID: u32 = i32::MAX as u32 - 1;

    #[tokio::test]
    async fn fetch_txs_failed_send_is_listed_by_height_with_its_amount_on_the_source_pool() {
        let mut connection = memory_db().await;
        insert_tx(&mut connection, TX, 5_000, 0).await;
        insert_failed_send(&mut connection, 9, 120, "t1recipient", 40_000).await;

        let listed = history(&mut connection).await;

        assert_eq!(
            listed[0],
            (
                FIRST_FAILED_ID,
                120,
                -40_000,
                0,
                Some("t1recipient".to_string()),
                vec![(2, -40_000)],
                true
            )
        );
        assert_eq!(listed[1].0, TX);
        assert_eq!(listed.len(), 2);
    }

    #[tokio::test]
    async fn fetch_txs_failed_tex_payment_with_a_mined_parent_lists_the_parent_as_a_transfer() {
        let mut connection = memory_db().await;
        tex_parent(&mut connection).await;
        insert_payment(&mut connection, CHILD).await;
        release_ephemeral(&mut connection).await;
        insert_failed_send(&mut connection, CHILD, 90, &tex_address(), 50_000).await;

        assert_eq!(
            history(&mut connection).await,
            vec![
                (
                    PARENT,
                    100,
                    -3_000,
                    3_000,
                    None,
                    vec![(0, 60_000), (2, -63_000)],
                    false
                ),
                (
                    FIRST_FAILED_ID,
                    100,
                    -50_000,
                    0,
                    Some(tex_address()),
                    vec![(2, -50_000)],
                    true
                ),
            ]
        );
    }

    #[tokio::test]
    async fn scrub_spending_keys_clears_secrets_and_keeps_viewing_keys() {
        let mut connection = memory_db().await;
        seed_pre_ecc_database(&mut connection).await;

        scrub_spending_keys(&mut connection).await.expect("scrub");

        for (table, column) in SECRET_COLUMNS {
            assert_eq!(
                non_null_rows(&mut connection, table, column).await,
                0,
                "{table}"
            );
        }
        for (table, column) in VIEWING_COLUMNS {
            assert!(
                blob(&mut connection, table, column).await.is_some(),
                "{table}.{column}"
            );
        }
        let address: String =
            sqlx::query_scalar("SELECT address FROM transparent_address_accounts")
                .fetch_one(&mut connection)
                .await
                .expect("address");
        assert_eq!(address, "t1example");
    }

    #[tokio::test]
    async fn scrub_spending_keys_runs_twice_without_error() {
        let mut connection = memory_db().await;
        seed_pre_ecc_database(&mut connection).await;

        scrub_spending_keys(&mut connection).await.expect("scrub");
        scrub_spending_keys(&mut connection)
            .await
            .expect("second scrub");
    }

    async fn insert_taddress(connection: &mut SqliteConnection, id_taddress: u32, address: &str) {
        insert_scoped_taddress(connection, id_taddress, 0, id_taddress, address).await;
    }

    pub(crate) async fn insert_scoped_taddress(
        connection: &mut SqliteConnection,
        id_taddress: u32,
        scope: u32,
        dindex: u32,
        address: &str,
    ) {
        insert_scoped_taddress_for_account(
            connection,
            ACCOUNT,
            id_taddress,
            scope,
            dindex,
            address,
        )
        .await;
    }

    pub(crate) async fn insert_scoped_taddress_for_account(
        connection: &mut SqliteConnection,
        account: u32,
        id_taddress: u32,
        scope: u32,
        dindex: u32,
        address: &str,
    ) {
        sqlx::query(
            "INSERT INTO transparent_address_accounts(id_taddress, account, scope, dindex, pk, address)
             VALUES (?1, ?2, ?3, ?4, x'00', ?5)",
        )
        .bind(id_taddress)
        .bind(account)
        .bind(scope)
        .bind(dindex)
        .bind(address)
        .execute(&mut *connection)
        .await
        .expect("taddress");
    }

    async fn insert_account(connection: &mut SqliteConnection, dindex: u32) {
        insert_account_with_birth(connection, ACCOUNT, 0, dindex).await;
    }

    pub(crate) async fn insert_account_with_birth(
        connection: &mut SqliteConnection,
        account: u32,
        birth: u32,
        dindex: u32,
    ) {
        sqlx::query(
            "INSERT INTO accounts(id_account, name, aindex, dindex, def_dindex, birth, position,
             use_internal, hidden, saved)
             VALUES (?1, 'test', 0, ?2, ?2, ?3, 0, FALSE, FALSE, TRUE)",
        )
        .bind(account)
        .bind(dindex)
        .bind(birth)
        .execute(&mut *connection)
        .await
        .expect("account");
    }

    async fn insert_transparent_note(
        connection: &mut SqliteConnection,
        id_note: u32,
        value: u64,
        id_taddress: u32,
    ) {
        insert_note(&mut *connection, id_note, 0, 0, 100, value, None).await;
        sqlx::query("UPDATE notes SET taddress = ?2 WHERE id_note = ?1")
            .bind(id_note)
            .bind(id_taddress)
            .execute(&mut *connection)
            .await
            .expect("taddress of note");
    }

    /// Ephemeral row 5 holding a 100_000 note paid by transaction 10, which expires at 150 and,
    /// with `own_input`, spends one of the account's shielded notes. Synced to 200.
    async fn ephemeral_note(connection: &mut SqliteConnection, own_input: bool) {
        insert_account(&mut *connection, 0).await;
        set_sync_height(&mut *connection, 200).await;
        sqlx::query(
            "INSERT INTO transactions(id_tx, txid, height, account, expiry_height)
            VALUES (10, x'0a', 100, ?, 150)",
        )
        .bind(ACCOUNT)
        .execute(&mut *connection)
        .await
        .expect("parent");
        insert_scoped_taddress(&mut *connection, 5, 2, 0, "t1ephemeral").await;
        insert_transparent_note(&mut *connection, 2, 100_000, 5).await;
        sqlx::query("UPDATE notes SET tx = 10 WHERE id_note = 2")
            .execute(&mut *connection)
            .await
            .expect("paid by the parent");
        if own_input {
            insert_note(&mut *connection, 1, 0, 2, 90, 150_000, Some(1)).await;
            sqlx::query(
                "INSERT INTO spends(id_note, height, account, pool, tx, value)
                VALUES (1, 100, ?, 2, 10, -150000)",
            )
            .bind(ACCOUNT)
            .execute(&mut *connection)
            .await
            .expect("own input");
        }
    }

    async fn ephemeral_state(
        connection: &mut SqliteConnection,
        checked_height: Option<u32>,
        released: bool,
    ) {
        sqlx::query(
            "UPDATE transparent_address_accounts SET checked_height = ?, released = ?
            WHERE id_taddress = 5",
        )
        .bind(checked_height)
        .bind(released)
        .execute(connection)
        .await
        .expect("check state");
    }

    /// Transparent value every view offers: available, pending, both spendable bounds and the
    /// planner's candidates.
    async fn offered_transparent(connection: &mut SqliteConnection) -> [u64; 5] {
        let available = calculate_balance_breakdown(&mut *connection, ACCOUNT, 0)
            .await
            .expect("balance")
            .0[0]
            .available;
        let pending = calculate_balance_breakdown(&mut *connection, ACCOUNT, 150)
            .await
            .expect("balance")
            .0[0]
            .value_pending;
        let max = max_spendable(&mut *connection, ACCOUNT).await.expect("max");
        let from_pools = max_spendable_from_pools(
            &Network::Main,
            &mut *connection,
            ACCOUNT,
            PoolMask::from_pool(0),
            0,
        )
        .await
        .expect("max from pools");
        let selectable = crate::pay::plan::fetch_unspent_notes_by_pool(&mut *connection, ACCOUNT)
            .await
            .expect("candidates")[0]
            .iter()
            .map(|note| note.amount)
            .sum();
        [available, pending, max, from_pools, selectable]
    }

    #[tokio::test]
    async fn ephemeral_output_of_own_payment_hidden_until_a_check_above_expiry_or_a_release() {
        for (checked_height, released, visible) in [
            (None, false, false),
            (Some(150), false, false),
            (Some(151), false, true),
            (None, true, true),
        ] {
            let mut connection = memory_db().await;
            ephemeral_note(&mut connection, true).await;
            ephemeral_state(&mut connection, checked_height, released).await;

            let offered = offered_transparent(&mut connection).await;

            let case = format!("checked {checked_height:?}, released {released}: {offered:?}");
            if visible {
                assert_eq!(offered[0], 100_000, "{case}");
                assert!(offered.iter().all(|value| *value > 0), "{case}");
            } else {
                assert_eq!(offered, [0; 5], "{case}");
            }
        }
    }

    #[tokio::test]
    async fn ephemeral_output_of_a_payment_without_details_hidden_as_long_as_any_could_live() {
        for (checked_height, visible) in [(220, false), (221, true)] {
            let mut connection = memory_db().await;
            ephemeral_note(&mut connection, true).await;
            sqlx::query("UPDATE transactions SET expiry_height = NULL")
                .execute(&mut connection)
                .await
                .expect("no details");
            ephemeral_state(&mut connection, Some(checked_height), false).await;

            let offered = offered_transparent(&mut connection).await;

            assert_eq!(offered[0] > 0, visible, "checked {checked_height}");
        }
    }

    #[tokio::test]
    async fn balance_queries_ephemeral_output_owed_to_its_child_count_it_nowhere() {
        let mut connection = memory_db().await;
        ephemeral_note(&mut connection, true).await;

        let by_pool = calculate_balance(&mut connection, ACCOUNT, None)
            .await
            .expect("balance");
        let at_address = transparent_address_balance(&mut connection, ACCOUNT, "t1ephemeral")
            .await
            .expect("address balance");
        let accounts: Vec<u64> = list_accounts(&mut connection, 0)
            .await
            .expect("accounts")
            .into_iter()
            .map(|account| account.balance)
            .collect();

        assert_eq!((by_pool.0, at_address, accounts), (vec![0; 4], 0, vec![0]));
    }

    #[tokio::test]
    async fn transparent_groups_ephemeral_funds_beside_ordinary_ones_are_two_groups() {
        for (ephemeral_value, expected) in [(60_000, 2), (0, 1)] {
            let mut connection = memory_db().await;
            linkable_transparent_notes(&mut connection, ephemeral_value).await;
            sqlx::query("DELETE FROM notes WHERE value = 0")
                .execute(&mut connection)
                .await
                .expect("no ephemeral funds");

            let groups = transparent_groups(&mut connection, ACCOUNT, 0)
                .await
                .expect("groups");

            assert_eq!(groups, expected, "ephemeral {ephemeral_value}");
        }
    }

    #[tokio::test]
    async fn ephemeral_output_without_own_inputs_is_offered_at_once() {
        let mut connection = memory_db().await;
        ephemeral_note(&mut connection, false).await;

        let offered = offered_transparent(&mut connection).await;

        assert_eq!(offered[0], 100_000);
        assert!(offered.iter().all(|value| *value > 0), "{offered:?}");
    }

    /// 30_000 at a receive address and 20_000 at a change address — one group — and
    /// `ephemeral_value` at an ephemeral address, its own group. Synced to 200.
    pub(crate) async fn linkable_transparent_notes(
        connection: &mut SqliteConnection,
        ephemeral_value: u64,
    ) {
        insert_account(&mut *connection, 0).await;
        set_sync_height(&mut *connection, 200).await;
        insert_scoped_taddress(&mut *connection, 1, 0, 0, "t1receive").await;
        insert_scoped_taddress(&mut *connection, 2, 1, 0, "t1change").await;
        insert_scoped_taddress(&mut *connection, 5, 2, 0, "t1ephemeral").await;
        insert_transparent_note(&mut *connection, 1, 30_000, 1).await;
        insert_transparent_note(&mut *connection, 2, 20_000, 2).await;
        insert_transparent_note(&mut *connection, 3, ephemeral_value, 5).await;
    }

    #[tokio::test]
    async fn max_spendable_ephemeral_and_other_transparent_notes_counts_the_largest_group() {
        for (ephemeral_value, expected) in [(60_000, 60_000), (40_000, 50_000)] {
            let mut connection = memory_db().await;
            linkable_transparent_notes(&mut connection, ephemeral_value).await;

            let max = max_spendable(&mut connection, ACCOUNT).await.expect("max");

            assert_eq!(max, expected, "ephemeral {ephemeral_value}");
        }
    }

    #[tokio::test]
    async fn max_spendable_from_pools_ephemeral_and_other_transparent_notes_bounds_the_largest_group(
    ) {
        for (ephemeral_value, group_value, group_inputs) in
            [(60_000, 60_000, 1), (40_000, 50_000, 2)]
        {
            let mut connection = memory_db().await;
            linkable_transparent_notes(&mut connection, ephemeral_value).await;
            let cost = next_block_cost(&Network::Main, &mut connection, ACCOUNT)
                .await
                .expect("cost");

            let max = max_spendable_from_pools(
                &Network::Main,
                &mut connection,
                ACCOUNT,
                PoolMask::from_pool(0),
                0,
            )
            .await
            .expect("max");

            assert_eq!(
                max,
                group_value - (group_inputs + 4) * cost,
                "ephemeral {ephemeral_value}"
            );
        }
    }

    #[tokio::test]
    async fn transparent_address_balance_counts_unspent_notes_of_that_address_only() {
        let mut connection = memory_db().await;
        insert_taddress(&mut connection, 1, "t1first").await;
        insert_taddress(&mut connection, 2, "t1second").await;
        insert_transparent_note(&mut connection, 1, 100, 1).await;
        insert_transparent_note(&mut connection, 2, 30, 1).await;
        insert_transparent_note(&mut connection, 3, 7, 2).await;
        spend_note(&mut connection, 2, 0, 110).await;

        let first = transparent_address_balance(&mut connection, ACCOUNT, "t1first")
            .await
            .expect("balance");
        let second = transparent_address_balance(&mut connection, ACCOUNT, "t1second")
            .await
            .expect("balance");

        assert_eq!(first, 100);
        assert_eq!(second, 7);
    }

    #[tokio::test]
    async fn transparent_address_balance_unknown_address_is_zero() {
        let mut connection = memory_db().await;
        insert_taddress(&mut connection, 1, "t1first").await;
        insert_transparent_note(&mut connection, 1, 100, 1).await;

        let balance = transparent_address_balance(&mut connection, ACCOUNT, "t1other")
            .await
            .expect("balance");

        assert_eq!(balance, 0);
    }

    #[tokio::test]
    async fn transparent_address_balance_ignores_notes_of_another_account() {
        let mut connection = memory_db().await;
        insert_taddress(&mut connection, 1, "t1first").await;
        insert_transparent_note(&mut connection, 1, 100, 1).await;

        let balance = transparent_address_balance(&mut connection, ACCOUNT + 1, "t1first")
            .await
            .expect("balance");

        assert_eq!(balance, 0);
    }

    async fn store_taddress(
        connection: &mut SqliteConnection,
        scope: u32,
        dindex: u32,
        address: &str,
    ) {
        store_account_transparent_addr(
            connection, ACCOUNT, scope, dindex, None, b"pk", address, false,
        )
        .await
        .expect("store");
    }

    #[tokio::test]
    async fn transparent_receive_index_finds_an_own_receive_address() {
        let mut connection = memory_db().await;
        store_taddress(&mut connection, 0, 5, "t1receive").await;
        store_taddress(&mut connection, 1, 3, "t1change").await;

        let receive = transparent_receive_index(&mut connection, ACCOUNT, "t1receive").await;
        let change = transparent_receive_index(&mut connection, ACCOUNT, "t1change").await;

        assert_eq!(receive.expect("index"), Some(5));
        assert_eq!(change.expect("index"), None);
    }

    #[tokio::test]
    async fn transparent_receive_index_of_a_foreign_address_is_none() {
        let mut connection = memory_db().await;
        store_taddress(&mut connection, 0, 5, "t1receive").await;

        let unknown = transparent_receive_index(&mut connection, ACCOUNT, "t1other").await;
        let other_account =
            transparent_receive_index(&mut connection, ACCOUNT + 1, "t1receive").await;

        assert_eq!(unknown.expect("index"), None);
        assert_eq!(other_account.expect("index"), None);
    }

    /// The signal `generate_next_transparent_address` retries on.
    #[tokio::test]
    async fn store_account_transparent_addr_reports_an_index_taken_by_someone_else() {
        let mut connection = memory_db().await;

        let first = store_account_transparent_addr(
            &mut connection,
            ACCOUNT,
            0,
            7,
            None,
            b"pk",
            "t1a",
            false,
        )
        .await
        .expect("first insert");
        let second = store_account_transparent_addr(
            &mut connection,
            ACCOUNT,
            0,
            7,
            None,
            b"pk",
            "t1b",
            false,
        )
        .await
        .expect("second insert");

        assert!(first);
        assert!(!second);
    }

    async fn backfilled_height(connection: &mut SqliteConnection, id_taddress: u32) -> Option<i64> {
        sqlx::query_scalar(
            "SELECT backfilled_height FROM transparent_address_accounts WHERE id_taddress = ?",
        )
        .bind(id_taddress)
        .fetch_one(&mut *connection)
        .await
        .expect("row")
    }

    #[tokio::test]
    async fn transparent_address_row_finds_the_stored_row_by_scope_and_dindex() {
        let mut connection = memory_db().await;
        store_account_transparent_addr(
            &mut connection,
            ACCOUNT,
            1,
            3,
            None,
            b"pk",
            "t1change",
            false,
        )
        .await
        .expect("insert");

        let row = transparent_address_row(&mut connection, ACCOUNT, 1, 3)
            .await
            .expect("query");

        assert_eq!(
            row.map(|(_, address)| address),
            Some("t1change".to_string())
        );
    }

    #[tokio::test]
    async fn transparent_address_row_returns_none_for_an_address_never_stored() {
        let mut connection = memory_db().await;

        let row = transparent_address_row(&mut connection, ACCOUNT, 0, 5)
            .await
            .expect("query");

        assert_eq!(row, None);
    }

    #[tokio::test]
    async fn advance_backfilled_height_lands_from_null_when_covered_from_is_the_birth_height() {
        let mut connection = memory_db().await;
        store_account_transparent_addr(&mut connection, ACCOUNT, 0, 0, None, b"pk", "t1a", false)
            .await
            .expect("insert");
        let (id, _) = transparent_address_row(&mut connection, ACCOUNT, 0, 0)
            .await
            .expect("query")
            .expect("row");

        advance_backfilled_height(&mut connection, ACCOUNT, 100, 0, 0, 100, 200)
            .await
            .expect("advance");

        assert_eq!(backfilled_height(&mut connection, id).await, Some(200));
    }

    /// The recovery path: `reset_sync` clamps the marker to `0`, not `NULL`. Without the
    /// `MAX(marker + 1, birth_height)` floor, `covered_from = birth_height` would be tested
    /// against `marker + 1 = 1` and the account would never be able to recover.
    #[tokio::test]
    async fn advance_backfilled_height_recovers_after_a_reset_using_birth_height_as_the_floor() {
        let mut connection = memory_db().await;
        store_account_transparent_addr(&mut connection, ACCOUNT, 0, 0, None, b"pk", "t1a", false)
            .await
            .expect("insert");
        let (id, _) = transparent_address_row(&mut connection, ACCOUNT, 0, 0)
            .await
            .expect("query")
            .expect("row");
        sqlx::query(
            "UPDATE transparent_address_accounts SET backfilled_height = 0 WHERE id_taddress = ?",
        )
        .bind(id)
        .execute(&mut connection)
        .await
        .expect("simulate reset_sync's clamp to 0");

        advance_backfilled_height(&mut connection, ACCOUNT, 100, 0, 0, 100, 150)
            .await
            .expect("advance");

        assert_eq!(backfilled_height(&mut connection, id).await, Some(150));
    }

    #[tokio::test]
    async fn advance_backfilled_height_refuses_a_claim_that_leaves_a_gap() {
        let mut connection = memory_db().await;
        store_account_transparent_addr(&mut connection, ACCOUNT, 0, 0, None, b"pk", "t1a", false)
            .await
            .expect("insert");
        let (id, _) = transparent_address_row(&mut connection, ACCOUNT, 0, 0)
            .await
            .expect("query")
            .expect("row");
        advance_backfilled_height(&mut connection, ACCOUNT, 100, 0, 0, 100, 200)
            .await
            .expect("first advance");

        // covered_from = 250 leaves [201, 249] unaccounted for.
        advance_backfilled_height(&mut connection, ACCOUNT, 100, 0, 0, 250, 300)
            .await
            .expect("second advance is a silent no-op");

        assert_eq!(backfilled_height(&mut connection, id).await, Some(200));
    }

    #[tokio::test]
    async fn advance_backfilled_height_never_lowers_an_existing_marker() {
        let mut connection = memory_db().await;
        store_account_transparent_addr(&mut connection, ACCOUNT, 0, 0, None, b"pk", "t1a", false)
            .await
            .expect("insert");
        let (id, _) = transparent_address_row(&mut connection, ACCOUNT, 0, 0)
            .await
            .expect("query")
            .expect("row");
        advance_backfilled_height(&mut connection, ACCOUNT, 100, 0, 0, 100, 300)
            .await
            .expect("first advance");

        advance_backfilled_height(&mut connection, ACCOUNT, 100, 0, 0, 100, 250)
            .await
            .expect("second advance is a silent no-op");

        assert_eq!(backfilled_height(&mut connection, id).await, Some(300));
    }

    #[tokio::test]
    async fn transparent_addresses_to_scan_takes_the_newest_of_each_scope() {
        let mut connection = memory_db().await;
        insert_account(&mut connection, 0).await;
        insert_scoped_taddress(&mut connection, 1, 0, 0, "t1default").await;
        insert_scoped_taddress(&mut connection, 2, 0, 1, "t1receive").await;
        insert_scoped_taddress(&mut connection, 3, 1, 0, "t1change").await;

        let scanned = transparent_addresses_to_scan(&mut connection, ACCOUNT, 100)
            .await
            .expect("addresses");

        let addresses: Vec<&str> = scanned.iter().map(|(_, a)| a.as_str()).collect();
        assert_eq!(addresses, vec!["t1default", "t1receive", "t1change"]);
    }

    /// The account's own address is the one that must never be dropped from a short window.
    #[tokio::test]
    async fn transparent_addresses_to_scan_scans_the_default_address_first() {
        let mut connection = memory_db().await;
        insert_account(&mut connection, 0).await;
        insert_scoped_taddress(&mut connection, 1, 0, 0, "t1default").await;
        insert_scoped_taddress(&mut connection, 2, 0, 1, "t1one").await;
        insert_scoped_taddress(&mut connection, 3, 1, 0, "t1change").await;

        let scanned = transparent_addresses_to_scan(&mut connection, ACCOUNT, 100)
            .await
            .expect("addresses");

        assert_eq!(scanned.first().map(|(_, a)| a.as_str()), Some("t1default"));
    }

    /// A receive address is handed to a payer, who can pay it at any later time, so no number of
    /// newer addresses may push it out of the scan set.
    #[tokio::test]
    async fn transparent_addresses_to_scan_keeps_every_issued_receive_address() {
        let mut connection = memory_db().await;
        insert_account(&mut connection, 0).await;
        insert_scoped_taddress(&mut connection, 1, 0, 0, "t1default").await;
        for dindex in 1..=3 {
            insert_scoped_taddress(
                &mut connection,
                dindex + 1,
                0,
                dindex,
                &format!("t1one{dindex}"),
            )
            .await;
        }

        let scanned = transparent_addresses_to_scan(&mut connection, ACCOUNT, 2)
            .await
            .expect("addresses");

        let addresses: Vec<&str> = scanned.iter().map(|(_, a)| a.as_str()).collect();
        assert_eq!(
            addresses,
            vec!["t1default", "t1one3", "t1one2", "t1one1"],
            "no receive address may be dropped, whatever the limit"
        );
    }

    #[tokio::test]
    async fn transparent_addresses_to_scan_scans_the_default_before_older_receive_addresses() {
        let mut connection = memory_db().await;
        insert_account(&mut connection, 1).await;
        insert_scoped_taddress(&mut connection, 1, 0, 0, "t1old").await;
        insert_scoped_taddress(&mut connection, 2, 0, 1, "t1default").await;
        insert_scoped_taddress(&mut connection, 3, 0, 2, "t1one").await;

        let scanned = transparent_addresses_to_scan(&mut connection, ACCOUNT, 2)
            .await
            .expect("addresses");

        let addresses: Vec<&str> = scanned.iter().map(|(_, a)| a.as_str()).collect();
        assert_eq!(addresses, vec!["t1default", "t1one", "t1old"]);
    }

    /// Change addresses stay bounded: they are internal, and only a spend can create one.
    #[tokio::test]
    async fn transparent_addresses_to_scan_bounds_the_change_window() {
        let mut connection = memory_db().await;
        insert_account(&mut connection, 0).await;
        insert_scoped_taddress(&mut connection, 1, 0, 0, "t1default").await;
        for dindex in 0..=2 {
            insert_scoped_taddress(
                &mut connection,
                dindex + 2,
                1,
                dindex,
                &format!("t1change{dindex}"),
            )
            .await;
        }

        let scanned = transparent_addresses_to_scan(&mut connection, ACCOUNT, 2)
            .await
            .expect("addresses");

        let addresses: Vec<&str> = scanned.iter().map(|(_, a)| a.as_str()).collect();
        assert_eq!(addresses, vec!["t1default", "t1change2", "t1change1"]);
    }

    /// A change address old enough to fall out of the newest-`limit` window must still be
    /// scanned while it holds money nobody has spent yet, and must not appear twice when it is
    /// also inside the window.
    #[tokio::test]
    async fn transparent_addresses_to_scan_returns_an_old_change_address_with_an_unspent_note() {
        let mut connection = memory_db().await;
        insert_account(&mut connection, 0).await;
        insert_scoped_taddress(&mut connection, 1, 0, 0, "t1default").await;
        for dindex in 0..=5 {
            insert_scoped_taddress(
                &mut connection,
                dindex + 2,
                1,
                dindex,
                &format!("t1change{dindex}"),
            )
            .await;
        }
        insert_transparent_note(&mut connection, 1, 500, 2).await; // t1change0: outside the newest-2 window
        insert_transparent_note(&mut connection, 2, 700, 7).await; // t1change5: inside the newest-2 window

        let scanned = transparent_addresses_to_scan(&mut connection, ACCOUNT, 2)
            .await
            .expect("addresses");

        let addresses: Vec<&str> = scanned.iter().map(|(_, a)| a.as_str()).collect();
        assert!(
            addresses.contains(&"t1change0"),
            "a funded address outside the window must still be scanned: {addresses:?}"
        );
        for address in ["t1change0", "t1change5"] {
            assert_eq!(
                addresses.iter().filter(|a| **a == address).count(),
                1,
                "{address} must not be duplicated: {addresses:?}"
            );
        }
    }

    /// The trim deletes the note but owes the catch-up for it in the same transaction, so the
    /// `owed` branch keeps returning the address until a sync has paid that debt.
    #[tokio::test]
    async fn transparent_addresses_to_scan_keeps_an_old_change_address_the_trim_re_owed() {
        let mut connection = memory_db().await;
        insert_account(&mut connection, 0).await;
        insert_scoped_taddress(&mut connection, 1, 0, 0, "t1default").await;
        for dindex in 0..=5 {
            insert_scoped_taddress(
                &mut connection,
                dindex + 2,
                1,
                dindex,
                &format!("t1change{dindex}"),
            )
            .await;
        }
        insert_transparent_note(&mut connection, 1, 500, 2).await; // t1change0: outside the newest-2 window

        crate::sync::trim_sync_data(&mut connection, ACCOUNT, 50)
            .await
            .expect("trim");

        let scanned = transparent_addresses_to_scan(&mut connection, ACCOUNT, 2)
            .await
            .expect("addresses");

        let addresses: Vec<&str> = scanned.iter().map(|(_, a)| a.as_str()).collect();
        assert!(
            addresses.contains(&"t1change0"),
            "the trim owed the catch-up for the note it deleted: {addresses:?}"
        );
        assert_eq!(
            catch_up_owed_through(&mut connection, 2)
                .await
                .expect("debt"),
            Some(100),
            "owed through the deleted note's height"
        );
    }

    /// The flag is what survives the trim of the notes, so it has to count where "used" is decided.
    #[tokio::test]
    async fn transparent_address_is_used_counts_a_seen_used_row_without_notes() {
        let mut connection = memory_db().await;
        insert_account(&mut connection, 0).await;
        insert_scoped_taddress(&mut connection, 1, 0, 0, "t1seen").await;
        insert_scoped_taddress(&mut connection, 2, 0, 1, "t1never").await;
        sqlx::query(
            "UPDATE transparent_address_accounts SET seen_used = TRUE WHERE id_taddress = 1",
        )
        .execute(&mut connection)
        .await
        .expect("flag");

        assert!(
            transparent_address_is_used(&mut connection, ACCOUNT, "t1seen")
                .await
                .expect("used")
        );
        assert!(
            !transparent_address_is_used(&mut connection, ACCOUNT, "t1never")
                .await
                .expect("used")
        );
    }

    #[tokio::test]
    async fn highest_used_receive_dindex_skips_an_unused_row_that_highest_stored_dindex_counts() {
        let mut connection = memory_db().await;
        insert_account(&mut connection, 0).await;
        insert_scoped_taddress(&mut connection, 1, 0, 0, "t1paid").await;
        insert_scoped_taddress(&mut connection, 2, 0, 1, "t1seen").await;
        insert_scoped_taddress(&mut connection, 3, 0, 2, "t1unused").await;
        insert_scoped_taddress(&mut connection, 4, 1, 7, "t1change").await;
        insert_transparent_note(&mut connection, 1, 100, 1).await;
        insert_transparent_note(&mut connection, 2, 100, 4).await;
        sqlx::query(
            "UPDATE transparent_address_accounts SET seen_used = TRUE WHERE id_taddress = 2",
        )
        .execute(&mut connection)
        .await
        .expect("flag");

        assert_eq!(
            highest_stored_dindex(&mut connection, ACCOUNT, 0)
                .await
                .expect("stored"),
            Some(2)
        );
        assert_eq!(
            highest_used_receive_dindex(&mut connection, ACCOUNT)
                .await
                .expect("used"),
            Some(1)
        );
    }

    #[tokio::test]
    async fn highest_used_receive_dindex_without_history_is_none() {
        let mut connection = memory_db().await;
        insert_account(&mut connection, 0).await;
        insert_scoped_taddress(&mut connection, 1, 0, 0, "t1unused").await;

        assert_eq!(
            highest_used_receive_dindex(&mut connection, ACCOUNT)
                .await
                .expect("used"),
            None
        );
    }

    #[tokio::test]
    async fn count_used_transparent_addresses_counts_both_scopes_inside_the_range_only() {
        let mut connection = memory_db().await;
        insert_account(&mut connection, 0).await;
        insert_scoped_taddress(&mut connection, 1, 0, 4, "t1below").await;
        insert_scoped_taddress(&mut connection, 2, 0, 5, "t1first").await;
        insert_scoped_taddress(&mut connection, 3, 1, 9, "t1change").await;
        insert_scoped_taddress(&mut connection, 4, 0, 8, "t1unused").await;
        insert_scoped_taddress(&mut connection, 5, 0, 10, "t1end").await;
        for (id_note, id_taddress) in [(1, 1), (2, 2), (3, 3), (4, 5)] {
            insert_transparent_note(&mut connection, id_note, 100, id_taddress).await;
        }
        spend_note(&mut connection, 2, 0, 110).await;

        assert_eq!(
            count_used_transparent_addresses(&mut connection, ACCOUNT, 5, 10)
                .await
                .expect("count"),
            2
        );
    }

    #[tokio::test]
    async fn count_used_transparent_addresses_used_ephemeral_row_is_not_counted() {
        let mut connection = memory_db().await;
        insert_account(&mut connection, 0).await;
        insert_scoped_taddress(&mut connection, 1, 0, 5, "t1receive").await;
        insert_scoped_taddress(&mut connection, 2, 2, 6, "t1ephemeral").await;
        insert_transparent_note(&mut connection, 1, 100, 1).await;
        insert_transparent_note(&mut connection, 2, 100, 2).await;

        assert_eq!(
            count_used_transparent_addresses(&mut connection, ACCOUNT, 5, 10)
                .await
                .expect("count"),
            1
        );
    }

    #[tokio::test]
    async fn transparent_addresses_to_scan_never_lists_an_ephemeral_address() {
        let mut connection = memory_db().await;
        insert_account(&mut connection, 0).await;
        insert_scoped_taddress(&mut connection, 1, 0, 0, "t1receive").await;
        insert_scoped_taddress(&mut connection, 2, 2, 0, "t1ephemeral").await;
        insert_transparent_note(&mut connection, 1, 100, 2).await;
        raise_catch_up_debt(&mut connection, 2, 100)
            .await
            .expect("debt");

        let scanned = transparent_addresses_to_scan(&mut connection, ACCOUNT, 10)
            .await
            .expect("scan set");

        assert_eq!(scanned, vec![(1, "t1receive".to_string())]);
    }

    async fn coverage(connection: &mut SqliteConnection, account: u32) -> TransparentCoverage {
        read_transparent_coverage(connection, account)
            .await
            .expect("coverage record")
    }

    #[tokio::test]
    async fn trim_sync_data_bumps_the_transparent_trim_counter() {
        let mut connection = memory_db().await;
        insert_account(&mut connection, 0).await;
        insert_taddress(&mut connection, 1, "t1used").await;
        insert_transparent_note(&mut connection, 1, 500, 1).await;
        let before = coverage(&mut connection, ACCOUNT).await.trim;

        crate::sync::trim_sync_data(&mut connection, ACCOUNT, 50)
            .await
            .expect("trim");

        assert_eq!(coverage(&mut connection, ACCOUNT).await.trim, before + 1);
    }

    #[tokio::test]
    async fn reset_sync_bumps_the_transparent_trim_counter() {
        let mut connection = memory_db().await;
        insert_account(&mut connection, 0).await;
        insert_taddress(&mut connection, 1, "t1used").await;
        insert_transparent_note(&mut connection, 1, 500, 1).await;
        let before = coverage(&mut connection, ACCOUNT).await.trim;

        crate::account::reset_sync(&Network::Main, &mut connection, ACCOUNT)
            .await
            .expect("reset");

        assert_eq!(coverage(&mut connection, ACCOUNT).await.trim, before + 1);
    }

    #[tokio::test]
    async fn recover_from_partial_sync_on_a_synced_wallet_leaves_the_trim_counter_alone() {
        let mut connection = memory_db().await;
        insert_account(&mut connection, 0).await;
        set_sync_height(&mut connection, 100).await;
        insert_taddress(&mut connection, 1, "t1used").await;
        insert_transparent_note(&mut connection, 1, 500, 1).await;

        crate::sync::recover_from_partial_sync(&mut connection, &[ACCOUNT])
            .await
            .expect("recover");

        assert_eq!(
            coverage(&mut connection, ACCOUNT).await.trim,
            0,
            "a pass that deletes nothing must not expire every certification in the wallet"
        );
    }

    #[tokio::test]
    async fn a_narrower_walk_after_a_deep_one_keeps_the_recorded_gap() {
        let mut connection = memory_db().await;
        insert_account(&mut connection, 0).await;
        insert_taddress(&mut connection, 1, "t1used").await;
        insert_transparent_note(&mut connection, 1, 500, 1).await;
        write_transparent_coverage(&mut connection, ACCOUNT, 500)
            .await
            .expect("deep walk");
        crate::sync::trim_sync_data(&mut connection, ACCOUNT, 50)
            .await
            .expect("trim");

        write_transparent_coverage(&mut connection, ACCOUNT, 20)
            .await
            .expect("narrow walk");

        let coverage = coverage(&mut connection, ACCOUNT).await;
        assert_eq!(coverage.gap, 500, "a walk never un-discovers an address");
        assert!(
            coverage.certified,
            "the narrower walk still refreshes the trim stamp"
        );
    }

    async fn stored_account(connection: &mut SqliteConnection, name: &str) -> u32 {
        store_account_metadata(connection, name, &None, &None, 0, false, false, true)
            .await
            .expect("account")
    }

    #[tokio::test]
    async fn delete_account_clears_the_transparent_coverage_record() {
        let mut connection = memory_db().await;
        let account = stored_account(&mut connection, "first").await;
        write_transparent_coverage(&mut connection, account, 100)
            .await
            .expect("completed walk");
        assert!(coverage(&mut connection, account).await.certified);

        delete_account(&mut connection, account)
            .await
            .expect("delete");
        let reused = stored_account(&mut connection, "second").await;

        assert_eq!(reused, account, "account ids are reused");
        assert!(
            !coverage(&mut connection, reused).await.certified,
            "a new account must not inherit the deleted account's certification"
        );
    }

    async fn use_internal_of(connection: &mut SqliteConnection, account: u32) -> bool {
        sqlx::query_scalar("SELECT use_internal FROM accounts WHERE id_account = ?1")
            .bind(account)
            .fetch_one(connection)
            .await
            .expect("use_internal")
    }

    #[tokio::test]
    async fn create_schema_migrates_legacy_accounts_to_internal_scope() {
        let mut connection = memory_db().await;
        insert_account(&mut connection, 0).await;
        assert!(!use_internal_of(&mut connection, ACCOUNT).await);

        create_schema(&mut connection).await.expect("re-open");
        assert!(use_internal_of(&mut connection, ACCOUNT).await);

        create_schema(&mut connection).await.expect("re-open again");
        assert!(use_internal_of(&mut connection, ACCOUNT).await);
    }

    pub(crate) async fn delete_note(connection: &mut SqliteConnection, id_note: u32) {
        sqlx::query("DELETE FROM notes WHERE id_note = ?1")
            .bind(id_note)
            .execute(connection)
            .await
            .expect("delete note");
    }

    /// The reservation a prepared-but-not-yet-broadcast transaction holds on a note.
    async fn reserve_note(connection: &mut SqliteConnection, id_note: u32) {
        sqlx::query(
            "INSERT INTO pending_spend_inputs(account, nullifier, owner_txid, expiry_height)
             VALUES (?1, ?2, ?3, 0)",
        )
        .bind(ACCOUNT)
        .bind(id_note.to_le_bytes().to_vec())
        .bind(vec![0u8; 32])
        .execute(connection)
        .await
        .expect("reservation");
    }

    async fn lock_note(connection: &mut SqliteConnection, id_note: u32) {
        sqlx::query("UPDATE notes SET locked = TRUE WHERE id_note = ?1")
            .bind(id_note)
            .execute(connection)
            .await
            .expect("lock");
    }

    const T: PoolMask = PoolMask(0b0001);
    const S: PoolMask = PoolMask(0b0010);
    const OI: PoolMask = PoolMask(0b1100);

    #[tokio::test]
    async fn max_spendable_from_pools_mask_excludes_notes_of_other_pools() {
        let mut connection = memory_db().await;
        set_sync_height(&mut connection, 100).await;
        insert_note(&mut connection, 1, 0, 0, 80, 100_000, None).await;
        insert_note(&mut connection, 2, 0, 1, 80, 900_000, Some(0)).await;

        let max = max_spendable_from_pools(&Network::Main, &mut connection, ACCOUNT, T, 10)
            .await
            .expect("max");

        assert_eq!(max, 100_000 - 25_000);
    }

    #[tokio::test]
    async fn max_spendable_from_pools_transparent_pool_charges_one_action_per_note() {
        let mut connection = memory_db().await;
        set_sync_height(&mut connection, 100).await;
        for id in 1..=3u32 {
            insert_note(&mut connection, id, 0, 0, 80, 100_000, None).await;
        }

        let max = max_spendable_from_pools(&Network::Main, &mut connection, ACCOUNT, T, 10)
            .await
            .expect("max");

        assert_eq!(max, 300_000 - 35_000);
    }

    #[tokio::test]
    async fn max_spendable_from_pools_shielded_pool_pads_to_two_actions() {
        let mut connection = memory_db().await;
        set_sync_height(&mut connection, 100).await;
        insert_note(&mut connection, 1, 0, 1, 80, 100_000, Some(0)).await;

        let max = max_spendable_from_pools(&Network::Main, &mut connection, ACCOUNT, S, 10)
            .await
            .expect("max");

        assert_eq!(max, 100_000 - 30_000);
    }

    #[tokio::test]
    async fn max_spendable_from_pools_two_shielded_pools_pad_independently() {
        let mut connection = memory_db().await;
        set_sync_height(&mut connection, 100).await;
        insert_note(&mut connection, 1, 0, 2, 80, 100_000, Some(0)).await;
        insert_note(&mut connection, 2, 0, 3, 80, 200_000, Some(0)).await;

        let max = max_spendable_from_pools(&Network::Main, &mut connection, ACCOUNT, OI, 10)
            .await
            .expect("max");

        assert_eq!(max, 300_000 - 40_000);
    }

    #[tokio::test]
    async fn max_spendable_from_pools_dust_notes_add_neither_value_nor_action() {
        let mut connection = memory_db().await;
        set_sync_height(&mut connection, 100).await;
        insert_note(&mut connection, 1, 0, 1, 80, 100_000, Some(0)).await;
        insert_note(
            &mut connection,
            2,
            0,
            1,
            80,
            LEGACY_COST_PER_ACTION - 1,
            Some(0),
        )
        .await;

        let max = max_spendable_from_pools(&Network::Main, &mut connection, ACCOUNT, S, 10)
            .await
            .expect("max");

        assert_eq!(max, 100_000 - 30_000);
    }

    #[tokio::test]
    async fn max_spendable_from_pools_note_worth_exactly_one_action_is_not_dust() {
        let mut connection = memory_db().await;
        set_sync_height(&mut connection, 100).await;
        insert_note(&mut connection, 1, 0, 1, 80, 100_000, Some(0)).await;
        insert_note(
            &mut connection,
            2,
            0,
            1,
            80,
            LEGACY_COST_PER_ACTION,
            Some(0),
        )
        .await;

        let max = max_spendable_from_pools(&Network::Main, &mut connection, ACCOUNT, S, 10)
            .await
            .expect("max");

        assert_eq!(max, 105_000 - 30_000);
    }

    #[tokio::test]
    async fn max_spendable_from_pools_fee_bound_above_available_returns_zero() {
        let mut connection = memory_db().await;
        set_sync_height(&mut connection, 100).await;
        insert_note(&mut connection, 1, 0, 0, 80, LEGACY_COST_PER_ACTION, None).await;

        let max = max_spendable_from_pools(&Network::Main, &mut connection, ACCOUNT, T, 10)
            .await
            .expect("max");

        assert_eq!(max, 0);
    }

    #[tokio::test]
    async fn max_spendable_from_pools_dust_floor_and_fee_follow_the_next_block() {
        // (sync height, value above the floor, actions counted with the four extra, cost)
        let cases = [
            (3_589_998, 1_005_000, 6, 5_000),
            (3_589_999, 1_010_999, 8, 1_000),
        ];
        for (sync_height, kept, actions, cost) in cases {
            let mut connection = memory_db().await;
            for (id, value) in [(1, 1_000_000), (2, 999), (3, 1_000), (4, 4_999), (5, 5_000)] {
                insert_note(&mut connection, id, 0, 0, 80, value, None).await;
            }
            set_sync_height(&mut connection, sync_height).await;

            let max = max_spendable_from_pools(&Network::Main, &mut connection, ACCOUNT, T, 10)
                .await
                .expect("max");

            assert_eq!(max, kept - actions * cost, "sync height {sync_height}");
        }
    }

    #[tokio::test]
    async fn max_spendable_from_pools_empty_account_returns_zero() {
        let mut connection = memory_db().await;
        set_sync_height(&mut connection, 100).await;

        let max = max_spendable_from_pools(&Network::Main, &mut connection, ACCOUNT, S, 10)
            .await
            .expect("max");

        assert_eq!(max, 0);
    }

    #[tokio::test]
    async fn max_spendable_from_pools_note_reserved_by_a_pending_spend_is_ignored() {
        let mut connection = memory_db().await;
        set_sync_height(&mut connection, 100).await;
        insert_note(&mut connection, 1, 0, 0, 80, 100_000, None).await;
        insert_note(&mut connection, 2, 0, 0, 80, 500_000, None).await;
        reserve_note(&mut connection, 2).await;

        let max = max_spendable_from_pools(&Network::Main, &mut connection, ACCOUNT, T, 10)
            .await
            .expect("max");

        assert_eq!(max, 100_000 - 25_000);
    }

    #[tokio::test]
    async fn max_spendable_from_pools_wallet_of_only_dust_returns_zero() {
        let mut connection = memory_db().await;
        set_sync_height(&mut connection, 100).await;
        for id in 1..=4u32 {
            insert_note(
                &mut connection,
                id,
                0,
                1,
                80,
                LEGACY_COST_PER_ACTION - 1,
                Some(0),
            )
            .await;
        }

        let max = max_spendable_from_pools(&Network::Main, &mut connection, ACCOUNT, S, 10)
            .await
            .expect("max");

        assert_eq!(max, 0);
    }

    #[tokio::test]
    async fn max_spendable_from_pools_unconfirmed_locked_and_spent_notes_are_ignored() {
        let mut connection = memory_db().await;
        set_sync_height(&mut connection, 100).await;
        insert_note(&mut connection, 1, 0, 0, 80, 100_000, None).await;
        insert_note(&mut connection, 2, 0, 0, 95, 500_000, None).await;
        insert_note(&mut connection, 3, 0, 0, 80, 500_000, None).await;
        insert_note(&mut connection, 4, 0, 0, 80, 500_000, None).await;
        lock_note(&mut connection, 3).await;
        spend_note(&mut connection, 4, 0, 99).await;

        let max = max_spendable_from_pools(&Network::Main, &mut connection, ACCOUNT, T, 10)
            .await
            .expect("max");

        assert_eq!(max, 75_000);
    }
}
