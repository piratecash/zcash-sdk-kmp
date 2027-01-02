//! What crosses the bridge as JSON.
//!
//! Defined here rather than derived on rlz's own types: those carry `seed`, `passphrase` and the
//! account icon, none of which the Kotlin API needs and the first two of which must never leave
//! the native side at all.

use rlz::api::account::{Account, Addresses, Receivers, Tx};
use rlz::api::coin::{DatabaseStats, PoolStats};
use rlz::api::mempool::{MempoolAmount, MempoolMsg, MempoolNote};
use rlz::api::migrate::{MigrationEvent, MigrationStatus};
use rlz::api::network::ServerProbe;
use rlz::api::pay::MaxSendable;
use rlz::details::MissingReason;
use rlz::net::{BroadcastOutcome, BroadcastStatus, NetworkStats};
use rlz::pay::delivery::SendSummary;
use rlz::pay::{Recipient, TxPlan, TxPlanIn, TxPlanOut};
use serde::{Deserialize, Serialize};

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountDto {
    pub id: u32,
    pub name: String,
    pub birth: u32,
    pub aindex: u32,
    pub dindex: u32,
    pub position: u8,
    pub hidden: bool,
    pub enabled: bool,
    pub internal: bool,
    pub hw: u8,
    pub height: u32,
    pub time: u32,
    pub balance: u64,
}

impl From<&Account> for AccountDto {
    fn from(a: &Account) -> Self {
        AccountDto {
            id: a.id,
            name: a.name.clone(),
            birth: a.birth,
            aindex: a.aindex,
            dindex: a.dindex,
            position: a.position,
            hidden: a.hidden,
            enabled: a.enabled,
            internal: a.internal,
            hw: a.hw,
            height: a.height,
            time: a.time,
            balance: a.balance,
        }
    }
}

/// Every field is optional: an account without a given pool is a normal result, not an error.
#[derive(Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AddressesDto {
    pub unified: Option<String>,
    pub sapling: Option<String>,
    pub orchard: Option<String>,
    pub transparent: Option<String>,
    pub diversifier_index: u32,
    pub post_quantum: Option<String>,
}

impl AddressesDto {
    pub fn new(unified: String, receivers: Receivers, diversifier_index: u32) -> Self {
        AddressesDto {
            unified: unified_to_show(&receivers.oaddr, Some(unified)),
            sapling: receivers.saddr,
            orchard: receivers.oaddr,
            transparent: receivers.taddr,
            diversifier_index,
            post_quantum: None,
        }
    }
}

/// ZIP 219 asks new unified addresses to leave the closed Sapling pool out, so a key with Orchard
/// shows that receiver alone; any other key keeps the address it has.
fn unified_to_show(orchard: &Option<String>, full: Option<String>) -> Option<String> {
    orchard.clone().or(full)
}

impl From<Addresses> for AddressesDto {
    fn from(addresses: Addresses) -> Self {
        AddressesDto {
            unified: unified_to_show(&addresses.oaddr, addresses.ua),
            sapling: addresses.saddr,
            orchard: addresses.oaddr,
            transparent: addresses.taddr,
            diversifier_index: addresses.diversifier_index,
            post_quantum: None,
        }
    }
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecipientDto {
    pub address: String,
    pub amount: u64,
    pub pools: Option<u8>,
    pub memo: Option<String>,
    pub op_return: Option<String>,
}

/// ZSA fields (`asset_base`, `asset_name`, `price`, `memo_bytes`) are not exposed to Kotlin
/// yet, so `Recipient::default()` fills them.
impl From<RecipientDto> for Recipient {
    fn from(dto: RecipientDto) -> Self {
        Recipient {
            address: dto.address,
            amount: dto.amount,
            pools: dto.pools,
            user_memo: dto.memo,
            op_return: dto.op_return,
            ..Recipient::default()
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TxPlanDto {
    pub height: u32,
    pub inputs: Vec<TxPlanInDto>,
    pub outputs: Vec<TxPlanOutDto>,
    pub fee: u64,
    pub can_sign: bool,
    pub can_broadcast: bool,
    pub steps: u8,
    pub op_return: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TxPlanInDto {
    pub pool: u8,
    pub amount: Option<u64>,
    pub asset_name: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TxPlanOutDto {
    pub pool: u8,
    pub amount: u64,
    pub address: String,
    pub asset_name: String,
}

impl From<TxPlan> for TxPlanDto {
    fn from(plan: TxPlan) -> Self {
        TxPlanDto {
            height: plan.height,
            inputs: plan.inputs.into_iter().map(TxPlanInDto::from).collect(),
            outputs: plan.outputs.into_iter().map(TxPlanOutDto::from).collect(),
            fee: plan.fee,
            can_sign: plan.can_sign,
            can_broadcast: plan.can_broadcast,
            steps: plan.steps,
            op_return: plan.op_return,
        }
    }
}

impl From<TxPlanIn> for TxPlanInDto {
    fn from(input: TxPlanIn) -> Self {
        TxPlanInDto {
            pool: input.pool,
            amount: input.amount,
            asset_name: input.asset_name,
        }
    }
}

impl From<TxPlanOut> for TxPlanOutDto {
    fn from(output: TxPlanOut) -> Self {
        TxPlanOutDto {
            pool: output.pool,
            amount: output.amount,
            address: output.address,
            asset_name: output.asset_name,
        }
    }
}

/// `txid` is hex of the byte-reversed hash — the order block explorers and users expect.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TxDto {
    pub id: u32,
    pub txid: String,
    pub height: u32,
    pub time: u32,
    pub value: i64,
    pub memo: Option<String>,
    pub fee: u64,
    pub total_received: u64,
    pub is_change: bool,
    pub recipient: Option<String>,
    pub pool_values: Vec<PoolValueDto>,
    pub failed: bool,
    pub missing_details: Option<MissingDetailsDto>,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum MissingDetailsDto {
    NotFetchedYet,
    Failed,
    PublicOnly,
    RecipientPublicOnly,
}

impl From<MissingReason> for MissingDetailsDto {
    fn from(reason: MissingReason) -> Self {
        match reason {
            MissingReason::NotFetchedYet => Self::NotFetchedYet,
            MissingReason::Failed => Self::Failed,
            MissingReason::PublicOnly => Self::PublicOnly,
            MissingReason::RecipientPublicOnly => Self::RecipientPublicOnly,
        }
    }
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
pub struct PoolValueDto {
    pub pool: u8,
    pub value: i64,
}

impl From<&Tx> for TxDto {
    fn from(t: &Tx) -> Self {
        TxDto {
            id: t.id,
            txid: t.txid.iter().rev().fold(
                String::with_capacity(t.txid.len() * 2),
                |mut acc, b| {
                    acc.push_str(&format!("{:02x}", b));
                    acc
                },
            ),
            height: t.height,
            time: t.time,
            value: t.value,
            memo: t.memo.clone(),
            fee: t.fee,
            total_received: t.total_received,
            is_change: t.is_change,
            recipient: t.recipient.clone(),
            pool_values: t
                .pool_values
                .iter()
                .map(|&(pool, value)| PoolValueDto { pool, value })
                .collect(),
            failed: t.failed,
            missing_details: t.missing_details.map(MissingDetailsDto::from),
        }
    }
}

/// The node's verdict on a broadcast. `errorCode` 0 means accepted and `message` is the txid; a
/// `queued` send is kept and resent, and `message` is its txid too.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BroadcastResultDto {
    pub error_code: i32,
    pub message: String,
    pub inputs_released: bool,
    pub status: BroadcastStatusDto,
    pub sapling_frozen: bool,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum BroadcastStatusDto {
    Accepted,
    Queued,
    Rejected,
}

impl From<BroadcastOutcome> for BroadcastResultDto {
    fn from(outcome: BroadcastOutcome) -> Self {
        BroadcastResultDto {
            error_code: outcome.error_code,
            message: outcome.message,
            inputs_released: outcome.inputs_released,
            status: match outcome.status {
                BroadcastStatus::Accepted => BroadcastStatusDto::Accepted,
                BroadcastStatus::Queued => BroadcastStatusDto::Queued,
                BroadcastStatus::Rejected => BroadcastStatusDto::Rejected,
            },
            sapling_frozen: outcome.sapling_frozen,
        }
    }
}

/// Who a send pays and the amount they receive as signed.
#[derive(Debug, Deserialize)]
pub struct SendSummaryDto {
    pub recipients: Vec<String>,
    pub amount: u64,
}

impl From<SendSummaryDto> for SendSummary {
    fn from(dto: SendSummaryDto) -> Self {
        SendSummary {
            recipients: dto.recipients,
            amount: dto.amount,
        }
    }
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MaxSendableDto {
    pub amount: u64,
    pub fee: u64,
    pub limited_by_size: bool,
    pub source_pools: Option<u8>,
}

impl From<MaxSendable> for MaxSendableDto {
    fn from(max: MaxSendable) -> Self {
        MaxSendableDto {
            amount: max.amount,
            fee: max.fee,
            limited_by_size: max.limited_by_size,
            source_pools: max.source_pools,
        }
    }
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DatabaseStatsDto {
    pub opens: u64,
    pub native_cantopen: u64,
    pub cantopen_failures: u64,
    pub recovered_by_retry: u64,
    pub last_error: Option<String>,
    pub recent: Vec<String>,
    pub last_seq: u64,
    pub pools: Vec<PoolStatsDto>,
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PoolStatsDto {
    pub id: u64,
    pub path: String,
    pub size: u32,
    pub idle: usize,
}

impl From<PoolStats> for PoolStatsDto {
    fn from(stats: PoolStats) -> Self {
        PoolStatsDto {
            id: stats.id,
            path: stats.path,
            size: stats.size,
            idle: stats.idle,
        }
    }
}

impl From<DatabaseStats> for DatabaseStatsDto {
    fn from(stats: DatabaseStats) -> Self {
        DatabaseStatsDto {
            opens: stats.opens,
            native_cantopen: stats.native_cantopen,
            cantopen_failures: stats.cantopen_failures,
            recovered_by_retry: stats.recovered_by_retry,
            last_error: stats.last_error,
            recent: stats.recent,
            last_seq: stats.last_seq,
            pools: stats.pools.into_iter().map(PoolStatsDto::from).collect(),
        }
    }
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkStatsDto {
    pub stream_breaks: u64,
    pub stream_resumed: u64,
}

impl From<NetworkStats> for NetworkStatsDto {
    fn from(stats: NetworkStats) -> Self {
        NetworkStatsDto {
            stream_breaks: stats.stream_breaks,
            stream_resumed: stats.stream_resumed,
        }
    }
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerProbeDto {
    pub chain_name: String,
    pub sapling_activation_height: u64,
    pub consensus_branch_id: String,
    pub block_height: u64,
    pub estimated_height: u64,
    pub branch_id_matches: bool,
    pub info_ms: u64,
    pub range_ms: u64,
    pub range_blocks_received: u32,
    pub latest_height: u32,
}

impl From<ServerProbe> for ServerProbeDto {
    fn from(probe: ServerProbe) -> Self {
        ServerProbeDto {
            chain_name: probe.chain_name,
            sapling_activation_height: probe.sapling_activation_height,
            consensus_branch_id: probe.consensus_branch_id,
            block_height: probe.block_height,
            estimated_height: probe.estimated_height,
            branch_id_matches: probe.branch_id_matches,
            info_ms: probe.info_ms,
            range_ms: probe.range_ms,
            range_blocks_received: probe.range_blocks_received,
            latest_height: probe.latest_height,
        }
    }
}

/// The net value an unconfirmed transaction moves for one account, in zatoshi.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MempoolAmountDto {
    pub account: u32,
    pub value: i64,
}

impl From<&MempoolAmount> for MempoolAmountDto {
    fn from(a: &MempoolAmount) -> Self {
        MempoolAmountDto {
            account: a.account,
            value: a.value,
        }
    }
}

/// What an ephemeral history row is built from; rlz's remaining note fields stay native detail.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MempoolNoteDto {
    pub account: u32,
    pub value: i64,
    pub pool: u8,
    pub memo: Option<String>,
}

impl From<&MempoolNote> for MempoolNoteDto {
    fn from(n: &MempoolNote) -> Self {
        MempoolNoteDto {
            account: n.account,
            value: n.value,
            pool: n.pool,
            memo: n.memo.clone(),
        }
    }
}

/// One event of the mempool subscription, tagged so Kotlin branches on `kind`.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum MempoolEventDto {
    /// A new observation epoch opened at this height — not a claim that anything was mined.
    Epoch { height: u32 },
    Unconfirmed {
        txid: String,
        amounts: Vec<MempoolAmountDto>,
        notes: Vec<MempoolNoteDto>,
        size: u32,
    },
    /// The run stopped for good; `error` is absent when it was cancelled.
    Ended { error: Option<String> },
}

impl From<MempoolMsg> for MempoolEventDto {
    fn from(msg: MempoolMsg) -> Self {
        match msg {
            MempoolMsg::BlockHeight(height) => MempoolEventDto::Epoch { height },
            MempoolMsg::TxId(tx) => MempoolEventDto::Unconfirmed {
                txid: tx.txid,
                amounts: tx.amounts.iter().map(MempoolAmountDto::from).collect(),
                notes: tx.notes.iter().map(MempoolNoteDto::from).collect(),
                size: tx.size,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rlz::api::account::Folder;
    use rlz::api::mempool::MempoolTx;

    fn account() -> Account {
        Account {
            coin: 0,
            id: 7,
            name: "main".to_string(),
            seed: Some("dial thunder pledge fabric attitude".to_string()),
            passphrase: Some("hunter2".to_string()),
            aindex: 1,
            dindex: 2,
            icon: Some(vec![1, 2, 3]),
            use_internal: false,
            birth: 419_200,
            folder: Folder {
                id: 0,
                name: String::new(),
            },
            position: 3,
            hidden: false,
            saved: true,
            enabled: true,
            internal: false,
            hw: 0,
            height: 2_500_000,
            time: 1_700_000_000,
            balance: 123_456_789,
        }
    }

    fn migration_status() -> MigrationStatus {
        MigrationStatus {
            phase: "migrating".to_string(),
            split_fees: 10_000,
            migrate_fees: 20_000,
            total_fees: 30_000,
            sd_notes_count: 4,
            non_sd_notes_count: 1,
            ironwood_sd_count: 2,
            progress: 0.5,
            next_action: "Preparing migration transaction...".to_string(),
            work_summary: "4 notes left".to_string(),
        }
    }

    #[test]
    fn broadcast_result_dto_round_trips_a_rejection() {
        let dto = BroadcastResultDto::from(BroadcastOutcome {
            inputs_released: true,
            ..BroadcastOutcome::verdict(-25, "missing inputs".to_string())
        });
        let json = serde_json::to_string(&dto).unwrap();

        assert!(json.contains("errorCode"));
        assert!(json.contains(r#""inputsReleased":true"#));
        assert_eq!(
            dto,
            serde_json::from_str::<BroadcastResultDto>(&json).unwrap()
        );
    }

    #[test]
    fn broadcast_result_dto_carries_the_status() {
        for (outcome, status) in [
            (BroadcastOutcome::verdict(0, "txid".to_string()), "accepted"),
            (
                BroadcastOutcome {
                    status: BroadcastStatus::Queued,
                    ..BroadcastOutcome::verdict(0, "txid".to_string())
                },
                "queued",
            ),
            (
                BroadcastOutcome::verdict(-26, "busy".to_string()),
                "rejected",
            ),
        ] {
            let json = serde_json::to_string(&BroadcastResultDto::from(outcome)).unwrap();

            assert!(json.contains(&format!("\"status\":\"{status}\"")), "{json}");
        }
    }

    #[test]
    fn broadcast_result_dto_carries_the_sapling_frozen_reason() {
        for sapling_frozen in [true, false] {
            let outcome = BroadcastOutcome {
                sapling_frozen,
                ..BroadcastOutcome::verdict(-25, "frozen".to_string())
            };
            let json = serde_json::to_string(&BroadcastResultDto::from(outcome)).unwrap();

            assert!(
                json.contains(&format!("\"saplingFrozen\":{sapling_frozen}")),
                "{json}"
            );
        }
    }

    #[test]
    fn send_summary_dto_parses_into_the_send_summary() {
        let dto: SendSummaryDto =
            serde_json::from_str(r#"{"recipients":["t1recipient"],"amount":40000}"#).unwrap();

        assert_eq!(
            SendSummary::from(dto),
            SendSummary {
                recipients: vec!["t1recipient".to_string()],
                amount: 40_000,
            }
        );
    }

    #[test]
    fn migration_status_dto_round_trips() {
        let dto = MigrationStatusDto::from(migration_status());
        let json = serde_json::to_string(&dto).unwrap();
        assert_eq!(
            dto,
            serde_json::from_str::<MigrationStatusDto>(&json).unwrap()
        );
    }

    #[test]
    fn migration_step_dto_carries_event_and_fee() {
        let dto = MigrationStepDto::new(
            MigrationEvent::MigrateComplete {
                fee: 20_000,
                txid: "9f3c".to_string(),
            },
            migration_status(),
        );

        assert_eq!("migrateComplete", dto.event);
        assert_eq!(20_000, dto.fee);
        assert_eq!(Some("9f3c".to_string()), dto.txid);
        assert_eq!(4, dto.status.sd_notes_count);
    }

    #[test]
    fn migration_step_dto_leaves_txid_empty_when_nothing_was_broadcast() {
        let dto = MigrationStepDto::new(MigrationEvent::Complete, migration_status());

        assert_eq!(None, dto.txid);
    }

    #[test]
    fn migration_step_dto_reports_a_failed_step_as_error() {
        let dto = MigrationStepDto::new(
            MigrationEvent::Error {
                message: "broadcast rejected".to_string(),
            },
            migration_status(),
        );

        assert_eq!("error", dto.event);
        assert_eq!(0, dto.fee);
    }

    #[test]
    fn migration_step_dto_json_carries_the_txid() {
        let dto = MigrationStepDto::new(
            MigrationEvent::SplitComplete {
                fee: 20_000,
                txid: "9f3c".to_string(),
            },
            migration_status(),
        );

        let json = serde_json::to_string(&dto).unwrap();
        assert!(json.contains(r#""txid":"9f3c""#), "{json}");
        assert_eq!(
            dto,
            serde_json::from_str::<MigrationStepDto>(&json).unwrap()
        );
    }

    #[test]
    fn migration_step_dto_json_omits_an_absent_txid() {
        let dto = MigrationStepDto::new(MigrationEvent::NothingToDo, migration_status());

        let json = serde_json::to_string(&dto).unwrap();
        assert!(!json.contains("txid"), "{json}");
    }

    #[test]
    fn migration_step_dto_reads_a_payload_written_before_txid_existed() {
        let status = serde_json::to_string(&MigrationStatusDto::from(migration_status())).unwrap();
        let json = format!(r#"{{"event":"complete","fee":0,"status":{status}}}"#);

        let dto: MigrationStepDto = serde_json::from_str(&json).unwrap();
        assert_eq!(None, dto.txid);
    }

    #[test]
    fn database_stats_dto_uses_the_field_names_kotlin_reads() {
        let dto = DatabaseStatsDto::from(DatabaseStats {
            opens: 5,
            native_cantopen: 4,
            cantopen_failures: 3,
            recovered_by_retry: 2,
            last_error: Some("14: open(*.sqlite3) - No such file".to_string()),
            recent: vec!["14: open(*.sqlite3) - No such file".to_string()],
            last_seq: 9,
            pools: vec![PoolStats {
                id: 7,
                path: "/data/wallet_1.sqlite3".to_string(),
                size: 2,
                idle: 1,
            }],
        });

        assert_eq!(
            serde_json::json!({
                "opens": 5,
                "nativeCantopen": 4,
                "cantopenFailures": 3,
                "recoveredByRetry": 2,
                "lastError": "14: open(*.sqlite3) - No such file",
                "recent": ["14: open(*.sqlite3) - No such file"],
                "lastSeq": 9,
                "pools": [{ "id": 7, "path": "/data/wallet_1.sqlite3", "size": 2, "idle": 1 }],
            }),
            serde_json::to_value(&dto).unwrap()
        );
    }

    #[test]
    fn network_stats_dto_uses_the_field_names_kotlin_reads() {
        let dto = NetworkStatsDto::from(NetworkStats {
            stream_breaks: 3,
            stream_resumed: 2,
        });

        assert_eq!(
            serde_json::json!({ "streamBreaks": 3, "streamResumed": 2 }),
            serde_json::to_value(&dto).unwrap()
        );
    }

    #[test]
    fn server_probe_dto_uses_the_field_names_kotlin_reads() {
        let dto = ServerProbeDto::from(ServerProbe {
            chain_name: "main".to_string(),
            sapling_activation_height: 419_200,
            consensus_branch_id: "c8e71055".to_string(),
            block_height: 2_800_000,
            estimated_height: 2_800_001,
            branch_id_matches: true,
            info_ms: 30,
            range_ms: 20,
            range_blocks_received: 10,
            latest_height: 805_800,
        });

        assert_eq!(
            serde_json::json!({
                "chainName": "main",
                "saplingActivationHeight": 419_200,
                "consensusBranchId": "c8e71055",
                "blockHeight": 2_800_000,
                "estimatedHeight": 2_800_001,
                "branchIdMatches": true,
                "infoMs": 30,
                "rangeMs": 20,
                "rangeBlocksReceived": 10,
                "latestHeight": 805_800,
            }),
            serde_json::to_value(&dto).unwrap()
        );
    }

    #[test]
    fn account_dto_round_trips() {
        let dto = AccountDto::from(&account());
        let json = serde_json::to_string(&dto).unwrap();
        assert_eq!(dto, serde_json::from_str::<AccountDto>(&json).unwrap());
    }

    #[test]
    fn account_dto_never_carries_key_material() {
        let json = serde_json::to_string(&AccountDto::from(&account())).unwrap();
        assert!(!json.contains("seed"));
        assert!(!json.contains("passphrase"));
        assert!(!json.contains("icon"));
        assert!(!json.contains("dial thunder"));
        assert!(!json.contains("hunter2"));
    }

    #[test]
    fn addresses_dto_unified_is_the_orchard_address_or_what_the_key_has_without_one() {
        let address = |name: &str| Some(name.to_string());
        for (orchard, unified) in [(address("u1orchard"), "u1orchard"), (None, "u1full")] {
            let receivers = Receivers {
                taddr: address("t1"),
                saddr: address("zs1"),
                oaddr: orchard.clone(),
            };
            let addresses = Addresses {
                taddr: address("t1"),
                saddr: address("zs1"),
                oaddr: orchard.clone(),
                ua: address("u1full"),
                diversifier_index: 3,
            };
            let expected = AddressesDto {
                unified: address(unified),
                sapling: address("zs1"),
                orchard,
                transparent: address("t1"),
                diversifier_index: 3,
                post_quantum: None,
            };

            assert_eq!(
                AddressesDto::new("u1full".to_string(), receivers, 3),
                expected
            );
            assert_eq!(AddressesDto::from(addresses), expected);
        }

        let standalone_key = Addresses {
            taddr: address("t1"),
            saddr: None,
            oaddr: None,
            ua: None,
            diversifier_index: 0,
        };
        assert_eq!(AddressesDto::from(standalone_key).unified, None);
    }

    #[test]
    fn addresses_dto_round_trips_with_missing_receivers() {
        let receivers = Receivers {
            taddr: None,
            saddr: Some("zs1sapling".to_string()),
            oaddr: None,
        };
        let dto = AddressesDto::new("u1unified".to_string(), receivers, 2);
        let json = serde_json::to_string(&dto).unwrap();

        assert!(json.contains("\"diversifierIndex\":2"));
        assert_eq!(dto, serde_json::from_str::<AddressesDto>(&json).unwrap());
    }

    #[test]
    fn recipient_dto_round_trips() {
        let dto = RecipientDto {
            address: "u1testaddress".to_string(),
            amount: 100_000,
            pools: Some(6),
            memo: Some("thanks".to_string()),
            op_return: Some("=:r:t1refund".to_string()),
        };
        let json = serde_json::to_string(&dto).unwrap();
        assert_eq!(dto, serde_json::from_str::<RecipientDto>(&json).unwrap());
    }

    #[test]
    fn recipient_dto_leaves_zsa_fields_empty() {
        let recipient = Recipient::from(RecipientDto {
            address: "u1testaddress".to_string(),
            amount: 100_000,
            pools: None,
            memo: None,
            op_return: None,
        });
        assert!(recipient.asset_base.is_empty());
        assert_eq!(recipient.asset_name, None);
        assert_eq!(recipient.price, None);
        assert_eq!(recipient.memo_bytes, None);
    }

    #[test]
    fn max_sendable_dto_carries_the_source_pools_with_the_pq_bit() {
        let json = |source_pools| {
            let dto = MaxSendableDto::from(MaxSendable {
                amount: 97_000,
                fee: 3_000,
                limited_by_size: true,
                source_pools,
            });
            serde_json::to_value(&dto).unwrap()
        };

        assert_eq!(
            json(Some(0b11101)),
            serde_json::json!({
                "amount": 97_000,
                "fee": 3_000,
                "limitedBySize": true,
                "sourcePools": 29,
            })
        );
        assert!(json(None)["sourcePools"].is_null());
    }

    #[test]
    fn tx_plan_dto_serializes_with_camel_case_fields() {
        let dto = TxPlanDto {
            height: 2_500_000,
            inputs: vec![TxPlanInDto {
                pool: 2,
                amount: Some(50_000),
                asset_name: "ZEC".to_string(),
            }],
            outputs: vec![TxPlanOutDto {
                pool: 2,
                amount: 40_000,
                address: "u1out".to_string(),
                asset_name: "ZEC".to_string(),
            }],
            fee: 10_000,
            can_sign: true,
            can_broadcast: false,
            steps: 2,
            op_return: None,
        };
        let json = serde_json::to_string(&dto).unwrap();

        assert!(json.contains("\"steps\":2"));
        assert!(json.contains("\"canSign\":true"));
        assert!(json.contains("\"canBroadcast\":false"));
        assert!(json.contains("\"assetName\":\"ZEC\""));
    }

    #[test]
    fn tx_plan_dto_from_a_two_step_plan_keeps_its_steps() {
        let plan = TxPlan {
            height: 2_500_000,
            inputs: Vec::new(),
            outputs: Vec::new(),
            fee: 20_000,
            can_sign: true,
            can_broadcast: true,
            steps: 2,
            op_return: None,
        };

        assert_eq!(TxPlanDto::from(plan).steps, 2);
    }

    #[test]
    fn recipient_dto_op_return_reaches_the_recipient_apart_from_the_memo() {
        let dto: RecipientDto = serde_json::from_str(
            r#"{"address":"t1vault","amount":50000,"opReturn":"=:r:t1refund"}"#,
        )
        .unwrap();

        let recipient = Recipient::from(dto);

        assert_eq!(recipient.op_return.as_deref(), Some("=:r:t1refund"));
        assert_eq!(recipient.user_memo, None);
    }

    #[test]
    fn tx_plan_dto_op_return_is_serialized_as_the_plan_has_it() {
        let json = |op_return: Option<&str>| {
            let plan = TxPlan {
                height: 2_500_000,
                inputs: Vec::new(),
                outputs: Vec::new(),
                fee: 4_000,
                can_sign: true,
                can_broadcast: true,
                steps: 1,
                op_return: op_return.map(str::to_string),
            };
            serde_json::to_value(TxPlanDto::from(plan)).unwrap()
        };

        assert_eq!(json(Some("=:r:t1refund"))["opReturn"], "=:r:t1refund");
        assert!(json(None)["opReturn"].is_null());
    }

    /// Kotlin omits the optional fields entirely when they are null, so serde must accept them absent.
    #[test]
    fn recipient_dto_parses_with_optional_fields_absent() {
        let dto: RecipientDto =
            serde_json::from_str(r#"{"address":"u1recipient","amount":50000}"#).unwrap();

        assert_eq!(dto.pools, None);
        assert_eq!(dto.memo, None);
        assert_eq!(dto.op_return, None);
    }

    #[test]
    fn tx_dto_txid_is_reversed_hex() {
        let tx = Tx {
            id: 3,
            txid: vec![0x01, 0x02, 0xab],
            height: 2_500_000,
            time: 1_700_000_000,
            value: -5_000,
            tpe: None,
            category: None,
            zsa_value: 0,
            asset_id: None,
            asset_display: String::new(),
            price: None,
            memo: Some("hi".to_string()),
            is_user_memo: true,
            contact_name: None,
            fee: 15_000,
            total_received: 1_000,
            is_change: false,
            recipient: Some("u1recipient".to_string()),
            pool_values: Vec::new(),
            failed: false,
            missing_details: None,
        };

        let dto = TxDto::from(&tx);

        assert_eq!("ab0201", dto.txid);
        assert_eq!(-5_000, dto.value);
        assert_eq!(Some("hi".to_string()), dto.memo);
        assert_eq!(15_000, dto.fee);
        assert_eq!(1_000, dto.total_received);
        assert!(!dto.is_change);
        assert_eq!(Some("u1recipient".to_string()), dto.recipient);
    }

    #[test]
    fn tx_dto_serializes_the_new_fields_in_camel_case() {
        let tx = Tx {
            id: 4,
            txid: vec![0x01],
            height: 2_500_000,
            time: 1_700_000_000,
            value: 1_000,
            tpe: None,
            category: None,
            zsa_value: 0,
            asset_id: None,
            asset_display: String::new(),
            price: None,
            memo: None,
            is_user_memo: false,
            contact_name: None,
            fee: 0,
            total_received: 1_000,
            is_change: true,
            recipient: None,
            pool_values: vec![(0, -1_534), (2, 2_534)],
            failed: true,
            missing_details: Some(MissingReason::RecipientPublicOnly),
        };

        let json = serde_json::to_string(&TxDto::from(&tx)).unwrap();

        assert!(json
            .contains("\"poolValues\":[{\"pool\":0,\"value\":-1534},{\"pool\":2,\"value\":2534}]"));
        assert!(json.contains("\"totalReceived\":1000"));
        assert!(json.contains("\"isChange\":true"));
        assert!(json.contains("\"recipient\":null"));
        assert!(json.contains("\"failed\":true"));
        assert!(json.contains("\"missingDetails\":\"recipientPublicOnly\""));
    }

    #[test]
    fn missing_details_dto_every_reason_has_its_own_code() {
        let codes = [
            MissingReason::NotFetchedYet,
            MissingReason::Failed,
            MissingReason::PublicOnly,
            MissingReason::RecipientPublicOnly,
        ]
        .map(|reason| serde_json::to_value(MissingDetailsDto::from(reason)).unwrap());

        assert_eq!(
            codes,
            [
                "notFetchedYet",
                "failed",
                "publicOnly",
                "recipientPublicOnly"
            ]
        );
    }

    fn mempool_note(value: i64) -> MempoolNote {
        MempoolNote {
            account: 3,
            name: "main".to_string(),
            value,
            pool: 2,
            scope: 0,
            diversifier: None,
            diversifier_index: None,
            address: Some("u1self".to_string()),
            memo: Some("for you".to_string()),
        }
    }

    #[test]
    fn mempool_msg_block_height_becomes_an_epoch_event() {
        let event = MempoolEventDto::from(MempoolMsg::BlockHeight(2_500_000));

        assert_eq!(MempoolEventDto::Epoch { height: 2_500_000 }, event);
        assert_eq!(
            r#"{"kind":"epoch","height":2500000}"#,
            serde_json::to_string(&event).unwrap()
        );
    }

    #[test]
    fn mempool_msg_tx_keeps_only_the_fields_kotlin_needs() {
        let event = MempoolEventDto::from(MempoolMsg::TxId(MempoolTx {
            txid: "ab01".to_string(),
            amounts: vec![MempoolAmount {
                account: 3,
                name: "main".to_string(),
                value: 900,
            }],
            notes: vec![mempool_note(900)],
            size: 512,
        }));

        assert_eq!(
            MempoolEventDto::Unconfirmed {
                txid: "ab01".to_string(),
                amounts: vec![MempoolAmountDto {
                    account: 3,
                    value: 900
                }],
                notes: vec![MempoolNoteDto {
                    account: 3,
                    value: 900,
                    pool: 2,
                    memo: Some("for you".to_string()),
                }],
                size: 512,
            },
            event
        );
    }

    /// A spend keeps its negative value, which is how Kotlin tells its own outgoing apart.
    #[test]
    fn mempool_note_dto_keeps_the_sign_of_a_spend() {
        assert_eq!(-900, MempoolNoteDto::from(&mempool_note(-900)).value);
    }

    #[test]
    fn mempool_event_dto_ended_reports_the_error_that_stopped_the_run() {
        let json = serde_json::to_string(&MempoolEventDto::Ended {
            error: Some("server unreachable".to_string()),
        })
        .unwrap();

        assert_eq!(r#"{"kind":"ended","error":"server unreachable"}"#, json);
    }

    #[test]
    fn mempool_event_dto_ended_without_an_error_means_it_was_cancelled() {
        let json = serde_json::to_string(&MempoolEventDto::Ended { error: None }).unwrap();

        assert_eq!(r#"{"kind":"ended","error":null}"#, json);
    }
}

/// Where the Orchard → Ironwood migration currently stands.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MigrationStatusDto {
    pub phase: String,
    pub sd_notes_count: u32,
    pub non_sd_notes_count: u32,
    pub ironwood_sd_count: u32,
}

impl From<MigrationStatus> for MigrationStatusDto {
    fn from(s: MigrationStatus) -> Self {
        MigrationStatusDto {
            phase: s.phase,
            sd_notes_count: s.sd_notes_count,
            non_sd_notes_count: s.non_sd_notes_count,
            ironwood_sd_count: s.ironwood_sd_count,
        }
    }
}

/// Outcome of one migration step. `fee` is zero and `txid` absent for the events
/// that broadcast nothing.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MigrationStepDto {
    pub event: String,
    pub fee: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub txid: Option<String>,
    pub status: MigrationStatusDto,
}

impl MigrationStepDto {
    pub fn new(event: MigrationEvent, status: MigrationStatus) -> Self {
        let (event, fee, txid) = match event {
            MigrationEvent::SplitComplete { fee, txid } => ("splitComplete", fee, Some(txid)),
            MigrationEvent::MigrateComplete { fee, txid } => ("migrateComplete", fee, Some(txid)),
            MigrationEvent::Complete => ("complete", 0, None),
            MigrationEvent::NothingToDo => ("nothingToDo", 0, None),
            MigrationEvent::Error { .. } => ("error", 0, None),
        };
        MigrationStepDto {
            event: event.to_string(),
            fee,
            txid,
            status: status.into(),
        }
    }
}
