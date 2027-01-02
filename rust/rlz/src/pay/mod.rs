use std::collections::BTreeMap;

use crate::{api::pay::PcztPackage, net::BroadcastOutcome, Client};

use crate::api::coin::Network;
use anyhow::Result;
use orchard::note::AssetBase;
use pczt::{
    roles::verifier::{TransparentError, Verifier},
    Pczt,
};
use pool::{PoolMask, PQ_SOURCE};
use serde::{Deserialize, Serialize};
use tracing::{info, span, Level};
use zcash_keys::encoding::AddressCodec as _;
use zcash_note_encryption::Domain;
use zcash_primitives::transaction::TxId;
use zcash_protocol::{consensus::BranchId, value::Zatoshis};
use zcash_script::{
    script,
    solver::{self, ScriptKind},
};
use zcash_transparent::address::TransparentAddress;

pub mod delivery;
pub mod error;
pub mod external;
pub mod fee;
pub mod plan;
#[cfg(test)]
pub(crate) mod plan_tests;
pub mod pool;
pub mod prepare;
pub mod reserve;
pub mod select;
pub mod signing_key;
pub mod solve;
pub mod zip320;

#[derive(Clone, Default, Debug)]
pub struct Recipient {
    pub address: String,
    pub amount: u64,
    pub pools: Option<u8>,
    pub user_memo: Option<String>,
    pub memo_bytes: Option<Vec<u8>>,
    pub price: Option<f64>,
    pub asset_base: Vec<u8>,
    pub asset_name: Option<String>,
    /// A public text for an OP_RETURN output of the same transaction, never the memo.
    pub op_return: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct RecipientState {
    pub recipient: Recipient,
    pub remaining: u64,
    pub pool_mask: PoolMask,
    pub asset_base: Vec<u8>,
}

impl RecipientState {
    pub fn new(recipient: Recipient) -> Result<Self> {
        let amount = recipient.amount;
        let pool_mask = PoolMask::from_address(&recipient.address)?.trim_transparent()?;
        let asset_base = if recipient.asset_base.is_empty() {
            [0u8; 32].to_vec()
        } else {
            recipient.asset_base.clone()
        };
        Ok(Self {
            recipient,
            remaining: amount,
            pool_mask,
            asset_base,
        })
    }

    pub fn for_fee(pool: u8, amount: u64) -> Self {
        Self {
            recipient: Recipient {
                amount,
                ..Recipient::default()
            },
            remaining: amount,
            pool_mask: PoolMask::from_pool(pool),
            asset_base: [0u8; 32].to_vec(),
        }
    }

    pub fn to_inner(self) -> Recipient {
        self.recipient
    }
}

#[derive(Clone, Debug)]
pub struct InputNote {
    pub id: u32,
    pub height: u32,
    pub amount: u64,
    pub remaining: u64,
    pub pool: u8,
    pub id_asset: Option<u32>,
    pub asset_base: Vec<u8>,
    pub taddress: Option<u32>,
    pub ephemeral: bool,
    pub coinbase: bool,
}

impl InputNote {
    pub fn is_used(&self) -> bool {
        self.remaining != self.amount
    }

    /// The note's ephemeral address, `None` for any other: inputs never mix the two.
    fn linkability_group(&self) -> Option<u32> {
        self.taddress.filter(|_| self.ephemeral)
    }
}

/// Keeps the transparent notes of one linkability group, the most valuable one.
pub(crate) fn keep_one_linkability_group(input_pools: &mut [Vec<InputNote>]) {
    crate::db::keep_largest_transparent_group(
        &mut input_pools[0],
        InputNote::linkability_group,
        |note| note.amount,
    );
}

use zcash_address::unified::Receiver;

/// A single receiver alternative within a decomposed recipient.
/// Stores the raw `Receiver` to avoid wasteful encode→decode round-trips.
#[derive(Clone, Debug)]
pub struct ReceiverOption {
    pub receiver: Receiver,
    pub pool: u8,       // 1=Sapling, 2=Orchard, 3=Ironwood
    pub remaining: u64, // amount selected from this receiver so far
}

/// A recipient decomposed into receiver alternatives (OR, not AND).
/// Coin selection picks exactly one ReceiverOption per recipient.
#[derive(Clone, Debug)]
pub struct DecomposedRecipient {
    pub address: String,
    pub receiver: ReceiverOption,
    pub amount: u64,
    pub remaining: u64,
    pub memo: Option<String>,
    pub memo_bytes: Option<Vec<u8>>,
    pub asset_base: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
pub struct TxPlan {
    pub height: u32,
    pub inputs: Vec<TxPlanIn>,
    pub outputs: Vec<TxPlanOut>,
    pub fee: u64,
    pub can_sign: bool,
    pub can_broadcast: bool,
    /// 2 for a payment to a TEX address sent through an ephemeral address, else 1.
    pub steps: u8,
    /// The text of the OP_RETURN output, which `outputs` leaves out.
    pub op_return: Option<String>,
}

fn orchard_asset_name(proprietary: &BTreeMap<String, Vec<u8>>, asset: Option<AssetBase>) -> String {
    proprietary
        .get("asset_name")
        .and_then(|value| String::from_utf8(value.clone()).ok())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| match asset {
            Some(asset) if asset != AssetBase::zatoshi() => hex::encode(&asset.to_bytes()[..8]),
            _ => "ZEC".to_string(),
        })
}

fn append_orchard_plan<D: Domain>(
    bundle: &orchard::pczt::Bundle<D>,
    inputs: &mut Vec<TxPlanIn>,
    outputs: &mut Vec<TxPlanOut>,
    fee: &mut i64,
) -> Result<()> {
    for action in bundle.actions() {
        let output_asset_name =
            orchard_asset_name(action.output().proprietary(), action.output().asset());
        // A ZIP-226 split spend is a proof-level padding action derived from
        // an existing ZSA note, not another wallet input. Showing it here
        // duplicates the source note in the human-readable transaction plan.
        if action.spend().rseed_split_note().is_none() {
            inputs.push(TxPlanIn {
                pool: 2,
                amount: action.spend().value().map(|value| value.inner()),
                asset_name: orchard_asset_name(
                    action.spend().proprietary(),
                    action.spend().asset(),
                ),
            });
        }
        outputs.push(TxPlanOut {
            pool: 2,
            amount: action
                .output()
                .value()
                .ok_or_else(|| anyhow::anyhow!("Orchard PCZT output is missing its value"))?
                .inner(),
            address: action
                .output()
                .user_address()
                .as_ref()
                .cloned()
                .unwrap_or_default(),
            asset_name: output_asset_name,
        });
    }
    let value_sum: i64 = (*bundle.value_sum())
        .try_into()
        .map_err(|_| anyhow::anyhow!("Orchard PCZT value sum exceeds i64"))?;
    *fee += value_sum;
    Ok(())
}

/// The text of an OP_RETURN script with one push, `None` for any other script.
fn op_return_text(script: &script::PubKey) -> Option<String> {
    let ScriptKind::NullData { data } = solver::standard(script)? else {
        return None;
    };
    let [text] = data.as_slice() else {
        return None;
    };
    String::from_utf8(text.value()).ok()
}

impl TxPlan {
    pub fn from_package(network: &Network, package: &PcztPackage) -> Result<Self> {
        let mut inputs = vec![];
        let mut outputs = vec![];
        let mut op_return = None;

        let pczt = Pczt::parse(&package.pczt)
            .map_err(|error| anyhow::anyhow!("Failed to parse PCZT: {error:?}"))?;
        let follow_up_valid = match (&package.follow_up, package.can_broadcast) {
            (Some(follow_up), true) => {
                zip320::validate_pczt_pair(network, &pczt, follow_up).is_ok()
            }
            _ => true,
        };
        let is_zsa = BranchId::try_from(*pczt.global().consensus_branch_id())
            .is_ok_and(|branch_id| branch_id == BranchId::Zsa);
        let height = *pczt.global().expiry_height();
        let mut fee = 0i64;
        let verifier = Verifier::new(pczt)?;

        let verifier = verifier
            .with_transparent(|bundle| {
                let legacy_inputs = bundle.inputs().iter().map(|i| (0, i.value()));
                let pq_inputs = bundle.pq_inputs().iter().map(|i| (PQ_SOURCE, i.value()));
                for (pool, value) in legacy_inputs.chain(pq_inputs) {
                    let value = value.into_u64();
                    inputs.push(TxPlanIn {
                        pool,
                        amount: Some(value),
                        asset_name: "ZEC".to_string(),
                    });
                    fee += value as i64;
                }
                for o in bundle.outputs().iter() {
                    let script_pubkey = o.script_pubkey();
                    // With a value it would burn coins no other field shows: an error below.
                    let text =
                        op_return_text(script_pubkey).filter(|_| *o.value() == Zatoshis::ZERO);
                    if text.is_some() {
                        op_return = text;
                        continue;
                    }
                    let address = TransparentAddress::from_script_pubkey(script_pubkey)
                        .ok_or_else(|| {
                            TransparentError::Custom(anyhow::anyhow!("Output to an unknown script"))
                        })?;
                    outputs.push(TxPlanOut {
                        pool: 0,
                        amount: o.value().into_u64(),
                        address: address.encode(network),
                        asset_name: "ZEC".to_string(),
                    });
                    fee -= o.value().into_u64() as i64;
                }
                // ZIP 273 numbers the post-quantum outputs after the legacy ones.
                for o in bundle.pq_outputs().iter() {
                    let receiver = crate::pq::output_receiver(*o.scheme(), o.commitment());
                    outputs.push(TxPlanOut {
                        pool: PQ_SOURCE,
                        amount: o.value().into_u64(),
                        address: crate::pq::receiver_address(network, receiver),
                        asset_name: "ZEC".to_string(),
                    });
                    fee -= o.value().into_u64() as i64;
                }
                Ok::<_, TransparentError<anyhow::Error>>(())
            })
            .map_err(|error| anyhow::anyhow!("Failed to verify transparent PCZT: {error:?}"))?;

        let verifier = verifier
            .with_sapling(|bundle| {
                for spend in bundle.spends().iter() {
                    inputs.push(TxPlanIn {
                        pool: 1,
                        amount: spend.value().map(|v| v.inner()),
                        asset_name: "ZEC".to_string(),
                    });
                }
                for o in bundle.outputs().iter() {
                    outputs.push(TxPlanOut {
                        pool: 1,
                        amount: o.value().unwrap().inner(),
                        address: o.user_address().as_ref().cloned().unwrap_or_default(),
                        asset_name: "ZEC".to_string(),
                    });
                }
                fee += bundle.value_sum().to_raw() as i64;
                Ok::<_, pczt::roles::verifier::SaplingError<()>>(())
            })
            .unwrap();

        let verifier = if is_zsa {
            verifier.with_orchard_zsa(|bundle| {
                append_orchard_plan(bundle, &mut inputs, &mut outputs, &mut fee)
                    .map_err(pczt::roles::verifier::OrchardError::Custom)
            })
        } else {
            verifier.with_orchard(|bundle| {
                append_orchard_plan(bundle, &mut inputs, &mut outputs, &mut fee)
                    .map_err(pczt::roles::verifier::OrchardError::Custom)
            })
        }
        .map_err(|error| anyhow::anyhow!("Failed to verify Orchard PCZT: {error:?}"))?;

        let _verifier = verifier
            .with_ironwood(|bundle| {
                for a in bundle.actions().iter() {
                    // Ironwood only supports ZEC (no ZSA tokens).
                    inputs.push(TxPlanIn {
                        pool: 3,
                        amount: a.spend().value().map(|v| v.inner()),
                        asset_name: "ZEC".to_string(),
                    });
                    outputs.push(TxPlanOut {
                        pool: 3,
                        amount: a.output().value().expect("value").inner(),
                        address: a
                            .output()
                            .user_address()
                            .as_ref()
                            .cloned()
                            .unwrap_or_default(),
                        asset_name: "ZEC".to_string(),
                    });
                }
                let f: i64 = (*bundle.value_sum()).try_into().unwrap();
                fee += f;
                Ok::<_, pczt::roles::verifier::OrchardError<()>>(())
            })
            .unwrap();

        let mut plan = TxPlan {
            height,
            inputs,
            outputs,
            fee: fee as u64,
            can_sign: package.can_sign,
            can_broadcast: package.can_broadcast,
            steps: 1,
            op_return,
        };
        if let Some(follow_up) = &package.follow_up {
            if plan::get_transparent_address(network, &follow_up.ephemeral_address).is_err()
                || plan::get_transparent_address(network, &follow_up.tex).is_err()
            {
                plan.can_sign = false;
                plan.can_broadcast = false;
            }
            if package.can_broadcast && !follow_up_valid {
                plan.can_broadcast = false;
            }
            plan.pay_through(follow_up);
        }
        Ok(plan)
    }

    /// Shows a two-step payment as one: the TEX recipient in place of the ephemeral output, which
    /// also carries the child's fee.
    fn pay_through(&mut self, follow_up: &zip320::FollowUp) {
        let ephemeral = self
            .outputs
            .iter_mut()
            .find(|output| output.pool == 0 && output.address == follow_up.ephemeral_address);
        if let Some(output) = ephemeral {
            output.address = follow_up.tex.clone();
            output.amount = follow_up.amount;
        }
        self.fee += follow_up.fee;
        self.steps = 2;
    }
}

#[derive(Serialize, Deserialize)]
pub struct TxPlanIn {
    pub pool: u8,
    pub amount: Option<u64>,
    pub asset_name: String, // "ZEC" for ZEC, asset name for ZSA
}

#[derive(Serialize, Deserialize)]
pub struct TxPlanOut {
    pub pool: u8,
    pub amount: u64,
    pub address: String,
    pub asset_name: String, // "ZEC" for ZEC, asset name for ZSA
}

/// On success `message` is the txid computed from `data`; the node's acknowledgement text is not
/// trusted with it.
pub async fn send(client: &mut Client, height: u32, data: &[u8]) -> Result<BroadcastOutcome> {
    let txid: [u8; 32] = reserve::parse_transaction(data)?
        .txid
        .try_into()
        .map_err(|_| anyhow::anyhow!("txid is not 32 bytes"))?;
    let mut outcome = client.post_transaction(height, data).await?;
    if outcome.error_code == 0 {
        outcome.message = TxId::from_bytes(txid).to_string();
        span!(Level::INFO, "transaction").in_scope(|| info!("TXID: {}", outcome.message));
    }
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pczt::roles::creator::Creator;
    use zcash_address::unified::{PqP2shReceiver, PqScheme};
    use zcash_keys::address::UnifiedAddress;

    fn minimal_package(
        can_sign: bool,
        can_broadcast: bool,
        follow_up: Option<zip320::FollowUp>,
    ) -> PcztPackage {
        let pczt = Creator::new(u32::from(BranchId::Nu5), 100, 133, None, None)
            .expect("creator")
            .build()
            .expect("build")
            .serialize()
            .expect("serialize");
        PcztPackage {
            pczt,
            n_spends: [0; 4],
            sapling_indices: vec![],
            orchard_indices: vec![],
            ironwood_indices: vec![],
            can_sign,
            can_broadcast,
            price: None,
            category: None,
            is_issuance: false,
            follow_up,
        }
    }

    fn base_follow_up(child: Option<Vec<u8>>) -> zip320::FollowUp {
        zip320::FollowUp {
            target_height: 3_000_000,
            ephemeral_index: 0,
            ephemeral_address: "t1VmmGiyjVNeCjxDZzg7vZmd99WyzVby9yC".to_string(),
            tex: "tex1s2rt77ggv6q989lr49rkgzmh5slsksa9khdgte".to_string(),
            amount: 10_000,
            fee: 10_000,
            child,
        }
    }

    fn pq_only_ua() -> String {
        UnifiedAddress::from_pq_p2sh_receiver(
            None,
            PqP2shReceiver::from_parts(PqScheme::BONSAI, [0x5A; 32]),
            None,
            None,
        )
        .encode(&Network::Main)
    }

    #[test]
    fn from_package_unsigned_two_step_tex_keeps_can_sign_and_clears_can_broadcast() {
        let pkg = minimal_package(true, false, Some(base_follow_up(None)));
        let plan = TxPlan::from_package(&Network::Main, &pkg).expect("plan");
        assert_eq!(plan.steps, 2);
        assert!(plan.can_sign);
        assert!(!plan.can_broadcast);
    }

    #[test]
    fn from_package_clears_flags_for_pq_follow_up_and_invalid_signed_children() {
        // Unsigned follow-up with PQ ephemeral_address clears BOTH flags.
        let mut pq_ephem = base_follow_up(None);
        pq_ephem.ephemeral_address = pq_only_ua();
        let plan = TxPlan::from_package(
            &Network::Main,
            &minimal_package(true, false, Some(pq_ephem)),
        )
        .expect("plan");
        assert!(!plan.can_sign && !plan.can_broadcast);

        // Signed follow-up with PQ tex clears BOTH flags.
        let mut pq_tex = base_follow_up(Some(crate::net::tests::v7_clean_bytes()));
        pq_tex.tex = pq_only_ua();
        let plan = TxPlan::from_package(&Network::Main, &minimal_package(true, true, Some(pq_tex)))
            .expect("plan");
        assert!(!plan.can_sign && !plan.can_broadcast);

        // Signed follow-up with missing/malformed/opaque/trailing child clears can_broadcast.
        let bad_children: [Option<Vec<u8>>; 4] = [
            None,
            Some(vec![0xff, 0x00, 0x01]),
            Some(crate::net::tests::v7_opaque_bytes()),
            Some({
                let mut trailing = crate::net::tests::v7_clean_bytes();
                trailing.push(0x00);
                trailing
            }),
        ];
        for (i, child) in bad_children.into_iter().enumerate() {
            let plan = TxPlan::from_package(
                &Network::Main,
                &minimal_package(false, true, Some(base_follow_up(child))),
            )
            .expect("plan");
            assert!(
                !plan.can_broadcast,
                "bad child case {i} must clear can_broadcast"
            );
        }

        // Signed follow-up with unrelated clean v7 child clears can_broadcast.
        let plan = TxPlan::from_package(
            &Network::Main,
            &minimal_package(
                false,
                true,
                Some(base_follow_up(Some(crate::net::tests::v7_clean_bytes()))),
            ),
        )
        .expect("plan");
        assert!(
            !plan.can_broadcast,
            "unrelated v7 child must clear can_broadcast"
        );
    }

    #[test]
    fn from_package_keeps_can_broadcast_only_for_genuinely_matched_parent_and_child() {
        use pczt::roles::{io_finalizer::IoFinalizer, signer::Signer};
        use rand::rngs::SysRng;
        use rand_core::UnwrapErr;
        use ripemd::Ripemd160;
        use secp256k1::{PublicKey, SecretKey};
        use sha2::{Digest as _, Sha256};
        use zcash_primitives::transaction::{
            builder::{BuildConfig, Builder, BundlePadding},
            fees::zip317::FeeRule,
            TransactionData, TxVersion,
        };
        use zcash_protocol::{consensus::BlockHeight, value::Zatoshis};
        use zcash_transparent::{
            address::Script,
            builder::{SpendInfo, TransparentInputInfo},
            bundle::{Authorized, Bundle, OutPoint, TxIn, TxOut},
        };

        let sk = SecretKey::from_secret_bytes([7u8; 32]).expect("sk");
        let pubkey = PublicKey::from_secret_key(&sk);
        let pkh: [u8; 20] = Ripemd160::digest(Sha256::digest(pubkey.serialize())).into();
        let src_addr = TransparentAddress::PublicKeyHash(pkh);

        let mut follow_up_template = base_follow_up(None);
        follow_up_template.ephemeral_address =
            TransparentAddress::PublicKeyHash([0x11; 20]).encode(&Network::Main);
        let ephemeral =
            plan::get_transparent_address(&Network::Main, &follow_up_template.ephemeral_address)
                .expect("ephemeral");
        let tex =
            plan::get_transparent_address(&Network::Main, &follow_up_template.tex).expect("tex");

        let build_config = BuildConfig::Standard {
            sapling_anchor: None,
            orchard_anchor: None,
            ironwood_anchor: None,
            orchard_padding: BundlePadding::DEFAULT,
            ironwood_padding: BundlePadding::DEFAULT,
        };
        let mut builder = Builder::new(
            &Network::Main,
            BlockHeight::from_u32(3_685_000),
            build_config,
        );
        builder.propose_version::<()>(TxVersion::V6).expect("v6");
        // NU8 marginal fee (1_000) * 2 grace actions = 2_000 parent fee; zero change.
        let input_coin = TxOut::new(Zatoshis::const_from_u64(22_000), src_addr.script().into());
        builder.add_transparent_input(
            TransparentInputInfo::from_parts(
                OutPoint::new([9u8; 32], 0),
                input_coin,
                SpendInfo::P2pkh { pubkey },
            )
            .expect("t_in"),
        );
        builder
            .add_transparent_output(
                &ephemeral,
                Zatoshis::const_from_u64(follow_up_template.amount + follow_up_template.fee),
            )
            .expect("ephemeral out");
        let parts = builder
            .build_for_pczt(UnwrapErr(SysRng), &FeeRule::standard())
            .expect("build_for_pczt");
        let pczt = Creator::build_from_parts(parts.pczt_parts).expect("creator");
        let pczt = IoFinalizer::new(pczt)
            .finalize_io(UnwrapErr(SysRng))
            .expect("io_finalize");
        let mut signer = Signer::new(pczt).expect("signer");
        signer.sign_transparent(0, &sk).expect("sign transparent");
        let pczt = signer.finish();
        let parent_txid = pczt.txid().expect("txid");
        let parent_expiry = pczt
            .clone()
            .into_effects()
            .expect("effects")
            .expiry_height();

        let make_child = |expiry: BlockHeight, out_amount: u64, out_addr: TransparentAddress| {
            let bundle = Bundle::from_legacy_parts(
                vec![TxIn::from_parts(
                    OutPoint::new(*parent_txid.as_ref(), 0),
                    Script::default(),
                    u32::MAX,
                )],
                vec![TxOut::new(
                    Zatoshis::from_u64(out_amount).expect("out_amount"),
                    Script::from(out_addr.script()),
                )],
                Authorized,
            );
            let tx = TransactionData::<zcash_primitives::transaction::Authorized>::from_parts_v6(
                BranchId::Nu8,
                0,
                expiry,
                Some(bundle),
                None,
                None,
                None,
            )
            .freeze()
            .expect("freeze");
            let mut raw = vec![];
            tx.write(&mut raw).expect("write");
            raw
        };

        let parent_bytes = pczt.serialize().expect("serialize");
        let make_pkg = |child: Vec<u8>| PcztPackage {
            pczt: parent_bytes.clone(),
            n_spends: [1, 0, 0, 0],
            sapling_indices: vec![],
            orchard_indices: vec![],
            ironwood_indices: vec![],
            can_sign: true,
            can_broadcast: true,
            price: None,
            category: None,
            is_issuance: false,
            follow_up: Some(zip320::FollowUp {
                child: Some(child),
                ..follow_up_template.clone()
            }),
        };
        let matched_child = make_child(parent_expiry, follow_up_template.amount, tex);
        let plan =
            TxPlan::from_package(&Network::Main, &make_pkg(matched_child)).expect("matched plan");
        assert!(
            plan.can_broadcast,
            "matched parent+child must stay broadcastable"
        );
        assert_eq!(plan.steps, 2);

        // Wrong child expiry clears can_broadcast.
        let wrong_expiry = make_child(
            BlockHeight::from_u32(u32::from(parent_expiry) + 1),
            follow_up_template.amount,
            tex,
        );
        let plan = TxPlan::from_package(&Network::Main, &make_pkg(wrong_expiry))
            .expect("wrong expiry plan");
        assert!(!plan.can_broadcast);

        // Wrong child amount (envelope mismatch) clears can_broadcast.
        let wrong_amount = make_child(parent_expiry, follow_up_template.amount - 1_000, tex);
        let plan = TxPlan::from_package(&Network::Main, &make_pkg(wrong_amount))
            .expect("wrong amount plan");
        assert!(!plan.can_broadcast);
    }

    #[test]
    fn from_package_clears_can_broadcast_for_v7_child_with_typed_pq_output() {
        let pq_child = crate::pay::zip320::payment_tests::v7_child_with_pq_output(
            zcash_transparent::bundle::OutPoint::new([1; 32], 0),
            20_000,
            10_000,
            5_000,
            5_000,
        );
        let plan = TxPlan::from_package(
            &Network::Main,
            &minimal_package(false, true, Some(base_follow_up(Some(pq_child)))),
        )
        .expect("plan");
        assert!(
            !plan.can_broadcast,
            "v7 TEX child carrying a typed PQ output must clear can_broadcast"
        );
    }
}
