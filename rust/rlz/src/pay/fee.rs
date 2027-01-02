use orchard::Proof;
use zcash_primitives::transaction::{
    components::{
        orchard::{
            ACTION_SIZE as ORCHARD_ACTION_SIZE, BUNDLE_OVERHEAD as ORCHARD_BUNDLE_OVERHEAD,
            SPEND_AUTH_SIG_SIZE as ORCHARD_AUTH_SIG_SIZE,
        },
        sapling::{
            BUNDLE_OVERHEAD as SAPLING_BUNDLE_OVERHEAD, OUTPUT_DESCRIPTION_SIZE,
            SPEND_DESCRIPTION_SIZE,
        },
    },
    fees::{
        transparent::{sighash_info_size, PQ_OUTPUT_DUST_THRESHOLD},
        zip317::{
            FeeRule, GRACE_ACTIONS, P2PKH_STANDARD_INPUT_SIZE, P2PKH_STANDARD_OUTPUT_SIZE,
            REVISION_3_INPUT_BYTES_PER_ACTION, TRANSPARENT_BUNDLE_OVERHEAD, TX_HEADER_SIZE,
            V7_P2PKH_STANDARD_INPUT_SIZE,
        },
    },
    TxVersion,
};
use zcash_protocol::{
    consensus::{BlockHeight, NetworkUpgrade, Parameters as _},
    value::Zatoshis,
};
use zcash_transparent::bundle::pq::OUTPUT_BYTES as PQ_OUTPUT_SIZE;

use crate::api::coin::Network;

pub const LEGACY_COST_PER_ACTION: u64 = 5000;
pub const REDUCED_COST_PER_ACTION: u64 = 1000;
pub const MAINNET_FEE_REDUCTION_HEIGHT: u32 = 3_590_000;
pub const TESTNET_FEE_REDUCTION_HEIGHT: u32 = 4_465_026;

/// The ZIP 2009 marginal fee for a transaction landing at `target_height`. The planner, the
/// builder's rule, the dust floors and the migration pad must all read one value of it.
pub fn cost_per_action(network: &Network, target_height: u32) -> u64 {
    let reduction_height = match network {
        Network::Main => MAINNET_FEE_REDUCTION_HEIGHT,
        Network::Test => TESTNET_FEE_REDUCTION_HEIGHT,
        Network::Regtest(_) => 0,
        // The ZSA node fork predates the reduction.
        Network::ZsaRegtest(_) => return LEGACY_COST_PER_ACTION,
    };
    if target_height >= reduction_height {
        REDUCED_COST_PER_ACTION
    } else {
        LEGACY_COST_PER_ACTION
    }
}

/// Whether ZIP 317 Revision 3 prices the transparent inputs of a transaction at `target_height`.
pub fn revision_3(network: &Network, target_height: u32) -> bool {
    network.is_nu_active(NetworkUpgrade::Nu8, BlockHeight::from_u32(target_height))
}

/// The builder requires a plan's fee to match this rule exactly.
pub fn fee_rule(network: &Network, target_height: u32) -> FeeRule {
    FeeRule::non_standard(
        Zatoshis::const_from_u64(cost_per_action(network, target_height)),
        GRACE_ACTIONS,
        legacy_input_bytes_per_action(revision_3(network, target_height)),
        P2PKH_STANDARD_OUTPUT_SIZE,
    )
    .expect("standard P2PKH sizes are non-zero")
}

fn legacy_input_bytes_per_action(revision_3: bool) -> usize {
    if revision_3 {
        REVISION_3_INPUT_BYTES_PER_ACTION
    } else {
        P2PKH_STANDARD_INPUT_SIZE
    }
}

/// A single-key Bonsai input as the builder prices it (ZIP 273).
pub const PQ_INPUT_SIZE: usize = 7_903;

/// ZIP 317 Revision 3 counts this many post-quantum input bytes as one legacy byte.
const PQ_INPUT_BYTES_PER_LEGACY_INPUT_BYTE: usize = 5;

/// Within the relay limit, 38 PQ inputs leave room for the rest of the transaction.
pub const MAX_PQ_INPUTS: usize = 38;

/// A post-quantum output below this is dust to the relay policy of ZIP 273.
pub fn pq_dust_threshold() -> u64 {
    PQ_OUTPUT_DUST_THRESHOLD.into_u64()
}

/// The largest serialized transaction a node relays from NU8.
pub const MAX_RELAY_TX_SIZE: usize = 320_000;

/// The serialized size of the OP_RETURN output that carries `text`.
pub fn op_return_output_size(text: &str) -> usize {
    let value_and_script_length = 8 + 1;
    let push_opcode = if text.len() > 75 { 2 } else { 1 };
    value_and_script_length + 1 + push_opcode + text.len()
}

/// The transparent part of a transaction, by kind of input and output.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TransparentCounts {
    pub legacy_inputs: u64,
    pub pq_inputs: u64,
    pub legacy_outputs: u64,
    pub pq_outputs: u64,
    /// The serialized size of the OP_RETURN outputs, which no count of payments tells.
    pub op_return_bytes: usize,
}

impl TransparentCounts {
    /// A post-quantum input or output makes the transaction v7 (ZIP 248).
    pub fn is_v7(&self) -> bool {
        self.pq_inputs > 0 || self.pq_outputs > 0
    }

    fn input_bytes(&self) -> (usize, usize) {
        let legacy_size = if self.is_v7() {
            V7_P2PKH_STANDARD_INPUT_SIZE
        } else {
            P2PKH_STANDARD_INPUT_SIZE
        };
        (
            self.legacy_inputs as usize * legacy_size,
            self.pq_inputs as usize * PQ_INPUT_SIZE,
        )
    }

    fn output_bytes(&self) -> usize {
        self.legacy_outputs as usize * P2PKH_STANDARD_OUTPUT_SIZE
            + self.pq_outputs as usize * PQ_OUTPUT_SIZE
            + self.op_return_bytes
    }

    /// ZIP 317 logical actions: max(ceil((5T + P) / 800), ceil(out / 34)) from Revision 3,
    /// legacy and post-quantum bytes rounded once together.
    pub fn logical_actions(&self, revision_3: bool) -> u64 {
        let (legacy, pq) = self.input_bytes();
        let weight = if revision_3 {
            PQ_INPUT_BYTES_PER_LEGACY_INPUT_BYTE
        } else {
            1
        };
        let input_actions =
            (weight * legacy + pq).div_ceil(weight * legacy_input_bytes_per_action(revision_3));
        let output_actions = self.output_bytes().div_ceil(P2PKH_STANDARD_OUTPUT_SIZE);
        input_actions.max(output_actions) as u64
    }
}

/// What bounds a transaction's serialized size: its transparent part, its Sapling spends and
/// outputs, and its Orchard and Ironwood actions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TxShape {
    pub transparent: TransparentCounts,
    pub sapling_spends: usize,
    pub sapling_outputs: usize,
    pub orchard_actions: usize,
    pub ironwood_actions: usize,
}

impl TxShape {
    /// An upper bound on the serialized size: upstream's conservative estimate.
    pub fn estimated_size(&self) -> usize {
        let (legacy, pq) = self.transparent.input_bytes();
        let version = if self.transparent.is_v7() {
            TxVersion::V7
        } else {
            TxVersion::V6
        };
        self.size_bound(legacy + pq, self.transparent.output_bytes(), version)
    }

    fn size_bound(
        &self,
        transparent_input_bytes: usize,
        transparent_output_bytes: usize,
        version: TxVersion,
    ) -> usize {
        let transparent = transparent_input_bytes > 0 || transparent_output_bytes > 0;
        let sapling = self.sapling_spends > 0 || self.sapling_outputs > 0;
        let sapling_bytes = if sapling {
            SAPLING_BUNDLE_OVERHEAD
                + (self.sapling_spends + 2) * SPEND_DESCRIPTION_SIZE
                + (self.sapling_outputs + 2) * OUTPUT_DESCRIPTION_SIZE
        } else {
            0
        };
        let framing = v7_framing_bytes(
            version,
            usize::from(transparent)
                + usize::from(sapling)
                + usize::from(self.orchard_actions > 0)
                + usize::from(self.ironwood_actions > 0),
            transparent,
            signatures(if sapling { self.sapling_spends + 2 } else { 0 })
                + signatures(self.orchard_actions)
                + signatures(self.ironwood_actions),
        );
        TX_HEADER_SIZE
            + usize::from(transparent) * TRANSPARENT_BUNDLE_OVERHEAD
            + transparent_input_bytes
            + transparent_output_bytes
            + sapling_bytes
            + orchard_bundle_bytes(self.orchard_actions)
            + orchard_bundle_bytes(self.ironwood_actions)
            + framing
    }
}

/// Orchard-family actions bounding `spends` and `outputs`: enough for a bundle that cannot pair
/// them, plus its padding.
pub fn bundle_actions(spends: usize, outputs: usize) -> usize {
    if spends == 0 && outputs == 0 {
        0
    } else {
        spends + outputs + 2
    }
}

fn orchard_bundle_bytes(actions: usize) -> usize {
    if actions == 0 {
        return 0;
    }
    ORCHARD_BUNDLE_OVERHEAD
        + Proof::expected_proof_size(actions)
        + actions * (ORCHARD_ACTION_SIZE + ORCHARD_AUTH_SIG_SIZE)
}

/// One signature per spend or action, and a binding signature per present bundle.
fn signatures(count: usize) -> usize {
    count + usize::from(count > 0)
}

// The ZIP 248 framing a v7 transaction adds, as upstream bounds it.
const V7_VALUE_POOL_DELTA_SIZE: usize = 1 + 1 + 8;
const V7_VALUE_POOL_BUNDLE_TYPES: usize = 7;
const V7_BUNDLE_ENTRY_HEADER_SIZE: usize = 1 + 1 + 5;
const V7_TRANSPARENT_EXTRA_SIZE: usize = 9 + 9 + 4;

fn v7_framing_bytes(
    version: TxVersion,
    bundles: usize,
    transparent: bool,
    shielded_signatures: usize,
) -> usize {
    if version != TxVersion::V7 {
        return 0;
    }
    V7_VALUE_POOL_BUNDLE_TYPES * V7_VALUE_POOL_DELTA_SIZE
        + bundles * 2 * V7_BUNDLE_ENTRY_HEADER_SIZE
        + usize::from(transparent) * V7_TRANSPARENT_EXTRA_SIZE
        + shielded_signatures * sighash_info_size(version)
}

/// ZIP-317 creation cost per new asset, in equivalent logical actions.
/// Zebra currently uses 0; this matches the upstream `FeeRule::standard()`
/// constant but may diverge on networks where zebra configures it differently.
pub const CREATION_COST: u64 = 0;

#[derive(Clone, Debug)]
pub struct FeeManager {
    pub cost_per_action: u64,
    pub num_inputs: [u8; 4],
    pub num_outputs: [u8; 4],
    /// Logical actions contributed by the issue bundle (ZIP-317).
    /// Equal to `total_issue_note_count + CREATION_COST * asset_creation_count`.
    pub issuance_actions: u64,
    /// In migration mode (O→O self-sends), the Orchard V3 bundle disables
    /// cross-address transfers, so actions are `spends + outputs` instead
    /// of `max(spends, outputs)`.
    pub migration: bool,
    pub revision_3: bool,
}

impl FeeManager {
    pub fn new(cost_per_action: u64) -> Self {
        Self {
            cost_per_action,
            num_inputs: [0; 4],
            num_outputs: [0; 4],
            issuance_actions: 0,
            migration: false,
            revision_3: false,
        }
    }

    /// The fee of a transaction mined at `height`.
    pub fn at(network: &Network, height: u32) -> Self {
        Self {
            revision_3: revision_3(network, height),
            ..Self::new(cost_per_action(network, height))
        }
    }

    // Add an input
    pub fn add_input(&mut self, pool: u8) {
        self.num_inputs[pool as usize] += 1;
    }

    // Add an output
    pub fn add_output(&mut self, pool: u8) {
        self.num_outputs[pool as usize] += 1;
    }

    // Remove an output
    pub fn remove_output(&mut self, pool: u8) {
        self.num_outputs[pool as usize] -= 1;
    }

    /// Add logical actions from the issue bundle.
    /// `issue_note_count` — total number of issue notes across all issue actions.
    /// `asset_creation_count` — number of new assets being created (first issuance).
    pub fn add_issuance_actions(&mut self, issue_note_count: u64, asset_creation_count: u64) {
        self.issuance_actions += issue_note_count + CREATION_COST * asset_creation_count;
    }

    // Return the current amount of fees
    pub fn fee(&self) -> u64 {
        let t = TransparentCounts {
            legacy_inputs: self.num_inputs[0].into(),
            legacy_outputs: self.num_outputs[0].into(),
            ..TransparentCounts::default()
        }
        .logical_actions(self.revision_3);
        let s = if self.num_inputs[1] > 0 || self.num_outputs[1] > 0 {
            // if any sapling, # bundle outputs = max(2, # outputs)
            // if any input, # bundle inputs = max(1, # inputs)
            // # logical sapling = max(# bundle in, bundle out) =
            // max(2, # inputs, # outputs)
            // I O -> BI BO -> L
            // 0 0 -> 0  0  -> 0
            // 1 0 -> 1  2  -> 2
            // 0 1 -> 0  2  -> 2
            // 1 1 -> 1  2  -> 2
            // 2 1 -> 2  1  -> 2
            // etc.
            //
            // basically it is max(# inputs, # outputs, 2) unless there
            // is no input or output
            self.num_inputs[1].max(self.num_outputs[1]).max(2)
        } else {
            0
        };
        let o = if self.num_inputs[2] > 0 || self.num_outputs[2] > 0 {
            if self.migration {
                (self.num_inputs[2] as u64 + self.num_outputs[2] as u64).max(2)
            } else {
                self.num_inputs[2].max(self.num_outputs[2]).max(2) as u64
            }
        } else {
            0
        };
        let i = if self.num_inputs[3] > 0 || self.num_outputs[3] > 0 {
            // Ironwood has same padding as Orchard: min 2 actions
            self.num_inputs[3].max(self.num_outputs[3]).max(2)
        } else {
            0
        };
        let f = (t + s as u64 + o + i as u64).max(2); // minimum 2 logical actions
                                                      // Issuance actions are counted by the builder as orchard actions,
                                                      // so we don't add them separately here. The issuance counts are
                                                      // informational for logging only.
        f as u64 * self.cost_per_action
    }

    #[allow(dead_code)]
    fn min_actions_padding(a: u8) -> u8 {
        if a == 0 {
            0
        } else {
            a.max(2)
        }
    }
}

impl std::fmt::Display for FeeManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "fee: {}:{} {}:{} {}:{} {}:{} issuance:{}",
            self.num_inputs[0],
            self.num_outputs[0],
            self.num_inputs[1],
            self.num_outputs[1],
            self.num_inputs[2],
            self.num_outputs[2],
            self.num_inputs[3],
            self.num_outputs[3],
            self.issuance_actions,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::coin::network_from_coin;
    use zcash_primitives::transaction::fees::transparent::OutputView as _;
    use zcash_primitives::transaction::fees::{transparent::InputSize, FeeRule as _};
    use zcash_protocol::consensus::{BlockHeight, BranchId};
    use zcash_script::{op, script};
    use zcash_transparent::bundle::TxOut;

    #[test]
    fn cost_per_action_follows_zip_2009_at_the_target_height() {
        let regtest = network_from_coin(2);
        let zsa_regtest = network_from_coin(3);
        let cases = [
            (
                &Network::Main,
                MAINNET_FEE_REDUCTION_HEIGHT - 1,
                LEGACY_COST_PER_ACTION,
            ),
            (
                &Network::Main,
                MAINNET_FEE_REDUCTION_HEIGHT,
                REDUCED_COST_PER_ACTION,
            ),
            (
                &Network::Test,
                TESTNET_FEE_REDUCTION_HEIGHT - 1,
                LEGACY_COST_PER_ACTION,
            ),
            (
                &Network::Test,
                TESTNET_FEE_REDUCTION_HEIGHT,
                REDUCED_COST_PER_ACTION,
            ),
            (&regtest, 0, REDUCED_COST_PER_ACTION),
            (&zsa_regtest, u32::MAX, LEGACY_COST_PER_ACTION),
        ];
        for (network, height, expected) in cases {
            assert_eq!(
                cost_per_action(network, height),
                expected,
                "{network:?} @ {height}"
            );
        }
    }

    fn mainnet_nu8() -> u32 {
        Network::Main
            .activation_height(NetworkUpgrade::Nu8)
            .expect("nu8")
            .into()
    }

    #[test]
    fn fee_rule_prices_a_plan_as_the_fee_manager_does_at_either_rate() {
        for height in [MAINNET_FEE_REDUCTION_HEIGHT - 1, mainnet_nu8()] {
            let required = fee_rule(&Network::Main, height)
                .fee_required(
                    &Network::Main,
                    BlockHeight::from_u32(height),
                    std::iter::empty::<InputSize>(),
                    std::iter::empty::<usize>(),
                    0,
                    0,
                    2,
                    0,
                )
                .expect("fee");
            let mut manager = FeeManager::at(&Network::Main, height);
            manager.add_input(2);
            manager.add_output(2);
            manager.add_output(2);
            assert_eq!(required.into_u64(), manager.fee());
        }
    }

    fn input_sizes(counts: &TransparentCounts) -> Vec<InputSize> {
        let (legacy, pq) = counts.input_bytes();
        let legacy_size = legacy
            .checked_div(counts.legacy_inputs as usize)
            .unwrap_or(0);
        let legacy = (0..counts.legacy_inputs).map(|_| InputSize::Legacy(legacy_size));
        let pq = (0..counts.pq_inputs).map(|_| InputSize::Pq(pq / counts.pq_inputs as usize));
        legacy.chain(pq).collect()
    }

    fn output_sizes(counts: &TransparentCounts) -> Vec<usize> {
        let legacy = (0..counts.legacy_outputs).map(|_| P2PKH_STANDARD_OUTPUT_SIZE);
        let pq = (0..counts.pq_outputs).map(|_| PQ_OUTPUT_SIZE);
        legacy.chain(pq).collect()
    }

    #[test]
    fn transparent_counts_logical_actions_match_the_standard_rule_around_nu8() {
        let counts = |legacy_inputs, pq_inputs, legacy_outputs, pq_outputs| TransparentCounts {
            legacy_inputs,
            pq_inputs,
            legacy_outputs,
            pq_outputs,
            op_return_bytes: 0,
        };
        let cases = [
            (counts(16, 0, 1, 0), 16, 15),
            (counts(18, 0, 0, 1), 19, 17),
            (counts(0, 1, 0, 0), 53, 10),
            (counts(2, 1, 3, 1), 55, 12),
            (counts(0, 0, 0, 5), 7, 7),
            (counts(1, 0, 1, 0), 1, 1),
        ];
        for (counts, before_nu8, from_nu8) in cases {
            for (height, expected) in [(mainnet_nu8() - 1, before_nu8), (mainnet_nu8(), from_nu8)] {
                let library = FeeRule::standard()
                    .fee_required(
                        &Network::Main,
                        BlockHeight::from_u32(height),
                        input_sizes(&counts),
                        output_sizes(&counts),
                        0,
                        0,
                        0,
                        0,
                    )
                    .expect("fee")
                    .into_u64()
                    / REDUCED_COST_PER_ACTION;
                let ours = counts.logical_actions(revision_3(&Network::Main, height));
                assert_eq!(ours, expected, "{counts:?} @ {height}");
                assert_eq!(
                    library,
                    ours.max(GRACE_ACTIONS as u64),
                    "{counts:?} @ {height}"
                );
            }
        }
    }

    #[test]
    fn fee_rule_from_nu8_one_pq_input_and_one_shielded_output_costs_twelve_thousand() {
        let fee = fee_rule(&Network::Main, mainnet_nu8())
            .fee_required(
                &Network::Main,
                BlockHeight::from_u32(mainnet_nu8()),
                [InputSize::Pq(PQ_INPUT_SIZE)],
                std::iter::empty::<usize>(),
                0,
                0,
                0,
                2,
            )
            .expect("fee");

        assert_eq!(fee.into_u64(), 12_000);
    }

    fn script_bytes(script: &zcash_transparent::address::Script) -> usize {
        zcash_encoding::CompactSize::serialized_size(script.0 .0.len()) + script.0 .0.len()
    }

    /// The bound for `tx`'s own shape, from the sizes its components actually have.
    fn bound_of(tx: &zcash_primitives::transaction::Transaction) -> usize {
        let version = tx.version();
        let (inputs, outputs) = tx.transparent_bundle().map_or((0, 0), |bundle| {
            let legacy = bundle
                .vin()
                .iter()
                .map(|vin| 36 + script_bytes(vin.script_sig()) + 4 + sighash_info_size(version));
            let pq = bundle
                .pq_inputs()
                .iter()
                .map(|input| match InputSize::from(input) {
                    InputSize::Pq(size) => size,
                    other => panic!("{other:?}"),
                });
            let legacy_outputs = bundle
                .vout()
                .iter()
                .map(|vout| 8 + script_bytes(vout.script_pubkey()));
            let pq_outputs = bundle.pq_outputs().len() * PQ_OUTPUT_SIZE;
            (
                legacy.chain(pq).sum(),
                legacy_outputs.sum::<usize>() + pq_outputs,
            )
        });
        let shape = TxShape {
            sapling_spends: tx
                .sapling_bundle()
                .map_or(0, |bundle| bundle.shielded_spends().len()),
            sapling_outputs: tx
                .sapling_bundle()
                .map_or(0, |bundle| bundle.shielded_outputs().len()),
            orchard_actions: tx
                .orchard_bundle()
                .map_or(0, |bundle| bundle.actions().len()),
            ironwood_actions: tx
                .ironwood_bundle()
                .map_or(0, |bundle| bundle.actions().len()),
            ..TxShape::default()
        };
        shape.size_bound(inputs, outputs, version)
    }

    fn serialized_len(tx: &zcash_primitives::transaction::Transaction) -> usize {
        let mut bytes = vec![];
        tx.write(&mut bytes).expect("write");
        bytes.len()
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(48))]

        #[test]
        fn size_bound_real_transaction_is_never_exceeded(
            tx in proptest::prop_oneof![
                zcash_primitives::transaction::testing::arb_tx(BranchId::Nu6_2),
                zcash_primitives::transaction::testing::arb_tx(BranchId::Nu6_3),
                zcash_primitives::transaction::testing::arb_tx(BranchId::Nu8),
            ]
        ) {
            proptest::prop_assert!(bound_of(&tx) >= serialized_len(&tx));
        }
    }

    #[test]
    fn fee_manager_two_actions_at_the_reduced_rate_cost_two_thousand() {
        let mut manager = FeeManager::new(REDUCED_COST_PER_ACTION);
        manager.add_input(0);
        manager.add_output(0);
        assert_eq!(manager.fee(), 2_000);
    }

    #[test]
    fn op_return_output_size_of_every_length_is_the_size_the_builder_prices() {
        for length in 1..=80 {
            let text = "x".repeat(length);
            let script = script::Component(vec![
                op::RETURN,
                op::push_value(text.as_bytes()).expect("short enough"),
            ]);
            let output = TxOut::new(Zatoshis::ZERO, (&script).into());

            assert_eq!(
                op_return_output_size(&text),
                output.serialized_size(),
                "{length}"
            );
        }
    }
}
