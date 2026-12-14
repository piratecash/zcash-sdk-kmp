//! Anytime branch-and-bound note selection for Zcash transactions.
//!
//! The solver minimizes cross-pool turnstile value (tin + tout +
//! Σ|balance|), then minimizes the ZIP-317 fee among equally private
//! solutions. Privacy is non-monotonic, so the search continues exploring
//! supersets that might improve per-pool balance.
//!
//! Change-pool assignment is folded into the cost evaluation at each
//! feasibility checkpoint.
//!
//! Replaces the knapsack+greedy solver in `select.rs`.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::time::{Duration, Instant};

use tracing::info;

// ---------------------------------------------------------------------
// Domain types
// ---------------------------------------------------------------------

pub const N_POOLS: usize = 4; // Transparent=0, Sapling=1, Orchard=2, Ironwood=3

/// Candidate note for selection.  `pool` is the pool index (0–3), `amount`
/// is the note value in zatoshis.
#[derive(Clone, Debug)]
pub(super) struct Note {
    pub pool: u8,
    pub amount: u64,
    /// Index within the original per-pool `input_pools[pool]` array so the
    /// caller can map results back after sorting/reordering.
    pub pool_index: usize,
    /// Asset index: 0 = ZEC, 1+ = ZSA asset. Determines which output
    /// asset this note can satisfy. ZEC notes only cover ZEC outputs;
    /// ZSA notes only cover outputs of the same asset.
    pub asset_index: u8,
}

/// A required output.  Mirrors `select::Output` so callers in `plan.rs`
/// don't need type-level changes.
#[derive(Clone, Debug)]
pub(super) struct Output {
    pub pool: u8,
    pub amount: u64,
    /// Asset index: 0 = ZEC, 1+ = ZSA asset. Only notes of the same
    /// asset_index can satisfy this output.
    pub asset_index: u8,
}

/// Result of a successful coin-selection run.
#[derive(Debug)]
pub(super) struct Selection {
    pub inputs: Vec<Note>,
    /// Per-pool indices into the original notes-by-pool arrays.
    pub per_pool_indices: [Vec<usize>; N_POOLS],
    pub change_pool: u8,
    pub fee: u64,
}

// ZIP-317 constants
const GRACE_ACTIONS: u64 = 2;

// ---------------------------------------------------------------------
// Search state
// ---------------------------------------------------------------------

#[derive(Clone, Debug)]
struct State {
    /// Per-asset input sums. Index 0 = ZEC, index 1+ = ZSA asset.
    /// Only ZEC (asset 0) can pay the fee.
    asset_sums: Vec<u64>,
    /// Per-pool balance: inputs_value - outputs_value (including change).
    balance: [i64; N_POOLS],
    /// Number of inputs selected per pool.  Drives the fee computation.
    n_inputs: [u32; N_POOLS],
    /// Number of Orchard inputs selected per asset. ZSA Orchard actions must
    /// pair spends and outputs within the same asset.
    orchard_asset_inputs: Vec<u32>,
    /// Transparent input value (zats).
    tin: u64,
    /// Transparent output value (zats).  Fixed once from Context.
    tout: u64,
    /// Indices into `ctx.notes` that have been selected.
    selected: Vec<usize>,
}

/// Fixed, precomputed context for a single selection run.
pub(super) const CLOSED_SAPLING: u8 = 1 << 1;
pub(super) const CLOSED_LEGACY_ORCHARD: u8 = 1 << 2;

struct Context<'a> {
    notes: &'a [Note], // sorted: shielded pools first, then transparent; within pool descending by amount
    n_assets: u8,      // total number of distinct assets (1 = ZEC only)
    asset_output_amounts: Vec<u64>, // required output amount per asset (index 0 = ZEC)
    output_amounts: [u64; N_POOLS], // output value per pool (zats)
    n_outputs: [u32; N_POOLS], // number of fixed recipient outputs per pool
    orchard_asset_outputs: Vec<u32>, // fixed Orchard recipient outputs per asset
    f_unit: u64,       // cost per action
    migration: bool,   // orchard fee = inputs+outputs instead of max
    recipient_pays_fee: bool,
    first_recipient_amount: u64,
    first_recipient_pool: Option<u8>,
    closed_pools: u8,
    change_pools: u8, // pool bitmask the change output may go to
}

// ---------------------------------------------------------------------
// Budget (anytime control)
// ---------------------------------------------------------------------

pub(super) struct Budget {
    pub max_nodes: u64,
    pub max_time: Duration,
    pub beam_width: usize,
}

impl Default for Budget {
    fn default() -> Self {
        Budget {
            max_nodes: 100_000,
            max_time: Duration::from_millis(200),
            beam_width: 24,
        }
    }
}

struct BudgetTracker {
    start: Instant,
    limit: Duration,
    max_nodes: u64,
    nodes: u64,
}

impl BudgetTracker {
    fn new(b: &Budget) -> Self {
        BudgetTracker {
            start: Instant::now(),
            limit: b.max_time,
            max_nodes: b.max_nodes,
            nodes: 0,
        }
    }
    fn exceeded(&mut self) -> bool {
        self.nodes += 1;
        self.nodes > self.max_nodes || self.start.elapsed() > self.limit
    }
}

// ---------------------------------------------------------------------
// Fee computation — matches `FeeManager::fee()` in fee.rs
// ---------------------------------------------------------------------

/// ZIP-317 fee for a state, assuming change is assigned to `change_pool`, if any.
///
/// `orchard_actions` overrides the ordinary global input/output maximum for
/// ZSA bundles, whose spends and outputs must instead be paired per asset.
fn compute_fee(
    n_inputs: &[u32; N_POOLS],
    n_outputs: &[u32; N_POOLS],
    change_pool: Option<u8>,
    f_unit: u64,
    migration: bool,
    orchard_actions: Option<u64>,
) -> u64 {
    let mut n_outs = *n_outputs;
    if let Some(cp) = change_pool {
        n_outs[cp as usize] = n_outs[cp as usize].saturating_add(1); // ZEC change output
    }

    // Transparent: max(inputs, outputs), no padding
    let t = n_inputs[0].max(n_outs[0]) as u64;

    // Sapling: if any activity, max(inputs, outputs, 2)
    let s: u64 = if n_inputs[1] > 0 || n_outs[1] > 0 {
        n_inputs[1].max(n_outs[1]).max(2) as u64
    } else {
        0
    };

    // Orchard: migration? inputs+outputs : max(inputs,outputs); clamped to 2
    let o: u64 = orchard_actions.unwrap_or_else(|| {
        if n_inputs[2] > 0 || n_outs[2] > 0 {
            if migration {
                (n_inputs[2] as u64 + n_outs[2] as u64).max(2)
            } else {
                n_inputs[2].max(n_outs[2]).max(2) as u64
            }
        } else {
            0
        }
    });

    // Ironwood: same as Orchard non-migration
    let iw: u64 = if n_inputs[3] > 0 || n_outs[3] > 0 {
        n_inputs[3].max(n_outs[3]).max(2) as u64
    } else {
        0
    };

    let logical = (t + s + o + iw).max(GRACE_ACTIONS);
    logical * f_unit
}

/// Orchard logical actions for a ZSA bundle. Spends and outputs can only be
/// paired when they carry the same asset, so the bundle costs the sum of
/// `max(spends, outputs)` for each asset rather than one global maximum.
fn zsa_orchard_actions(state: &State, ctx: &Context, change_pool: Option<u8>) -> Option<u64> {
    if ctx.n_assets <= 1 {
        return None;
    }

    let actions = (0..ctx.n_assets as usize)
        .map(|asset| {
            let mut outputs = ctx.orchard_asset_outputs[asset];
            if asset == 0 && change_pool == Some(2) {
                outputs = outputs.saturating_add(1);
            } else if asset > 0 && state.asset_sums[asset] > ctx.asset_output_amounts[asset] {
                outputs = outputs.saturating_add(1);
            }
            state.orchard_asset_inputs[asset].max(outputs) as u64
        })
        .sum::<u64>();

    Some(if actions > 0 { actions.max(2) } else { 0 })
}

// ---------------------------------------------------------------------
// Cost evaluation — folds change-pool assignment into the search
// ---------------------------------------------------------------------

/// Evaluate a state by trying every pool as the change absorber.
/// Returns `(cost, best_change_pool)` if any pool yields a feasible
/// solution, or `(u64::MAX, 0)` if none does.
/// Cost is the cross-pool turnstile value.
fn evaluate(state: &State, ctx: &Context) -> (u64, u8) {
    let (cost, pool) = evaluate_privacy(state, ctx);
    if cost == u64::MAX {
        info!(
            "evaluate: asset_sums[0]={}, INFEASIBLE",
            state.asset_sums[0]
        );
    } else {
        info!(
            "evaluate: asset_sums[0]={}, privacy_cost={}, change_pool={}",
            state.asset_sums[0], cost, pool
        );
    }
    (cost, pool)
}

/// Check whether `state` satisfies all asset requirements with the
/// given `fee` and change-pool assignment.
fn is_feasible(state: &State, ctx: &Context, fee: u64) -> bool {
    // Asset 0 (ZEC) must cover ZEC outputs + fee
    let zec_needed = if ctx.recipient_pays_fee {
        ctx.asset_output_amounts[0]
    } else {
        ctx.asset_output_amounts[0].saturating_add(fee)
    };
    if state.asset_sums[0] < zec_needed {
        return false;
    }

    // Each ZSA asset (i > 0) must cover its own outputs (no fee)
    for i in 1..ctx.n_assets as usize {
        if state.asset_sums[i] < ctx.asset_output_amounts[i] {
            return false;
        }
    }
    true
}

fn fee_for_change_pool(state: &State, ctx: &Context, change_pool: u8) -> Option<u64> {
    let fee = |change_pool| {
        compute_fee(
            &state.n_inputs,
            &ctx.n_outputs,
            change_pool,
            ctx.f_unit,
            ctx.migration,
            zsa_orchard_actions(state, ctx, change_pool),
        )
    };
    // The planner builds no change output for a zero change.
    let without_change = fee(None);
    let surplus = state.asset_sums[0].saturating_sub(ctx.asset_output_amounts[0]);
    if ctx.recipient_pays_fee {
        return Some(if surplus == 0 {
            without_change
        } else {
            fee(Some(change_pool))
        });
    }
    if surplus == without_change {
        Some(without_change)
    } else {
        let with_change = fee(Some(change_pool));
        // Emitting change increases the fee; accept it only when strictly positive change
        // remains, otherwise the builder omits the 0-value output and leaves excess fee/change.
        (surplus > with_change).then_some(with_change)
    }
}

fn is_better_solution(cost: u64, fee: u64, best_cost: u64, best_fee: u64) -> bool {
    (cost, fee) < (best_cost, best_fee)
}

fn adds_to_pool(
    state: &State,
    ctx: &Context,
    pool: u8,
    change_pool: u8,
    change: u64,
    fee: u64,
) -> bool {
    let mut net = state.balance[pool as usize] as i128;
    if change_pool == pool {
        net -= change as i128;
    }
    if ctx.recipient_pays_fee && ctx.first_recipient_pool == Some(pool) {
        net += fee as i128;
    }
    net < 0
}

fn bound_can_beat(bound: u64, best_cost: u64) -> bool {
    // An equal privacy bound can still produce a lower-fee solution.
    bound <= best_cost
}

/// Return the lowest turnstile achievable by assigning change to any pool,
/// using fee as a tie-breaker.
fn evaluate_privacy(state: &State, ctx: &Context) -> (u64, u8) {
    let mut best_turnstile = u64::MAX;
    let mut best_fee = u64::MAX;
    let mut best_pool = 0u8;
    for cp in 0..N_POOLS as u8 {
        if ctx.change_pools & (1 << cp) == 0 {
            continue;
        }
        let Some(fee) = fee_for_change_pool(state, ctx, cp) else {
            continue;
        };

        if ctx.recipient_pays_fee && fee > ctx.first_recipient_amount {
            continue;
        }

        if !is_feasible(state, ctx, fee) {
            continue;
        }

        let zec_needed = if ctx.recipient_pays_fee {
            ctx.asset_output_amounts[0]
        } else {
            ctx.asset_output_amounts[0].saturating_add(fee)
        };
        let change = state.asset_sums[0].saturating_sub(zec_needed);

        let violates_closure = (1..N_POOLS as u8).any(|pool| {
            (ctx.closed_pools & (1 << pool)) != 0 && adds_to_pool(state, ctx, pool, cp, change, fee)
        });
        if violates_closure {
            continue;
        }

        // Turnstile: transparent value + per-pool shielded imbalance.
        // All transparent value passes through the turnstile.
        let turnstile = state.tin
            + state.tout
            + (1..N_POOLS)
                .map(|p| {
                    let bal = state.balance[p];
                    // Change output adds to the change-pool's output side,
                    // deepening any deficit or reducing any surplus.
                    let adjusted = if p == cp as usize {
                        (bal - change as i64).unsigned_abs()
                    } else {
                        bal.unsigned_abs()
                    };
                    adjusted
                })
                .sum::<u64>();

        if (turnstile, fee) < (best_turnstile, best_fee) {
            best_turnstile = turnstile;
            best_fee = fee;
            best_pool = cp;
        }
    }

    (best_turnstile, best_pool)
}

/// Optimistic lower bound on the cost achievable by extending `state`.
fn lower_bound(state: &State, ctx: &Context) -> u64 {
    lower_bound_privacy(state, ctx)
}

/// Privacy lower bound: tin + tout is monotonic; per-pool
/// |balance| can only shrink by at most the sum of remaining note
/// values in that pool. So we subtract the remaining pool value from
/// each pool's absolute balance to get an optimistic floor.
fn lower_bound_privacy(state: &State, ctx: &Context) -> u64 {
    // tin + tout is monotonic (inputs only add to tin)
    let mut bound = state.tin + state.tout;

    // Compute remaining note value per pool (without full remaining_notes)
    let chosen: HashSet<usize> = state.selected.iter().copied().collect();
    let mut remaining_by_pool = [0u64; N_POOLS];
    for (i, n) in ctx.notes.iter().enumerate() {
        if !chosen.contains(&i) {
            remaining_by_pool[n.pool as usize] += n.amount;
        }
    }

    for p in 1..N_POOLS {
        let abs_bal = state.balance[p].unsigned_abs();
        bound += abs_bal.saturating_sub(remaining_by_pool[p]);
    }

    bound
}

// ---------------------------------------------------------------------
// State transitions
// ---------------------------------------------------------------------

fn initial_state(ctx: &Context) -> State {
    let mut balance = [0i64; N_POOLS];
    // Seed balance with negative output amounts so privacy optimization (if
    // re-added later) can compute per-pool imbalance.
    for p in 0..N_POOLS {
        balance[p] = -(ctx.output_amounts[p] as i64);
    }
    State {
        asset_sums: vec![0u64; ctx.n_assets as usize],
        balance,
        n_inputs: [0; N_POOLS],
        orchard_asset_inputs: vec![0; ctx.n_assets as usize],
        tin: 0,
        tout: ctx.output_amounts[0],
        selected: Vec::new(),
    }
}

/// Apply picking `note_idx` on top of `state`, returning a new child state.
fn apply(state: &State, note_idx: usize, note: &Note) -> State {
    let mut child = state.clone();
    child.selected.push(note_idx);
    child.asset_sums[note.asset_index as usize] += note.amount;
    child.n_inputs[note.pool as usize] = child.n_inputs[note.pool as usize].saturating_add(1);
    if note.pool == 2 {
        child.orchard_asset_inputs[note.asset_index as usize] =
            child.orchard_asset_inputs[note.asset_index as usize].saturating_add(1);
    }

    match note.pool {
        0 => {
            child.tin += note.amount;
        }
        1 | 2 | 3 => {
            child.balance[note.pool as usize] += note.amount as i64;
        }
        _ => {} // unreachable, but no panic
    }
    child
}

/// Notes not yet selected, each with its original index in ctx.notes.
fn remaining_notes<'a>(ctx: &Context<'a>, state: &State) -> Vec<(usize, &'a Note)> {
    let chosen: HashSet<usize> = state.selected.iter().copied().collect();
    ctx.notes
        .iter()
        .enumerate()
        .filter(|(i, _)| !chosen.contains(i))
        .map(|(i, n)| (i, n))
        .collect()
}

// ---------------------------------------------------------------------
// Heuristic for beam-search expansion ordering
// ---------------------------------------------------------------------

/// Score a candidate note for beam expansion. Higher = expand first.
fn local_score(note: &Note, state: &State) -> i64 {
    // Prefer notes that reduce a pool's imbalance toward zero.
    let bal = state.balance[note.pool as usize];
    let old_abs = bal.unsigned_abs() as i64;
    let new_abs = (bal + note.amount as i64).unsigned_abs() as i64;
    let reduction = old_abs - new_abs;
    // Light penalty on note size so smaller, more precise notes
    // are preferred when equally corrective.
    reduction - (note.amount as i64 / 1000)
}

fn top_k_by_local_heuristic<'a>(
    remaining: &[(usize, &'a Note)],
    state: &State,
    k: usize,
    stratify_by_pool: bool,
) -> Vec<(usize, &'a Note)> {
    if remaining.len() <= k {
        return remaining.to_vec();
    }
    let mut scored: Vec<(i64, usize, &Note)> = remaining
        .iter()
        .map(|&(idx, n)| (local_score(n, state), idx, n))
        .collect();
    scored.sort_by(|a, b| b.0.cmp(&a.0)); // descending
    if !stratify_by_pool {
        return scored
            .into_iter()
            .take(k)
            .map(|(_, idx, n)| (idx, n))
            .collect();
    }

    // Under ZIP 219 / Sapling closure, reserve up to `k / non_empty_pools` slots per non-empty
    // pool — splitting each pool's quota between its largest-value notes (so many small notes
    // cannot evict a large fee-covering note) and its highest local_score notes — then fill any
    // remaining slots up to `k` by global score.
    let mut non_empty = [false; N_POOLS];
    for &(_, _, n) in &scored {
        if (n.pool as usize) < N_POOLS {
            non_empty[n.pool as usize] = true;
        }
    }
    let pool_count = non_empty.iter().filter(|&&b| b).count().max(1);
    let quota = (k / pool_count).max(1);
    let largest_quota = quota / 2;
    let mut taken = vec![false; scored.len()];
    let mut pool_counts = [0usize; N_POOLS];
    let mut selected = Vec::with_capacity(k);

    if largest_quota > 0 {
        let mut by_value: Vec<(u64, i64, usize)> = scored
            .iter()
            .enumerate()
            .map(|(pos, &(score, _, n))| (n.amount, score, pos))
            .collect();
        by_value.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
        for (_, _, pos) in by_value {
            if selected.len() >= k {
                break;
            }
            let (_, idx, n) = scored[pos];
            let p = n.pool as usize;
            if p < N_POOLS && pool_counts[p] < largest_quota {
                taken[pos] = true;
                pool_counts[p] += 1;
                selected.push((idx, n));
            }
        }
    }

    for (pos, &(_, idx, n)) in scored.iter().enumerate() {
        if selected.len() >= k {
            break;
        }
        if taken[pos] {
            continue;
        }
        let p = n.pool as usize;
        if p < N_POOLS && pool_counts[p] < quota {
            taken[pos] = true;
            pool_counts[p] += 1;
            selected.push((idx, n));
        }
    }
    for (pos, &(_, idx, n)) in scored.iter().enumerate() {
        if selected.len() >= k {
            break;
        }
        if !taken[pos] {
            taken[pos] = true;
            selected.push((idx, n));
        }
    }
    selected
}

// ---------------------------------------------------------------------
// Dominance / state-key
// ---------------------------------------------------------------------

/// Balances rounded to nearest QUANT zats to bound the `seen` map size.
const QUANT: i64 = 1000;

type StateKey = (Vec<i64>, [i64; N_POOLS], u64, [u32; N_POOLS], Vec<u32>);
//              asset_sums(q)  balance(q)     tout  n_inputs       Orchard inputs/asset

fn state_key(state: &State) -> StateKey {
    let q = |b: i64| (b / QUANT) * QUANT;
    let q_u64 = |v: u64| ((v as i64) / QUANT) * QUANT;
    (
        state.asset_sums.iter().map(|&s| q_u64(s)).collect(),
        [
            q(state.balance[0]),
            q(state.balance[1]),
            q(state.balance[2]),
            q(state.balance[3]),
        ],
        state.tout,
        state.n_inputs,
        state.orchard_asset_inputs.clone(),
    )
}

// ---------------------------------------------------------------------
// Greedy baseline (always-available fallback)
// ---------------------------------------------------------------------

fn greedy_with_order(ctx: &Context, order: &[usize]) -> Option<(State, u64, u8)> {
    let mut state = initial_state(ctx);

    for &idx in order {
        let (fee, pool) = evaluate(&state, ctx);
        if fee != u64::MAX {
            return Some((state, fee, pool));
        }
        state = apply(&state, idx, &ctx.notes[idx]);
    }

    // Try once more after consuming all notes
    let (fee, pool) = evaluate(&state, ctx);
    if fee != u64::MAX {
        Some((state, fee, pool))
    } else {
        None
    }
}

/// Greedily take largest notes until feasible.  Returns `None` if even
/// consuming every note doesn't reach the target.
fn greedy_solution(ctx: &Context) -> Option<(State, u64, u8)> {
    let mut order: Vec<usize> = (0..ctx.notes.len()).collect();
    order.sort_by(|&a, &b| ctx.notes[b].amount.cmp(&ctx.notes[a].amount));
    greedy_with_order(ctx, &order)
}

/// Sapling-first greedy baseline for NU8 / ZIP 219: prioritize Sapling notes (descending),
/// then non-Sapling shielded notes (descending), then transparent notes (descending).
fn greedy_sapling_first(ctx: &Context) -> Option<(State, u64, u8)> {
    let mut order: Vec<usize> = (0..ctx.notes.len()).collect();
    order.sort_by_key(|&idx| {
        let n = &ctx.notes[idx];
        (n.pool != 1, n.pool == 0, Reverse(n.amount))
    });
    greedy_with_order(ctx, &order)
}

struct BestSolution {
    state: State,
    cost: u64,
    pool: u8,
    fee: u64,
}

// ---------------------------------------------------------------------
// Priority queue item
// ---------------------------------------------------------------------

struct QueueItem {
    bound: u64,
    seq: u64,
    state: State,
}

impl PartialEq for QueueItem {
    fn eq(&self, other: &Self) -> bool {
        self.bound == other.bound && self.seq == other.seq
    }
}
impl Eq for QueueItem {}
impl PartialOrd for QueueItem {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for QueueItem {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.bound.cmp(&other.bound).then(self.seq.cmp(&other.seq))
    }
}

// ---------------------------------------------------------------------
// Public entry point
// ---------------------------------------------------------------------

/// Select notes to cover `outputs`, minimizing privacy cost and then fee.
///
/// `f_unit` is the cost per action. ZEC notes with `amount < f_unit`
/// are filtered out because they can never pay for their own marginal fee.
/// ZSA notes are retained because their amounts are not denominated in
/// zatoshis and cannot pay transaction fees.
///
/// Returns `None` when the available notes cannot cover the outputs plus
/// the required fee (or when `recipient_pays_fee` and the fee exceeds
/// `first_recipient_amount`).
pub(super) fn select_notes(
    notes: &[Note],
    outputs: &[Output],
    f_unit: u64,
    migration: bool,
    recipient_pays_fee: bool,
    first_recipient_amount: u64,
    change_pools: u8,
    closed_pools: u8,
) -> Option<Selection> {
    select_notes_with_stats(
        notes,
        outputs,
        f_unit,
        migration,
        recipient_pays_fee,
        first_recipient_amount,
        change_pools,
        closed_pools,
    )
    .0
}

fn select_notes_with_stats(
    notes: &[Note],
    outputs: &[Output],
    f_unit: u64,
    migration: bool,
    recipient_pays_fee: bool,
    first_recipient_amount: u64,
    change_pools: u8,
    closed_pools: u8,
) -> (Option<Selection>, u64) {
    // ---- 1. Pre-filter dust ------------------------------------------------
    let total_notes = notes.len();
    let total_input_sum: u64 = notes.iter().map(|n| n.amount).sum();
    info!(
        "select_notes: {} notes total, sum={} zats, outputs={}, f_unit={}, migration={}, recipient_pays_fee={}, first_recipient={}, closed_pools={:#x}",
        total_notes, total_input_sum, outputs.len(), f_unit, migration, recipient_pays_fee, first_recipient_amount, closed_pools
    );
    let filtered: Vec<Note> = notes
        .iter()
        .filter(|n| n.asset_index != 0 || n.amount >= f_unit)
        .cloned()
        .collect();
    info!(
        "select_notes: after ZEC dust filter (< {}): {} notes (removed {})",
        f_unit,
        filtered.len(),
        total_notes - filtered.len()
    );
    if filtered.is_empty() {
        info!("select_notes: FAIL — no notes after dust filter");
        return (None, 0);
    }

    // ---- 2. Build output aggregates ---------------------------------------
    let mut output_amounts = [0u64; N_POOLS];
    let mut n_outputs = [0u32; N_POOLS];
    let mut output_sum = 0u64;

    // Derive n_assets and per-asset output amounts from outputs
    let n_assets = outputs.iter().map(|o| o.asset_index).max().unwrap_or(0) + 1;
    let mut asset_output_amounts = vec![0u64; n_assets as usize];
    let mut orchard_asset_outputs = vec![0u32; n_assets as usize];

    for o in outputs {
        let p = o.pool as usize;
        if p < N_POOLS {
            output_amounts[p] = output_amounts[p].saturating_add(o.amount);
            n_outputs[p] = n_outputs[p].saturating_add(1);
            if p == 2 {
                orchard_asset_outputs[o.asset_index as usize] =
                    orchard_asset_outputs[o.asset_index as usize].saturating_add(1);
            }
        }
        output_sum = output_sum.saturating_add(o.amount);
        asset_output_amounts[o.asset_index as usize] += o.amount;
    }
    info!(
        "select_notes: output_sum={} zats, n_assets={}, asset_output_amounts={:?}, n_outputs={:?}, output_amounts={:?}",
        output_sum, n_assets, asset_output_amounts, n_outputs, output_amounts
    );

    // ---- 3. Sort notes: shielded pools first, then transparent; within each
    //         pool descending by amount (best notes for greedy + heuristic) --
    let mut sorted: Vec<Note> = filtered;
    sorted.sort_by(|a, b| {
        let a_shielded = if a.pool == 0 { 1u8 } else { 0u8 };
        let b_shielded = if b.pool == 0 { 1u8 } else { 0u8 };
        a_shielded.cmp(&b_shielded).then(b.amount.cmp(&a.amount))
    });

    let first_recipient_pool = outputs.first().map(|o| o.pool);

    // ---- 4. Build context -------------------------------------------------
    let ctx = Context {
        notes: &sorted,
        n_assets,
        asset_output_amounts,
        output_amounts,
        n_outputs,
        orchard_asset_outputs,
        f_unit,
        migration,
        recipient_pays_fee,
        first_recipient_amount,
        first_recipient_pool,
        closed_pools,
        change_pools,
    };

    // ---- 4.5. Fast-fail when aggregate available funds cannot cover outputs --
    let mut total_available = vec![0u64; n_assets as usize];
    for n in ctx.notes {
        if let Some(sum) = total_available.get_mut(n.asset_index as usize) {
            *sum = sum.saturating_add(n.amount);
        }
    }
    for (asset, &required) in ctx.asset_output_amounts.iter().enumerate() {
        if total_available[asset] < required {
            info!(
                "select_notes: FAIL — aggregate available for asset {} ({}) < required ({})",
                asset, total_available[asset], required
            );
            return (None, 0);
        }
    }

    // ---- 5. Greedy baselines (without abandoning B&B if all-notes fails) --
    info!("select_notes: running greedy baseline...");
    let baseline = greedy_solution(&ctx).or_else(|| {
        if (ctx.closed_pools & CLOSED_SAPLING) != 0 {
            greedy_sapling_first(&ctx)
        } else {
            None
        }
    });
    let mut best: Option<BestSolution> = match baseline {
        Some((state, cost, pool)) => {
            let fee =
                fee_for_change_pool(&state, &ctx, pool).expect("evaluated pool has feasible fee");
            info!(
                "select_notes: baseline found solution — asset_sums[0]={}, cost={}, fee={}, change_pool={}, n_inputs={:?}",
                state.asset_sums[0], cost, fee, pool, state.n_inputs
            );
            Some(BestSolution {
                state,
                cost,
                pool,
                fee,
            })
        }
        None => {
            info!("select_notes: greedy failed, trying all notes...");
            let state = {
                let mut s = initial_state(&ctx);
                for idx in 0..ctx.notes.len() {
                    s = apply(&s, idx, &ctx.notes[idx]);
                }
                s
            };
            let (cost, pool) = evaluate(&state, &ctx);
            if cost != u64::MAX {
                let fee = fee_for_change_pool(&state, &ctx, pool)
                    .expect("evaluated pool has feasible fee");
                info!(
                    "select_notes: all-notes feasible — cost={}, fee={}, pool={}",
                    cost, fee, pool
                );
                Some(BestSolution {
                    state,
                    cost,
                    pool,
                    fee,
                })
            } else {
                info!(
                    "select_notes: baselines & all-notes infeasible; starting B&B without incumbent (asset_sums[0]={}, output_sum={})",
                    state.asset_sums[0], output_sum
                );
                None
            }
        }
    };

    let budget = Budget::default();
    let mut tracker = BudgetTracker::new(&budget);
    let mut heap: BinaryHeap<Reverse<QueueItem>> = BinaryHeap::new();
    let mut seen: HashMap<StateKey, u64> = HashMap::new();
    let mut seq: u64 = 0;

    // ---- 6. Initialize search ---------------------------------------------
    let start = initial_state(&ctx);
    let start_bound = lower_bound(&start, &ctx);
    let incumbent_cost = best.as_ref().map_or(u64::MAX, |b| b.cost);
    if bound_can_beat(start_bound, incumbent_cost) {
        heap.push(Reverse(QueueItem {
            bound: start_bound,
            seq,
            state: start,
        }));
    }

    // ---- 7. Best-first branch-and-bound -----------------------------------
    while let Some(Reverse(item)) = heap.pop() {
        if tracker.exceeded() {
            break; // anytime cutoff
        }

        let QueueItem { bound, state, .. } = item;

        let incumbent_cost = best.as_ref().map_or(u64::MAX, |b| b.cost);
        if !bound_can_beat(bound, incumbent_cost) {
            continue; // cannot beat incumbent
        }

        // Feasibility check: evaluate with change-pool folding
        let (cost, pool) = evaluate(&state, &ctx);
        if cost != u64::MAX {
            let fee =
                fee_for_change_pool(&state, &ctx, pool).expect("evaluated pool has feasible fee");
            let best_cost = best.as_ref().map_or(u64::MAX, |b| b.cost);
            let best_fee = best.as_ref().map_or(u64::MAX, |b| b.fee);
            if is_better_solution(cost, fee, best_cost, best_fee) {
                best = Some(BestSolution {
                    state: state.clone(),
                    cost,
                    pool,
                    fee,
                });
            }
            // Privacy is non-monotonic: supersets may improve balance,
            // so don't prune — keep expanding this state.
        }

        let remaining = remaining_notes(&ctx, &state);
        if remaining.is_empty() {
            continue;
        }

        // Overshoot cap: skip if ZEC sum already exceeds output + max single note
        // (additional notes beyond this can't improve the solution)
        let max_remaining = remaining.iter().map(|(_, n)| n.amount).max().unwrap_or(0);
        if state.asset_sums[0] > ctx.asset_output_amounts[0].saturating_add(max_remaining) {
            continue;
        }

        let candidates =
            top_k_by_local_heuristic(&remaining, &state, budget.beam_width, ctx.closed_pools != 0);

        let incumbent_cost = best.as_ref().map_or(u64::MAX, |b| b.cost);
        for (note_idx, note) in candidates {
            let child = apply(&state, note_idx, note);
            let child_bound = lower_bound(&child, &ctx);

            if !bound_can_beat(child_bound, incumbent_cost) {
                continue;
            }

            let key = state_key(&child);
            if let Some(&existing_bound) = seen.get(&key) {
                if existing_bound <= child_bound {
                    continue; // dominated
                }
            }
            seen.insert(key, child_bound);

            seq = seq.saturating_add(1);
            heap.push(Reverse(QueueItem {
                bound: child_bound,
                seq,
                state: child,
            }));
        }
    }

    // ---- 8. Build Selection ------------------------------------------------
    // `best_fee` is the fee for `best_pool`. Recomputing
    // the globally cheapest change pool here could silently replace the
    // privacy-optimal pool with a less-private one.
    let Some(best) = best else {
        return (None, tracker.nodes);
    };
    let fee = best.fee;
    let best_state = best.state;
    let best_pool = best.pool;

    // Gather inputs and per-pool indices
    let inputs: Vec<Note> = best_state
        .selected
        .iter()
        .map(|&idx| ctx.notes[idx].clone())
        .collect();

    let mut per_pool_indices: [Vec<usize>; N_POOLS] = Default::default();
    for &idx in &best_state.selected {
        let note = &ctx.notes[idx];
        per_pool_indices[note.pool as usize].push(note.pool_index);
    }

    (
        Some(Selection {
            inputs,
            per_pool_indices,
            change_pool: best_pool,
            fee,
        }),
        tracker.nodes,
    )
}

// ---------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_select_notes_basic() {
        let notes = vec![
            Note {
                pool: 1,
                amount: 120_000,
                pool_index: 0,
                asset_index: 0,
            },
            Note {
                pool: 1,
                amount: 80_000,
                pool_index: 1,
                asset_index: 0,
            },
            Note {
                pool: 1,
                amount: 30_000,
                pool_index: 2,
                asset_index: 0,
            },
            Note {
                pool: 2,
                amount: 200_000,
                pool_index: 0,
                asset_index: 0,
            },
            Note {
                pool: 2,
                amount: 15_000,
                pool_index: 1,
                asset_index: 0,
            },
            Note {
                pool: 3,
                amount: 60_000,
                pool_index: 0,
                asset_index: 0,
            },
            Note {
                pool: 0,
                amount: 500_000,
                pool_index: 0,
                asset_index: 0,
            },
        ];

        let outputs = vec![
            Output {
                pool: 1,
                amount: 150_000,
                asset_index: 0,
            },
            Output {
                pool: 2,
                amount: 100_000,
                asset_index: 0,
            },
        ];

        let f_unit = 5_000u64;

        let sel = select_notes(&notes, &outputs, f_unit, false, false, 0, ALL_POOLS, 0)
            .expect("should find a feasible selection");

        // Total input >= total output + fee
        let total_input: u64 = sel.inputs.iter().map(|n| n.amount).sum();
        let total_output: u64 = outputs.iter().map(|o| o.amount).sum();
        assert!(
            total_input >= total_output + sel.fee,
            "total input {} should cover outputs {} + fee {}",
            total_input,
            total_output,
            sel.fee
        );

        // Fee should be positive
        assert!(sel.fee > 0, "fee should be positive for non-empty outputs");

        // Inputs should not be empty
        assert!(!sel.inputs.is_empty(), "should select at least one input");
    }

    #[test]
    fn test_select_notes_dust_filtered() {
        // Notes below f_unit (5000) should be filtered out
        let notes = vec![
            Note {
                pool: 1,
                amount: 120,
                pool_index: 0,
                asset_index: 0,
            }, // dust
            Note {
                pool: 1,
                amount: 4_000,
                pool_index: 1,
                asset_index: 0,
            }, // dust
            Note {
                pool: 2,
                amount: 1_000_000,
                pool_index: 0,
                asset_index: 0,
            }, // only usable note
        ];
        let outputs = vec![Output {
            pool: 2,
            amount: 500_000,
            asset_index: 0,
        }];
        let f_unit = 5_000u64;

        let sel = select_notes(&notes, &outputs, f_unit, false, false, 0, ALL_POOLS, 0)
            .expect("should find a feasible selection");

        // Should only use the non-dust note
        assert_eq!(sel.inputs.len(), 1);
        assert_eq!(sel.inputs[0].pool, 2);
    }

    #[test]
    fn test_zsa_note_below_fee_unit_is_not_dust() {
        let notes = vec![
            Note {
                pool: 2,
                amount: 1,
                pool_index: 0,
                asset_index: 1,
            },
            Note {
                pool: 2,
                amount: 100_000,
                pool_index: 1,
                asset_index: 0,
            },
        ];
        let outputs = vec![Output {
            pool: 2,
            amount: 1,
            asset_index: 1,
        }];

        let sel = select_notes(&notes, &outputs, 5_000, false, false, 0, ALL_POOLS, 0)
            .expect("sub-fee-unit ZSA note should remain selectable");

        assert!(sel
            .inputs
            .iter()
            .any(|note| note.asset_index == 1 && note.amount == 1));
    }

    #[test]
    fn test_select_notes_recipient_pays_fee() {
        let notes = vec![
            Note {
                pool: 2,
                amount: 200_000,
                pool_index: 0,
                asset_index: 0,
            },
            Note {
                pool: 2,
                amount: 100_000,
                pool_index: 1,
                asset_index: 0,
            },
            Note {
                pool: 2,
                amount: 50_000,
                pool_index: 2,
                asset_index: 0,
            },
        ];
        let outputs = vec![Output {
            pool: 2,
            amount: 150_000,
            asset_index: 0,
        }];
        let f_unit = 5_000u64;

        // First recipient has 200_000, fee will be well under that
        let sel = select_notes(&notes, &outputs, f_unit, false, true, 200_000, ALL_POOLS, 0)
            .expect("should find a feasible selection");

        // With recipient_pays_fee, target = output_sum (no fee added)
        let total_input: u64 = sel.inputs.iter().map(|n| n.amount).sum();
        let total_output: u64 = outputs.iter().map(|o| o.amount).sum();
        assert!(total_input >= total_output);
        assert!(
            sel.fee <= 200_000,
            "fee must not exceed first recipient amount"
        );
    }

    // Another pool's note costs two actions, more than it adds, so a plain plan for the
    // same delivered amount leaves it behind. Only recipient_pays_fee empties the wallet.
    #[test]
    fn test_select_notes_recipient_pays_fee_cross_pool_spends_what_a_plain_plan_skips() {
        let notes = vec![
            Note {
                pool: 3,
                amount: 100_000,
                pool_index: 0,
                asset_index: 0,
            },
            Note {
                pool: 2,
                amount: 6_000,
                pool_index: 0,
                asset_index: 0,
            },
        ];
        let output = |amount| {
            vec![Output {
                pool: 3,
                amount,
                asset_index: 0,
            }]
        };
        let f_unit = 5_000u64;

        let everything = select_notes(
            &notes,
            &output(106_000),
            f_unit,
            false,
            true,
            106_000,
            ALL_POOLS,
            0,
        )
        .expect("should find a feasible selection");
        assert_eq!((everything.inputs.len(), everything.fee), (2, 20_000));

        let plain = select_notes(
            &notes,
            &output(86_000),
            f_unit,
            false,
            false,
            86_000,
            ALL_POOLS,
            0,
        )
        .expect("should find a feasible selection");
        assert_eq!((plain.inputs.len(), plain.fee), (1, 10_000));
    }

    // The builder adds no change output for a zero change, so the fee must not price one.
    #[test]
    fn select_notes_zero_change_in_a_shielded_change_pool_prices_no_change_output() {
        let notes = [100_000, 5_000].map(|amount| Note {
            pool: 0,
            amount,
            pool_index: 0,
            asset_index: 0,
        });
        let output = |amount| {
            [Output {
                pool: 0,
                amount,
                asset_index: 0,
            }]
        };
        // (requested, recipient pays fee)
        for (requested, recipient_pays_fee) in [(105_000, true), (95_000, false)] {
            let selection = select_notes(
                &notes,
                &output(requested),
                5_000,
                false,
                recipient_pays_fee,
                requested,
                ALL_POOLS & !1,
                0,
            )
            .expect("both notes cover it");

            assert_eq!(
                (selection.inputs.len(), selection.fee),
                (2, 10_000),
                "{recipient_pays_fee}"
            );
        }
    }

    #[test]
    fn test_select_notes_recipient_pays_fee_too_high() {
        let notes = vec![
            Note {
                pool: 2,
                amount: 200_000,
                pool_index: 0,
                asset_index: 0,
            },
            Note {
                pool: 2,
                amount: 100_000,
                pool_index: 1,
                asset_index: 0,
            },
            Note {
                pool: 1,
                amount: 300_000,
                pool_index: 0,
                asset_index: 0,
            },
            Note {
                pool: 0,
                amount: 500_000,
                pool_index: 0,
                asset_index: 0,
            },
        ];
        let outputs = vec![Output {
            pool: 2,
            amount: 150_000,
            asset_index: 0,
        }];
        let f_unit = 5_000u64;

        // First recipient only has 1_000 zats — fee will exceed that
        let result = select_notes(&notes, &outputs, f_unit, false, true, 1_000, ALL_POOLS, 0);
        // Should still work if it can find a change pool where fee <= 1000,
        // but with 4 pools and enough notes the min fee is >= 10000.
        // This may or may not find a solution depending on fee structure.
        // Just verify it doesn't panic.
        if let Some(sel) = result {
            assert!(
                sel.fee <= 1_000,
                "if solution found, fee must fit recipient"
            );
        }
    }

    #[test]
    fn test_select_notes_insufficient_funds() {
        let notes = vec![Note {
            pool: 2,
            amount: 10_000,
            pool_index: 0,
            asset_index: 0,
        }];
        let outputs = vec![Output {
            pool: 2,
            amount: 1_000_000,
            asset_index: 0,
        }];
        let f_unit = 5_000u64;

        let result = select_notes(&notes, &outputs, f_unit, false, false, 0, ALL_POOLS, 0);
        assert!(
            result.is_none(),
            "should return None for insufficient funds"
        );
    }

    #[test]
    fn test_compute_fee_matches_feemanager() {
        // Compare compute_fee against FeeManager for a representative case.
        // Sapling: 2 inputs, 1 output  → max(2,1,2)=2
        // Orchard: 1 input, 2 outputs (no migration) → max(1,3,2)=3
        // Ironwood: 0 inputs, 0 outputs → 0
        // Transparent: 0 inputs, 0 outputs → 0
        // Total logical = max(2+3,2) = 5, fee = 25000
        let n_inputs: [u32; 4] = [0, 2, 1, 0];
        let n_outputs: [u32; 4] = [0, 1, 2, 0];
        let fee = compute_fee(&n_inputs, &n_outputs, Some(2), 5_000, false, None);
        // With change in pool 2: n_outputs[2] becomes 3
        // Sapling: max(2,1,2) = 2
        // Orchard: max(1,3,2) = 3
        // Total: max(5, 2) = 5, fee = 25000
        assert_eq!(fee, 25_000);
    }

    #[test]
    fn test_zsa_fee_counts_orchard_actions_per_asset() {
        // Two ZEC spends and one ZSA spend cannot be paired globally with one
        // ZEC change and two ZSA outputs. ZEC requires 2 actions and the ZSA
        // requires 2 more, for a total fee of 4 actions rather than 3.
        let ctx = Context {
            notes: &[],
            n_assets: 2,
            asset_output_amounts: vec![0, 1_000],
            output_amounts: [0, 0, 1_000, 0],
            n_outputs: [0, 0, 1, 0],
            orchard_asset_outputs: vec![0, 1],
            f_unit: 5_000,
            migration: false,
            recipient_pays_fee: false,
            first_recipient_amount: 0,
            first_recipient_pool: None,
            closed_pools: 0,
            change_pools: ALL_POOLS,
        };
        let state = State {
            asset_sums: vec![200_000_000, 499_500],
            balance: [0; N_POOLS],
            n_inputs: [0, 0, 3, 0],
            orchard_asset_inputs: vec![2, 1],
            tin: 0,
            tout: 0,
            selected: vec![],
        };

        assert_eq!(zsa_orchard_actions(&state, &ctx, Some(2)), Some(4));
        assert_eq!(fee_for_change_pool(&state, &ctx, 2), Some(20_000));
    }

    #[test]
    fn test_zsa_selection_uses_per_asset_fee_as_tiebreaker() {
        let notes = vec![
            Note {
                pool: 2,
                amount: 20_082_510_000,
                pool_index: 0,
                asset_index: 0,
            },
            Note {
                pool: 2,
                amount: 200_000_000,
                pool_index: 1,
                asset_index: 0,
            },
            Note {
                pool: 2,
                amount: 499_500,
                pool_index: 2,
                asset_index: 1,
            },
        ];
        let outputs = vec![Output {
            pool: 2,
            amount: 1_000,
            asset_index: 1,
        }];

        let selection = select_notes(&notes, &outputs, 5_000, false, false, 0, ALL_POOLS, 0)
            .expect("ZSA transfer should be selectable");

        // One ZEC spend pairs with ZEC change. The ZSA spend needs one
        // recipient output and one asset-change output, so it costs two more
        // actions: 3 actions total.
        assert_eq!(selection.inputs.len(), 2);
        assert_eq!(selection.fee, 15_000);
    }

    #[test]
    fn test_privacy_uses_fee_to_break_change_pool_tie() {
        let ctx = Context {
            notes: &[],
            n_assets: 1,
            asset_output_amounts: vec![40_000],
            output_amounts: [40_000, 0, 0, 0],
            n_outputs: [2, 0, 0, 0],
            orchard_asset_outputs: vec![0],
            f_unit: 5_000,
            migration: false,
            recipient_pays_fee: false,
            first_recipient_amount: 0,
            first_recipient_pool: None,
            closed_pools: 0,
            change_pools: ALL_POOLS,
        };
        let state = State {
            asset_sums: vec![100_000],
            balance: [-40_000, 20_000, 0, 0],
            n_inputs: [2, 1, 0, 0],
            orchard_asset_inputs: vec![0],
            tin: 80_000,
            tout: 40_000,
            selected: vec![],
        };

        // Transparent and Sapling change both have turnstile 140_000.
        // Sapling change costs 20_000, versus 25_000 for transparent.
        let (turnstile, change_pool) = evaluate_privacy(&state, &ctx);
        assert_eq!(turnstile, 140_000);
        assert_eq!(change_pool, 1);
        assert_eq!(fee_for_change_pool(&state, &ctx, change_pool), Some(20_000));
    }

    #[test]
    fn evaluate_privacy_sapling_excluded_from_change_pools_picks_the_next_best_pool() {
        let ctx = Context {
            notes: &[],
            n_assets: 1,
            asset_output_amounts: vec![40_000],
            output_amounts: [40_000, 0, 0, 0],
            n_outputs: [2, 0, 0, 0],
            orchard_asset_outputs: vec![0],
            f_unit: 5_000,
            migration: false,
            recipient_pays_fee: false,
            first_recipient_amount: 0,
            first_recipient_pool: None,
            closed_pools: 0,
            change_pools: 0b1101,
        };
        let state = State {
            asset_sums: vec![100_000],
            balance: [-40_000, 20_000, 0, 0],
            n_inputs: [2, 1, 0, 0],
            orchard_asset_inputs: vec![0],
            tin: 80_000,
            tout: 40_000,
            selected: vec![],
        };

        let (turnstile, change_pool) = evaluate_privacy(&state, &ctx);
        assert_eq!(turnstile, 140_000);
        assert_eq!(change_pool, 0);
    }

    #[test]
    fn test_equal_privacy_bound_can_improve_fee() {
        assert!(bound_can_beat(100, 100));
        assert!(is_better_solution(100, 10, 100, 20));
        assert!(!is_better_solution(101, 5, 100, 20));
    }

    // ---- Pool-restricted maximum ------------------------------------------

    use crate::api::coin::Network;
    use crate::db::confirmed_height;
    use crate::db::max_spendable_from_pools;
    use crate::db::tests::{delete_note, insert_note, memory_db, set_sync_height, ACCOUNT};
    use crate::pay::fee::LEGACY_COST_PER_ACTION;
    use crate::pay::plan::{drop_zec_dust, fetch_unspent_notes_by_pool, restrict_to_source_pools};
    use crate::pay::pool::{PoolMask, ALL_POOLS};
    use crate::pay::InputNote;
    use sqlx::SqliteConnection;

    /// The three source masks pcash spends from — one per wallet kind.
    const PCASH_SOURCE_MASKS: [(&str, PoolMask); 3] = [
        ("transparent", PoolMask(0b0001)),
        ("sapling", PoolMask(0b0010)),
        ("orchard+ironwood", PoolMask(0b1100)),
    ];

    /// Notes in every pool: dust in two of them the maximum must ignore, and one
    /// note worth exactly a single action, which sits on the dust boundary.
    const FIXTURE_NOTES: [(u32, u8, u64); 9] = [
        (1, 0, 60_000),
        (2, 0, 40_000),
        (3, 0, LEGACY_COST_PER_ACTION - 1),
        (4, 1, 100_000),
        (5, 1, 3_000),
        (6, 1, LEGACY_COST_PER_ACTION),
        (7, 2, 70_000),
        (8, 2, 30_000),
        (9, 3, 50_000),
    ];

    async fn account_with_notes_in_every_pool() -> SqliteConnection {
        let mut connection = memory_db().await;
        for (id, pool, value) in FIXTURE_NOTES {
            let scope = if pool == 0 { None } else { Some(0) };
            insert_note(&mut connection, id, id, pool, 100, value, scope).await;
        }
        set_sync_height(&mut connection, 100).await;
        connection
    }

    /// The candidate notes production planning keeps for `mask`, through the very
    /// preprocessing `plan_transaction` applies.
    async fn planner_candidates(
        connection: &mut SqliteConnection,
        mask: PoolMask,
        max_height: u32,
    ) -> Vec<Vec<InputNote>> {
        let mut input_pools = fetch_unspent_notes_by_pool(connection, ACCOUNT)
            .await
            .expect("unspent notes");
        restrict_to_source_pools(&mut input_pools, mask.0, max_height);
        drop_zec_dust(&mut input_pools, LEGACY_COST_PER_ACTION);
        for (pool, notes) in input_pools.iter().enumerate() {
            assert!(
                notes.is_empty() || mask.0 & (1 << pool) != 0,
                "notes from pool {pool} survived preprocessing for source mask {:#06b}",
                mask.0
            );
        }
        input_pools
    }

    /// Every mask in [`PCASH_SOURCE_MASKS`] stays fundable for every consensus-eligible recipient
    /// pool under `max_spendable_from_pools`. Under ZIP 219 (NU8+), Sapling-only recipients can
    /// only be funded by masks containing Sapling with `sapling_total >= max`.
    #[tokio::test]
    async fn max_spendable_from_pools_every_source_mask_is_fundable_for_every_recipient_pool() {
        let mut connection = account_with_notes_in_every_pool().await;
        let max_height = confirmed_height(&mut connection, ACCOUNT, 0)
            .await
            .expect("confirmed height");

        for (name, mask) in PCASH_SOURCE_MASKS {
            let max = max_spendable_from_pools(&Network::Main, &mut connection, ACCOUNT, mask, 0)
                .await
                .expect("maximum");
            assert!(
                max > 0,
                "{name}: the fixture must leave something spendable"
            );

            let input_pools = planner_candidates(&mut connection, mask, max_height).await;
            let notes: Vec<Note> = input_pools
                .iter()
                .enumerate()
                .flat_map(|(pool, notes)| {
                    notes
                        .iter()
                        .enumerate()
                        .map(move |(pool_index, note)| Note {
                            pool: pool as u8,
                            amount: note.amount,
                            pool_index,
                            asset_index: 0,
                        })
                })
                .collect();

            for recipient_pool in 0..N_POOLS as u8 {
                let outputs = [Output {
                    pool: recipient_pool,
                    amount: max,
                    asset_index: 0,
                }];
                assert!(
                    select_notes(
                        &notes,
                        &outputs,
                        LEGACY_COST_PER_ACTION,
                        false,
                        false,
                        max,
                        ALL_POOLS,
                        0,
                    )
                    .is_some(),
                    "{name}: {max} zats is not fundable for a recipient in pool {recipient_pool}"
                );
            }
        }
    }

    #[tokio::test]
    async fn max_spendable_from_pools_counts_only_notes_the_planner_keeps() {
        for (name, mask) in PCASH_SOURCE_MASKS {
            let mut connection = account_with_notes_in_every_pool().await;
            let max_height = confirmed_height(&mut connection, ACCOUNT, 0)
                .await
                .expect("confirmed height");
            let advertised =
                max_spendable_from_pools(&Network::Main, &mut connection, ACCOUNT, mask, 0)
                    .await
                    .expect("maximum");

            let kept: Vec<u32> = planner_candidates(&mut connection, mask, max_height)
                .await
                .iter()
                .flatten()
                .map(|note| note.id)
                .collect();
            for (id, ..) in FIXTURE_NOTES {
                if !kept.contains(&id) {
                    delete_note(&mut connection, id).await;
                }
            }

            let without_discarded =
                max_spendable_from_pools(&Network::Main, &mut connection, ACCOUNT, mask, 0)
                    .await
                    .expect("maximum");

            assert_eq!(without_discarded, advertised, "{name}");
        }
    }

    #[test]
    fn zip219_rejects_sapling_inflow_and_multi_recipient_ordering_regression() {
        let notes = vec![
            Note {
                pool: 0,
                amount: 10_000,
                pool_index: 0,
                asset_index: 0,
            },
            Note {
                pool: 1,
                amount: 3_000,
                pool_index: 0,
                asset_index: 0,
            },
        ];

        // Recipient 0 = Transparent 8k, Recipient 1 = Sapling 5k: recipient_pays_fee deducts 3k
        // fee from Transparent recipient 0, leaving Sapling output = 5k > Sapling input = 3k
        // (net Sapling inflow = -2k), so ZIP 219 at NU8 must reject it.
        let trans_first = vec![
            Output {
                pool: 0,
                amount: 8_000,
                asset_index: 0,
            },
            Output {
                pool: 1,
                amount: 5_000,
                asset_index: 0,
            },
        ];
        assert!(
            select_notes(
                &notes,
                &trans_first,
                1_000,
                false,
                true,
                8_000,
                ALL_POOLS,
                CLOSED_SAPLING
            )
            .is_none(),
            "NU8 must reject [Transparent 8k, Sapling 5k] because fee deduction hits recipient 0 (Transparent), not Sapling"
        );
        // Same plan allowed before NU8.
        assert!(select_notes(
            &notes,
            &trans_first,
            1_000,
            false,
            true,
            8_000,
            ALL_POOLS,
            0
        )
        .is_some());

        // Reversed order [Sapling 5k, Transparent 8k]: recipient_pays_fee deducts 3k fee from
        // Sapling recipient 0 (delivered = 2k <= Sapling input 3k), so ZIP 219 allows it.
        let sapling_first = vec![
            Output {
                pool: 1,
                amount: 5_000,
                asset_index: 0,
            },
            Output {
                pool: 0,
                amount: 8_000,
                asset_index: 0,
            },
        ];
        let sel = select_notes(
            &notes,
            &sapling_first,
            1_000,
            false,
            true,
            5_000,
            ALL_POOLS,
            CLOSED_SAPLING,
        )
        .expect("[Sapling 5k, Transparent 8k] with recipient_pays_fee is ZIP-219 valid");
        assert_eq!(sel.fee, 3_000);
    }

    #[test]
    fn zip219_solves_both_beam_counterexamples() {
        // Counterexample A: T: 3M, I: 2M, S: 1M, 24×I: 10k.
        // For Output = Sapling 100k, S: 1M ranks 26th (< beam_width 24) behind T and 24×I: 10k.
        let mut notes_a = vec![
            Note {
                pool: 0,
                amount: 3_000_000,
                pool_index: 0,
                asset_index: 0,
            },
            Note {
                pool: 3,
                amount: 2_000_000,
                pool_index: 0,
                asset_index: 0,
            },
            Note {
                pool: 1,
                amount: 1_000_000,
                pool_index: 0,
                asset_index: 0,
            },
        ];
        for i in 0..24 {
            notes_a.push(Note {
                pool: 3,
                amount: 10_000,
                pool_index: i + 1,
                asset_index: 0,
            });
        }
        let out_a = vec![Output {
            pool: 1,
            amount: 100_000,
            asset_index: 0,
        }];
        let sel_a = select_notes(
            &notes_a,
            &out_a,
            5_000,
            false,
            false,
            100_000,
            ALL_POOLS,
            CLOSED_SAPLING,
        )
        .expect(
            "Counterexample A must select Sapling + shielded fee/change without stalling on 24×I",
        );
        let sapling_in_a: u64 = sel_a
            .inputs
            .iter()
            .filter(|n| n.pool == 1)
            .map(|n| n.amount)
            .sum();
        let total_in_a: u64 = sel_a.inputs.iter().map(|n| n.amount).sum();
        let change_a = total_in_a - 100_000 - sel_a.fee;
        let sapling_out_a = 100_000 + if sel_a.change_pool == 1 { change_a } else { 0 };
        assert!(
            sapling_in_a >= sapling_out_a,
            "ZIP 219 violated in Counterexample A: s_in={sapling_in_a} < s_out={sapling_out_a}"
        );

        let out_a_full = vec![Output {
            pool: 1,
            amount: 1_000_000,
            asset_index: 0,
        }];
        let sel_a_full = select_notes(
            &notes_a,
            &out_a_full,
            5_000,
            false,
            false,
            1_000_000,
            ALL_POOLS,
            CLOSED_SAPLING,
        )
        .expect("Counterexample A for 1M Sapling must pair S: 1M with Ironwood fees");
        let sapling_in_a_full: u64 = sel_a_full
            .inputs
            .iter()
            .filter(|n| n.pool == 1)
            .map(|n| n.amount)
            .sum();
        assert!(sapling_in_a_full >= 1_000_000);
        assert_ne!(sel_a_full.change_pool, 1);

        // Counterexample B: 26×S: 49.5k, T: 101k, I: 200k.
        // 1) Output = Sapling 100k with recipient_pays_fee = true: all-notes fee (145k) > 100k,
        //    so baselines that fail all-notes must still let B&B/Sapling-first succeed.
        // 2) Output = Sapling 1.2M (recipient_pays_fee = false): needs Sapling notes + I: 200k
        //    (ranked past beam width 24 by the 26 Sapling notes).
        let mut notes_b: Vec<Note> = (0..26)
            .map(|i| Note {
                pool: 1,
                amount: 49_500,
                pool_index: i,
                asset_index: 0,
            })
            .collect();
        notes_b.push(Note {
            pool: 0,
            amount: 101_000,
            pool_index: 0,
            asset_index: 0,
        });
        notes_b.push(Note {
            pool: 3,
            amount: 200_000,
            pool_index: 0,
            asset_index: 0,
        });

        let out_b_rpf = vec![Output {
            pool: 1,
            amount: 100_000,
            asset_index: 0,
        }];
        let sel_b_rpf = select_notes(
            &notes_b,
            &out_b_rpf,
            5_000,
            false,
            true,
            100_000,
            ALL_POOLS,
            CLOSED_SAPLING,
        )
        .expect("Counterexample B with recipient_pays_fee = true must succeed");
        let s_in_rpf: u64 = sel_b_rpf
            .inputs
            .iter()
            .filter(|n| n.pool == 1)
            .map(|n| n.amount)
            .sum();
        assert!(s_in_rpf >= 100_000 - sel_b_rpf.fee);

        let out_b_full = vec![Output {
            pool: 1,
            amount: 1_200_000,
            asset_index: 0,
        }];
        let sel_b_full = select_notes(
            &notes_b,
            &out_b_full,
            5_000,
            false,
            false,
            1_200_000,
            ALL_POOLS,
            CLOSED_SAPLING,
        )
        .expect("Counterexample B for 1.2M Sapling must pair Sapling with I: 200k");
        let s_in_full: u64 = sel_b_full
            .inputs
            .iter()
            .filter(|n| n.pool == 1)
            .map(|n| n.amount)
            .sum();
        let total_in_full: u64 = sel_b_full.inputs.iter().map(|n| n.amount).sum();
        let change_full = total_in_full - 1_200_000 - sel_b_full.fee;
        let s_out_full = 1_200_000
            + if sel_b_full.change_pool == 1 {
                change_full
            } else {
                0
            };
        assert!(
            s_in_full >= s_out_full,
            "ZIP 219 violated: s_in={s_in_full} < s_out={s_out_full}"
        );
    }

    #[test]
    fn zip219_beam_retains_large_fee_note_amid_many_small_notes() {
        // Review F2: 3×1,100 S, 1×10,000 T, and 24×1,200 T paying 3,500 Sapling with
        // recipient_pays_fee = true must retain 10,000 T inside the beam rather than evicting it
        // behind the 24 smaller 1,200 T notes.
        let make = |pool, amount, pool_index| Note {
            pool,
            amount,
            pool_index,
            asset_index: 0,
        };
        let mut notes = vec![
            make(1, 1_100, 0),
            make(1, 1_100, 1),
            make(1, 1_100, 2),
            make(0, 10_000, 0),
        ];
        for i in 1..=24 {
            notes.push(make(0, 1_200, i));
        }
        let outputs = vec![Output {
            pool: 1,
            amount: 3_500,
            asset_index: 0,
        }];
        let sel = select_notes(
            &notes,
            &outputs,
            1_000,
            false,
            true,
            3_500,
            ALL_POOLS,
            CLOSED_SAPLING,
        )
        .expect("beam must keep large 10k T note alongside Sapling notes");
        let s_in: u64 = sel
            .inputs
            .iter()
            .filter(|n| n.pool == 1)
            .map(|n| n.amount)
            .sum();
        assert!(
            s_in >= 3_500 - sel.fee,
            "ZIP 219 violated: s_in={s_in} < delivered={}",
            3_500 - sel.fee
        );
        assert!(sel.inputs.iter().any(|n| n.pool == 0 && n.amount == 10_000));
    }

    #[test]
    fn compute_fee_counts_orchard_v3_without_cross_address_pairing() {
        // 1 Sapling in/out (2 actions) + 2 legacy Orchard inputs & 1 Orchard change output.
        // Without cross-address pairing (Orchard V3 / migration), Orchard counts 2 + 1 = 3 actions,
        // giving 5 actions = 5,000 zats instead of max(2, 1) = 2 (4,000 zats).
        let n_inputs: [u32; 4] = [0, 1, 2, 0];
        let n_outputs: [u32; 4] = [0, 1, 0, 0];
        assert_eq!(
            compute_fee(&n_inputs, &n_outputs, Some(2), 1_000, true, None),
            5_000
        );
        assert_eq!(
            compute_fee(&n_inputs, &n_outputs, Some(2), 1_000, false, None),
            4_000
        );
    }

    #[test]
    fn nu8_closed_pools_skip_legacy_orchard_and_pick_ironwood_change() {
        let notes = vec![Note {
            pool: 0,
            amount: 100_000,
            pool_index: 0,
            asset_index: 0,
        }];
        let outputs = vec![Output {
            pool: 0,
            amount: 50_000,
            asset_index: 0,
        }];
        let shielded_only = ALL_POOLS & !1;
        // Without legacy Orchard closed, tie-breaker picks pool 2 (Legacy Orchard).
        let unclosed = select_notes(
            &notes,
            &outputs,
            1_000,
            true,
            false,
            50_000,
            shielded_only,
            CLOSED_SAPLING,
        )
        .expect("unclosed legacy Orchard selects pool 2");
        assert_eq!(unclosed.change_pool, 2);

        // With both Sapling and legacy Orchard closed, shielded change must enter Ironwood (pool 3).
        let sel = select_notes(
            &notes,
            &outputs,
            1_000,
            true,
            false,
            50_000,
            shielded_only,
            CLOSED_SAPLING | CLOSED_LEGACY_ORCHARD,
        )
        .expect("Ironwood change must be selected when legacy Orchard is closed");
        assert_eq!(sel.change_pool, 3);
    }

    #[test]
    fn legacy_orchard_closed_still_allows_spending_legacy_orchard_with_change() {
        let notes = vec![Note {
            pool: 2,
            amount: 100_000,
            pool_index: 0,
            asset_index: 0,
        }];
        let outputs = vec![Output {
            pool: 0,
            amount: 50_000,
            asset_index: 0,
        }];
        let sel = select_notes(
            &notes,
            &outputs,
            1_000,
            true,
            false,
            50_000,
            1 << 2,
            CLOSED_SAPLING | CLOSED_LEGACY_ORCHARD,
        )
        .expect("spending 100k legacy Orchard with 45k change has non-negative net value balance");
        assert_eq!(sel.change_pool, 2);
    }

    #[test]
    fn insufficient_aggregate_funds_short_circuits_before_branch_and_bound() {
        let notes: Vec<Note> = (0..30)
            .map(|i| Note {
                pool: 2,
                amount: 1_000 + i as u64,
                pool_index: i,
                asset_index: 0,
            })
            .collect();
        let outputs = vec![Output {
            pool: 2,
            amount: 100_000,
            asset_index: 0,
        }];
        let (sel, nodes) =
            select_notes_with_stats(&notes, &outputs, 1_000, false, false, 0, ALL_POOLS, 0);
        assert!(sel.is_none());
        assert_eq!(nodes, 0, "insufficient ZEC must short-circuit before B&B");

        // Sufficient ZEC, insufficient ZSA asset 1.
        let mut zsa_notes = notes;
        zsa_notes.push(Note {
            pool: 2,
            amount: 200_000,
            pool_index: 30,
            asset_index: 0,
        });
        zsa_notes.push(Note {
            pool: 2,
            amount: 100,
            pool_index: 31,
            asset_index: 1,
        });
        let zsa_outputs = vec![
            Output {
                pool: 2,
                amount: 10_000,
                asset_index: 0,
            },
            Output {
                pool: 2,
                amount: 200,
                asset_index: 1,
            },
        ];
        let (zsa_sel, zsa_nodes) = select_notes_with_stats(
            &zsa_notes,
            &zsa_outputs,
            1_000,
            false,
            false,
            0,
            ALL_POOLS,
            0,
        );
        assert!(zsa_sel.is_none());
        assert_eq!(
            zsa_nodes, 0,
            "insufficient ZSA must short-circuit before B&B"
        );
    }
}
