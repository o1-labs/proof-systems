use crate::{
    circuits::{
        berkeley_columns::Column,
        constraints::FeatureFlags,
        expr::prologue::*,
        gate::{CircuitGate, CurrOrNext, GateType},
        lookup::lookups::{
            JointLookup, JointLookupValue, LocalPosition, LookupInfo, LookupPattern,
        },
        wires::COLUMNS,
    },
    collections::HashMap,
};
use alloc::{boxed::Box, vec, vec::Vec};
use ark_ff::{FftField, PrimeField, Zero};
use ark_poly::{EvaluationDomain, Evaluations, Radix2EvaluationDomain as D};
use serde::{Deserialize, Serialize};
use serde_with::serde_as;
use CurrOrNext::{Curr, Next};

#[cfg(feature = "std")]
use {crate::error::ProverError, rand::Rng};

/// Pad with zeroes and then add 3 random elements in the last two
/// rows for zero knowledge.
///
/// # Panics
///
/// Will panic if `evaluation` and `domain` length do not meet the requirement.
#[cfg(feature = "std")]
pub fn zk_patch<R: Rng + ?Sized, F: FftField>(
    mut e: Vec<F>,
    d: D<F>,
    zk_rows: usize,
    rng: &mut R,
) -> Evaluations<F, D<F>> {
    let n = d.size();
    let k = e.len();
    let last_non_zk_row = n - zk_rows;
    assert!(k <= last_non_zk_row);
    e.extend((k..last_non_zk_row).map(|_| F::zero()));
    e.extend((0..zk_rows).map(|_| F::rand(rng)));
    Evaluations::<F, D<F>>::from_vec_and_domain(e, d)
}

//~ Because of our ZK-rows, we can't do the trick in the plookup paper of
//~ wrapping around to enforce consistency between the sorted lookup columns.
//~
//~ Instead, we arrange the LookupSorted table into columns in a snake-shape.
//~
//~ Like so,
//~
//~ ```text
//~    _   _
//~ | | | | |
//~ | | | | |
//~ |_| |_| |
//~ ```
//~
//~ or, imagining the full sorted array is `[ s0, ..., s8 ]`, like
//~
//~ ```text
//~ s0 s4 s4 s8
//~ s1 s3 s5 s7
//~ s2 s2 s6 s6
//~ ```
//~
//~ So the direction ("increasing" or "decreasing" (relative to LookupTable) is
//~
//~ ```rs
//~ if i % 2 = 0 { Increasing } else { Decreasing }
//~ ```
//~
//~ Then, for each `i < max_lookups_per_row`, if `i % 2 = 0`, we enforce that the
//~ last element of `LookupSorted(i) = last element of LookupSorted(i + 1)`,
//~ and if `i % 2 = 1`, we enforce that
//~ the first element of `LookupSorted(i) = first element of LookupSorted(i + 1)`.

/// Computes the sorted lookup tables required by the lookup argument.
///
/// # Panics
///
/// Will panic if `value(s)` are missing from the `table`.
#[allow(clippy::too_many_arguments)]
#[cfg(feature = "std")]
pub fn sorted<F: PrimeField>(
    dummy_lookup_value: F,
    joint_lookup_table_d8: &Evaluations<F, D<F>>,
    d1: D<F>,
    gates: &[CircuitGate<F>],
    witness: &[Vec<F>; COLUMNS],
    joint_combiner: F,
    table_id_combiner: F,
    lookup_info: &LookupInfo,
    zk_rows: usize,
) -> Result<Vec<Vec<F>>, ProverError> {
    // We pad the lookups so that it is as if we lookup exactly
    // `max_lookups_per_row` in every row.

    let n = d1.size();
    let mut counts: HashMap<&F, usize> = HashMap::new();

    let lookup_rows = n - zk_rows - 1;
    let by_row = lookup_info.by_row(gates);
    let max_lookups_per_row = lookup_info.max_per_row;

    for t in joint_lookup_table_d8
        .evals
        .iter()
        .step_by(8)
        .take(lookup_rows)
    {
        // Don't multiply-count duplicate values in the table, or they'll be duplicated for each
        // duplicate!
        // E.g. A value duplicated in the table 3 times would be entered into the sorted array 3
        // times at its first occurrence, then a further 2 times as each duplicate is encountered.
        counts.entry(t).or_insert(1);
    }

    // TODO: shouldn't we make sure that lookup rows is the same as the number of active gates in the circuit as well? danger: What if we have gates that use lookup but are not counted here?
    for (i, row) in by_row
        .iter()
        .enumerate()
        // avoid zk rows
        .take(lookup_rows)
    {
        let spec = row;
        let padding = max_lookups_per_row - spec.len();
        for joint_lookup in spec.iter() {
            let eval = |pos: LocalPosition| -> F {
                let row = match pos.row {
                    Curr => i,
                    Next => i + 1,
                };
                witness[pos.column][row]
            };
            let joint_lookup_evaluation =
                joint_lookup.evaluate(&joint_combiner, &table_id_combiner, &eval);
            match counts.get_mut(&joint_lookup_evaluation) {
                None => return Err(ProverError::ValueNotInTable(i)),
                Some(count) => *count += 1,
            }
        }
        *counts.entry(&dummy_lookup_value).or_insert(0) += padding;
    }

    let sorted = {
        let mut sorted: Vec<Vec<F>> =
            vec![Vec::with_capacity(lookup_rows + 1); max_lookups_per_row + 1];

        let mut i = 0;
        for t in joint_lookup_table_d8
            .evals
            .iter()
            .step_by(8)
            // avoid zk rows
            .take(lookup_rows)
        {
            let t_count = match counts.get_mut(&t) {
                None => panic!("Value has disappeared from count table"),
                Some(x) => {
                    let res = *x;
                    // Reset the count, any duplicate values should only appear once from now on.
                    *x = 1;
                    res
                }
            };
            for j in 0..t_count {
                let idx = i + j;
                let col = idx / lookup_rows;
                sorted[col].push(*t);
            }
            i += t_count;
        }

        for i in 0..max_lookups_per_row {
            let end_val = sorted[i + 1][0];
            sorted[i].push(end_val);
        }

        // Duplicate the final sorted value, to fix the off-by-one in the last lookup row.
        // This is caused by the snakification: all other sorted columns have the value from the
        // next column added to their end, but the final sorted column has no subsequent column to
        // pull this value from.
        let final_sorted_col = &mut sorted[max_lookups_per_row];
        final_sorted_col.push(final_sorted_col[final_sorted_col.len() - 1]);

        // snake-ify (see top comment)
        for s in sorted.iter_mut().skip(1).step_by(2) {
            s.reverse();
        }

        sorted
    };

    Ok(sorted)
}

/// Configuration for the lookup constraint.
/// These values are independent of the choice of lookup values.
// TODO: move to lookup::index
#[serde_as]
#[derive(Clone, Serialize, Deserialize, Debug)]
#[serde(bound = "F: ark_serialize::CanonicalSerialize + ark_serialize::CanonicalDeserialize")]
pub struct LookupConfiguration<F> {
    /// Information about the specific lookups used
    pub lookup_info: LookupInfo,

    /// A placeholder value that is known to appear in the lookup table.
    /// This is used to pad the lookups to `max_lookups_per_row` when fewer lookups are used in a
    /// particular row, so that we can treat each row uniformly as having the same number of
    /// lookups.
    #[serde_as(as = "JointLookupValue<o1_utils::serialization::SerdeAs>")]
    pub dummy_lookup: JointLookupValue<F>,
}

impl<F: Zero> LookupConfiguration<F> {
    pub fn new(lookup_info: LookupInfo) -> LookupConfiguration<F> {
        // For computational efficiency, we choose the dummy lookup value to be all 0s in table 0.
        let dummy_lookup = JointLookup {
            entry: vec![],
            table_id: F::zero(),
        };

        LookupConfiguration {
            lookup_info,
            dummy_lookup,
        }
    }
}

/// Whether a circuit's feature flags enable a gate.
type GateEnabled = fn(&FeatureFlags) -> bool;

/// The gates that trigger lookups, with the feature flag that enables each of them.
const LOOKUP_GATES: [(GateType, FeatureFlag, GateEnabled); 6] = [
    (
        GateType::Lookup,
        FeatureFlag::LookupPattern(LookupPattern::Lookup),
        |flags| flags.lookup_features.patterns.lookup,
    ),
    (GateType::RangeCheck0, FeatureFlag::RangeCheck0, |flags| {
        flags.range_check0
    }),
    (GateType::RangeCheck1, FeatureFlag::RangeCheck1, |flags| {
        flags.range_check1
    }),
    (
        GateType::ForeignFieldMul,
        FeatureFlag::ForeignFieldMul,
        |flags| flags.foreign_field_mul,
    ),
    (GateType::Xor16, FeatureFlag::Xor, |flags| flags.xor),
    (GateType::Rot64, FeatureFlag::Rot, |flags| flags.rot),
];

/// An expression that is one on the rows where `pattern` applies, built from the selectors of
/// the gates that trigger it.
pub(super) fn pattern_selector<F: FftField>(
    pattern: LookupPattern,
    feature_flags: Option<&FeatureFlags>,
) -> E<F> {
    let mut selector = E::zero();
    for (gate_type, feature_flag, enabled) in LOOKUP_GATES {
        if feature_flags.is_some_and(|flags| !enabled(flags)) {
            continue;
        }
        for lookup_row in [Curr, Next] {
            if LookupPattern::from_gate(gate_type, lookup_row) != Some(pattern) {
                continue;
            }
            let selector_row = match (gate_type.selector_row(), lookup_row) {
                (Curr, Curr) | (Next, Next) => Curr,
                (Next, Curr) => Next,
                (Curr, Next) => panic!("{gate_type:?} has lookups on its second row, so its selector must be set there"),
            };
            let mut term = E::cell(Column::Index(gate_type), selector_row);
            if feature_flags.is_none() {
                term = E::IfFeature(feature_flag, Box::new(term), Box::new(E::zero()));
            }
            selector += term;
        }
    }
    selector
}
