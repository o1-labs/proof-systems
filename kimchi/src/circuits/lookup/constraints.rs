use crate::circuits::{
    berkeley_columns::Column,
    constraints::FeatureFlags,
    expr::prologue::*,
    gate::{CurrOrNext, GateType},
    lookup::lookups::{JointLookup, JointLookupValue, LookupInfo, LookupPattern},
};
use alloc::{boxed::Box, vec};
use ark_ff::{FftField, Zero};
use serde::{Deserialize, Serialize};
use serde_with::serde_as;
use CurrOrNext::{Curr, Next};

#[cfg(feature = "std")]
use {
    alloc::vec::Vec,
    ark_poly::{EvaluationDomain, Evaluations, Radix2EvaluationDomain as D},
    rand::Rng,
};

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
