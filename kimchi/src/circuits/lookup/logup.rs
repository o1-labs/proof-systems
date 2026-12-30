//! The LogUp lookup argument, from "Multivariate lookups based on logarithmic
//! derivatives", <https://eprint.iacr.org/2022/1530.pdf>.

use crate::circuits::{
    berkeley_columns::{BerkeleyChallengeTerm, Column},
    constraints::FeatureFlags,
    expr::{prologue::*, ExprInner, RowOffset},
    gate::CurrOrNext::{Curr, Next},
    lookup::{
        constraints::{pattern_selector, LookupConfiguration},
        lookups::LocalPosition,
        runtime_tables,
    },
};
use alloc::{boxed::Box, vec, vec::Vec};
use ark_ff::{FftField, One, Zero};

#[cfg(feature = "std")]
use {
    crate::{
        circuits::{
            gate::CircuitGate,
            lookup::{
                constraints::zk_patch,
                lookups::{JointLookupSpec, LookupInfo},
            },
            wires::COLUMNS,
        },
        collections::HashMap,
        error::ProverError,
    },
    ark_ff::PrimeField,
    ark_poly::{EvaluationDomain, Evaluations, Radix2EvaluationDomain as D},
    rand::Rng,
};

/// The numerator and denominator of the sum of the reciprocals of `terms`.
fn sum_of_reciprocals<T>(terms: impl Iterator<Item = T>) -> (T, T)
where
    T: Clone + Zero + One,
{
    terms.fold((T::zero(), T::one()), |(numerator, denominator), term| {
        (
            numerator * term.clone() + denominator.clone(),
            denominator * term,
        )
    })
}

//~ The lookup argument is [LogUp](https://eprint.iacr.org/2022/1530.pdf). It proves
//~ that every lookup is in the table by checking, at the challenge $\beta$, that
//~
//~ $$\sum_i \frac{1}{\beta + f_i} = \sum_i \frac{m_i}{\beta + t_i}$$
//~
//~ where $f$ are the lookups, $t$ is the table and $m_i$ is the number of times that
//~ $t_i$ is looked up. The multiplicities $m$ must be committed to before $\beta$ is
//~ sampled.
//~
//~ The aggregation is the running sum of the differences between the two sides on each
//~ row. For a row whose lookups have reciprocals that add up to $N / D$, with $N = 0$ and
//~ $D = 1$ on rows without lookups, it is constrained by
//~
//~ $$((z(\omega x) - z(x)) (\beta + t(x)) + m(x)) D - N (\beta + t(x)) = 0$$
//~
//~ where $z$ is the aggregation, which must be 0 on the first and last of its rows. The
//~ last is the row before the zero-knowledge rows.

/// The constraint on each step of the aggregation, with denominators cleared:
///
/// `aggreg(xw) - aggreg(x) = sum_i 1 / (beta + lookup_i) - multiplicity / (beta + table)`
fn step_constraint<F: FftField>(
    configuration: &LookupConfiguration,
    feature_flags: Option<&FeatureFlags>,
) -> E<F> {
    let lookup_info = &configuration.lookup_info;
    let guard = |feature: FeatureFlag, term: E<F>, otherwise: E<F>| match feature_flags {
        Some(_) => term,
        None => E::IfFeature(feature, Box::new(term), Box::new(otherwise)),
    };

    let beta = E::from(BerkeleyChallengeTerm::Beta);
    let joint_combiner = E::from(BerkeleyChallengeTerm::JointCombiner);
    // joint_combiner^max_joint_size
    let table_id_combiner =
        (1..lookup_info.max_joint_size).fold(joint_combiner.clone(), |acc, i| {
            acc * guard(
                FeatureFlag::TableWidth((i + 1) as isize),
                joint_combiner.clone(),
                E::one(),
            )
        });

    // On rows without lookups, these are 0 and 1.
    let mut numerator = E::zero();
    let mut denominator = E::one();
    for pattern in lookup_info.features.patterns {
        let eval = |pos: LocalPosition| witness(pos.column, pos.row);
        let lookups = pattern.lookups::<F>();
        let (pattern_numerator, pattern_denominator) =
            sum_of_reciprocals(lookups.iter().map(|lookup| {
                beta.clone() + lookup.evaluate(&joint_combiner, &table_id_combiner, &eval)
            }));
        let selector = pattern_selector(pattern, feature_flags);
        numerator += guard(
            FeatureFlag::LookupPattern(pattern),
            selector.clone() * pattern_numerator,
            E::zero(),
        );
        denominator += guard(
            FeatureFlag::LookupPattern(pattern),
            selector * (pattern_denominator - E::one()),
            E::zero(),
        );
    }

    let table = beta + E::cell(Column::LookupTable, Curr);
    let step = E::cell(Column::LookupAggreg, Next) - E::cell(Column::LookupAggreg, Curr);
    let multiplicity = E::cell(Column::LookupMultiplicity, Curr);

    (step * table.clone() + multiplicity) * denominator - numerator * table
}

/// Specifies the lookup constraints as expressions.
///
/// The constraints are specialised to the circuit's `feature_flags` if given, and guarded by
/// feature flags otherwise.
pub fn constraints<F: FftField>(
    configuration: &LookupConfiguration,
    feature_flags: Option<&FeatureFlags>,
) -> Vec<E<F>> {
    let aggreg_is_zero_at = |row: RowOffset| {
        E::Atom(ExprInner::UnnormalizedLagrangeBasis(row)) * E::cell(Column::LookupAggreg, Curr)
    };

    let mut res = vec![
        E::Atom(ExprInner::VanishesOnZeroKnowledgeAndPreviousRows)
            * step_constraint(configuration, feature_flags),
        aggreg_is_zero_at(RowOffset {
            zk_rows: false,
            offset: 0,
        }),
        aggreg_is_zero_at(RowOffset {
            zk_rows: true,
            offset: -1,
        }),
    ];

    if configuration.lookup_info.features.uses_runtime_tables {
        res.extend(
            runtime_tables::constraints()
                .into_iter()
                .map(|term| match feature_flags {
                    Some(_) => term,
                    None => E::IfFeature(
                        FeatureFlag::RuntimeLookupTables,
                        Box::new(term),
                        Box::new(E::zero()),
                    ),
                }),
        );
    }

    res
}

/// The combined values that the lookups in `spec` look up when applied at `row`.
#[cfg(feature = "std")]
fn looked_up_values<'a, F: PrimeField>(
    spec: &'a [JointLookupSpec<F>],
    row: usize,
    witness: &'a [Vec<F>; COLUMNS],
    joint_combiner: &'a F,
    table_id_combiner: &'a F,
) -> impl Iterator<Item = F> + 'a {
    let eval = move |pos: LocalPosition| -> F {
        let row = match pos.row {
            Curr => row,
            Next => row + 1,
        };
        witness[pos.column][row]
    };
    spec.iter()
        .map(move |lookup| lookup.evaluate(joint_combiner, table_id_combiner, &eval))
}

/// Computes the number of times that each row of the lookup table is looked up.
///
/// When several rows of the table hold the same value, its lookups are all counted on the first.
///
/// # Errors
///
/// Will give error if a looked-up value is not in the table.
#[allow(clippy::too_many_arguments)]
#[cfg(feature = "std")]
pub fn multiplicities<F: PrimeField>(
    joint_lookup_table_d8: &Evaluations<F, D<F>>,
    d1: D<F>,
    gates: &[CircuitGate<F>],
    witness: &[Vec<F>; COLUMNS],
    joint_combiner: &F,
    table_id_combiner: &F,
    lookup_info: &LookupInfo,
    zk_rows: usize,
) -> Result<Vec<F>, ProverError> {
    let lookup_rows = d1.size() - zk_rows - 1;

    let mut table_rows: HashMap<&F, usize> = HashMap::new();
    for (row, value) in joint_lookup_table_d8
        .evals
        .iter()
        .step_by(8)
        .take(lookup_rows)
        .enumerate()
    {
        table_rows.entry(value).or_insert(row);
    }

    let mut counts = vec![0u64; lookup_rows];
    for (row, spec) in lookup_info
        .by_row(gates)
        .iter()
        .enumerate()
        .take(lookup_rows)
    {
        for value in looked_up_values(spec, row, witness, joint_combiner, table_id_combiner) {
            let table_row = table_rows
                .get(&value)
                .ok_or(ProverError::ValueNotInTable(row))?;
            counts[*table_row] += 1;
        }
    }

    Ok(counts.into_iter().map(F::from).collect())
}

/// Computes the running sum, over the rows of the table, of the reciprocals of the lookups less
/// those of the table's values weighted by their `multiplicities`.
///
/// # Panics
///
/// Will panic in debug builds if the final sum is not zero.
#[allow(clippy::too_many_arguments)]
#[cfg(feature = "std")]
pub fn aggregation<R, F>(
    joint_lookup_table_d8: &Evaluations<F, D<F>>,
    d1: D<F>,
    gates: &[CircuitGate<F>],
    witness: &[Vec<F>; COLUMNS],
    joint_combiner: &F,
    table_id_combiner: &F,
    beta: F,
    multiplicities: &Evaluations<F, D<F>>,
    rng: &mut R,
    lookup_info: &LookupInfo,
    zk_rows: usize,
) -> Evaluations<F, D<F>>
where
    R: Rng + ?Sized,
    F: PrimeField,
{
    let lookup_rows = d1.size() - zk_rows - 1;

    let (numerators, mut denominators): (Vec<F>, Vec<F>) = lookup_info
        .by_row(gates)
        .iter()
        .map(Vec::as_slice)
        .chain(core::iter::repeat(&[][..]))
        .zip(joint_lookup_table_d8.evals.iter().step_by(8))
        .zip(&multiplicities.evals)
        .take(lookup_rows)
        .enumerate()
        .map(|(row, ((spec, table), multiplicity))| {
            let (numerator, denominator) = sum_of_reciprocals(
                looked_up_values(spec, row, witness, joint_combiner, table_id_combiner)
                    .map(|value| beta + value),
            );
            let table = beta + table;
            (
                numerator * table - denominator * multiplicity,
                denominator * table,
            )
        })
        .unzip();
    ark_ff::fields::batch_inversion(&mut denominators);

    let mut sum = F::zero();
    let mut aggreg = vec![sum];
    aggreg.extend(
        numerators
            .iter()
            .zip(&denominators)
            .map(|(numerator, inverse)| {
                sum += *numerator * inverse;
                sum
            }),
    );
    debug_assert!(sum.is_zero(), "aggregation incorrect: {sum}");

    zk_patch(aggreg, d1, zk_rows, rng)
}

#[cfg(all(test, feature = "prover"))]
mod tests {
    use super::*;
    use crate::{
        circuits::{
            berkeley_columns::BerkeleyChallenges,
            expr::Constants,
            gate::GateType,
            lookup::lookups::{LookupFeatures, LookupPatterns},
            wires::Wire,
        },
        curve::KimchiCurve,
        proof::{PointEvaluations, ProofEvaluations},
    };
    use ark_ff::Field;
    use mina_curves::pasta::{Fp, Vesta};

    use rand::{rngs::StdRng, SeedableRng};

    const ZK_ROWS: usize = 3;

    /// A circuit that looks up `(i, i^2)` pairs from `Lookup` gates and zeroes from `Xor16`
    /// gates, with rows that have no lookups in between.
    struct Circuit {
        d1: D<Fp>,
        gates: Vec<CircuitGate<Fp>>,
        witness: [Vec<Fp>; COLUMNS],
        table_d8: Evaluations<Fp, D<Fp>>,
        challenges: BerkeleyChallenges<Fp>,
        table_id_combiner: Fp,
        feature_flags: FeatureFlags,
        configuration: LookupConfiguration,
    }

    impl Circuit {
        fn new(rng: &mut StdRng) -> Self {
            let d1 = D::new(16).unwrap();
            let types = [GateType::Lookup, GateType::Xor16, GateType::Zero];
            let gates: Vec<_> = (0..d1.size())
                .map(|row| {
                    let typ = if row < 9 {
                        types[row % 3]
                    } else {
                        GateType::Zero
                    };
                    CircuitGate::new(typ, Wire::for_row(row), vec![])
                })
                .collect();

            let mut witness: [Vec<Fp>; COLUMNS] =
                core::array::from_fn(|_| vec![Fp::zero(); d1.size()]);
            for row in (0..9).step_by(3) {
                for lookup in 0..3 {
                    let index = (row + lookup) as u64;
                    witness[1 + 2 * lookup][row] = index.into();
                    witness[2 + 2 * lookup][row] = (index * index).into();
                }
            }

            let lookup_features = LookupFeatures {
                patterns: LookupPatterns {
                    xor: true,
                    lookup: true,
                    range_check: false,
                    foreign_field_mul: false,
                },
                joint_lookup_used: true,
                uses_runtime_tables: false,
            };
            let lookup_info = LookupInfo::create(lookup_features);
            let challenges = BerkeleyChallenges {
                alpha: Fp::zero(),
                beta: Fp::from(rng.gen::<u128>()),
                gamma: Fp::zero(),
                joint_combiner: Fp::from(rng.gen::<u128>()),
            };

            let mut table_d8 = vec![Fp::zero(); 8 * d1.size()];
            for i in 0..9u64 {
                table_d8[8 * i as usize] =
                    Fp::from(i) + challenges.joint_combiner * Fp::from(i * i);
            }

            Circuit {
                d1,
                gates,
                witness,
                table_d8: Evaluations::from_vec_and_domain(
                    table_d8,
                    D::new(8 * d1.size()).unwrap(),
                ),
                table_id_combiner: challenges
                    .joint_combiner
                    .pow([u64::from(lookup_info.max_joint_size)]),
                challenges,
                feature_flags: FeatureFlags {
                    range_check0: false,
                    range_check1: false,
                    foreign_field_add: false,
                    foreign_field_mul: false,
                    xor: true,
                    rot: false,
                    lookup_features,
                },
                configuration: LookupConfiguration::new(lookup_info),
            }
        }

        fn multiplicities(&self) -> Result<Vec<Fp>, ProverError> {
            multiplicities(
                &self.table_d8,
                self.d1,
                &self.gates,
                &self.witness,
                &self.challenges.joint_combiner,
                &self.table_id_combiner,
                &self.configuration.lookup_info,
                ZK_ROWS,
            )
        }

        fn aggregation(
            &self,
            multiplicities: &Evaluations<Fp, D<Fp>>,
            rng: &mut StdRng,
        ) -> Evaluations<Fp, D<Fp>> {
            aggregation(
                &self.table_d8,
                self.d1,
                &self.gates,
                &self.witness,
                &self.challenges.joint_combiner,
                &self.table_id_combiner,
                self.challenges.beta,
                multiplicities,
                rng,
                &self.configuration.lookup_info,
                ZK_ROWS,
            )
        }

        /// The rows on which the step constraint does not hold.
        fn failing_rows(
            &self,
            multiplicities: &Evaluations<Fp, D<Fp>>,
            aggreg: &Evaluations<Fp, D<Fp>>,
        ) -> Vec<usize> {
            let constraint = step_constraint(&self.configuration, Some(&self.feature_flags));
            let constants = Constants {
                endo_coefficient: Fp::zero(),
                mds: &Vesta::sponge_params().mds,
                permutation_shifts: vec![],
                zk_rows: ZK_ROWS as u64,
            };
            let lookup_rows = self.d1.size() - ZK_ROWS - 1;
            (0..lookup_rows)
                .filter(|&row| {
                    let selector = |typ| {
                        let is_typ = |row: usize| Fp::from(self.gates[row].typ == typ);
                        Some(PointEvaluations {
                            zeta: is_typ(row),
                            zeta_omega: is_typ(row + 1),
                        })
                    };
                    let column = |evals: &Evaluations<Fp, D<Fp>>, step: usize| {
                        Some(PointEvaluations {
                            zeta: evals[step * row],
                            zeta_omega: evals[step * (row + 1)],
                        })
                    };
                    let mut evals = ProofEvaluations::dummy_with_witness_evaluations(
                        core::array::from_fn(|i| self.witness[i][row]),
                        core::array::from_fn(|i| self.witness[i][row + 1]),
                    );
                    evals.lookup_gate_selector = selector(GateType::Lookup);
                    evals.xor_selector = selector(GateType::Xor16);
                    evals.lookup_table = column(&self.table_d8, 8);
                    evals.lookup_multiplicity = column(multiplicities, 1);
                    evals.lookup_aggregation = column(aggreg, 1);
                    !constraint
                        .evaluate_(
                            self.d1,
                            self.d1.element(row),
                            &evals,
                            &constants,
                            &self.challenges,
                        )
                        .unwrap()
                        .is_zero()
                })
                .collect()
        }
    }

    #[test]
    fn test_honest_aggregation_satisfies_the_constraint() {
        let rng = &mut StdRng::seed_from_u64(0);
        let circuit = Circuit::new(rng);
        let multiplicities = zk_patch(circuit.multiplicities().unwrap(), circuit.d1, ZK_ROWS, rng);
        let aggreg = circuit.aggregation(&multiplicities, rng);
        assert!(aggreg[circuit.d1.size() - ZK_ROWS - 1].is_zero());
        assert!(circuit.failing_rows(&multiplicities, &aggreg).is_empty());
    }

    #[test]
    fn test_tampered_multiplicity_fails_the_constraint() {
        let rng = &mut StdRng::seed_from_u64(1);
        let circuit = Circuit::new(rng);
        let mut multiplicities =
            zk_patch(circuit.multiplicities().unwrap(), circuit.d1, ZK_ROWS, rng);
        let aggreg = circuit.aggregation(&multiplicities, rng);
        multiplicities.evals[4] += Fp::one();
        assert_eq!(circuit.failing_rows(&multiplicities, &aggreg), [4]);
    }

    #[test]
    fn test_multiplicities_rejects_a_value_not_in_the_table() {
        let rng = &mut StdRng::seed_from_u64(2);
        let mut circuit = Circuit::new(rng);
        circuit.witness[2][3] += Fp::one();
        assert!(matches!(
            circuit.multiplicities(),
            Err(ProverError::ValueNotInTable(3))
        ));
    }

    #[test]
    fn test_constraints_fit_in_the_quotient() {
        let configuration = LookupConfiguration::new(LookupInfo::create(LookupFeatures {
            patterns: LookupPatterns {
                xor: true,
                lookup: true,
                range_check: true,
                foreign_field_mul: true,
            },
            joint_lookup_used: true,
            uses_runtime_tables: true,
        }));
        assert_eq!(step_constraint::<Fp>(&configuration, None).degree(1, 3), 7);
    }
}
