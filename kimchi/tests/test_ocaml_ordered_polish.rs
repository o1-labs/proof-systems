use ark_ff::{FftField, PrimeField, UniformRand};
use ark_poly::{EvaluationDomain, Radix2EvaluationDomain as D};
use core::hash::{Hash, Hasher};
use kimchi::{
    circuits::{
        berkeley_columns::{BerkeleyChallengeTerm, BerkeleyChallenges, Column},
        constraints::FeatureFlags,
        expr::{
            unnormalized_lagrange_basis, ColumnEvaluations, ConstantTerm, Constants, ExprError,
            Linearization, PolishToken,
        },
        gate::CurrOrNext,
        lookup::lookups::{LookupFeatures, LookupPatterns},
        polynomials::permutation::eval_vanishes_on_last_n_rows,
    },
    linearization::{constraints_expr, linearization_columns},
    proof::PointEvaluations,
};
use mina_curves::pasta::{Fp, Fq};
use rand::{rngs::StdRng, SeedableRng};
use std::collections::hash_map::DefaultHasher;

/// Gives each column a fixed, pseudorandom pair of evaluations.
struct RandomEvaluations;

impl<F: UniformRand> ColumnEvaluations<F> for RandomEvaluations {
    type Column = Column;

    fn evaluate(&self, col: Column) -> Result<PointEvaluations<F>, ExprError<Column>> {
        let mut hasher = DefaultHasher::new();
        col.hash(&mut hasher);
        let rng = &mut StdRng::seed_from_u64(hasher.finish());
        Ok(PointEvaluations {
            zeta: F::rand(rng),
            zeta_omega: F::rand(rng),
        })
    }
}

/// Evaluates tokens from `to_ocaml_ordered_polish`, where the left operand of a
/// binary operator is on top of the stack and `Store` pops what it caches.
fn evaluate_ocaml_ordered<F: FftField>(
    tokens: &[PolishToken<F, Column, BerkeleyChallengeTerm>],
    d: D<F>,
    pt: F,
    c: &Constants<F>,
    chals: &BerkeleyChallenges<F>,
) -> F {
    let mut stack = vec![];
    let mut cache = vec![];
    for token in tokens {
        match token {
            PolishToken::Constant(ConstantTerm::EndoCoefficient) => stack.push(c.endo_coefficient),
            PolishToken::Constant(ConstantTerm::Mds { row, col }) => stack.push(c.mds[*row][*col]),
            PolishToken::Constant(ConstantTerm::Literal(x)) => stack.push(*x),
            PolishToken::Challenge(chal) => stack.push(chals[*chal]),
            PolishToken::Cell(v) => {
                let evals: PointEvaluations<F> = RandomEvaluations.evaluate(v.col).unwrap();
                stack.push(match v.row {
                    CurrOrNext::Curr => evals.zeta,
                    CurrOrNext::Next => evals.zeta_omega,
                })
            }
            PolishToken::Dup => stack.push(*stack.last().unwrap()),
            PolishToken::Pow(n) => {
                let x = stack.pop().unwrap();
                stack.push(x.pow([*n]))
            }
            PolishToken::Add => {
                let left = stack.pop().unwrap();
                let right = stack.pop().unwrap();
                stack.push(left + right)
            }
            PolishToken::Sub => {
                let left = stack.pop().unwrap();
                let right = stack.pop().unwrap();
                stack.push(left - right)
            }
            PolishToken::Mul => {
                let left = stack.pop().unwrap();
                let right = stack.pop().unwrap();
                stack.push(left * right)
            }
            PolishToken::VanishesOnZeroKnowledgeAndPreviousRows => {
                stack.push(eval_vanishes_on_last_n_rows(d, c.zk_rows + 1, pt))
            }
            PolishToken::UnnormalizedLagrangeBasis(i) => {
                let offset = if i.zk_rows {
                    -(c.zk_rows as i32) + i.offset
                } else {
                    i.offset
                };
                stack.push(unnormalized_lagrange_basis(&d, offset, &pt))
            }
            PolishToken::Store => cache.push(stack.pop().unwrap()),
            PolishToken::Load(i) => stack.push(cache[*i]),
            PolishToken::SkipIf(..) | PolishToken::SkipIfNot(..) => {
                panic!("a linearization with concrete feature flags has no IfFeature")
            }
        }
    }
    assert_eq!(stack.len(), 1);
    stack[0]
}

fn feature_flags(enabled: bool) -> FeatureFlags {
    FeatureFlags {
        range_check0: enabled,
        range_check1: enabled,
        foreign_field_add: enabled,
        foreign_field_mul: enabled,
        xor: enabled,
        rot: enabled,
        lookup_features: LookupFeatures {
            patterns: LookupPatterns {
                xor: enabled,
                lookup: enabled,
                range_check: enabled,
                foreign_field_mul: enabled,
            },
            joint_lookup_used: enabled,
            uses_runtime_tables: enabled,
        },
    }
}

/// Checks that every term of the linearization evaluates, from its
/// OCaml-ordered tokens, to the value of the expression itself.
fn check_linearization<F: PrimeField>(features: FeatureFlags) {
    let rng = &mut StdRng::seed_from_u64(0);
    let d = D::<F>::new(1 << 10).unwrap();
    let pt = F::rand(rng);
    let mds = Box::leak(Box::new(core::array::from_fn(|_| {
        core::array::from_fn(|_| F::rand(rng))
    })));
    let c = Constants {
        endo_coefficient: F::rand(rng),
        mds,
        zk_rows: 3,
    };
    let chals = BerkeleyChallenges {
        alpha: F::rand(rng),
        beta: F::rand(rng),
        gamma: F::rand(rng),
        joint_combiner: F::rand(rng),
    };

    let evaluated_cols = linearization_columns::<F>(Some(&features));
    let (linearization, _) = constraints_expr::<F>(Some(&features), true);
    let Linearization {
        constant_term,
        index_terms,
    } = linearization.linearize(evaluated_cols).unwrap();

    let terms = core::iter::once(constant_term).chain(index_terms.into_iter().map(|(_, e)| e));
    for term in terms {
        let tokens = term.to_ocaml_ordered_polish();
        let expected = term
            .evaluate_(d, pt, &RandomEvaluations, &c, &chals)
            .unwrap();
        assert_eq!(evaluate_ocaml_ordered(&tokens, d, pt, &c, &chals), expected);
    }
}

#[test]
fn ocaml_ordered_polish_evaluates_as_expr_without_optional_gates() {
    check_linearization::<Fp>(feature_flags(false));
    check_linearization::<Fq>(feature_flags(false));
}

#[test]
fn ocaml_ordered_polish_evaluates_as_expr_with_all_optional_gates() {
    check_linearization::<Fp>(feature_flags(true));
    check_linearization::<Fq>(feature_flags(true));
}
