use ark_ff::{FftField, PrimeField, UniformRand};
use ark_poly::{EvaluationDomain, Radix2EvaluationDomain as D};
use core::hash::{Hash, Hasher};
use kimchi::{
    circuits::{
        berkeley_columns::{BerkeleyChallengeTerm, BerkeleyChallenges, Column, E},
        constraints::FeatureFlags,
        expr::{
            unnormalized_lagrange_basis, ColumnEvaluations, ConstantTerm, Constants, ExprError,
            Linearization, PolishTokenForOCamlEvaluationOrder,
        },
        gate::CurrOrNext,
        lookup::lookups::{LookupFeatures, LookupPatterns},
        polynomials::permutation::{
            self, eval_permutation_vanishing_polynomial, eval_vanishes_on_last_n_rows,
        },
        wires::PERMUTS,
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

/// Evaluates tokens from `to_ocaml_ordered_polish`.
fn evaluate_ocaml_ordered<F: FftField>(
    tokens: &[PolishTokenForOCamlEvaluationOrder<F, Column, BerkeleyChallengeTerm>],
    d: D<F>,
    pt: F,
    c: &Constants<F>,
    chals: &BerkeleyChallenges<F>,
) -> F {
    use PolishTokenForOCamlEvaluationOrder as Token;
    let mut stack = vec![];
    let mut cache = vec![];
    for token in tokens {
        match token {
            Token::Constant(ConstantTerm::EndoCoefficient) => stack.push(c.endo_coefficient),
            Token::Constant(ConstantTerm::Mds { row, col }) => stack.push(c.mds[*row][*col]),
            Token::Constant(ConstantTerm::PermutationShift(i)) => {
                stack.push(c.permutation_shifts[*i])
            }
            Token::Constant(ConstantTerm::Literal(x)) => stack.push(*x),
            Token::Challenge(chal) => stack.push(chals[*chal]),
            Token::AlphaPow(n) => stack.push(chals.alpha.pow([*n])),
            Token::Cell(v) => {
                let evals: PointEvaluations<F> = RandomEvaluations.evaluate(v.col).unwrap();
                stack.push(match v.row {
                    CurrOrNext::Curr => evals.zeta,
                    CurrOrNext::Next => evals.zeta_omega,
                })
            }
            Token::VanishesOnZeroKnowledgeAndPreviousRows => {
                stack.push(eval_vanishes_on_last_n_rows(d, c.zk_rows + 1, pt))
            }
            Token::PermutationVanishingPolynomial => {
                stack.push(eval_permutation_vanishing_polynomial(d, c.zk_rows, pt))
            }
            Token::UnnormalizedLagrangeBasis(i) => {
                let offset = if i.zk_rows {
                    -(c.zk_rows as i32) + i.offset
                } else {
                    i.offset
                };
                stack.push(unnormalized_lagrange_basis(&d, offset, &pt))
            }
            Token::Identity => stack.push(pt),
            Token::Pow(n) => {
                let x = stack.pop().unwrap();
                stack.push(x.pow([*n]))
            }
            Token::Double => {
                let x = stack.pop().unwrap();
                stack.push(x.double())
            }
            Token::Square => {
                let x = stack.pop().unwrap();
                stack.push(x.square())
            }
            Token::AddSecondAndFirst => {
                let second = stack.pop().unwrap();
                let first = stack.pop().unwrap();
                stack.push(second + first)
            }
            Token::SubFirstFromSecond => {
                let second = stack.pop().unwrap();
                let first = stack.pop().unwrap();
                stack.push(second - first)
            }
            Token::MulSecondByFirst => {
                let second = stack.pop().unwrap();
                let first = stack.pop().unwrap();
                stack.push(second * first)
            }
            Token::PopIntoCache => cache.push(stack.pop().unwrap()),
            Token::PushFromCache(i) => stack.push(cache[*i]),
            Token::IfFeature(..) | Token::Else(..) => {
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

fn random_constants_and_challenges<F: PrimeField>(
    rng: &mut StdRng,
) -> (Constants<F>, BerkeleyChallenges<F>) {
    let mds = Box::leak(Box::new(core::array::from_fn(|_| {
        core::array::from_fn(|_| F::rand(rng))
    })));
    let c = Constants {
        endo_coefficient: F::rand(rng),
        mds,
        permutation_shifts: (0..PERMUTS).map(|_| F::rand(rng)).collect(),
        zk_rows: 3,
    };
    let chals = BerkeleyChallenges {
        alpha: F::rand(rng),
        beta: F::rand(rng),
        gamma: F::rand(rng),
        joint_combiner: F::rand(rng),
    };
    (c, chals)
}

/// Checks that every term of the linearization evaluates, from its
/// OCaml-ordered tokens, to the value of the expression itself.
fn check_linearization<F: PrimeField>(features: FeatureFlags) {
    let rng = &mut StdRng::seed_from_u64(0);
    let d = D::<F>::new(1 << 10).unwrap();
    let pt = F::rand(rng);
    let (c, chals) = random_constants_and_challenges(rng);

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

fn check_perm_scalars<F: PrimeField>() {
    let rng = &mut StdRng::seed_from_u64(0);
    let d = D::<F>::new(1 << 10).unwrap();
    let pt = F::rand(rng);
    let (mut c, chals) = random_constants_and_challenges(rng);
    c.zk_rows = 5;

    let alpha0 = 21;
    let alphas = alpha0..alpha0 + permutation::CONSTRAINTS;
    let Linearization { index_terms, .. } =
        E::<F>::combine_constraints(alphas, permutation::constraints())
            .linearize(linearization_columns::<F>(Some(&feature_flags(false))))
            .unwrap();
    let [(col, index_term)] = &index_terms[..] else {
        panic!("only the last permutation column is not evaluated")
    };
    assert_eq!(*col, Column::Permutation(PERMUTS - 1));
    let expected = index_term
        .evaluate_(d, pt, &RandomEvaluations, &c, &chals)
        .unwrap();

    let tokens = permutation::perm_scalars_expr(alpha0).to_ocaml_ordered_polish();
    assert_eq!(evaluate_ocaml_ordered(&tokens, d, pt, &c, &chals), expected);
}

fn check_perm_constant<F: PrimeField>() {
    let rng = &mut StdRng::seed_from_u64(0);
    let d = D::<F>::new(1 << 10).unwrap();
    let pt = F::rand(rng);
    let (mut c, chals) = random_constants_and_challenges(rng);
    c.zk_rows = 5;

    let alpha0 = 21;
    let constraint = permutation::constraints().into_iter().take(1).collect();
    let Linearization { constant_term, .. } =
        E::<F>::combine_constraints(alpha0..=alpha0, constraint)
            .linearize(linearization_columns::<F>(Some(&feature_flags(false))))
            .unwrap();
    let expected = constant_term
        .evaluate_(d, pt, &RandomEvaluations, &c, &chals)
        .unwrap();

    let tokens = permutation::perm_constant_expr(alpha0).to_ocaml_ordered_polish();
    assert_eq!(evaluate_ocaml_ordered(&tokens, d, pt, &c, &chals), expected);
}

#[test]
fn perm_scalars_expr_evaluates_as_linearized_constraints() {
    check_perm_scalars::<Fp>();
    check_perm_scalars::<Fq>();
}

#[test]
fn perm_constant_expr_evaluates_as_linearized_constraint() {
    check_perm_constant::<Fp>();
    check_perm_constant::<Fq>();
}
