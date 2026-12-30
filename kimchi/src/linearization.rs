//! This module implements the linearization.
use alloc::{boxed::Box, format, string::String, vec::Vec};

use crate::{
    alphas::Alphas,
    circuits::{
        argument::{Argument, ArgumentType},
        berkeley_columns::BerkeleyChallengeTerm,
        expr, lookup,
        lookup::{
            constraints::LookupConfiguration,
            lookups::{LookupFeatures, LookupInfo, LookupPattern, LookupPatterns},
        },
        polynomials::{
            complete_add::CompleteAdd,
            endomul_scalar::EndomulScalar,
            endosclmul::EndosclMul,
            foreign_field_add::circuitgates::ForeignFieldAdd,
            foreign_field_mul::circuitgates::ForeignFieldMul,
            generic, permutation,
            poseidon::Poseidon,
            range_check::circuitgates::{RangeCheck0, RangeCheck1},
            rot,
            varbasemul::VarbaseMul,
            xor,
        },
    },
    collections::HashSet,
};

use crate::circuits::{
    berkeley_columns::Column,
    constraints::FeatureFlags,
    expr::{
        ConstantExpr, ConstantTerm, Expr, FeatureFlag, Linearization, PolishToken,
        PolishTokenForOCamlEvaluationOrder,
    },
    gate::{CurrOrNext, GateType},
    wires::{COLUMNS, PERMUTS},
};
use ark_ff::{FftField, PrimeField, Zero};
use num_bigint::BigUint;
use serde::{Deserialize, Serialize};

/// Get the expresion of constraints.
///
/// # Panics
///
/// Will panic if `generic_gate` is not associate with `alpha^0`.
pub fn constraints_expr<F: PrimeField>(
    feature_flags: Option<&FeatureFlags>,
    generic: bool,
) -> (
    Expr<ConstantExpr<F, BerkeleyChallengeTerm>, Column>,
    Alphas<F>,
) {
    // register powers of alpha so that we don't reuse them across mutually inclusive constraints
    let mut powers_of_alpha = Alphas::<F>::default();

    // Set up powers of alpha. Only the max number of constraints matters.
    // The gate type argument can just be the zero gate.
    powers_of_alpha.register(
        ArgumentType::Gate(GateType::Zero),
        VarbaseMul::<F>::CONSTRAINTS,
    );

    let mut cache = expr::Cache::default();

    let mut expr = Poseidon::combined_constraints(&powers_of_alpha, &mut cache);
    expr += VarbaseMul::combined_constraints(&powers_of_alpha, &mut cache);
    expr += CompleteAdd::combined_constraints(&powers_of_alpha, &mut cache);
    expr += EndosclMul::combined_constraints(&powers_of_alpha, &mut cache);
    expr += EndomulScalar::combined_constraints(&powers_of_alpha, &mut cache);

    {
        let mut range_check0_expr =
            || RangeCheck0::combined_constraints(&powers_of_alpha, &mut cache);

        if let Some(feature_flags) = feature_flags {
            if feature_flags.range_check0 {
                expr += range_check0_expr();
            }
        } else {
            expr += Expr::IfFeature(
                FeatureFlag::RangeCheck0,
                Box::new(range_check0_expr()),
                Box::new(Expr::zero()),
            );
        }
    }

    {
        let mut range_check1_expr =
            || RangeCheck1::combined_constraints(&powers_of_alpha, &mut cache);

        if let Some(feature_flags) = feature_flags {
            if feature_flags.range_check1 {
                expr += range_check1_expr();
            }
        } else {
            expr += Expr::IfFeature(
                FeatureFlag::RangeCheck1,
                Box::new(range_check1_expr()),
                Box::new(Expr::zero()),
            );
        }
    }

    {
        let mut foreign_field_add_expr =
            || ForeignFieldAdd::combined_constraints(&powers_of_alpha, &mut cache);
        if let Some(feature_flags) = feature_flags {
            if feature_flags.foreign_field_add {
                expr += foreign_field_add_expr();
            }
        } else {
            expr += Expr::IfFeature(
                FeatureFlag::ForeignFieldAdd,
                Box::new(foreign_field_add_expr()),
                Box::new(Expr::zero()),
            );
        }
    }

    {
        let mut foreign_field_mul_expr =
            || ForeignFieldMul::combined_constraints(&powers_of_alpha, &mut cache);
        if let Some(feature_flags) = feature_flags {
            if feature_flags.foreign_field_mul {
                expr += foreign_field_mul_expr();
            }
        } else {
            expr += Expr::IfFeature(
                FeatureFlag::ForeignFieldMul,
                Box::new(foreign_field_mul_expr()),
                Box::new(Expr::zero()),
            );
        }
    }

    {
        let mut xor_expr = || xor::Xor16::combined_constraints(&powers_of_alpha, &mut cache);
        if let Some(feature_flags) = feature_flags {
            if feature_flags.xor {
                expr += xor_expr();
            }
        } else {
            expr += Expr::IfFeature(
                FeatureFlag::Xor,
                Box::new(xor_expr()),
                Box::new(Expr::zero()),
            );
        }
    }

    {
        let mut rot_expr = || rot::Rot64::combined_constraints(&powers_of_alpha, &mut cache);
        if let Some(feature_flags) = feature_flags {
            if feature_flags.rot {
                expr += rot_expr();
            }
        } else {
            expr += Expr::IfFeature(
                FeatureFlag::Rot,
                Box::new(rot_expr()),
                Box::new(Expr::zero()),
            );
        }
    }

    if generic {
        expr += generic::Generic::combined_constraints(&powers_of_alpha, &mut cache);
    }

    // permutation
    powers_of_alpha.register(ArgumentType::Permutation, permutation::CONSTRAINTS);

    // lookup
    if let Some(feature_flags) = feature_flags {
        if feature_flags.lookup_features.patterns != LookupPatterns::default() {
            let lookup_configuration =
                LookupConfiguration::new(LookupInfo::create(feature_flags.lookup_features));
            let constraints = lookup::constraints::constraints(&lookup_configuration, false);

            // note: the number of constraints depends on the lookup configuration,
            // specifically the presence of runtime tables.
            let constraints_len = u32::try_from(constraints.len())
                .expect("we always expect a relatively low amount of constraints");

            powers_of_alpha.register(ArgumentType::Lookup, constraints_len);

            let alphas = powers_of_alpha.get_exponents(ArgumentType::Lookup, constraints_len);
            let combined = Expr::combine_constraints(alphas, constraints);

            expr += combined;
        }
    } else {
        let all_features = LookupFeatures {
            patterns: LookupPatterns {
                xor: true,
                lookup: true,
                range_check: true,
                foreign_field_mul: true,
            },
            uses_runtime_tables: true,
            joint_lookup_used: true,
        };
        let lookup_configuration = LookupConfiguration::new(LookupInfo::create(all_features));
        let constraints = lookup::constraints::constraints(&lookup_configuration, true);

        // note: the number of constraints depends on the lookup configuration,
        // specifically the presence of runtime tables.
        let constraints_len = u32::try_from(constraints.len())
            .expect("we always expect a relatively low amount of constraints");

        powers_of_alpha.register(ArgumentType::Lookup, constraints_len);

        let alphas = powers_of_alpha.get_exponents(ArgumentType::Lookup, constraints_len);
        let combined = Expr::IfFeature(
            FeatureFlag::LookupTables,
            Box::new(Expr::combine_constraints(alphas, constraints)),
            Box::new(Expr::zero()),
        );

        expr += combined;
    }

    // the generic gate must be associated with alpha^0
    // to make the later addition with the public input work
    if cfg!(debug_assertions) {
        let mut generic_alphas =
            powers_of_alpha.get_exponents(ArgumentType::Gate(GateType::Generic), 1);
        assert_eq!(generic_alphas.next(), Some(0));
    }

    // Check that the feature flags correctly turn on or off the constraints generated by the given
    // flags.
    if cfg!(feature = "check_feature_flags") {
        if let Some(feature_flags) = feature_flags {
            let (feature_flagged_expr, _) = constraints_expr(None, generic);
            let feature_flagged_expr = feature_flagged_expr.apply_feature_flags(feature_flags);
            assert_eq!(expr, feature_flagged_expr);
        }
    }

    // return the expression
    (expr, powers_of_alpha)
}

/// Adds the polynomials that are evaluated as part of the proof
/// for the linearization to work.
pub fn linearization_columns<F: FftField>(feature_flags: Option<&FeatureFlags>) -> HashSet<Column> {
    let mut h = HashSet::new();
    use Column::*;

    let feature_flags = match feature_flags {
        Some(feature_flags) => *feature_flags,
        None =>
        // Generating using `IfFeature`, turn on all feature flags.
        {
            FeatureFlags {
                range_check0: true,
                range_check1: true,
                foreign_field_add: true,
                foreign_field_mul: true,
                xor: true,
                rot: true,
                lookup_features: LookupFeatures {
                    patterns: LookupPatterns {
                        xor: true,
                        lookup: true,
                        range_check: true,
                        foreign_field_mul: true,
                    },
                    joint_lookup_used: true,
                    uses_runtime_tables: true,
                },
            }
        }
    };

    // the witness polynomials
    for i in 0..COLUMNS {
        h.insert(Witness(i));
    }

    // the coefficient polynomials
    for i in 0..COLUMNS {
        h.insert(Coefficient(i));
    }

    let lookup_info = if feature_flags.lookup_features.patterns == LookupPatterns::default() {
        None
    } else {
        Some(LookupInfo::create(feature_flags.lookup_features))
    };

    // the lookup polynomials
    if let Some(lookup_info) = lookup_info {
        for i in 0..=lookup_info.max_per_row {
            h.insert(LookupSorted(i));
        }
        h.insert(LookupAggreg);
        h.insert(LookupTable);

        // the runtime lookup polynomials
        if lookup_info.features.uses_runtime_tables {
            h.insert(LookupRuntimeTable);
        }
    }

    // the permutation polynomial
    h.insert(Z);

    // the permutation columns, except the last, which is not evaluated
    for i in 0..PERMUTS - 1 {
        h.insert(Permutation(i));
    }

    // the poseidon selector polynomial
    h.insert(Index(GateType::Poseidon));

    // the generic selector polynomial
    h.insert(Index(GateType::Generic));

    h.insert(Index(GateType::CompleteAdd));
    h.insert(Index(GateType::VarBaseMul));
    h.insert(Index(GateType::EndoMul));
    h.insert(Index(GateType::EndoMulScalar));

    // optional columns
    h.insert(Index(GateType::RangeCheck0));
    h.insert(Index(GateType::RangeCheck1));
    h.insert(Index(GateType::ForeignFieldAdd));
    h.insert(Index(GateType::ForeignFieldMul));
    h.insert(Index(GateType::Xor16));
    h.insert(Index(GateType::Rot64));

    // lookup selectors
    h.insert(LookupRuntimeSelector);
    h.insert(LookupKindIndex(LookupPattern::Xor));
    h.insert(LookupKindIndex(LookupPattern::Lookup));
    h.insert(LookupKindIndex(LookupPattern::RangeCheck));
    h.insert(LookupKindIndex(LookupPattern::ForeignFieldMul));

    h
}

/// Linearize the `expr`.
///
/// If the `feature_flags` argument is `None`, this will generate an expression
/// using the `Expr::IfFeature` variant for each of the flags.
///
/// # Panics
///
/// Will panic if the `linearization` process fails.
#[allow(clippy::type_complexity)]
pub fn expr_linearization<F: PrimeField>(
    feature_flags: Option<&FeatureFlags>,
    generic: bool,
) -> (
    Linearization<Vec<PolishToken<F, Column, BerkeleyChallengeTerm>>, Column>,
    Alphas<F>,
) {
    let evaluated_cols = linearization_columns::<F>(feature_flags);

    let (mut expr, powers_of_alpha) = constraints_expr(feature_flags, generic);
    let permutation_alphas =
        powers_of_alpha.get_exponents(ArgumentType::Permutation, permutation::CONSTRAINTS);
    expr += Expr::combine_constraints(permutation_alphas, permutation::constraints());

    let linearization = expr
        .linearize(evaluated_cols)
        .unwrap()
        .map(|e| e.to_polish());

    // Only the last permutation column is not evaluated.
    assert_eq!(linearization.index_terms.len(), 1);

    (linearization, powers_of_alpha)
}

/// A [`ConstantTerm`] with its field literal as a hex string, so that tokens
/// of every field share one type that can cross an FFI. `Mds` is a tuple
/// variant, as `ocaml_gen` rejects named-field variants.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(
    feature = "ocaml_types",
    derive(ocaml::IntoValue, ocaml::FromValue, ocaml_gen::Enum)
)]
pub enum FfiConstantTerm {
    EndoCoefficient,
    Mds(usize, usize),
    PermutationShift(usize),
    Literal(String),
}

/// A [`PolishTokenForOCamlEvaluationOrder`] over the Berkeley columns and
/// challenges, in a shape that can cross an FFI: [`FfiConstantTerm`] in place of
/// [`ConstantTerm`], counts as `usize`, and the `Variable` and `RowOffset`
/// records flattened into their fields.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(
    feature = "ocaml_types",
    derive(ocaml::IntoValue, ocaml::FromValue, ocaml_gen::Enum)
)]
pub enum FfiPolishToken {
    Constant(FfiConstantTerm),
    Challenge(BerkeleyChallengeTerm),
    AlphaPow(usize),
    Cell(Column, CurrOrNext),
    VanishesOnZeroKnowledgeAndPreviousRows,
    PermutationVanishingPolynomial,
    UnnormalizedLagrangeBasis(bool, isize),
    Identity,
    Pow(usize),
    Double,
    Square,
    AddSecondAndFirst,
    SubFirstFromSecond,
    MulSecondByFirst,
    PopIntoCache,
    PushFromCache(usize),
    IfFeature(FeatureFlag, usize),
    Else(usize),
}

impl<F: PrimeField> From<ConstantTerm<F>> for FfiConstantTerm
where
    BigUint: From<F::BigInt>,
{
    fn from(c: ConstantTerm<F>) -> Self {
        match c {
            ConstantTerm::EndoCoefficient => FfiConstantTerm::EndoCoefficient,
            ConstantTerm::Mds { row, col } => FfiConstantTerm::Mds(row, col),
            ConstantTerm::PermutationShift(i) => FfiConstantTerm::PermutationShift(i),
            ConstantTerm::Literal(x) => {
                FfiConstantTerm::Literal(format!("{:#066X}", BigUint::from(x.into_bigint())))
            }
        }
    }
}

impl<F: PrimeField> From<PolishTokenForOCamlEvaluationOrder<F, Column, BerkeleyChallengeTerm>>
    for FfiPolishToken
where
    BigUint: From<F::BigInt>,
{
    fn from(t: PolishTokenForOCamlEvaluationOrder<F, Column, BerkeleyChallengeTerm>) -> Self {
        use PolishTokenForOCamlEvaluationOrder as Token;
        let count = |n: u64| usize::try_from(n).expect("count fits in a usize");
        match t {
            Token::Constant(c) => FfiPolishToken::Constant(c.into()),
            Token::Challenge(c) => FfiPolishToken::Challenge(c),
            Token::AlphaPow(n) => FfiPolishToken::AlphaPow(count(n)),
            Token::Cell(v) => FfiPolishToken::Cell(v.col, v.row),
            Token::VanishesOnZeroKnowledgeAndPreviousRows => {
                FfiPolishToken::VanishesOnZeroKnowledgeAndPreviousRows
            }
            Token::PermutationVanishingPolynomial => FfiPolishToken::PermutationVanishingPolynomial,
            Token::UnnormalizedLagrangeBasis(i) => {
                FfiPolishToken::UnnormalizedLagrangeBasis(i.zk_rows, i.offset as isize)
            }
            Token::Identity => FfiPolishToken::Identity,
            Token::Pow(n) => FfiPolishToken::Pow(count(n)),
            Token::Double => FfiPolishToken::Double,
            Token::Square => FfiPolishToken::Square,
            Token::AddSecondAndFirst => FfiPolishToken::AddSecondAndFirst,
            Token::SubFirstFromSecond => FfiPolishToken::SubFirstFromSecond,
            Token::MulSecondByFirst => FfiPolishToken::MulSecondByFirst,
            Token::PopIntoCache => FfiPolishToken::PopIntoCache,
            Token::PushFromCache(i) => FfiPolishToken::PushFromCache(i),
            Token::IfFeature(f, n) => FfiPolishToken::IfFeature(f, n),
            Token::Else(n) => FfiPolishToken::Else(n),
        }
    }
}

/// The RPN tokens of a single linearization term, in OCaml evaluation order.
pub type FfiTokens = Vec<FfiPolishToken>;

/// The linearization of the kimchi circuit polynomial as RPN token streams, in
/// OCaml evaluation order (see [`Expr::to_ocaml_ordered_polish`]).
/// The constant term of the gates and lookups comes first, then that of the
/// permutation argument's main constraint, followed by the index terms keyed by
/// their column (rendered as the column's `Debug` string).
///
/// Unlike [`expr_linearization`], this omits the permutation argument's boundary
/// constraints. Pickles computes them with a single division, which expressions
/// cannot represent.
///
/// `None` requests the feature-generic linearization (each optional gate behind
/// an `IfFeature` branch), and `Some(flags)` requests a concrete linearization
/// with exactly the enabled gates.
pub fn linearization_tokens<F: PrimeField>(
    feature_flags: Option<FeatureFlags>,
) -> (FfiTokens, FfiTokens, Vec<(String, FfiTokens)>)
where
    BigUint: From<F::BigInt>,
{
    let evaluated_cols = linearization_columns::<F>(feature_flags.as_ref());
    let (linearization, powers_of_alpha) = constraints_expr::<F>(feature_flags.as_ref(), true);

    let Linearization {
        constant_term,
        mut index_terms,
    } = linearization.linearize(evaluated_cols).unwrap();

    let perm_alpha0 = powers_of_alpha
        .get_exponents(ArgumentType::Permutation, 1)
        .next()
        .expect("missing power of alpha for permutation");
    index_terms.push((
        Column::Permutation(PERMUTS - 1),
        permutation::perm_scalars_expr(perm_alpha0),
    ));

    // HashMap deliberately uses an unstable order; here we sort to ensure that
    // the output is consistent.
    index_terms.sort_by_key(|(x, _)| *x);

    let ffi_tokens = |e: &Expr<ConstantExpr<F, BerkeleyChallengeTerm>, Column>| {
        e.to_ocaml_ordered_polish()
            .into_iter()
            .map(FfiPolishToken::from)
            .collect()
    };
    let constant = ffi_tokens(&constant_term);
    let perm_constant = ffi_tokens(&permutation::perm_constant_expr(perm_alpha0));
    let other_terms = index_terms
        .iter()
        .map(|(col, expr)| (format!("{:?}", col), ffi_tokens(expr)))
        .collect();

    (constant, perm_constant, other_terms)
}
