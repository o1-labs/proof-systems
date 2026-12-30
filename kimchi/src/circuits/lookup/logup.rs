//! The LogUp lookup argument, from "Multivariate lookups based on logarithmic
//! derivatives", <https://eprint.iacr.org/2022/1530.pdf>.

#[cfg(feature = "std")]
use {
    crate::{
        circuits::{
            gate::{CircuitGate, CurrOrNext},
            lookup::lookups::{JointLookupSpec, LocalPosition, LookupInfo},
            wires::COLUMNS,
        },
        collections::HashMap,
        error::ProverError,
    },
    alloc::{vec, vec::Vec},
    ark_ff::PrimeField,
    ark_poly::{EvaluationDomain, Evaluations, Radix2EvaluationDomain as D},
};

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
            CurrOrNext::Curr => row,
            CurrOrNext::Next => row + 1,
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
