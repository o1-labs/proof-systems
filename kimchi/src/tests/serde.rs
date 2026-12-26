use crate::{
    bench::BenchmarkCtx,
    circuits::{
        polynomials::generic::testing::{create_circuit, fill_in_witness},
        wires::COLUMNS,
    },
    error::VerifierIndexError,
    proof::ProverProof,
    prover_index::testing::new_index_for_test,
    verifier::verify,
    verifier_index::VerifierIndex,
};
use ark_ec::short_weierstrass::Affine;
use ark_ff::{Field, Zero};
use core::array;
use groupmap::GroupMap;
use mina_curves::pasta::{Fp, Vesta, VestaParameters};
use mina_poseidon::{
    constants::PlonkSpongeConstantsKimchi,
    pasta::FULL_ROUNDS,
    sponge::{DefaultFqSponge, DefaultFrSponge},
};
use poly_commitment::{
    commitment::CommitmentCurve,
    ipa::{OpeningProof, SRS},
    SRS as _,
};
use std::time::Instant;

type SpongeParams = PlonkSpongeConstantsKimchi;
type BaseSponge = DefaultFqSponge<VestaParameters, SpongeParams, FULL_ROUNDS>;
type ScalarSponge = DefaultFrSponge<Fp, SpongeParams, FULL_ROUNDS>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rmp_serde() {
        let ctx = BenchmarkCtx::new(4);

        let (proof, public_input) = ctx.create_proof();

        // small check of proof being serializable
        // serialize a proof
        let ser_pf = rmp_serde::to_vec(&proof).unwrap();
        println!("proof size: {} bytes", ser_pf.len());

        // deserialize the proof
        let de_pf: ProverProof<Vesta, OpeningProof<Vesta, FULL_ROUNDS>, FULL_ROUNDS> =
            rmp_serde::from_slice(&ser_pf).unwrap();

        // verify the deserialized proof (must accept the proof)
        ctx.batch_verification(&[(de_pf, public_input)]);
    }

    #[test]
    pub fn test_serialization() {
        let public = vec![Fp::from(3u8); 5];
        let gates = create_circuit(0, public.len());

        // create witness
        let mut witness: [Vec<Fp>; COLUMNS] = array::from_fn(|_| vec![Fp::zero(); gates.len()]);
        fill_in_witness(0, &mut witness, &public);

        let index = new_index_for_test(gates, public.len());
        let verifier_index = index.verifier_index();

        let verifier_index_serialize =
            serde_json::to_string(&verifier_index).expect("couldn't serialize index");

        // verify the circuit satisfiability by the computed witness
        index.verify(&witness, &public).unwrap();

        // add the proof to the batch
        let group_map = <Vesta as CommitmentCurve>::Map::setup();
        let proof = ProverProof::create::<BaseSponge, ScalarSponge, _>(
            &group_map,
            witness,
            &[],
            &index,
            &mut rand::rngs::OsRng,
        )
        .unwrap();

        // deserialize the verifier index
        let mut verifier_index_deserialize: VerifierIndex<FULL_ROUNDS, Affine<VestaParameters>, _> =
            serde_json::from_str(&verifier_index_serialize).unwrap();

        // add srs with lagrange bases
        let srs = SRS::<Affine<VestaParameters>>::create(verifier_index.max_poly_size);
        srs.get_lagrange_basis(verifier_index.domain);
        verifier_index_deserialize.powers_of_alpha = index.powers_of_alpha;
        verifier_index_deserialize.linearization = index.linearization;
        verifier_index_deserialize.srs = std::sync::Arc::new(srs);

        // verify the proof
        let start = Instant::now();
        verify::<FULL_ROUNDS, Vesta, BaseSponge, ScalarSponge, OpeningProof<Vesta, FULL_ROUNDS>>(
            &group_map,
            &verifier_index_deserialize,
            &proof,
            &public,
        )
        .unwrap();
        println!("- time to verify: {}ms", start.elapsed().as_millis());
    }

    #[test]
    fn test_verifier_index_canonical() {
        let gates = create_circuit(0, 0);
        let index = new_index_for_test::<FULL_ROUNDS, Vesta>(gates, 0);
        let verifier_index = index.verifier_index();
        assert!(verifier_index.check_canonical().is_ok());

        let mut non_canonical_domain = verifier_index.clone();
        non_canonical_domain.domain.group_gen = non_canonical_domain.domain.group_gen.square();
        assert!(matches!(
            non_canonical_domain.check_canonical(),
            Err(VerifierIndexError::NonCanonicalDomain)
        ));

        let mut non_canonical_shifts = verifier_index;
        non_canonical_shifts.shift.swap(1, 2);
        assert!(matches!(
            non_canonical_shifts.check_canonical(),
            Err(VerifierIndexError::NonCanonicalShifts)
        ));
    }
}
