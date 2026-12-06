use ark_bn254::{g1::Config as Bn254G1Config, Fr};
use ark_ec::bn::Bn;
use ark_ff::Zero;
use core::array;
use mina_poseidon::{
    constants::PlonkSpongeConstantsKimchi,
    pasta::FULL_ROUNDS,
    sponge::{DefaultFqSponge, DefaultFrSponge},
};
use poly_commitment::{
    kzg::{KZGProof, PairingSRS},
    SRS,
};

use super::framework::TestFramework;
use crate::circuits::{
    polynomials::generic::testing::{create_circuit, fill_in_witness},
    wires::COLUMNS,
};

type SpongeParams = PlonkSpongeConstantsKimchi;
type BaseSponge<P> = DefaultFqSponge<P, SpongeParams, FULL_ROUNDS>;
type ScalarSponge<Fr> = DefaultFrSponge<Fr, SpongeParams, FULL_ROUNDS>;

#[test]
fn test_generic_gate_kzg() {
    let public = vec![Fr::from(3u8); 5];
    let gates = create_circuit(0, public.len());

    // create witness
    let mut witness: [Vec<Fr>; COLUMNS] = array::from_fn(|_| vec![Fr::zero(); gates.len()]);
    fill_in_witness(0, &mut witness, &public);

    // create and verify proof based on the witness
    <TestFramework<FULL_ROUNDS, _, KZGProof<Bn<ark_bn254::Config>>> as Default>::default()
        .gates(gates)
        .witness(witness)
        .public_inputs(public)
        .setup_with_custom_srs(|d1, srs_size| {
            let srs = PairingSRS::create(srs_size);
            srs.full_srs.get_lagrange_basis(d1);
            srs
        })
        .prove_and_verify::<BaseSponge<Bn254G1Config>, ScalarSponge<Fr>>()
        .unwrap();
}
