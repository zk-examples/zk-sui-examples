module mul_circuit_bls12381::verifier;

use sui::groth16;
use std::vector;

const EInvalidProof: u64 = 1;
const EXPECTED_PROOF_BYTES: u64 = 192;
const EXPECTED_PUBLIC_INPUTS_BYTES: u64 = 32;

public struct BoundPreparedVerifyingKey has drop {
    inner: groth16::PreparedVerifyingKey,
}

public fun verifying_key_bytes(): vector<u8> {
    x"985eff5c22b041e9e8841fcf41c6d6b5dd393171d3b1b6fe4be24302b1cc79fb98373e158c93de576eb688c908deac718ae89dbc944180b37d19bfbff793ba9472ed4fba20da4a89e28e8959a70a2417fc6efb602dc630a89027b23ffe7090e110e9cd6ec6b13697003c5f6821b40d89e39bf4068a8b1ecd166aee0ecf4fc00c4423b917c1bddb06074699d5aaeab599808c7c9e107cb10bac4c616056e2c03e579218c9ee000e6d2aefc2d3845487f77fc88856a1d699038c4b3492f68d0af613725db4f39180c25bd5eb505b868470f5edf9779978c977fdf12fc56d77dcc1236a9f854a3ac86f73c42f04e5d225559583674e5758a6c7c80abc70a80793441e5331d9d4dcba86b4ec3155b865de6d990ce256a5afc48b2c88fc9e4b6951f2113e2c092329833d744bafab3c4067c01099936508daecdcbc909d431df206d72ba051ee5e31f38509a1276c5ef1717c02000000000000009477743022d67a53aadba4d55183166d48d4fe7114d8ccf65c5c9cb968fff29462c97bf995e79cff25b97e1de90577e6a34ee807f342d1cc25796f92333bbfde92db0d336ab477255d8f4344273b321b3a761eef99ce4decd7098044aa134d90"
}

public fun vk_fingerprint(): vector<u8> {
    x"1b21f51341389b5a177f2dd709080dbaeef560e73164c05098d7916ea3ee8694"
}

fun prepare_embedded(): groth16::PreparedVerifyingKey {
    let curve = groth16::bls12381();
    let vk = verifying_key_bytes();
    groth16::prepare_verifying_key(&curve, &vk)
}

public fun prepare_bound(): BoundPreparedVerifyingKey {
    BoundPreparedVerifyingKey { inner: prepare_embedded() }
}

public fun verify(proof_bytes: vector<u8>, public_inputs_bytes: vector<u8>): bool {
    let prepared = prepare_bound();
    verify_with_bound_prepared(&prepared, proof_bytes, public_inputs_bytes)
}

public fun verify_with_bound_prepared(
    prepared_verifying_key: &BoundPreparedVerifyingKey,
    proof_bytes: vector<u8>,
    public_inputs_bytes: vector<u8>,
): bool {
    if (
        vector::length(&proof_bytes) != EXPECTED_PROOF_BYTES
        || vector::length(&public_inputs_bytes) != EXPECTED_PUBLIC_INPUTS_BYTES
    ) {
        return false
    };
    let curve = groth16::bls12381();
    let proof_points = groth16::proof_points_from_bytes(proof_bytes);
    let public_inputs = groth16::public_proof_inputs_from_bytes(public_inputs_bytes);

    groth16::verify_groth16_proof(
        &curve,
        &prepared_verifying_key.inner,
        &public_inputs,
        &proof_points,
    )
}

entry fun verify_entry(proof_bytes: vector<u8>, public_inputs_bytes: vector<u8>) {
    assert!(verify(proof_bytes, public_inputs_bytes), EInvalidProof);
}
