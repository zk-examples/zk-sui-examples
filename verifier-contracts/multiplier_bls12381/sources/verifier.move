module multiplier_bls12381::verifier;

use sui::groth16;
use std::vector;

const EInvalidProof: u64 = 1;
const EXPECTED_PROOF_BYTES: u64 = 192;
const EXPECTED_PUBLIC_INPUTS_BYTES: u64 = 32;

public struct BoundPreparedVerifyingKey has drop {
    inner: groth16::PreparedVerifyingKey,
}

public fun verifying_key_bytes(): vector<u8> {
    x"a57dbb87fe90143d65f631865047e6a531db4c325b2e678a47a2a82ad985663af93402794542fe1dc07c2968f5816be5978db674aa1fc3ed40a9f584509b5db61bed32fa9206797c13e74bd17d6d5debdb08ca7353a72f3530051806281584580d4400cef4b10cdfeb21b642992206f0a506dddba59cc4b4cd44c271f6b1aab84c6b20bd182f6be16370f772bb589b6d93e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb88042064cd616948d44adecaa6ff7f5162d236d0d3a962f92ef6d3c5518fb9e32d8e83e7645f2fe32091321740abd84860f8af2cc9ac14990c5b80042d5c58ef4499ed1939f979b7e7bb701799546c26c76555800fa38efd382468a2944a00e57020000000000000098396f5a1d3cf173e2b6ab96264b97491035b854244260408387fb3e0d5aa5e2beea3325e89cf495cb8efec0cb8427e491746fc358ae83e85da8dcd213ac13f79a17dc755c89f0d8c0ed1e4d1bbecacd5174aa106649e10249cd2501a46f0ad9"
}

public fun vk_fingerprint(): vector<u8> {
    x"e7f661c0922d03a88165bde229a755ecc545057344fb1a13368df2cf96806b14"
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
