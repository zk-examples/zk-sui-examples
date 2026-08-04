module multiplier_bn254::verifier;

use sui::groth16;
use std::vector;

const EInvalidProof: u64 = 1;
const EXPECTED_PROOF_BYTES: u64 = 128;
const EXPECTED_PUBLIC_INPUTS_BYTES: u64 = 32;

public struct BoundPreparedVerifyingKey has drop {
    inner: groth16::PreparedVerifyingKey,
}

public fun verifying_key_bytes(): vector<u8> {
    x"389136be4eb3c677b63796d5cc5354f6b4b0bc8154dc583d52846103b1ca86ae82cf09a42403919fc68c21fa9c04eb9b41ac791da12ef3a9caa6029e59482a269523b8fa28612853343b12fe4f8006c9447480d8db22ad44fe1b6bfb8e21499eedf692d95cbdde46ddda5ef7d422436779445c5e66006a42761e1f12efde0018c212f3aeb785e49712e7a9353349aaf1255dfb31b7bf60723a480d9293938e19f4278d3761e9ff92a1596ae3d990384680b95050beddecd54c051002c46bc725cd29d8a8b154dc895b738d6b29ef05f3f18153663fcb57becbca9029f45ed1920200000000000000a18261d33a4d2110083c2eed83559c23293164f30039fa130648f67ed7740ea2b3f29b63bc632e76eea9dd81509f104367ca8b80a2a67a58271909077b198f2f"
}

public fun vk_fingerprint(): vector<u8> {
    x"a9936fbf8f19e8ebc40e13ffb36fd995d171c4f3d0c17870e46cb6baa3f2ea18"
}

fun prepare_embedded(): groth16::PreparedVerifyingKey {
    let curve = groth16::bn254();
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
    let curve = groth16::bn254();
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
