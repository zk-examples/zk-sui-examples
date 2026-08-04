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
    x"8f4787e292e45d970028a3960ee96c4ae12194a4d17ef01fa4cb77a642af696038cba071a24b398c4f7f8f543a1b9afbaf2b96f08829ecd82f32683e80f79a26590d50066716f7c2aba4c14497504f953043501428840deee7b7e01891631bfa030b08a3018c22433de718e128117c3361e21675c77ad4c341042ce65ee1de72c0501b9c860790e0f427c429511991a393e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8a5b219e4ee986ecb0933df34dcbd0f79c4ddfa21b55c623d4a3b7493d675342f4d6593eccb9bcd098e862ae8dd360fb8147847037f18e7a321527a6f4354ec969c74ace1f275bbca3c8e938b4013a50e7e21e30a5c8152c2b19f53faf705828c0200000000000000ae81684784cba72db3807ed978d9291e0341baf496697632a2d22ca91e52d2337d80ec7388f227d94f0c46df3980af099290c4e5010010598c4f77a09261fb34a5ea9c810020f6047e216b48806df6041835051d8de86c4a1cf13db56a2cb79d"
}

public fun vk_fingerprint(): vector<u8> {
    x"221b5c55d57b4a9b01593cbf4bc381e179f311e2759b44a67c44279e68f74d7f"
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
