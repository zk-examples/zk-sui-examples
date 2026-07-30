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
    x"81d64df1734de5176989f8be61a3a5a9594618fb791198e3cabc2d713bf419fc809856b87536748c76fd6861bfe110e99460ee1f756c2a314f55c0b50e1420a5ad86cc3b34c48b605c4731f160d2777f182116c41de8440b1e964190ff55402011342ff63424642bf9dbcc3672d9dd7ce0da5583103a7ffbfbd201bf978cf1d35ad6ab4279a68420114032f6d86d7a2fa184a71a4cc3da246aa223cd0ad60896e68eafb55027e8c7f28c0b103a8ae5b485e14b8612ffa3f772def7d4fcc02a500445d1dd2f956b6703a7f7fee37c3de224b9fda5e6e7d63dcf2d23c0af6130c401f82fe040bbad7ba762121a481d06cca35dcf82618381a94db3c92d0a7a3bb2a8834663e040f180753a58d2e0a4185bccd3580760152c9a5d764c1e23bb0b990188e1251a87ac453332cc7990a7d4a9342d535a6147c8e204a11d55d2eee3af9b9f7999005a561e96ec3820cbcd72ce02000000000000009471cf4ba9576b2c7be52ad99fe901f79f07812f7a9bd4b6cf3f65942fe60575ea8a75e54f3d3c2e2bf1aac40c64a1c28b407aff6b16f5f0cc428550d7dd947604474d1893aa7329f9971efe84fa21e4ae38e4e9a993e207453236ffe8b91b16"
}

public fun vk_fingerprint(): vector<u8> {
    x"d4479485f722994873c263d2567f83cc36878468ddf1f0da36093103051dea4e"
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
