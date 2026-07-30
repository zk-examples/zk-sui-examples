module cubic_gnark_native_json_bls12381::verifier;

use sui::groth16;
use std::vector;

const EInvalidProof: u64 = 1;
const EXPECTED_PROOF_BYTES: u64 = 192;
const EXPECTED_PUBLIC_INPUTS_BYTES: u64 = 32;

public struct BoundPreparedVerifyingKey has drop {
    inner: groth16::PreparedVerifyingKey,
}

public fun verifying_key_bytes(): vector<u8> {
    x"a80cd5ec8e802a15eb7babce4fa5d933c4812e912f4efd9435f11974424e620a7b74cfcc724496aed24465f523cd58999563b59c57c4c1f0220f2dc071ff8272b05e23c4026f11ce7d8dbcc9b50ed0a7802899ed2e380087091e3f777f1eb3fc00b2e9506128021631bac424762f77e6825f204e319bf5c7d2e2eada172b585ee51ee05908b9fca73642d14ad07a939da8b8052277ecb2b5912040476bf42a3e19dc32b1e180cbfef240c96506d781e28b68720fd44e4876effd8ec66a8aafe604cd3d6a6bbf0e8f9be3c8fbfb6bd60655142a9bbe8100221ab74e2484a68cc864360d7a01cca1eb1bf94f55ef801a39833ab21619875b281e9466952f92251022abbfbcf8c6e958a9202c632d866cb9bd7739fb919f6e97ab585de3017932b11200cb216158b293a08fc9d2375d46a0320abd5bf3de8872ae79d2f0124de285f96442d776d1a48ec5a1aadfd86609720200000000000000a78e4501f9d12f2c6edd6bee0be154c87ff05b48be95752a6ba23a3064c791d36fc785617c22f188755a3cd82c069ab5831da5eea48293362b31890cc200f1657b73eb8ea69ff47123aabd5b56e8b2356fe535e846299a0cd7e67e075f3a13f3"
}

public fun vk_fingerprint(): vector<u8> {
    x"d28ea3637a6e2f4f7335147b2bf7996a0617975fc9cac838372f98b5f01f5abc"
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
