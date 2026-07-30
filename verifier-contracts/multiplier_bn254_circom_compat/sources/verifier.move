module multiplier_bn254_circom_compat::verifier;

use sui::groth16;
use std::vector;

const EInvalidProof: u64 = 1;
const EXPECTED_PROOF_BYTES: u64 = 128;
const EXPECTED_PUBLIC_INPUTS_BYTES: u64 = 32;

public struct BoundPreparedVerifyingKey has drop {
    inner: groth16::PreparedVerifyingKey,
}

public fun verifying_key_bytes(): vector<u8> {
    x"1c216b4f66a5cc5a42fbbc6a971eb30cabe6955184e57e183028a6a2507cff140bccf21ccfbedcb6e4a53258583d94616088f46d43b5fe2d7207d35c418cb720e7a1e58ea4f5a09376e5c71699c7fed98a477da6396b432c30454ecfe4decd14818423076f283a3db4d25d786a2de0a9907e59e9781fd0ac373786d810a28a1f3c326325bc4e6af0965376b081bbe93d25e906c908761a422d330c7a33b10aa7a65a64e10290540d4c068cace306af3089bdfb7afaf4b70f5ab7db0e0f657e165135fa87a1920cdbb9cff1c205d5a429b54d7be13bee10ae4f1cab8a61bc650b0200000000000000e000743e3eeb3100391bde5b210b5b79a441f34ab7df4585c2f2f4ac08413198fad7e1aa97f28004fa982df4341d3cb88e488f8eaa50a770f05449c6da7fd89a"
}

public fun vk_fingerprint(): vector<u8> {
    x"c485d6a3505cbd0a253e59ee912d859d62eda8a142303d1f7fbdd817e322454b"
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
