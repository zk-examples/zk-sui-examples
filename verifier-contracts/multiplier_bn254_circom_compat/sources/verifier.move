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
    x"ab58b243976296a2581ec585c012f5f9e6f7b8cd15e7d1bb3cb33e4d87d2408b7cadd4acfde991cd9f219ac840d706b8768f8e4c483bd511075c1aaeceb3c8126f8c92978850094d4dd530cb18b667e18c4f203e8e994052f4f02cc33b3a61935aa4fc292a0a00510086a1e4dc05418ee3a784ef0ad33fa0919031dfdfc18c2accd43dbdf6f131e842f6e6ad31846f216b8cb1269b728f7696452e0988047222ca764e30bdd6df81f38a69394c6544c648844f3eb3e82142797373a1ddb5f819b45ef1f227d1aecf7e778cf9e253722c9996deceb377b5bb356ae86a3499bd90020000000000000083b653294d7003cc2662b7c90a28c77c9503fe8f87d99e20ca1df48833434a83a19d866a85e047972eaa8d20f3c035e1789d0f3c09275ca96f05d8459614f082"
}

public fun vk_fingerprint(): vector<u8> {
    x"9a15dfe387018d0f7ac0002921792de742d1b2d15f416a50ad48bf6d34505ae5"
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
