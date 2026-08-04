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
    x"b900da2fc30da5cd4fe381e5d145c8ee595e32ad6fe19cb65c0e1245e20e43091cc965a3286945a59f7f94c360314667a6e6a11a53ff5651436ec52d2ee7e22fda4cc75782f90c94bc29591f59efe32fac812dc96f03fbb28ff44b84af7d3bcb051e963fa7fc0041b3e263f7ddafbcfa6f5b02c26ead8eba5a4546472c6336df3f9e8bc8874b5d1ad3137f1ece07c6169846f262e59925f57140c605d4d9ad527e0a13cc33a082fed5f414948cf85b05aedd9a5d15b1cd01e2c494a4e24d3d9a075804b7e3fdb79e52f6649171bd27e7ad8f18860b88a7524a23a759a058ddfed6f717bad152bcd96aa47799b766bf03a2b27d31a0b382536e11bf010a50a210b1e122c5dfd53c190f88ac4ebb9fb8925391974b0b6790d960b395f77795fdb300d7a830c4d4fa91a122dd83563569da0bd9ad3ad2ade7d7ecb2a4fda67127c8e58681699b3751f846790d8923cc4d2e0200000000000000b7f51b63045a39513d7ff75e1f20fb22ce1f7e1958df273ee0049401d4b42d375eaeb5857d9e1172cc997dff3930b19083eee912e9ff48c7debdfb689b22a90ec2791ce5eda2b53e985922488ca4df766076ff593795efd504d1d85a2fcf2563"
}

public fun vk_fingerprint(): vector<u8> {
    x"6a1975348b1aaa429681f3886c094d425b82ec9fe19afdd6e3b14a00ead42ac1"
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
