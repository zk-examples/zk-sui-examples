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
    x"9498ee37b0ef7a2268cd0c438f4020bd3400c7ea83b994ff732eada1e0bb82a2b057dbc34fb2a2f8befb1e4f21ebeca1472d625f344095bcca1a7b83bb457b1eb368fb02d032608ffcf8fd6ab6439c45fa9a0119d4bf8191e56a517a01670206edf692d95cbdde46ddda5ef7d422436779445c5e66006a42761e1f12efde0018c212f3aeb785e49712e7a9353349aaf1255dfb31b7bf60723a480d9293938e192a47162e000b217ba536810e43755b63fc57def1f0a8fa10fc7d76347dad482b01ffdc1e3b4712e486155619c9f99358287dc4a6404507fcbc62a547e040551f0200000000000000976a21ddcf29ece49d54d9315fd0eb66963fe10ff37c08b7a8b612689c49151be1428bd4adfb004ac9fb0d07381ab377da1512ab88e3c7d53dc6d23d441fe21f"
}

public fun vk_fingerprint(): vector<u8> {
    x"961717fb083480b33d4b44d25fe470461393cd86f97b6ebba352eedea4aa3375"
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
