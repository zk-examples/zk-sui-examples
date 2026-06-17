module multiplier_bn254_circom_compat::verifier;

use sui::groth16;

const EInvalidProof: u64 = 1;

public fun verifying_key_bytes(): vector<u8> {
    x"28acb8bd67619d7cb38439a7b15283cdbb2766fefb8df681df08d2f502d135b0944e20476e6af451724ef4948c8a1ddcfd917fdc2fd2bec867b5ae18eae61c099cade0855c7134e01522f11d958349fe9e3e290069c2a15edeb814b39f9f0e8f26f6f4d5d0e854364907599c33de3c00a36ee0ec8b5fd4d7c24e6845e6f2a61ea466eee37dfbb607912f880b168565633e18e18788327a14ac16cf50d8309fa97db73f7b9a7b19daecd1f90fc933470f4af004dd3b1c4c0806a206f8397a6f18cd72494a1b57398aeb17b387ebbba0cfdd16895f1aebd8567a42423b63f347130200000000000000e650142d541358a40df44bfeeac9c6894592882006318ff6dd2685a3b92242875a1ccc829bc1ce7641c306d9d087515b1bb49896e5d7ad4fffb0b18e6a381eaf"
}

public fun prepare(): groth16::PreparedVerifyingKey {
    let curve = groth16::bn254();
    let vk = verifying_key_bytes();
    groth16::prepare_verifying_key(&curve, &vk)
}

public fun verify(proof_bytes: vector<u8>, public_inputs_bytes: vector<u8>): bool {
    let curve = groth16::bn254();
    let pvk = prepare();
    let proof_points = groth16::proof_points_from_bytes(proof_bytes);
    let public_inputs = groth16::public_proof_inputs_from_bytes(public_inputs_bytes);

    groth16::verify_groth16_proof(
        &curve,
        &pvk,
        &public_inputs,
        &proof_points,
    )
}

public fun verify_with_prepared(
    prepared_verifying_key: &groth16::PreparedVerifyingKey,
    proof_bytes: vector<u8>,
    public_inputs_bytes: vector<u8>,
): bool {
    let curve = groth16::bn254();
    let proof_points = groth16::proof_points_from_bytes(proof_bytes);
    let public_inputs = groth16::public_proof_inputs_from_bytes(public_inputs_bytes);

    groth16::verify_groth16_proof(
        &curve,
        prepared_verifying_key,
        &public_inputs,
        &proof_points,
    )
}

entry fun verify_entry(proof_bytes: vector<u8>, public_inputs_bytes: vector<u8>) {
    assert!(verify(proof_bytes, public_inputs_bytes), EInvalidProof);
}
