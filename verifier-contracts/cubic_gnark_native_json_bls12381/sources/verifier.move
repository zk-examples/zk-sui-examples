module cubic_gnark_native_json_bls12381::verifier;

use sui::groth16;

const EInvalidProof: u64 = 1;

public fun verifying_key_bytes(): vector<u8> {
    x"b7a269de8c93e96ce99ac8d7ae119b229f69807c16ee7e63770e087408446642728f1a8c5f84a42a85e61ce31ee75cb9a8bbad1f77c6a8d93fccf552d49dc67c5f9651c20d10a50c406b2b28a10233b8d02d6909db5f91a91124dad04c3d18101490573e2ecdda76ca52ee1f8ebe8987e311281e6e13b61bf2aa861685abcf8a654d244e9ff8fdf4a707cfed0e7d2133a0a325ccd0c7dcef0a6b3bd3f8fe2e04486ca9c086bedb500fc4002978a6bdc3362833a02ffac2d5ba789708eceaea631394bf87dc832d2a432f7b6032f1a0130993e1be161a8777aafc69f7a083646a7899dbc497216d29be0bb42ad4934814b870871e369b2b0dd00a2878cdb78daabf17f69afeb77e82aff6593a1ff54f7696c08116d18e0be9c4b85eb87090de3b100851c517c3876ce9dee3ee9e649d22610ac1956d4cc0d7252feaeb4d7b0bff4f33afa4badb6c668522b1457ecfd2dc0200000000000000a0753366ffc045e830a40698b7a30d11e09eca82128512df64d0ddd98e329ea8a7e8ff8153bbfcb04e8c605bc2ca5f6981d2a926036b78ce278f6c555d2f6aa2fc4371e7639c4fd3759bd37ca3479f3efc9a3174fd2ffd5c21377ece10c682b8"
}

public fun prepare(): groth16::PreparedVerifyingKey {
    let curve = groth16::bls12381();
    let vk = verifying_key_bytes();
    groth16::prepare_verifying_key(&curve, &vk)
}

public fun verify(proof_bytes: vector<u8>, public_inputs_bytes: vector<u8>): bool {
    let curve = groth16::bls12381();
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
    let curve = groth16::bls12381();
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
