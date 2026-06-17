module multiplier_bn254::verifier;

use sui::groth16;

const EInvalidProof: u64 = 1;

public fun verifying_key_bytes(): vector<u8> {
    x"2318691fb51861fade5af359bea2c35bc8fceb4abed9930ca603826aba2e2a1f6f6f02ea0d030a12eaa908e0d300d6ca9e7dcb46547c33810d48070ae5a04721ce7cd86092ee45b816b754d9487e94e7552788b7ea6ecb5e17597c71820e9b2bedf692d95cbdde46ddda5ef7d422436779445c5e66006a42761e1f12efde0018c212f3aeb785e49712e7a9353349aaf1255dfb31b7bf60723a480d9293938e19dac5d4feaa4209ea6669d220d35d38b4e98bdea3871a28c8ba4ea66fbdbe3f037844f0a2fd0873c71bd3fe4feb621c818e5921693c16065a7bc1461cebe3a10d02000000000000008b9b22f88f5f54a719ee01a7142d8c7f1e2b4b1f0e6f8fb961adc4ddb7f35522ef8d1fe966bd370dafd132cad2746cc009f825d38e2e5174edbbae7b8b040e19"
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
