module cubic_gnark_bls12381::verifier;

use sui::groth16;

const EInvalidProof: u64 = 1;

public fun verifying_key_bytes(): vector<u8> {
    x"93e3c486bbfee825e0c85a0cbd452a64174cb1660f5d0b857b3ad779bab73824e4969147d3a0eca64d94c082ddd71d37928e1f8bd736cab40caafe7bfda7fff888d4f1c2f80eac4a55038d091529f3064559e6c6cb95d16273378744c5f3df5d0945ec2f0c319195e9dc3086f423eb76f4fecac190611e04af535f236652f49c1ca0556fca8edf6893beb8a8f9dfcf468820a454f38f41ad048b55afdba552969141a3bbe359c48391df6d6b62076bc723775b73dbf811a6c5965e654bcdb86f11894855f0f1e65dddc950913240e11d63d5902dd475a0f9c774adc8b2a196080f10cf151626fc46533dd913b00d7b90a69c295f5e67f62f34f7c678250d82ddf92d9ceed4e14740312bd6764fbec37b5d13aae7def35607a0d5cfc562a925b508e70d99f0a668bdfceb9dc91adf83c48e7a104fd94310180d437f8eb39b4899b0c16d9669749fdf0c781dbaad220a91020000000000000096d0a02459ea6c27f6d370f7983168efef227cdeb55419673033346f66b7d6cbe8bded7c6c84dae6bc65cbd6ed998b1bad7077a7c8a601d13b9f2f51f59f43b81d4a5b404f32155b55b6402bed014b9c39a6d80b5f0f0ab0dfca24f97524d58b"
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
