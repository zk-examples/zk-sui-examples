module multiplier_bn254::verifier;

use sui::groth16;

const EInvalidProof: u64 = 1;

public fun verifying_key_bytes(): vector<u8> {
    x"5afa5155476d0e6203c02726b2d640568517168bd092a2cb08a6af361c2870907edc2a38501a566fc9b14b642894a704d921567cd325ff57842e099f6f15182d53612e8c360522dc7c88e9a269462a5c8d6cd65c5cc0f4e5a085c9be48497589edf692d95cbdde46ddda5ef7d422436779445c5e66006a42761e1f12efde0018c212f3aeb785e49712e7a9353349aaf1255dfb31b7bf60723a480d9293938e193874ca864d3ff37d792ac550a7945ef610c279e046a96a058ae47585ae485e1d76fa7c89b9e5e8984304f29ab7438996b37f9d9cee47fc000f2b18173cfc99a70200000000000000ac8abf92e57736fbb688a5986b57a76a0092ccfd08d2185612f00959d28fb6276c610ad22ff976930700f64ae9dc0d8de2856c06a623f9466d703dd34e30471e"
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
