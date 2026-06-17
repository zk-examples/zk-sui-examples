module cubic_gnark_bls12381::verifier;

use sui::groth16;

const EInvalidProof: u64 = 1;

public fun verifying_key_bytes(): vector<u8> {
    x"b9d3c852ba889fda00b5541e79e77b6a92968ddc53bd4d637fe6dd6f59afc527461bd47e1a74d307fcefa56c895e133694a5b14161b36b11f78fe4fccbf30771db664a00f40cf8a8977da5fef1c2aa7f3ec8092d03f46813d2a1e9deaec451c2015bbd7c84a02c7be24e5493fe80828bbb73cb7107297bfad3e6904c94de50e71bce337aa489c049537447055152bfd4813013669557224a2a03c3b9a12eac4b298a4c5d038a4f4d571184c060c1a2b36e7a4a9af87a8d7b036fa4c8adfd71d814de3914e6a1a040d7a14aa7a17da394d341c1994ca1878c7aca4c8803fae996d0bc587e9c6e01e8b98160b19efe2880b855cee69840d033152c732dfe8e1680aa9b2099a0c9bfc74545c2fb36efcd25a0f13c32257163c3d368507b08a2a81a19be3a09191612ec2630ff7743ee567a677e18e23fa11359470655b9485f85c0c8afcb021447519a75f88c1bde69cd190200000000000000abc5c2769a83c4d783fc910701a4b38961e31a3568af451c4a5708b4cfc75dfbd57fa8a4fe83fbc7bbfa79d21813cb8ba2bd14a3f5593e7da2fee52c98bfd19fad22fb3a75507b74793bbd251a51ca7bf69e82afa9f74d94ce9b4857411e558b"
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
