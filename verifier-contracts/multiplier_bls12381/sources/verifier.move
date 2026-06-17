module multiplier_bls12381::verifier;

use sui::groth16;

const EInvalidProof: u64 = 1;

public fun verifying_key_bytes(): vector<u8> {
    x"997a6feb3966b958f439ca6c1dde45a2671fdb3565b778d49f86e6e34e05272d91467950ce111649a4f7aa6f90b70df38665f369043e5c23098b0254c1ae33db64c422395c875ea610ba98fa2d9ec8ef582702bec3ef7f6c8cbbad7cf6f1610605eb7c40cedfe629704e0a566f97fbce21bf5e2b10353e1c8e7450d156f73f63ff85bf8115fe387d0b99a9eaae97ec3593e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8a256572c0af8286e8c419117239ffb5bdef22b68a5244f85aba5cfa2078cc9c08c96152e9c4be4bc675ab44463e1753218f55f3d416d9465a9672d75fca99746ec31b14e85fc92e1d4f65c1dbd8ccddc6dd51ec08481e154fefdd3e143ccaec802000000000000008b5194b21ba2336ec03576c55c3af96fc7dc88bb64ffee96cb5a7d63ee33febf0418c10aad0d0ce52e0dbf51f8c57db1979046f571fc1c843df191852d0a932c437b05177b0a109fe56e2b4979aa6fa5493e8bb1ec2ef441f78b487e46f397f0"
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
