module multiplier_bn254_circom_compat::verifier;

use sui::groth16;

const EInvalidProof: u64 = 1;

public fun verifying_key_bytes(): vector<u8> {
    x"afa0589f1175bbc19c5f9282ca21d2744275c71d561e21d02dee6959b336938cf684161b7ffcba5be11a37a93d4a8c9c5f4e1ebb744397fb809525f3b542710c98d40b6b4aa08fdeefa625e066c7b2e4970b3b240460de980606aa735c84c2909b49decf647a126b0c486ece12b976ee0aac156fe72565a47c5126f9969d2d28a254a7ee5372996e5d48660ab2e9bb7b81244de997e5aa2154d7bd9474e1972dc451dcceb154763abfafaa6f7a1dc80b7909b603d029fb588ab27337f137c119b99e12e6e860290c76631bbd1d53a0721923fb3c0d64b6244db3f93ebb441e0e02000000000000006b178fe01cd2eca1810054be30894207f06f02915972cedf681047a663c0971a584f6ce474b0191e7425c94cc22e1cce6abf06d5b1dd38e6cafb97a7730fcb25"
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
