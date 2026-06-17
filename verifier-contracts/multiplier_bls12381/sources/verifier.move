module multiplier_bls12381::verifier;

use sui::groth16;

const EInvalidProof: u64 = 1;

public fun verifying_key_bytes(): vector<u8> {
    x"970645edd7dc0a6d1cc86208d9c5a786831e6799b33e450a925ab5cbe44b6719024a9089ba63bed1a9dbce268417ed46af2c0af169bb210751ba5d9b92e8a6f2cbe0276d8c9da6ba0933e3ea260841c71667c2cf1633502f688166d960e5177519767e04163dd0e964918a8c5182833b9cd90547cc2402cda66e4b31a57b487530033e85c31f794dd2d8ae77ae85c5eb93e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8810087ebc44310a6765ca191255c2bf397048dcb7cbfcbd07d313940d4535334ea28e27dd88abbe159d42a47854522b80d40b7953cac81aa027b2ce7a3cdc1fab1b846661b929836468e9e981a72772a2ad45ef9bddd1b493cde98c22274560e0200000000000000ad0c79013ae781b48032f51c6654b588bb0b108ad30639f769a763fc4b9a0edbc3494f520c676d6b5cd136231529a80788b89135677a5f564d94eaab4cb5ed05eba8de3d56b91760f4b4399e56dba0dfb8c1248e8699601500c997628d235370"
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
