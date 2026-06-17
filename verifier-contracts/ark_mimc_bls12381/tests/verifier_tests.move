#[test_only]
module ark_mimc_bls12381::verifier_tests;

use ark_mimc_bls12381::verifier;
use std::vector;

fun proof_bytes(): vector<u8> {
    x"991cb4f15ee73f0a70573803c00da564911afe8c9639252e74e263b13c6afbcab2a6b72d21e80bc14fa6fe7ab83b49e0b776aa83e9258556d50156353d1e8764c1fbc48d3682fe4849f27ba2a6f25984e88285b5ebd325fc4a98bc94e183b38d04207cd70529663ab690852fcd62585de3a0222ccdf74002ef7c9a56d3a3d564ce5bfe2d6ff6f2d1e5c5960129a34db38574965f4a74a081a4aa3b5b7b44c60a170d25a438435df591edf120b67576dfb99f62da2fa6c9ea69eb6a214c633254"
}

fun public_inputs_bytes(): vector<u8> {
    x"0ee291cfc951388c3c7f7c85ff2dfd42bbc66a6b4acaef9a5a51ce955125a74f"
}

#[test]
fun verify_valid_proof() {
    assert!(verifier::verify(proof_bytes(), public_inputs_bytes()));
}

#[test]
fun reject_invalid_proof() {
    let mut proof = proof_bytes();
    let _last = proof.pop_back();
    proof.push_back(0);
    assert!(!verifier::verify(proof, public_inputs_bytes()));
}

#[test]
fun reject_invalid_public_input() {
    let mut public_inputs = public_inputs_bytes();
    if (vector::is_empty(&public_inputs)) {
        let mut invalid_proof = proof_bytes();
        let last = invalid_proof.pop_back();
        if (last == 0) {
            invalid_proof.push_back(1);
        } else {
            invalid_proof.push_back(0);
        };
        assert!(!verifier::verify(invalid_proof, public_inputs));
    } else {
        let last = public_inputs.pop_back();
        if (last == 0) {
            public_inputs.push_back(1);
        } else {
            public_inputs.push_back(0);
        };
        assert!(!verifier::verify(proof_bytes(), public_inputs));
    };
}
