#[test_only]
module multiplier_bn254::verifier_tests;

use multiplier_bn254::verifier;
use std::vector;

fun proof_bytes(): vector<u8> {
    x"e61309c3e5113863c62a2a2d1c30a2b744bc9a953f25a13d3fcd9342998caeadca4e8c9958a242a88867a0103d1ab75b6ecb4786712127ebad951d631ccf4f2bfa8d52652a8ca4f5094def89dfe347a4d1518161584e85a8594192a2ba32ea0c922f5b8545e816ab58fb03b4061568eefb06b185597411249912514e43a34a0d"
}

fun public_inputs_bytes(): vector<u8> {
    x"2100000000000000000000000000000000000000000000000000000000000000"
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
