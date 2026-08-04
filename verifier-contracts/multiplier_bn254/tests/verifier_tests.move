#[test_only]
module multiplier_bn254::verifier_tests;

use multiplier_bn254::verifier;
use std::vector;

fun proof_bytes(): vector<u8> {
    x"e05de138569a86ab7561a4f27cb8bd11ca5288341321d440a38f8cbac45e63a7bfe6d9a6ee98341521dae9551aee4cf5c8caa947f94b2fdedc664ead230aaa0939ef638f62aff80c7d86f5f2f1813a2699c091971c16ec3ad8948269ee6735a4828dfc79eabaa57fb4b8d2e1340f26d3943eea4632577c367be593dfea7c6fa7"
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
    let last = proof.pop_back();
    if (last == 0) {
        proof.push_back(1);
    } else {
        proof.push_back(0);
    };
    assert!(!verifier::verify(proof, public_inputs_bytes()));
}

#[test]
fun verify_valid_proof_with_bound_prepared_key() {
    let prepared = verifier::prepare_bound();
    assert!(verifier::verify_with_bound_prepared(
        &prepared,
        proof_bytes(),
        public_inputs_bytes(),
    ));
}

#[test]
fun reject_wrong_public_input_lengths() {
    let mut truncated = public_inputs_bytes();
    if (vector::is_empty(&truncated)) {
        truncated.push_back(0);
    } else {
        let _last = truncated.pop_back();
    };
    assert!(!verifier::verify(proof_bytes(), truncated));

    let mut extra_scalar = public_inputs_bytes();
    let mut i = 0;
    while (i < 32) {
        extra_scalar.push_back(0);
        i = i + 1;
    };
    assert!(!verifier::verify(proof_bytes(), extra_scalar));
}

#[test]
fun reject_noncanonical_public_input_at_modulus() {
    assert!(!verifier::verify(
        proof_bytes(),
        x"010000f093f5e1439170b97948e833285d588181b64550b829a031e1724e6430",
    ));
}

#[test]
fun reject_noncanonical_public_input_at_modulus_plus_one() {
    assert!(!verifier::verify(
        proof_bytes(),
        x"020000f093f5e1439170b97948e833285d588181b64550b829a031e1724e6430",
    ));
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
