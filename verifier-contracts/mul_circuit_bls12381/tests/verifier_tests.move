#[test_only]
module mul_circuit_bls12381::verifier_tests;

use mul_circuit_bls12381::verifier;
use std::vector;

fun proof_bytes(): vector<u8> {
    x"a4c1e28d7af82b998433b0d060cba4e510ae02c09f272c586d033986714ea5df6fee91808077b4097f9ddf929791161b8b0fc8f39bbb1cca2997380c22f95519e0eb8b2524f90f0cbd1918824cc1d734253dee09da3a766d90658c19a2bbaddb0869718c238d0baa36e5422e51081f90fcefb61fdc5a09d5a61a76473f81b8c4b4dd1aaaa94dd5293cd542e40b359c78a495d3bc05fc6dd6d098f3be372553b80417d788521c551c41a62b6327db9622c0d1e466a8d794963abf64f5c4698942"
}

fun public_inputs_bytes(): vector<u8> {
    x"0100000001000000000000000000000000000000000000000000000000000000"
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
