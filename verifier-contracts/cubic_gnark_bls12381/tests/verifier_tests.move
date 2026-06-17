#[test_only]
module cubic_gnark_bls12381::verifier_tests;

use cubic_gnark_bls12381::verifier;
use std::vector;

fun proof_bytes(): vector<u8> {
    x"b60458b20ce9e250b9a716282f44dd13581e018f1f88a1809bbad87eac5f0337d905941c52c7fa1aa3bfa0ce51fa0949a4fd23786d0b24465da2ac649cf2fcf7e1223e6a45799e78bcb611df05008bfa0bdf9bf37427a151279c1ab9b21cf12601600d31d0117a949f90277f885391cb902e42b4224c14a4fce927319eaed2bf5e0ebf2dc2c930e1aec9c6d7f8db628db842c90265721846346b0fb22c53967369171337f712a771108041b19486dcad482f6f3a6370e5683c3e83b05f87024e"
}

fun public_inputs_bytes(): vector<u8> {
    x"2300000000000000000000000000000000000000000000000000000000000000"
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
