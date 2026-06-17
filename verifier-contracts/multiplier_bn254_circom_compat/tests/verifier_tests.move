#[test_only]
module multiplier_bn254_circom_compat::verifier_tests;

use multiplier_bn254_circom_compat::verifier;
use std::vector;

fun proof_bytes(): vector<u8> {
    x"39824217a7513d9c5448798b9c1ce4e3c69e924a7a930dc8df2b3bb4e38f8693c79fc6613d9fa26370a85f80d2ec263ea38293f1861fef9cc067e508a8d13e22a87c39d8bcbb550e5cb73b1e4df8d1f950076f39054f7913515b577086001983eb6540096594bb03d92f831c52c899f7feda6fa7ad61b14216e60c32dfe9291f"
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
