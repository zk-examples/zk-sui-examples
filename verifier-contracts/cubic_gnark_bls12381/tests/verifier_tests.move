#[test_only]
module cubic_gnark_bls12381::verifier_tests;

use cubic_gnark_bls12381::verifier;
use std::vector;

fun proof_bytes(): vector<u8> {
    x"83202cdbafa35a3118f98505ba82dcb0359383e4c182602b395d8af3aeef3506c85e60f57bd8fe1b4832d89e785e76b299e50d56d423e6f93ff09aeb305ab9fdd8c6ad9cec15409602694738a029cfc7fe11aa5c0b531442d381d816f7ee310a034b74f50d5b059bacb0f2b0aa2d6f5418ac482626c7a2bdeaf7572d958ec702b26d5f10f111207d61f1fd5dba6fd584849538be4905d7208b69bc0d679f41d6dc457c988c8092d798b7866f1b8cc2d5ad41c8285020fdefba1005917647c041"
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
