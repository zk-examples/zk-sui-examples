#[test_only]
module multiplier_bn254::verifier_tests;

use multiplier_bn254::verifier;
use std::vector;

fun proof_bytes(): vector<u8> {
    x"7e96d6a08598f93a584ab1446c49126b98bf87c861c73966d59ac6e1d798e6a8a89512260931cd51f64c701d27d71074eed65cd8229749817f0fb8964d174c2ceb6121c8ab6cbf9471ca237af019296db7841b6cdcddcd0fa443c996afccef98105020f28a39477691cc470762e2986c85d6395a3d64ebbc17e90ec3c3654601"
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
