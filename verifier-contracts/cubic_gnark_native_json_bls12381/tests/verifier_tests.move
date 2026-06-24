#[test_only]
module cubic_gnark_native_json_bls12381::verifier_tests;

use cubic_gnark_native_json_bls12381::verifier;
use std::vector;

fun proof_bytes(): vector<u8> {
    x"a8141ed423a9b6909b2b62bbfacde435226a5760ae21fba2d6a9d779ef52ee048f25406dfd0d78c8f1173e3b0bdc478ea940dcec362e77d99d3d91af69d6ece1bc341ab4286011a54e96f2f320f5fdb55b5dd5e9c31c98cdfbd5ef48b4ae80e3155dd34264044f641d7489504aa8d97a11ceed8661a2b9b4c1e007c5715117cdfcc3629e244967fd47057d5e1958c48eb53b7e006eafaa9aac7e83b7358d06e29ebce1dd0fcd3aed07636bda5ec6b9dc0e1d94a5abcc5345adc0ee251aad32ff"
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
