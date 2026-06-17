#[test_only]
module multiplier_bls12381::verifier_tests;

use multiplier_bls12381::verifier;
use std::vector;

fun proof_bytes(): vector<u8> {
    x"8dee294aea9f5cc296eb96697ccbc981edee8f18aed88fb32d76fe1092a161b37bc2c7e8228ae5214aad510525953d52b7c6caa7383eb8396e28b38a12745623966923a79f30808cd60f6f06da002d2355a8f9fc7e70f630ca754fabef039ca50b4d9b84fee492db7a9062629fc78c8d112737e8839a6f175e6b73124b41d9dd9740e02804cd61d3e7ab0626172e5520aa3c1da6a2acfed258abd5a00f44c6bc7f74d712012ec3dca1e1c1bcaddd4db9f180812d5e73eeee6e1cd2ff2cd570bd"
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
