#[test_only]
module multiplier_bn254_circom_compat::verifier_tests;

use multiplier_bn254_circom_compat::verifier;
use std::vector;

fun proof_bytes(): vector<u8> {
    x"513f4253348c2d08618795ab3640ca3c3186167a7a7ca682b4202271fd07929077f7e602bfff51230f22efa4cf9079338a15df78ecd804a12153faa83d2bc507bc1b851831be5e45780717cfb2d26e23d573aa10edef44332d54b85f35fa14a758f34894eeb5b3e382f59419ee46255926deffbf9efb7968986b5788ced03686"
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
