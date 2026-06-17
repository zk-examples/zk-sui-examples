#[test_only]
module multiplier_bls12381::verifier_tests;

use multiplier_bls12381::verifier;
use std::vector;

fun proof_bytes(): vector<u8> {
    x"85df540f185618961ce63630d6f43ebce3d011ece119d934e874b61cf68195e85eaa88819646bae8b1ff8951499a4493935f1ec4ddc4f454546126db02e6072e9d7dc7f9445f7819e3ff2fa00c1eda169847a7dfe687c1f72d69390b15b289f00b28e3a5ab98ff940940c82d407d2d78b72310381effd69952515692cf3a5e9ffc692e43bc2828a2e7ce5fe2f371f806ad947cf5e6190c0ca052f6c17fcb8fe463890b7aa8fca1cc81b02804f9c71b1d2194eff870444c1efc71360d08d24bf3"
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
