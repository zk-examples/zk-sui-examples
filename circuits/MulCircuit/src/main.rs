use ark_bls12_381::{Bls12_381, Fq2, Fr};
use ark_ec::AffineRepr;
use ark_ff::{BigInteger, PrimeField};
use ark_groth16::{Groth16, prepare_verifying_key};
use ark_r1cs_std::{alloc::AllocVar, eq::EqGadget, fields::fp::FpVar};
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};
use ark_serialize::CanonicalSerialize;
use ark_snark::SNARK;
use ark_std::One;
use ark_std::rand::thread_rng;
use std::fs;
use std::path::Path;

#[derive(Clone)]
struct MulCircuit<F: PrimeField> {
    pub x: Option<F>, // witness
    pub y: Option<F>, // witness
    pub z: F,         // public = x*y
}

impl<F: PrimeField> ConstraintSynthesizer<F> for MulCircuit<F> {
    fn generate_constraints(self, cs: ConstraintSystemRef<F>) -> Result<(), SynthesisError> {
        let x = FpVar::<F>::new_witness(cs.clone(), || {
            self.x.ok_or(SynthesisError::AssignmentMissing)
        })?;
        let y = FpVar::<F>::new_witness(cs.clone(), || {
            self.y.ok_or(SynthesisError::AssignmentMissing)
        })?;
        let z = FpVar::<F>::new_input(cs, || Ok(self.z))?;
        let prod = &x * &y;
        prod.enforce_equal(&z)?;
        Ok(())
    }
}

fn field_decimal<F: PrimeField>(value: F) -> String {
    let mut digits = vec![0u8];
    for byte in value.into_bigint().to_bytes_be() {
        let mut carry = byte as u16;
        for digit in digits.iter_mut() {
            let next = (*digit as u16) * 256 + carry;
            *digit = (next % 10) as u8;
            carry = next / 10;
        }
        while carry != 0 {
            digits.push((carry % 10) as u8);
            carry /= 10;
        }
    }
    digits
        .iter()
        .rev()
        .map(|digit| char::from(b'0' + *digit))
        .collect()
}

fn g1_json<F: PrimeField>(x: F, y: F) -> String {
    format!("[\"{}\",\"{}\",\"1\"]", field_decimal(x), field_decimal(y))
}

fn g2_json(x: Fq2, y: Fq2) -> String {
    format!(
        "[[\"{}\",\"{}\"],[\"{}\",\"{}\"],[\"1\",\"0\"]]",
        field_decimal(x.c0),
        field_decimal(x.c1),
        field_decimal(y.c0),
        field_decimal(y.c1)
    )
}

fn write_artifacts(
    params: &ark_groth16::ProvingKey<Bls12_381>,
    proof: &ark_groth16::Proof<Bls12_381>,
    public_input: Fr,
) {
    let (a_x, a_y) = proof.a.xy().unwrap();
    let (b_x, b_y) = proof.b.xy().unwrap();
    let (c_x, c_y) = proof.c.xy().unwrap();
    let (alpha_x, alpha_y) = params.vk.alpha_g1.xy().unwrap();
    let (beta_x, beta_y) = params.vk.beta_g2.xy().unwrap();
    let (gamma_x, gamma_y) = params.vk.gamma_g2.xy().unwrap();
    let (delta_x, delta_y) = params.vk.delta_g2.xy().unwrap();
    let ic = params
        .vk
        .gamma_abc_g1
        .iter()
        .map(|point| {
            let (x, y) = point.xy().unwrap();
            g1_json(x, y)
        })
        .collect::<Vec<_>>()
        .join(",");
    let proof_json = format!(
        "{{\"protocol\":\"groth16\",\"curve\":\"bls12381\",\"pi_a\":{},\"pi_b\":{},\"pi_c\":{},\"publicSignals\":[\"{}\"]}}",
        g1_json(a_x, a_y),
        g2_json(b_x, b_y),
        g1_json(c_x, c_y),
        field_decimal(public_input)
    );
    let vk_json = format!(
        "{{\"protocol\":\"groth16\",\"curve\":\"bls12381\",\"nPublic\":1,\"vk_alpha_1\":{},\"vk_beta_2\":{},\"vk_gamma_2\":{},\"vk_delta_2\":{},\"IC\":[{}]}}",
        g1_json(alpha_x, alpha_y),
        g2_json(beta_x, beta_y),
        g2_json(gamma_x, gamma_y),
        g2_json(delta_x, delta_y),
        ic
    );
    let out = Path::new("artifacts/bls12_381");
    fs::create_dir_all(out).unwrap();
    fs::write(out.join("proof.json"), proof_json).unwrap();
    fs::write(out.join("verification_key.json"), vk_json).unwrap();
}

fn main() {
    let mut rng = thread_rng();

    // числа для примера
    let x: u128 = 641;
    let y: u128 = 6_700_417;

    let xf = Fr::from(x);
    let yf = Fr::from(y);
    let zf = xf * yf;

    let empty = MulCircuit::<Fr> {
        x: None,
        y: None,
        z: Fr::one(),
    };
    let params =
        Groth16::<Bls12_381>::generate_random_parameters_with_reduction(empty, &mut rng).unwrap();

    let circuit = MulCircuit::<Fr> {
        x: Some(xf),
        y: Some(yf),
        z: zf,
    };
    let proof = Groth16::<Bls12_381>::prove(&params, circuit, &mut rng).unwrap();

    let pvk = prepare_verifying_key(&params.vk);
    let public_inputs = vec![zf];
    let ok = Groth16::<Bls12_381>::verify_with_processed_vk(&pvk, &public_inputs, &proof).unwrap();
    assert!(ok);

    write_artifacts(&params, &proof, zf);

    let mut vk_bytes = Vec::new();
    params.vk.serialize_compressed(&mut vk_bytes).unwrap();
    println!("\n[BLS12-381] VK: {}", hex::encode(vk_bytes));

    let mut pr_bytes = Vec::new();
    proof.serialize_compressed(&mut pr_bytes).unwrap();
    println!("[BLS12-381] Proof: {}", hex::encode(pr_bytes));

    let mut pi_bytes = Vec::new();
    zf.serialize_compressed(&mut pi_bytes).unwrap();
    println!("[BLS12-381] Public inputs: {}", hex::encode(pi_bytes));
}
