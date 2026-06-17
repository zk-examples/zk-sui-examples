use ark_bn254::{Bn254, Fr as Bn254Fr};
use ark_circom::{CircomBuilder, CircomConfig};
use ark_crypto_primitives::snark::SNARK;
use ark_groth16::Groth16;
use ark_serialize::CanonicalSerialize;
use ark_std::rand::thread_rng;
use color_eyre::Result;
use serde_json::{Value, json};
use std::{fs, path::Path};

type GrothBn = Groth16<Bn254>;

fn build_bundle_json(verification_key: &str, proof: &str, public_inputs: &str) -> Value {
    json!({
        "curve": "bn254",
        "verification_key": verification_key,
        "proof": proof,
        "public_inputs": [public_inputs],
    })
}

fn write_bundle(path: impl AsRef<Path>, bundle: &Value) -> Result<()> {
    let path = path.as_ref();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, serde_json::to_string_pretty(bundle)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundle_json_contains_export_sui_verifier_fields() {
        let bundle = build_bundle_json("vk_hex", "proof_hex", "inputs_hex");

        assert_eq!(bundle["curve"], "bn254");
        assert_eq!(bundle["verification_key"], "vk_hex");
        assert_eq!(bundle["proof"], "proof_hex");
        assert_eq!(bundle["public_inputs"][0], "inputs_hex");
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    // Load the WASM and R1CS for witness and proof generation
    let cfg = CircomConfig::<Bn254Fr>::new(
        "../circuits/Multiplier/Multiplier_js/Multiplier.wasm",
        "../circuits/Multiplier/Multiplier.r1cs",
    )?;

    // Insert our public inputs as key value pairs
    let mut builder = CircomBuilder::new(cfg);
    builder.push_input("a", 641);
    builder.push_input("b", 6_700_417);

    // Create an empty instance for setting it up
    let circom = builder.setup();

    // Run a trusted setup
    let mut rng = thread_rng();
    let params = GrothBn::generate_random_parameters_with_reduction(circom, &mut rng)?;

    // Get the populated instance of the circuit with the witness
    let circom = builder.build()?;
    let inputs = circom.get_public_inputs().unwrap();

    // Generate the proof
    let proof = GrothBn::prove(&params, circom, &mut rng)?;

    // Check that the proof is valid
    let pvk = GrothBn::process_vk(&params.vk)?;
    let verified = GrothBn::verify_with_processed_vk(&pvk, &inputs, &proof)?;
    assert!(verified);

    // Print verifying key
    let mut pk_bytes = Vec::new();
    params.vk.serialize_compressed(&mut pk_bytes).unwrap();
    let verifying_key_hex = hex::encode(pk_bytes);
    println!("\nVerifying key: {verifying_key_hex}");

    // Print proof
    let mut proof_serialized = Vec::new();
    proof.serialize_compressed(&mut proof_serialized).unwrap();
    let proof_hex = hex::encode(proof_serialized);
    println!("\nProof: {proof_hex}");

    // Print public inputs. Note that they are concatenated.
    let mut public_inputs_serialized = Vec::new();
    inputs.iter().for_each(|input| {
        input
            .serialize_compressed(&mut public_inputs_serialized)
            .unwrap();
    });
    let public_inputs_hex = hex::encode(public_inputs_serialized);
    println!("\nPublic inputs: {public_inputs_hex}");

    let bundle = build_bundle_json(&verifying_key_hex, &proof_hex, &public_inputs_hex);
    let bundle_path = "artifacts/multiplier_bn254.json";
    write_bundle(bundle_path, &bundle)?;
    println!("\nWrote compact bundle: {bundle_path}");

    Ok(())
}
