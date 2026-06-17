module sui_rangeproofs::rangeproofs_example {
    use sui::group_ops::Element;
    use sui::rangeproofs;
    use sui::ristretto255;

    const VERSION_ORIGINAL_BULLETPROOFS: u8 = 0;

    public fun commitment_from_bytes(bytes: vector<u8>): Element<ristretto255::G> {
        ristretto255::g_from_bytes(&bytes)
    }

    public fun verify_ristretto255(
        proof: vector<u8>,
        bits: u8,
        commitments: vector<Element<ristretto255::G>>,
    ): bool {
        verify_ristretto255_with_version(
            proof,
            bits,
            commitments,
            VERSION_ORIGINAL_BULLETPROOFS,
        )
    }

    public fun verify_ristretto255_with_version(
        proof: vector<u8>,
        bits: u8,
        commitments: vector<Element<ristretto255::G>>,
        version: u8,
    ): bool {
        rangeproofs::verify_bulletproofs_ristretto255(
            &proof,
            bits,
            &commitments,
            version,
        )
    }
}
