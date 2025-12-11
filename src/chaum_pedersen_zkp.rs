// exponent
// random number generation

/*
This file is use for mathematics side of the zero knowledge proof which have to use directly in client and server.
*/
use hex;
use num_bigint::{BigUint, RandBigInt};
use rand::{Rng, thread_rng};
pub struct ChaunPedersonZKP {
    pub generator_g: BigUint,
    pub generator_h: BigUint,
    pub modulus_p: BigUint,
    pub subgroup_order_q: BigUint,
}

impl ChaunPedersonZKP {
    pub fn mod_exp(base: &BigUint, exponent: &BigUint, modulus: &BigUint) -> BigUint {
        base.modpow(exponent, modulus)
    }

    pub fn random_biguint_below(limit: &BigUint) -> BigUint {
        let mut rng = thread_rng(); //print random value in between particular limit
        rng.gen_biguint_below(limit)
    }

    // s = nonce_r - challenge_c * secret_x mod subgroup_order_q if nonce_r> challenge_c * secret_x
    // s = subgroup_order_q + nonce_r - challenge_c * secret_x mod subgroup_order_q
    pub fn compute_response(
        &self,
        nonce_r: &BigUint,
        challenge_c: &BigUint,
        secret_x: &BigUint,
    ) -> BigUint {

        // why we take double mod because I have reduce range let's suppose the first mod value we have 31 then again mod 31 mod 23 will have 8 .we have to make sure that the number lies in within the range of p.
        let cx = challenge_c * secret_x; //20
        let exponent = BigUint::from(1u32);
        if *nonce_r >= cx {
            return (nonce_r - cx)
                .modpow(&exponent, &self.subgroup_order_q).modpow(&exponent, &self.subgroup_order_q);
        } else {
            return &self.subgroup_order_q
                - (cx - nonce_r).modpow(&exponent, &self.subgroup_order_q);
        }
    }

    /* we have to verify the ZKP:
       checks:
       t1==g^s*y1^c
       t2=h^s *y2^c 
    */
    pub fn verify_proof(
        &self,
        commitment_t1: &BigUint,
        commitment_t2: &BigUint,
        public_y1: &BigUint,
        public_y2: &BigUint,
        response_s: &BigUint,
        challenge_c: &BigUint,
    ) -> bool {

        let lhs_one = commitment_t1;
        let lhs_two = commitment_t2;

        let rhs_one = (&self.generator_g.modpow(&response_s, &self.modulus_p)
            * public_y1.modpow(&challenge_c, &self.modulus_p))
            .modpow(&BigUint::from(1u32), &self.modulus_p);

        let rhs_two = (&self.generator_h.modpow(response_s, &self.modulus_p)
            * public_y2.modpow(&challenge_c, &self.modulus_p))
            .modpow(&BigUint::from(1u32), &self.modulus_p);

        *lhs_one == rhs_one && *lhs_two == rhs_two
    }
    pub fn get_standard_parameters() -> (BigUint, BigUint, BigUint, BigUint) {
        let generator_g_bytes = hex::decode("A4D1CBD5C3FD34126765A442EFB99905F8104DD258AC507FD6406CFF14266D31266FEA1E5C41564B777E690F5504F213160217B4B01B886A5E91547F9E2749F4D7FBD7D3B9A92EE1909D0D2263F80A76A6A24C087A091F531DBF0A0169B6A28AD662A4D18E73AFA32D779D5918D08BC8858F4DCEF97C2A24855E6EEB22B3B2E5").unwrap();// this is big prime number which is available somewhere docs
        let modulus_p_bytes = hex::decode("B10B8F96A080E01DDE92DE5EAE5D54EC52C99FBCFB06A3C69A6A9DCA52D23B616073E28675A23D189838EF1E2EE652C013ECB4AEA906112324975C3CD49B83BFACCBDD7D90C4BD7098488E9C219A73724EFFD6FAE5644738FAA31A4FF55BCCC0A151AF5F0DC8B4BD45BF37DF365C1A65E68CFDA76D4DA708DF1FB2BC2E4A4371").unwrap();
        let subgroup_q_bytes = hex::decode("F518AA8781A8DF278ABA4E7D64B7CB9D49462353").unwrap();

        let generator_g = BigUint::from_bytes_be(&generator_g_bytes);
        let modulus_p = BigUint::from_bytes_be(&modulus_p_bytes);
        let subgroup_q = BigUint::from_bytes_be(&subgroup_q_bytes);

        let exp = BigUint::from_bytes_be(&hex::decode("266D31266FEA1E5C41564B777E69").unwrap());
        let generator_h = generator_g.modpow(&exp, &modulus_p);

        (generator_g, generator_h, modulus_p, subgroup_q)
    }
    pub fn random_alphanumeric_string(length: usize) -> String {
        thread_rng()
            .sample_iter(rand::distributions::Alphanumeric)
            .take(length)
            .map(char::from)
            .collect()
    }
}
