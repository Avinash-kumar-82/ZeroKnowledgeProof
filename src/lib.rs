// exponent
// random number generation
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
    pub fn verify_proof(&self,commitment_t1:&BigUint,commitment_t2:&BigUint,public_y1:&BigUint,public_y2:&BigUint,response_s:&BigUint,challenge_c: &BigUint,)->bool{
        let lhs_one=commitment_t1;
        let lhs_two=commitment_t2;

        let rhs_one=(&self.generator_g.modpow(&response_s, &self.modulus_p)*public_y1.modpow(&challenge_c, &self.modulus_p)).modpow(&BigUint::from(1u32), &self.modulus_p);

        let rhs_two=(&self.generator_h.modpow(response_s, &self.modulus_p)*public_y2.modpow(&challenge_c, &self.modulus_p)).modpow(&BigUint::from(1u32), &self.modulus_p);

        *lhs_one==rhs_one && *lhs_two==rhs_two
    }

}
