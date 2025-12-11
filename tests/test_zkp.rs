use num_bigint::{BigUint, RandBigInt};
use rand::{ thread_rng};
use zkp::chaum_pedersen_zkp::ChaunPedersonZKP;

#[test]
fn test_with_fixed_values() {
    let modulus_p = BigUint::from(23u32);
    let subgroup_order_q = BigUint::from(11u32);
    let generator_g = BigUint::from(2u32);
    let generator_h = BigUint::from(3u32);
    let secret_x = BigUint::from(4u32);
    let challenge_c = BigUint::from(5u32);
    let public_y1 = ChaunPedersonZKP::mod_exp(&generator_g, &secret_x, &modulus_p);
    let public_y2 = ChaunPedersonZKP::mod_exp(&generator_h, &secret_x, &modulus_p);
    assert!(public_y1 == BigUint::from(16u32));
    assert!(public_y2 == BigUint::from(12u32));
    // let nonce_r=ChaunPedersonZKP::random_biguint_below(&subgroup_order_q);

    let commitment_t1 = ChaunPedersonZKP::mod_exp(&generator_g, &BigUint::from(6u32), &modulus_p);
    let commitment_t2 = ChaunPedersonZKP::mod_exp(&generator_h, &BigUint::from(6u32), &modulus_p);

    assert!(commitment_t1 == BigUint::from(18u32));
    assert!(commitment_t2 == BigUint::from(16u32));
    let zkp = ChaunPedersonZKP {
        generator_g,
        generator_h,
        modulus_p,
        subgroup_order_q,
    };
    let response_s = zkp.compute_response(&BigUint::from(6u32), &challenge_c, &secret_x);

    assert!(response_s == BigUint::from(8u32));

    let result = zkp.verify_proof(
        &commitment_t1,
        &commitment_t2,
        &public_y1,
        &public_y2,
        &response_s,
        &challenge_c,
    );
    assert!(result == true);
}

#[test]
fn test_with_dynamic_values() {
    let modulus_p = BigUint::from(23u32);
    let subgroup_order_q = BigUint::from(11u32);
    let generator_g = BigUint::from(2u32);
    let generator_h = BigUint::from(3u32);
    let zkp = ChaunPedersonZKP {
        modulus_p: modulus_p.clone(),
        subgroup_order_q: subgroup_order_q.clone(),
        generator_g: generator_g.clone(),
        generator_h: generator_h.clone(),
    };

    for _ in 0..10 {
        let mut rng = thread_rng();
        let secret_x = rng.gen_biguint_below(&subgroup_order_q);
        let challenge_c = rng.gen_biguint_below(&subgroup_order_q);
        let nonce_r = rng.gen_biguint_below(&subgroup_order_q);

        let public_y1 = ChaunPedersonZKP::mod_exp(&generator_g, &secret_x, &modulus_p);
        let public_y2 = ChaunPedersonZKP::mod_exp(&generator_h, &secret_x, &modulus_p);
        let commitment_t1 = ChaunPedersonZKP::mod_exp(&generator_g, &nonce_r, &modulus_p);
        let commitment_t2 = ChaunPedersonZKP::mod_exp(&generator_h, &nonce_r, &modulus_p);
        
        let response_s=zkp.compute_response(&nonce_r, &challenge_c, &secret_x);

        let result=zkp.verify_proof(&commitment_t1, &commitment_t2, &public_y1, &public_y2, &response_s, &challenge_c);

        assert!(result,"ZKP failed for random test case:\n\n secret_x={}\nnonce_r{}\nchallenge={},response_s={}",secret_x,challenge_c,nonce_r,response_s);
    }
}
