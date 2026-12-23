use chronocoin_core::constants::{
    DEFAULT_RANDOMX_SEED_KEY, ML_DSA_65_PK_BYTES, ML_DSA_65_SK_BYTES,
};
use chronocoin_core::crypto::{encode_secp256k1_spki_der, verify_ecdsa_secp256k1_low_s};
use chronocoin_core::native::{MlDsa65, RandomXLight};
use k256::ecdsa::{signature::Signer, Signature, SigningKey};

#[test]
fn ecdsa_secp256k1_enforces_low_s_and_rejects_high_s_malleability() {
    let mut seed = [0x11u8; 32];
    let msg = b"chronocoin-secp256k1-low-s-test";

    // Find a deterministic key/message pair producing a signature where s != normalize_s(s).
    let (sk, sig): (SigningKey, Signature) = (0u8..=255)
        .find_map(|b| {
            seed[0] = b;
            let k = SigningKey::from_bytes((&seed).into()).ok()?;
            let s: Signature = k.sign(msg);
            if s.normalize_s().is_none() {
                Some((k, s))
            } else {
                None
            }
        })
        .expect("deterministic signing key");

    let vk_bytes = sk.verifying_key().to_encoded_point(false);
    let spki_der = encode_secp256k1_spki_der(vk_bytes.as_bytes()).unwrap();
    let low_s_der = sig.to_der();

    assert_eq!(
        verify_ecdsa_secp256k1_low_s(&spki_der, msg, low_s_der.as_bytes()),
        Ok(())
    );

    // Flip signature to high-S (malleated twin) and assert strict rejection.
    let (r, s) = sig.split_scalars();
    let high_s_sig = Signature::from_scalars(*r, -*s).unwrap();
    assert_eq!(
        verify_ecdsa_secp256k1_low_s(&spki_der, msg, high_s_sig.to_der().as_bytes()),
        Err("ERR_NON_CANONICAL_LOW_S")
    );
}

#[test]
fn native_liboqs_mldsa65_roundtrip_and_tamper_reject() {
    let mldsa = MlDsa65::load().expect("load ../localchain/native/liboqs.dylib");
    let (pk, sk) = mldsa.keypair().expect("ML-DSA-65 keypair");
    assert_eq!(pk.len(), ML_DSA_65_PK_BYTES);
    assert_eq!(sk.len(), ML_DSA_65_SK_BYTES);

    let msg = b"chronocoin-fips204-mldsa65-rust-test";
    let mut sig = mldsa.sign(msg, &sk).expect("ML-DSA-65 sign");
    assert_eq!(mldsa.verify(&pk, msg, &sig), Ok(()));

    sig[0] ^= 0xff;
    assert!(mldsa.verify(&pk, msg, &sig).is_err());
}

#[test]
fn native_randomx_light_determinism_and_epoch_rotation() {
    let mut rx =
        RandomXLight::load(DEFAULT_RANDOMX_SEED_KEY).expect("load ../localchain/native/librandomx.dylib");
    let header = b"chronocoin-rust-randomx-header-v1";

    let h1 = rx.hash(header, DEFAULT_RANDOMX_SEED_KEY).expect("hash 1");
    let h2 = rx.hash(header, DEFAULT_RANDOMX_SEED_KEY).expect("hash 2");
    assert_eq!(h1, h2);

    let rotated_seed = b"d8ab109f781beba36df0e7d08481183530c1224fbc1e98f3db83c3215d672880";
    let h3 = rx.hash(header, rotated_seed).expect("hash rotated");
    assert_ne!(h1, h3);
}
