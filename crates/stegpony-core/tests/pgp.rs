//! OpenPGP Curve25519 keys as StegPony keys. Fixtures under tests/fixtures/pgp were made
//! with GnuPG 2.4.4 and are published test keys (passphrase "stegpony test").
use pgp::composed::{
    EncryptionCaps, KeyType, SecretKeyParamsBuilder, SignedPublicKey, SubkeyParamsBuilder,
};
use pgp::types::KeyVersion;
use rand_chacha::{rand_core::SeedableRng, ChaCha20Rng};
use stegpony_core::jpeg::carrier;
use stegpony_core::pgp::{
    identity_from_pgp, key_user_ids, primary_fingerprint, recipient_from_pgp,
};
use stegpony_core::{lossless, Error, HideKey, Payload, PgpFingerprint, RevealKey};

const PASS: &str = "stegpony test";
const PRIMARY: &str = "665B7415C9D6DA016DEDD4A1FDCF756153178D05";
const ENCRYPTION_SUBKEY: &str = "E307B8613923A369799B83BDA826624D510EE185";

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/tests/fixtures/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

fn message(e: Error) -> String {
    match e {
        Error::BadKey(m) => m,
        other => panic!("expected BadKey, got {other:?}"),
    }
}

#[test]
fn gnupg_v4_public_key_gives_its_cv25519_subkey() {
    let k = recipient_from_pgp(&fixture("pgp/v4_cv25519_public.asc")).unwrap();
    assert_eq!(k.primary_fingerprint, PRIMARY);
    // The cv25519 subkey, not the primary or the ed25519 signing subkey.
    assert_eq!(k.subkey_fingerprint, ENCRYPTION_SUBKEY);
    assert_eq!(k.user_ids, ["StegPony Test <test@example.invalid>"]);
    // A secret key file works as a recipient too.
    let from_secret = recipient_from_pgp(&fixture("pgp/v4_cv25519_secret.asc")).unwrap();
    assert_eq!(from_secret, k);
}

#[test]
fn gnupg_v4_secret_key_unlocks_to_the_matching_identity() {
    let public = recipient_from_pgp(&fixture("pgp/v4_cv25519_public.asc")).unwrap();
    let (id, info) = identity_from_pgp(&fixture("pgp/v4_cv25519_secret.asc"), PASS).unwrap();
    assert_eq!(info, public);
    assert_eq!(id.recipient(), public.recipient);
    let wrong = identity_from_pgp(&fixture("pgp/v4_cv25519_secret.asc"), "nope").unwrap_err();
    assert!(matches!(wrong, Error::WrongPassphrase));
    let empty = identity_from_pgp(&fixture("pgp/v4_cv25519_secret.asc"), "").unwrap_err();
    assert!(matches!(empty, Error::WrongPassphrase));
}

#[test]
fn missing_secret_is_reported_as_such() {
    // The encryption subkey's secret deleted from GnuPG's agent before export: GnuPG
    // writes a gnu-dummy stub in its place, the same shape as a key moved to a
    // hardware token.
    let e = identity_from_pgp(&fixture("pgp/v4_cv25519_stub_secret.asc"), PASS).unwrap_err();
    assert!(matches!(e, Error::SecretNotInFile));
    // The public half still works as a recipient.
    let r = recipient_from_pgp(&fixture("pgp/v4_cv25519_stub_secret.asc")).unwrap();
    assert_eq!(r.subkey_fingerprint, ENCRYPTION_SUBKEY);
    // Exported with only the signing subkey: the encryption subkey is not in the file
    // at all.
    let e =
        identity_from_pgp(&fixture("pgp/v4_cv25519_no_encryption_secret.asc"), PASS).unwrap_err();
    assert!(message(e).contains("no Curve25519 encryption subkey"));
}

#[test]
fn rsa_and_nist_keys_are_refused() {
    for f in ["pgp/v4_rsa_public.asc", "pgp/v4_p256_public.asc"] {
        let e = recipient_from_pgp(&fixture(f)).unwrap_err();
        assert!(message(e).contains("Curve25519"), "{f}");
    }
    assert!(recipient_from_pgp(b"not a key").is_err());
    assert!(identity_from_pgp(&fixture("pgp/v4_cv25519_public.asc"), PASS).is_err());
}

#[test]
fn v6_x25519_key_round_trip() {
    let mut rng = ChaCha20Rng::seed_from_u64(61);
    let key = SecretKeyParamsBuilder::default()
        .version(KeyVersion::V6)
        .key_type(KeyType::Ed25519)
        .can_certify(true)
        .can_sign(true)
        .primary_user_id("V6 Test <v6@example.invalid>".into())
        .passphrase(Some(PASS.into()))
        .subkey(
            SubkeyParamsBuilder::default()
                .version(KeyVersion::V6)
                .key_type(KeyType::X25519)
                .can_encrypt(EncryptionCaps::All)
                .passphrase(Some(PASS.into()))
                .build()
                .unwrap(),
        )
        .build()
        .unwrap()
        .generate(&mut rng)
        .unwrap();
    let secret = key.to_armored_string(Default::default()).unwrap();
    let public: SignedPublicKey = key.to_public_key();
    let public = public.to_armored_string(Default::default()).unwrap();

    let r = recipient_from_pgp(public.as_bytes()).unwrap();
    let (id, info) = identity_from_pgp(secret.as_bytes(), PASS).unwrap();
    assert_eq!(info, r);
    assert_eq!(id.recipient(), r.recipient);
    assert_eq!(r.subkey_fingerprint.len(), 64); // v6 fingerprints are SHA-256
}

#[test]
fn primary_fingerprint_of_a_gnupg_v4_key() {
    for f in [
        "pgp/v4_cv25519_public.asc",
        "pgp/v4_cv25519_secret.asc",
        "pgp/v4_cv25519_stub_secret.asc",
    ] {
        assert_eq!(
            primary_fingerprint(&fixture(f)).unwrap().to_hex(),
            PRIMARY,
            "{f}"
        );
    }
    // Keys recipient_from_pgp refuses still have a fingerprint.
    for f in ["pgp/v4_rsa_public.asc", "pgp/v4_p256_public.asc"] {
        assert_eq!(
            primary_fingerprint(&fixture(f)).unwrap().as_bytes().len(),
            20,
            "{f}"
        );
    }
    assert!(primary_fingerprint(b"not a key").is_err());
    assert!(primary_fingerprint(b"").is_err());
}

#[test]
fn primary_fingerprint_of_a_v6_key_matches_rpgp() {
    use pgp::ser::Serialize;
    use pgp::types::KeyDetails;
    let mut rng = ChaCha20Rng::seed_from_u64(62);
    let key = SecretKeyParamsBuilder::default()
        .version(KeyVersion::V6)
        .key_type(KeyType::Ed25519)
        .can_certify(true)
        .primary_user_id("V6 Fingerprint <v6fp@example.invalid>".into())
        .build()
        .unwrap()
        .generate(&mut rng)
        .unwrap();
    let public: SignedPublicKey = key.to_public_key();
    let expected = public.primary_key.fingerprint();
    let armored = public.to_armored_string(Default::default()).unwrap();
    let binary = public.to_bytes().unwrap();
    for bytes in [armored.as_bytes(), binary.as_slice()] {
        let fp = primary_fingerprint(bytes).unwrap();
        assert_eq!(fp.as_bytes(), expected.as_bytes());
        assert_eq!(fp.as_bytes().len(), 32);
        assert_eq!(
            key_user_ids(bytes).unwrap(),
            vec!["V6 Fingerprint <v6fp@example.invalid>".to_string()]
        );
    }
}

#[test]
fn primary_fingerprint_does_not_need_to_know_the_algorithm() {
    // A v6 public key packet of an algorithm this crate has no code for (36,
    // ML-KEM-1024 with X448, as an encryption-only primary would never be, but the
    // fingerprint does not care): version, creation time, algorithm, material length,
    // material.
    let material: Vec<u8> = (0..300u32).map(|i| (i * 31 + 7) as u8).collect();
    let mut body = vec![6, 0x65, 0x4F, 0x00, 0x00, 36];
    body.extend_from_slice(&(material.len() as u32).to_be_bytes());
    body.extend_from_slice(&material);
    let mut packet = vec![0xC6, 0xFF];
    packet.extend_from_slice(&(body.len() as u32).to_be_bytes());
    packet.extend_from_slice(&body);
    // Whatever follows the first packet is not read.
    packet.extend_from_slice(&[0xCD, 0x01, b'x']);

    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    h.update([0x9B]);
    h.update((body.len() as u32).to_be_bytes());
    h.update(&body);
    let fp = primary_fingerprint(&packet).unwrap();
    assert_eq!(fp.as_bytes(), h.finalize().as_slice());
}

#[test]
fn hide_an_openpgp_message_for_a_key_of_any_kind() {
    let cover = fixture("cover_rgb.png");
    // An RSA key: no Curve25519 subkey, so the public-key envelope refuses it.
    let rsa = fixture("pgp/v4_rsa_public.asc");
    assert!(recipient_from_pgp(&rsa).is_err());
    let fp = primary_fingerprint(&rsa).unwrap();
    let other = PgpFingerprint::from_hex(PRIMARY).unwrap();
    // A stand-in for a message PGPony made for that key.
    let message = Payload::OpenPgp((0..1832u32).map(|i| (i * 11 + 1) as u8).collect());
    let mut rng = ChaCha20Rng::seed_from_u64(63);
    let out = lossless::hide(
        &cover,
        (&message, &HideKey::PgpKey(fp.clone())),
        None,
        &mut rng,
    )
    .unwrap();
    assert_eq!(
        lossless::reveal(&out.png, &[RevealKey::PgpKey(fp.clone())]).unwrap(),
        Some(message.clone())
    );
    assert_eq!(
        lossless::reveal(&out.png, &[RevealKey::PgpKey(other.clone())]).unwrap(),
        None
    );
    // Other keys are tried alongside without getting in the way.
    assert_eq!(
        lossless::reveal(
            &out.png,
            &[
                RevealKey::Passphrase(zeroize::Zeroizing::new("nope".into())),
                RevealKey::PgpKey(other),
                RevealKey::PgpKey(fp.clone()),
            ]
        )
        .unwrap(),
        Some(message.clone())
    );
    // Text is refused for this kind of key: it would be readable by anyone with the
    // public key.
    let refused = lossless::hide(
        &cover,
        (&Payload::Text("plain".into()), &HideKey::PgpKey(fp)),
        None,
        &mut rng,
    );
    assert!(matches!(refused, Err(Error::BadPayload(_))));
}

#[test]
fn hide_for_a_pgp_key_and_reveal_with_it() {
    let cover = fixture("jpeg/baseline_420.jpg");
    let r = recipient_from_pgp(&fixture("pgp/v4_cv25519_public.asc")).unwrap();
    let (id, _) = identity_from_pgp(&fixture("pgp/v4_cv25519_secret.asc"), PASS).unwrap();
    let p = Payload::Text("for the PGP key".into());
    let mut rng = ChaCha20Rng::seed_from_u64(62);
    let out = carrier::hide(
        &cover,
        (&p, &HideKey::Recipient(r.recipient)),
        None,
        false,
        &mut rng,
    )
    .unwrap();
    assert_eq!(
        carrier::reveal(&out.jpeg, &[RevealKey::Identity(id)]).unwrap(),
        Some(p)
    );
}

#[test]
fn user_ids_of_keys_of_any_kind() {
    for f in [
        "pgp/v4_cv25519_public.asc",
        "pgp/v4_rsa_public.asc",
        "pgp/v4_p256_public.asc",
    ] {
        let ids = key_user_ids(&fixture(f)).unwrap();
        assert!(!ids.is_empty(), "{f}");
        assert!(ids.iter().all(|id| !id.is_empty()), "{f}");
    }
    assert!(key_user_ids(b"not a key").is_err());
    assert!(key_user_ids(b"").is_err());
    // A message is not a key: its first packet is not a key packet.
    assert!(key_user_ids(&[0xC1, 0x01, 0x00]).is_err());
}
