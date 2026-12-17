//! OpenPGP Curve25519 keys as StegPony keys.
//!
//! A Curve25519 OpenPGP encryption subkey (v4 ECDH on Curve25519, or v6 X25519) holds
//! the same kind of X25519 key the envelope uses, so it can serve as a StegPony
//! recipient and, once unlocked, as an identity. Only the key is shared: StegPony's
//! key derivation is its own (FORMAT.md section 3), so the same key used for OpenPGP
//! messages and for StegPony images gives unrelated derived keys.
//!
//! RSA, NIST-curve, X448 and post-quantum composite keys are refused: the hidden key
//! exchange is X25519 only.

use std::io::Cursor;

use pgp::composed::{Deserializable, SignedPublicKey, SignedSecretKey};
use pgp::crypto::ecdh::SecretKey as EcdhSecret;
use pgp::types::{EcdhPublicParams, KeyDetails, Password, PlainSecretParams, PublicParams};

use crate::envelope::PgpFingerprint;
use crate::error::{Error, Result};
use crate::keys::{Identity, Recipient};

/// What was found in an OpenPGP key: the encryption subkey StegPony uses and how to
/// show it to the user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PgpKey {
    pub recipient: Recipient,
    /// Fingerprint of the primary key, upper-case hex.
    pub primary_fingerprint: String,
    /// Fingerprint of the encryption subkey used, upper-case hex.
    pub subkey_fingerprint: String,
    /// User IDs as written in the key (not verified).
    pub user_ids: Vec<String>,
}

fn bad(msg: &str) -> Error {
    Error::BadKey(msg.into())
}

const NO_CURVE25519: &str = "this key has no Curve25519 encryption subkey; StegPony works with Curve25519 (cv25519 or X25519) keys only, not RSA, NIST curves or post-quantum keys";

/// The X25519 public key of a Curve25519 encryption key, if it is one.
fn x25519_public(params: &PublicParams) -> Option<[u8; 32]> {
    match params {
        PublicParams::ECDH(EcdhPublicParams::Curve25519Legacy { p, .. }) => Some(p.to_bytes()),
        PublicParams::X25519(x) => Some(x.key.to_bytes()),
        _ => None,
    }
}

fn hex(fp: &pgp::types::Fingerprint) -> String {
    fp.as_bytes().iter().map(|b| format!("{b:02X}")).collect()
}

/// A candidate subkey: index into the key's subkeys, its X25519 key, creation time.
struct Candidate {
    index: usize,
    key: [u8; 32],
    created: u32,
}

/// Picks the newest Curve25519 subkey whose newest binding signature allows
/// encryption. Subkeys without key flags are accepted only when no flagged one exists.
fn pick<'a, I>(subkeys: I) -> Result<Candidate>
where
    I: Iterator<
        Item = (
            usize,
            &'a PublicParams,
            u32,
            Vec<&'a pgp::packet::Signature>,
        ),
    >,
{
    let mut flagged: Option<Candidate> = None;
    let mut unflagged: Option<Candidate> = None;
    for (index, params, created, sigs) in subkeys {
        let Some(key) = x25519_public(params) else {
            continue;
        };
        let newest = sigs
            .into_iter()
            .max_by_key(|s| s.created().map(|t| t.as_secs()).unwrap_or(0));
        let flags = newest.map(|s| s.key_flags());
        let encrypts = flags
            .as_ref()
            .is_some_and(|f| f.encrypt_comms() || f.encrypt_storage());
        let slot = if encrypts {
            &mut flagged
        } else if flags.as_ref().is_some_and(|f| f.sign() || f.certify()) {
            continue;
        } else {
            &mut unflagged
        };
        if slot.as_ref().is_none_or(|c| created > c.created) {
            *slot = Some(Candidate {
                index,
                key,
                created,
            });
        }
    }
    flagged.or(unflagged).ok_or_else(|| bad(NO_CURVE25519))
}

fn user_ids(details: &pgp::composed::SignedKeyDetails) -> Vec<String> {
    details
        .users
        .iter()
        .map(|u| String::from_utf8_lossy(u.id.id()).into_owned())
        .collect()
}

fn read_public(bytes: &[u8]) -> Result<SignedPublicKey> {
    if let Ok((k, _)) = SignedPublicKey::from_reader_single(Cursor::new(bytes)) {
        return Ok(k);
    }
    // A secret key works as a recipient too.
    let (k, _) = SignedSecretKey::from_reader_single(Cursor::new(bytes))
        .map_err(|_| bad("not an OpenPGP key"))?;
    Ok(k.to_public_key())
}

/// The bytes between the armor lines, decoded. `None` when `bytes` is not armored.
fn dearmored(bytes: &[u8]) -> Option<Result<Vec<u8>>> {
    use base64::Engine;
    let text = std::str::from_utf8(bytes).ok()?;
    let start = text.find("-----BEGIN PGP ")?;
    let mut lines = text[start..].lines();
    lines.next();
    // Armor headers end at the first empty line.
    for line in lines.by_ref() {
        if line.trim().is_empty() {
            break;
        }
    }
    let mut b64 = String::new();
    for line in lines {
        let line = line.trim();
        if line.starts_with('=') || line.starts_with("-----END") {
            break;
        }
        b64.push_str(line);
    }
    Some(
        base64::engine::general_purpose::STANDARD
            .decode(b64)
            .map_err(|_| bad("the armored key is damaged")),
    )
}

/// The first packet of a binary OpenPGP stream: its tag, its body and what follows it.
fn first_packet(bin: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let b = *bin.first()?;
    if b & 0x80 == 0 {
        return None;
    }
    let (tag, len, at): (u8, usize, usize) = if b & 0x40 != 0 {
        let o = *bin.get(1)? as usize;
        if o < 192 {
            (b & 0x3F, o, 2)
        } else if o < 224 {
            (b & 0x3F, ((o - 192) << 8) + *bin.get(2)? as usize + 192, 3)
        } else if o == 255 {
            let n = u32::from_be_bytes(bin.get(2..6)?.try_into().ok()?);
            (b & 0x3F, n as usize, 6)
        } else {
            // A key packet is never written with partial lengths.
            return None;
        }
    } else {
        let tag = (b >> 2) & 0x0F;
        match b & 3 {
            0 => (tag, *bin.get(1)? as usize, 2),
            1 => (
                tag,
                u16::from_be_bytes(bin.get(1..3)?.try_into().ok()?) as usize,
                3,
            ),
            2 => (
                tag,
                u32::from_be_bytes(bin.get(1..5)?.try_into().ok()?) as usize,
                5,
            ),
            _ => return None,
        }
    };
    let end = at.checked_add(len)?;
    Some((tag, bin.get(at..end)?, &bin[end..]))
}

/// The fingerprint of an OpenPGP key's primary key, from a public key, armored or
/// binary. It is computed from the first packet alone (RFC 9580 section 5.5.4), so the
/// key may be of any algorithm, including ones this crate cannot otherwise read
/// (RSA, NIST curves, X448, post-quantum). A secret key file is read too, when it is
/// of a kind [`recipient_from_pgp`] can parse.
pub fn primary_fingerprint(bytes: &[u8]) -> Result<PgpFingerprint> {
    let owned;
    let bin: &[u8] = match dearmored(bytes) {
        Some(decoded) => {
            owned = decoded?;
            &owned
        }
        None => bytes,
    };
    let (tag, body, _) = first_packet(bin).ok_or_else(|| bad("not an OpenPGP key"))?;
    match tag {
        6 => {}
        // A secret key packet's public part has no length of its own, so leave that
        // to the full parser.
        5 => {
            let key = read_public(bytes)?;
            return PgpFingerprint::from_bytes(key.primary_key.fingerprint().as_bytes());
        }
        _ => return Err(bad("not an OpenPGP key")),
    }
    let digest: Vec<u8> = match body.first() {
        Some(4) => {
            let len = u16::try_from(body.len()).map_err(|_| bad("not an OpenPGP key"))?;
            let mut h = <sha1::Sha1 as sha1::Digest>::new();
            sha1::Digest::update(&mut h, [0x99]);
            sha1::Digest::update(&mut h, len.to_be_bytes());
            sha1::Digest::update(&mut h, body);
            sha1::Digest::finalize(h).to_vec()
        }
        Some(v @ (5 | 6)) => {
            use sha2::Digest;
            let len = u32::try_from(body.len()).map_err(|_| bad("not an OpenPGP key"))?;
            let mut h = sha2::Sha256::new();
            h.update([if *v == 5 { 0x9A } else { 0x9B }]);
            h.update(len.to_be_bytes());
            h.update(body);
            h.finalize().to_vec()
        }
        _ => return Err(bad("this OpenPGP key version is not supported")),
    };
    PgpFingerprint::from_bytes(&digest)
}

/// The User IDs of an OpenPGP public key, armored or binary, in the order the key
/// lists them. Like [`primary_fingerprint`] this walks the packets without reading
/// the key material, so the key may be of any algorithm. The User IDs are not checked
/// against their self-signatures: they are for showing which key was picked, never
/// for deciding anything.
pub fn key_user_ids(bytes: &[u8]) -> Result<Vec<String>> {
    let owned;
    let mut rest: &[u8] = match dearmored(bytes) {
        Some(decoded) => {
            owned = decoded?;
            &owned
        }
        None => bytes,
    };
    let mut ids = Vec::new();
    let mut first = true;
    while !rest.is_empty() {
        let (tag, body, after) = first_packet(rest).ok_or_else(|| bad("not an OpenPGP key"))?;
        if first && tag != 6 && tag != 5 {
            return Err(bad("not an OpenPGP key"));
        }
        // A second primary key packet starts another key: the names are the first one's.
        if !first && (tag == 6 || tag == 5) {
            break;
        }
        first = false;
        if tag == 13 {
            ids.push(String::from_utf8_lossy(body).into_owned());
        }
        rest = after;
    }
    if first {
        return Err(bad("not an OpenPGP key"));
    }
    Ok(ids)
}

/// Reads a recipient from an OpenPGP public (or secret) key, armored or binary.
pub fn recipient_from_pgp(bytes: &[u8]) -> Result<PgpKey> {
    let key = read_public(bytes)?;
    let c = pick(key.public_subkeys.iter().enumerate().map(|(i, s)| {
        (
            i,
            s.key.public_params(),
            s.key.created_at().as_secs(),
            s.signatures.iter().collect(),
        )
    }))?;
    Ok(PgpKey {
        recipient: Recipient::from_bytes(c.key),
        primary_fingerprint: hex(&key.primary_key.fingerprint()),
        subkey_fingerprint: hex(&key.public_subkeys[c.index].key.fingerprint()),
        user_ids: user_ids(&key.details),
    })
}

/// Why a subkey could not be unlocked: its secret is missing from the file (a GnuPG
/// stub, as left by a hardware key or a partial export), or the passphrase is wrong.
fn unlock_error(key: &pgp::packet::SecretSubkey) -> Error {
    use pgp::types::{S2kParams, SecretParams, StringToKey};
    // GnuPG marks a missing secret with the private S2K type 101 ("gnu-dummy" or
    // "gnu-divert-to-card").
    let stub = match key.secret_params() {
        SecretParams::Encrypted(e) => matches!(
            e.string_to_key_params(),
            S2kParams::Cfb {
                s2k: StringToKey::Private { typ: 101, .. },
                ..
            } | S2kParams::MalleableCfb {
                s2k: StringToKey::Private { typ: 101, .. },
                ..
            } | S2kParams::Aead {
                s2k: StringToKey::Private { typ: 101, .. },
                ..
            }
        ),
        SecretParams::Plain(_) => false,
    };
    if stub {
        Error::SecretNotInFile
    } else {
        Error::WrongPassphrase
    }
}

/// Reads an identity from an OpenPGP secret key, armored or binary, unlocking the
/// encryption subkey with `passphrase` (ignored for an unprotected key).
pub fn identity_from_pgp(bytes: &[u8], passphrase: &str) -> Result<(Identity, PgpKey)> {
    let (key, _) = SignedSecretKey::from_reader_single(Cursor::new(bytes))
        .map_err(|_| bad("not an OpenPGP secret key"))?;
    let c = pick(key.secret_subkeys.iter().enumerate().map(|(i, s)| {
        (
            i,
            s.key.public_key().public_params(),
            s.key.public_key().created_at().as_secs(),
            s.signatures.iter().collect(),
        )
    }))?;
    let sub = &key.secret_subkeys[c.index];
    let pw = Password::from(passphrase);
    let secret = sub
        .key
        .unlock(&pw, |_, plain| {
            Ok(match plain {
                PlainSecretParams::ECDH(EcdhSecret::Curve25519Legacy(k)) => Some(*k.as_bytes()),
                PlainSecretParams::X25519(k) => Some(*k.as_bytes()),
                _ => None,
            })
        })
        .map_err(|_| unlock_error(&sub.key))?
        .map_err(|_| unlock_error(&sub.key))?
        .ok_or_else(|| bad(NO_CURVE25519))?;
    let identity = Identity::from_bytes(secret);
    if identity.recipient().as_bytes() != &c.key {
        return Err(bad("the secret does not match its public key"));
    }
    let info = PgpKey {
        recipient: Recipient::from_bytes(c.key),
        primary_fingerprint: hex(&key.primary_key.public_key().fingerprint()),
        subkey_fingerprint: hex(&sub.key.public_key().fingerprint()),
        user_ids: user_ids(&key.details),
    };
    Ok((identity, info))
}
