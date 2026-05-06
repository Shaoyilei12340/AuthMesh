use anyhow::{anyhow, Context, Result};
use chacha20poly1305::{aead::Aead, ChaCha20Poly1305, KeyInit, Nonce};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use rand::RngCore;
use sha2::Sha256;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};

const NONCE_SIZE: usize = 12;

pub fn load_signing_key(seed_hex: &str) -> Result<SigningKey> {
    let seed = hex::decode(seed_hex.trim()).context("decode private key seed hex")?;
    if seed.len() != 32 {
        return Err(anyhow!("private key seed must be 32 bytes"));
    }
    let mut seed_bytes = [0u8; 32];
    seed_bytes.copy_from_slice(&seed);
    Ok(SigningKey::from_bytes(&seed_bytes))
}

pub fn load_verifying_key(public_key_hex: &str) -> Result<VerifyingKey> {
    let public_key = hex::decode(public_key_hex.trim()).context("decode public key hex")?;
    if public_key.len() != 32 {
        return Err(anyhow!("public key must be 32 bytes"));
    }
    let mut public_key_bytes = [0u8; 32];
    public_key_bytes.copy_from_slice(&public_key);
    VerifyingKey::from_bytes(&public_key_bytes).context("parse public key")
}

pub fn generate_ephemeral_keypair() -> (StaticSecret, [u8; 32]) {
    let mut secret_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut secret_bytes);
    let secret = StaticSecret::from(secret_bytes);
    let public = X25519PublicKey::from(&secret).to_bytes();
    (secret, public)
}

pub fn compute_shared_secret(secret: &StaticSecret, peer_public: &[u8; 32]) -> [u8; 32] {
    let peer = X25519PublicKey::from(*peer_public);
    secret.diffie_hellman(&peer).to_bytes()
}

pub fn sign_server_challenge(
    signing_key: &SigningKey,
    challenge: &[u8; 32],
    server_public_key: &[u8; 32],
) -> [u8; 64] {
    let transcript = crate::protocol::server_challenge_transcript(challenge, server_public_key);
    signing_key.sign(&transcript).to_bytes()
}

pub fn verify_server_challenge(
    verifying_key: &VerifyingKey,
    challenge: &[u8; 32],
    server_public_key: &[u8; 32],
    signature: &[u8; 64],
) -> Result<()> {
    let transcript = crate::protocol::server_challenge_transcript(challenge, server_public_key);
    let signature = Signature::from_bytes(signature);
    verifying_key.verify(&transcript, &signature).context("verify server challenge signature")
}

pub fn sign_client_auth(
    signing_key: &SigningKey,
    challenge: &[u8; 32],
    server_public_key: &[u8; 32],
    client_public_key: &[u8; 32],
    identity: &str,
) -> [u8; 64] {
    let transcript = crate::protocol::handshake_transcript(challenge, server_public_key, client_public_key, identity);
    signing_key.sign(&transcript).to_bytes()
}

pub fn verify_client_auth(
    verifying_key: &VerifyingKey,
    challenge: &[u8; 32],
    server_public_key: &[u8; 32],
    client_public_key: &[u8; 32],
    identity: &str,
    signature: &[u8; 64],
) -> Result<()> {
    let transcript = crate::protocol::handshake_transcript(challenge, server_public_key, client_public_key, identity);
    let signature = Signature::from_bytes(signature);
    verifying_key.verify(&transcript, &signature).context("verify client auth signature")
}

pub fn derive_session_key(
    shared_secret: &[u8; 32],
    challenge: &[u8; 32],
    server_public_key: &[u8; 32],
    client_public_key: &[u8; 32],
    identity: &str,
) -> Result<[u8; 32]> {
    let info = crate::protocol::handshake_transcript(challenge, server_public_key, client_public_key, identity);
    let hkdf = Hkdf::<Sha256>::new(Some(challenge), shared_secret);
    let mut key = [0u8; 32];
    hkdf.expand(&info, &mut key)
        .map_err(|_| anyhow!("derive session key failed"))?;
    Ok(key)
}

pub fn encrypt_message(session_key: &[u8; 32], msg_type: u8, payload: &[u8]) -> Result<Vec<u8>> {
    // ChaCha20-Poly1305 is an AEAD: it encrypts data and also protects integrity.
    // ChaCha20-Poly1305 是一种 AEAD 算法：既加密数据又提供完整性验证（认证）。
    let cipher = ChaCha20Poly1305::new(session_key.into());
    let mut nonce_bytes = [0u8; NONCE_SIZE];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);

    // Put the message type in the plaintext so the receiver can recover it after decryption.
    // 将消息类型放在明文中，解密后接收方即可识别消息类型。
    let mut plain = Vec::with_capacity(1 + payload.len());
    plain.push(msg_type);
    plain.extend_from_slice(payload);

    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(nonce, plain.as_ref())
        .map_err(|_| anyhow!("encrypt message failed"))?;

    let mut packet = Vec::with_capacity(NONCE_SIZE + ciphertext.len());
    packet.extend_from_slice(&nonce_bytes);
    packet.extend_from_slice(&ciphertext);
    Ok(packet)
}

pub fn decrypt_message(session_key: &[u8; 32], packet: &[u8]) -> Result<(u8, Vec<u8>)> {
    if packet.len() < NONCE_SIZE + 16 + 1 {
        return Err(anyhow::anyhow!("packet too short"));
    }

    // The nonce is stored in front of the ciphertext so the other side can decrypt it.
    // 随机 nonce 放在密文前面，以便对端在解密时使用。
    let cipher = ChaCha20Poly1305::new(session_key.into());
    let (nonce_bytes, ciphertext) = packet.split_at(NONCE_SIZE);
    let nonce = Nonce::from_slice(nonce_bytes);
    let plain = cipher
        .decrypt(nonce, ciphertext)
        .map_err(|_| anyhow!("decrypt message failed"))?;
    if plain.is_empty() {
        return Err(anyhow::anyhow!("empty plaintext"));
    }

    // The first plaintext byte is the message kind; the rest is the user payload.
    // 明文的第一个字节表示消息类型，后面的字节为实际有效载荷。
    Ok((plain[0], plain[1..].to_vec()))
}
