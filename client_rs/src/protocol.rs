use anyhow::{Context, Result};
use std::io::{Read, Write};

pub const CHALLENGE_PACKET_TYPE: u8 = 0x01;
pub const AUTH_PACKET_TYPE: u8 = 0x02;
pub const MSG_TYPE_AUTH: u8 = 0x01;
pub const MSG_TYPE_RESPONSE: u8 = 0x02;
pub const MSG_TYPE_COMMAND: u8 = 0x03;
pub const MSG_TYPE_ERROR: u8 = 0x04;
pub const CHALLENGE_SIZE: usize = 32;
pub const X25519_PUBLIC_KEY_SIZE: usize = 32;
pub const ED25519_SIGNATURE_SIZE: usize = 64;

pub struct ServerChallenge {
    pub challenge: [u8; CHALLENGE_SIZE],
    pub server_public_key: [u8; X25519_PUBLIC_KEY_SIZE],
    pub signature: [u8; ED25519_SIGNATURE_SIZE],
}

pub struct ClientAuthRequest {
    pub identity: String,
    pub client_public_key: [u8; X25519_PUBLIC_KEY_SIZE],
    pub signature: [u8; ED25519_SIGNATURE_SIZE],
}

pub fn read_frame(reader: &mut impl Read) -> Result<Vec<u8>> {
    let mut length_buf = [0u8; 4];
    reader.read_exact(&mut length_buf).context("read frame length")?;
    let length = u32::from_be_bytes(length_buf) as usize;
    let mut payload = vec![0u8; length];
    reader.read_exact(&mut payload).context("read frame payload")?;
    Ok(payload)
}

pub fn write_frame(writer: &mut impl Write, payload: &[u8]) -> Result<()> {
    if payload.len() > u32::MAX as usize {
        return Err(anyhow::anyhow!("payload too large"));
    }
    let length = payload.len() as u32;
    writer.write_all(&length.to_be_bytes()).context("write frame length")?;
    writer.write_all(payload).context("write frame payload")?;
    Ok(())
}

pub fn write_server_challenge(
    writer: &mut impl Write,
    challenge: &[u8; CHALLENGE_SIZE],
    server_public_key: &[u8; X25519_PUBLIC_KEY_SIZE],
    signature: &[u8; ED25519_SIGNATURE_SIZE],
) -> Result<()> {
    let mut payload = Vec::with_capacity(1 + CHALLENGE_SIZE + X25519_PUBLIC_KEY_SIZE + 2 + ED25519_SIGNATURE_SIZE);
    payload.push(CHALLENGE_PACKET_TYPE);
    payload.extend_from_slice(challenge);
    payload.extend_from_slice(server_public_key);
    payload.extend_from_slice(&(ED25519_SIGNATURE_SIZE as u16).to_be_bytes());
    payload.extend_from_slice(signature);
    write_frame(writer, &payload)
}

pub fn read_server_challenge(reader: &mut impl Read) -> Result<ServerChallenge> {
    let payload = read_frame(reader)?;
    if payload.len() != 1 + CHALLENGE_SIZE + X25519_PUBLIC_KEY_SIZE + 2 + ED25519_SIGNATURE_SIZE {
        return Err(anyhow::anyhow!("invalid challenge packet length"));
    }
    if payload[0] != CHALLENGE_PACKET_TYPE {
        return Err(anyhow::anyhow!("unexpected challenge packet type"));
    }

    let mut challenge = [0u8; CHALLENGE_SIZE];
    challenge.copy_from_slice(&payload[1..1 + CHALLENGE_SIZE]);

    let mut server_public_key = [0u8; X25519_PUBLIC_KEY_SIZE];
    server_public_key.copy_from_slice(&payload[1 + CHALLENGE_SIZE..1 + CHALLENGE_SIZE + X25519_PUBLIC_KEY_SIZE]);

    let sig_len_start = 1 + CHALLENGE_SIZE + X25519_PUBLIC_KEY_SIZE;
    let sig_len = u16::from_be_bytes([payload[sig_len_start], payload[sig_len_start + 1]]);
    if sig_len as usize != ED25519_SIGNATURE_SIZE {
        return Err(anyhow::anyhow!("invalid challenge signature length"));
    }

    let mut signature = [0u8; ED25519_SIGNATURE_SIZE];
    signature.copy_from_slice(&payload[payload.len() - ED25519_SIGNATURE_SIZE..]);

    Ok(ServerChallenge { challenge, server_public_key, signature })
}

pub fn write_client_auth_request(
    writer: &mut impl Write,
    identity: &str,
    client_public_key: &[u8; X25519_PUBLIC_KEY_SIZE],
    signature: &[u8; ED25519_SIGNATURE_SIZE],
) -> Result<()> {
    let identity_bytes = identity.as_bytes();
    if identity_bytes.len() > u16::MAX as usize {
        return Err(anyhow::anyhow!("identity too long"));
    }

    let mut payload = Vec::with_capacity(1 + 2 + identity_bytes.len() + X25519_PUBLIC_KEY_SIZE + 2 + ED25519_SIGNATURE_SIZE);
    payload.push(AUTH_PACKET_TYPE);
    payload.extend_from_slice(&(identity_bytes.len() as u16).to_be_bytes());
    payload.extend_from_slice(identity_bytes);
    payload.extend_from_slice(client_public_key);
    payload.extend_from_slice(&(ED25519_SIGNATURE_SIZE as u16).to_be_bytes());
    payload.extend_from_slice(signature);
    write_frame(writer, &payload)
}

pub fn read_client_auth_request(reader: &mut impl Read) -> Result<ClientAuthRequest> {
    let payload = read_frame(reader)?;
    if payload.len() < 1 + 2 + X25519_PUBLIC_KEY_SIZE + 2 + ED25519_SIGNATURE_SIZE {
        return Err(anyhow::anyhow!("invalid auth packet length"));
    }
    if payload[0] != AUTH_PACKET_TYPE {
        return Err(anyhow::anyhow!("unexpected auth packet type"));
    }

    let identity_len = u16::from_be_bytes([payload[1], payload[2]]) as usize;
    let expected_len = 1 + 2 + identity_len + X25519_PUBLIC_KEY_SIZE + 2 + ED25519_SIGNATURE_SIZE;
    if payload.len() != expected_len {
        return Err(anyhow::anyhow!("invalid auth identity length"));
    }

    let identity_start = 3;
    let identity_end = identity_start + identity_len;
    let identity = String::from_utf8(payload[identity_start..identity_end].to_vec()).context("decode auth identity")?;

    let mut client_public_key = [0u8; X25519_PUBLIC_KEY_SIZE];
    client_public_key.copy_from_slice(&payload[identity_end..identity_end + X25519_PUBLIC_KEY_SIZE]);

    let sig_len_start = identity_end + X25519_PUBLIC_KEY_SIZE;
    let sig_len = u16::from_be_bytes([payload[sig_len_start], payload[sig_len_start + 1]]);
    if sig_len as usize != ED25519_SIGNATURE_SIZE {
        return Err(anyhow::anyhow!("invalid auth signature length"));
    }

    let mut signature = [0u8; ED25519_SIGNATURE_SIZE];
    signature.copy_from_slice(&payload[payload.len() - ED25519_SIGNATURE_SIZE..]);

    Ok(ClientAuthRequest { identity, client_public_key, signature })
}

pub fn server_challenge_transcript(
    challenge: &[u8; CHALLENGE_SIZE],
    server_public_key: &[u8; X25519_PUBLIC_KEY_SIZE],
) -> Vec<u8> {
    let mut transcript = Vec::with_capacity(23 + CHALLENGE_SIZE + X25519_PUBLIC_KEY_SIZE);
    transcript.extend_from_slice(b"SG-Server-Challenge-v2");
    transcript.extend_from_slice(challenge);
    transcript.extend_from_slice(server_public_key);
    transcript
}

pub fn handshake_transcript(
    challenge: &[u8; CHALLENGE_SIZE],
    server_public_key: &[u8; X25519_PUBLIC_KEY_SIZE],
    client_public_key: &[u8; X25519_PUBLIC_KEY_SIZE],
    identity: &str,
) -> Vec<u8> {
    let identity_bytes = identity.as_bytes();
    let mut transcript = Vec::with_capacity(16 + CHALLENGE_SIZE + X25519_PUBLIC_KEY_SIZE * 2 + 2 + identity_bytes.len());
    transcript.extend_from_slice(b"SG-Handshake-v2");
    transcript.extend_from_slice(challenge);
    transcript.extend_from_slice(server_public_key);
    transcript.extend_from_slice(client_public_key);
    transcript.extend_from_slice(&(identity_bytes.len() as u16).to_be_bytes());
    transcript.extend_from_slice(identity_bytes);
    transcript
}

pub fn read_challenge(reader: &mut impl Read) -> Result<[u8; CHALLENGE_SIZE]> {
    Ok(read_server_challenge(reader)?.challenge)
}

pub fn write_encrypted_message(
    writer: &mut impl Write,
    session_key: &[u8; 32],
    msg_type: u8,
    payload: &[u8],
) -> Result<()> {
    let packet = crate::crypto::encrypt_message(session_key, msg_type, payload)?;
    write_frame(writer, &packet)
}
