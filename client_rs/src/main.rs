mod crypto;
mod protocol;

use anyhow::{anyhow, Context, Result};
use protocol::{read_frame, read_server_challenge, write_client_auth_request, write_encrypted_message};
use rustyline::{error::ReadlineError, DefaultEditor};
use std::fs;
use std::io::{BufReader, Write, ErrorKind};
use std::net::TcpStream;
use std::sync::mpsc::{self, TryRecvError};
use std::time::Duration;

struct ClientConfig {
    addr: String,
    identity: String,
    private_key: String,
    server_public_key: String,
}

fn main() -> Result<()> {
    let config = load_config("config.txt")?;

    let mut stream = TcpStream::connect(&config.addr)
        .with_context(|| format!("connect to {}", config.addr))?;
    let mut reader = BufReader::new(stream.try_clone()?);

    let server_challenge = read_server_challenge(&mut reader).context("read server challenge")?;
    let server_verifying_key = crypto::load_verifying_key(&config.server_public_key)?;
    crypto::verify_server_challenge(
        &server_verifying_key,
        &server_challenge.challenge,
        &server_challenge.server_public_key,
        &server_challenge.signature,
    )?;

    let client_signing_key = crypto::load_signing_key(&config.private_key)?;
    let (client_ephemeral_secret, client_ephemeral_public_key) = crypto::generate_ephemeral_keypair();
    let client_signature = crypto::sign_client_auth(
        &client_signing_key,
        &server_challenge.challenge,
        &server_challenge.server_public_key,
        &client_ephemeral_public_key,
        &config.identity,
    );

    write_client_auth_request(
        &mut stream,
        &config.identity,
        &client_ephemeral_public_key,
        &client_signature,
    )?;
    stream.flush()?;

    let shared_secret = crypto::compute_shared_secret(&client_ephemeral_secret, &server_challenge.server_public_key);
    let session_key = crypto::derive_session_key(
        &shared_secret,
        &server_challenge.challenge,
        &server_challenge.server_public_key,
        &client_ephemeral_public_key,
        &config.identity,
    )?;

    let (msg_type, welcome) = read_decrypted_message(&session_key, &mut reader).context("read welcome message")?;
    if msg_type != protocol::MSG_TYPE_RESPONSE {
        return Err(anyhow!("unexpected welcome message type"));
    }
    println!("{}", String::from_utf8_lossy(&welcome));

    let mut editor = DefaultEditor::new()?;
    loop {
        match editor.readline(">> ") {
            Ok(line) => {
                let command = line.trim();
                if command.is_empty() {
                    continue;
                }
                let _ = editor.add_history_entry(command);

                write_encrypted_message(
                    &mut stream,
                    &session_key,
                    protocol::MSG_TYPE_COMMAND,
                    command.as_bytes(),
                )?;
                stream.flush()?;
                let (msg_type, response) = read_decrypted_message(&session_key, &mut reader)?;
                let response_text = String::from_utf8_lossy(&response);
                if msg_type == protocol::MSG_TYPE_ERROR {
                    eprintln!("{}", response_text);
                } else if msg_type != protocol::MSG_TYPE_RESPONSE {
                    eprintln!("unexpected message type: {}", msg_type);
                } else {
                    println!("{}", response_text);
                }

                if command == "exit" || command == "quit" {
                    break;
                }
                // Enter chat mode: non-blocking reader + stdin -> send
                if command == "chat" {
                    // create reader and writer clones
                    let mut chat_writer = stream.try_clone()?;
                    let mut chat_read_stream = stream.try_clone()?;
                    // set a small read timeout so we can stop cleanly
                    chat_read_stream.set_read_timeout(Some(Duration::from_millis(500)))?;

                    let (stop_tx, stop_rx) = mpsc::channel::<()>();

                    // spawn reader thread
                    let session_key_clone = session_key;
                    let reader_handle = std::thread::spawn(move || {
                        loop {
                            match stop_rx.try_recv() {
                                Ok(()) | Err(TryRecvError::Disconnected) => break,
                                Err(TryRecvError::Empty) => {}
                            }
                            match read_frame(&mut chat_read_stream) {
                                Ok(packet) => {
                                    match crypto::decrypt_message(&session_key_clone, &packet) {
                                        Ok((t, p)) => {
                                            if t == protocol::MSG_TYPE_RESPONSE {
                                                println!("{}", String::from_utf8_lossy(&p));
                                            }
                                        }
                                        Err(_) => continue,
                                    }
                                }
                                Err(e) => {
                                    if let Some(io_err) = e.downcast_ref::<std::io::Error>() {
                                        if io_err.kind() == ErrorKind::WouldBlock || io_err.kind() == ErrorKind::TimedOut {
                                            // timeout, loop to check again
                                            continue;
                                        }
                                    }
                                    break;
                                }
                            }
                        }
                    });

                    // chat input loop
                    loop {
                        match editor.readline("(chat)> ") {
                            Ok(line) => {
                                let txt = line.trim();
                                if txt.is_empty() {
                                    continue;
                                }
                                if txt == "/leave" || txt == "leave" {
                                    // notify server and exit chat mode
                                    write_encrypted_message(&mut chat_writer, &session_key, protocol::MSG_TYPE_COMMAND, txt.as_bytes())?;
                                    let _ = chat_writer.flush();
                                    let _ = stop_tx.send(());
                                    break;
                                }
                                write_encrypted_message(&mut chat_writer, &session_key, protocol::MSG_TYPE_COMMAND, txt.as_bytes())?;
                                chat_writer.flush()?;
                            }
                            Err(ReadlineError::Interrupted) | Err(ReadlineError::Eof) => {
                                let _ = write_encrypted_message(&mut chat_writer, &session_key, protocol::MSG_TYPE_COMMAND, b"/leave");
                                let _ = chat_writer.flush();
                                let _ = stop_tx.send(());
                                break;
                            }
                            Err(err) => return Err(anyhow!(err)).context("read line in chat"),
                        }
                    }

                    let _ = reader_handle.join();
                    println!("left chat mode");
                    continue;
                }
            }
            Err(ReadlineError::Interrupted) | Err(ReadlineError::Eof) => {
                let _ = write_encrypted_message(
                    &mut stream,
                    &session_key,
                    protocol::MSG_TYPE_COMMAND,
                    b"quit",
                );
                let _ = stream.flush();
                break;
            }
            Err(err) => return Err(anyhow!(err)).context("read line"),
        }
    }

    Ok(())
}

fn load_config(path: &str) -> Result<ClientConfig> {
    let content = fs::read_to_string(path).with_context(|| format!("read config file {}", path))?;
    let mut addr = String::new();
    let mut identity = String::new();
    let mut private_key = String::new();
    let mut server_public_key = String::new();

    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        if let Some(rest) = line.strip_prefix("addr=") {
            addr = rest.trim().to_string();
        } else if let Some(rest) = line.strip_prefix("identity=") {
            identity = rest.trim().to_string();
        } else if let Some(rest) = line.strip_prefix("private_key=") {
            private_key = rest.trim().to_string();
        } else if let Some(rest) = line.strip_prefix("server_public_key=") {
            server_public_key = rest.trim().to_string();
        } else {
            return Err(anyhow!("unknown config line: {}", line));
        }
    }

    if addr.is_empty() || identity.is_empty() || private_key.is_empty() || server_public_key.is_empty() {
        return Err(anyhow!("config must contain addr=, identity=, private_key= and server_public_key="));
    }

    Ok(ClientConfig { addr, identity, private_key, server_public_key })
}

fn read_decrypted_message(session_key: &[u8; 32], reader: &mut BufReader<TcpStream>) -> Result<(u8, Vec<u8>)> {
    let packet = read_frame(reader)?;
    let (msg_type, payload) = crypto::decrypt_message(session_key, &packet)?;
    Ok((msg_type, payload))
}
