mod db;
use db::FileSystemDB;
use std::sync::Arc;

use tokio::net::{TcpListener, TcpStream};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use gosp_core::{Packet, Header, Payload};
use rand::{RngCore, thread_rng};
use ed25519_dalek::{Signature, VerifyingKey, Verifier};
use hex;

// --- NEUE KRYPTO IMPORTS ---
use x25519_dalek::{EphemeralSecret, PublicKey};
use aes_gcm::{
    aead::{Aead, KeyInit, AeadCore}, // <--- AeadCore war der fehlende Import für generate_nonce
    Aes256Gcm, Nonce
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let addr = "0.0.0.0:4444";
    let listener = TcpListener::bind(addr).await?;
    println!("GLOBAL HUB SERVER (Secure Tunnel) bereit auf {}", addr);

    // Datenbank laden
    let db = Arc::new(FileSystemDB::new("eklat.db", "storage")?);

    loop {
        let (mut socket, peer_addr) = listener.accept().await?;
        println!("➕ Verbindung: {}", peer_addr);

        let db_clone = db.clone();

        tokio::spawn(async move {
            if let Err(e) = handle_client(&mut socket, db_clone).await {
                eprintln!("Verbindung beendet {}: {}", peer_addr, e);
            }
        });
    }
}

async fn handle_client(
    socket: &mut TcpStream,
    db: Arc<FileSystemDB>
) -> Result<(), Box<dyn std::error::Error>> {

    println!("🔒 Starte Key Exchange...");

    // 1. SERVER KEY GENERIEREN
    let server_secret = EphemeralSecret::random_from_rng(thread_rng());
    let server_public = PublicKey::from(&server_secret);

    // 2. CLIENT HELLO LESEN (Plaintext)
    let len_buf = read_n_bytes(socket, 4).await?;
    let len = u32::from_be_bytes(len_buf.try_into().unwrap()) as usize;
    let buffer = read_n_bytes(socket, len).await?;
    let packet: Packet = bincode::deserialize(&buffer)?;

    let client_public_bytes = match packet.payload {
        Payload::ClientHello { public_key } => public_key,
        _ => return Err("Protokollfehler: Erwarte ClientHello".into()),
    };

    // 3. SERVER HELLO SENDEN (Plaintext)
    let hello_packet = Packet {
        header: Header { version: 1, request_id: 0, timestamp: 0, signature: vec![] },
        payload: Payload::ServerHello { public_key: *server_public.as_bytes() },
    };
    send_packet_plain(socket, &hello_packet).await?;

    // 4. SHARED SECRET BERECHNEN
    let client_public = PublicKey::from(client_public_bytes);
    let shared_secret = server_secret.diffie_hellman(&client_public);

    // Cipher initialisieren
    let cipher_key = shared_secret.as_bytes();
    let cipher = Aes256Gcm::new(cipher_key.into());

    println!("✅ Tunnel etabliert. Ab jetzt ist alles verschlüsselt.");

    // --- AB HIER NUR NOCH VERSCHLÜSSELT ---

    // AUTH CHALLENGE
    let mut nonce = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut nonce);

    let challenge = Packet {
        header: Header { version: 1, request_id: 1, timestamp: 0, signature: vec![] },
        payload: Payload::AuthChallenge { nonce },
    };
    // WICHTIG: send_packet_encrypted statt send_packet
    send_packet_encrypted(socket, &challenge, &cipher).await?;

    // ANTWORT LESEN
    let response = read_packet_encrypted(socket, &cipher).await?;

    if let Payload::AuthResponse { public_key, signed_nonce } = response.payload {
        let user_key = VerifyingKey::from_bytes(&public_key.try_into().unwrap())?;

        if signed_nonce.len() != 64 { return Err("Ungültige Signaturlänge".into()); }
        let mut sig_bytes = [0u8; 64];
        sig_bytes.copy_from_slice(&signed_nonce);
        let signature = Signature::from_bytes(&sig_bytes);

        match user_key.verify(&nonce, &signature) {
            Ok(_) => {
                let user_short_id = hex::encode(&public_key[0..4]);
                println!("Login User: {}...", user_short_id);

                let ok_packet = Packet {
                    header: Header { version: 1, request_id: 1, timestamp: 0, signature: vec![] },
                    payload: Payload::Ok,
                };
                send_packet_encrypted(socket, &ok_packet, &cipher).await?;

                // --- COMMAND LOOP ---

                let mut current_dir_id: i64 = 1;
                let mut current_path_str = "/".to_string();

                let mut upload_filename = String::new();
                let mut upload_buffer: Vec<u8> = Vec::new();

                loop {
                    // WICHTIG: Loop liest verschlüsselt
                    let packet = match read_packet_encrypted(socket, &cipher).await {
                        Ok(p) => p,
                        Err(_) => break, // Verbindung weg
                    };

                    match packet.payload {
                        // 1. UPLOAD START
                        Payload::FileHeader { filename, total_size } => {
                            println!("Upload Start: {} ({} Bytes)", filename, total_size);
                            upload_filename = filename;
                            upload_buffer.clear();
                        },

                        // 2. UPLOAD DATA
                        Payload::FileChunk { offset: _, data } => {
                            upload_buffer.extend(data);

                            let response_text = match db.create_file(current_dir_id, &upload_filename, &upload_buffer, &user_short_id) {
                                Ok(_) => format!("Datei erstellt: {}", upload_filename),
                                Err(e) => format!("DB Fehler: {}", e),
                            };

                            let response = Packet {
                                header: Header { version: 1, request_id: 0, timestamp: 0, signature: vec![] },
                                payload: Payload::StreamChunk {
                                    request_id: 0, data: response_text.as_bytes().to_vec(), is_last: true
                                },
                            };
                            send_packet_encrypted(socket, &response, &cipher).await?;
                            upload_buffer.clear();
                        },

                        // 3. COMMANDS
                        Payload::CommandRequest { cmd, args } => {
                            println!("🤖 CMD: {} Args: {:?}", cmd, args);

                            // Wir bereiten die Antwort als Text vor, ODER senden direkt Pakete (bei download)
                            // Daher müssen wir hier aufpassen.

                            // Sonderfall: Download muss direkt Encrypted Packets senden
                            if cmd == "download" {
                                if let Some(filename) = args.get(0) {
                                    match db.resolve_child_id(current_dir_id, filename) {
                                        Ok(Some(id)) => {
                                            if let Ok(true) = db.is_directory(id) {
                                                send_error(socket, &cipher, "Ist ein Ordner").await?;
                                            } else {
                                                match db.get_file_content(id) {
                                                    Ok(data) => {
                                                        println!("Sende Download: {}", filename);
                                                        // A. Header
                                                        let header = Packet {
                                                            header: Header { version: 1, request_id: 0, timestamp: 0, signature: vec![] },
                                                            payload: Payload::FileHeader { filename: filename.clone(), total_size: data.len() as u64 }
                                                        };
                                                        send_packet_encrypted(socket, &header, &cipher).await?;

                                                        // B. Daten
                                                        let chunk = Packet {
                                                            header: Header { version: 1, request_id: 0, timestamp: 0, signature: vec![] },
                                                            payload: Payload::FileChunk { offset: 0, data },
                                                        };
                                                        send_packet_encrypted(socket, &chunk, &cipher).await?;

                                                        // C. Bestätigung
                                                        send_text(socket, &cipher, &format!("Download gestartet: {}", filename)).await?;
                                                    },
                                                    Err(e) => send_error(socket, &cipher, &format!("Lesefehler: {}", e)).await?,
                                                }
                                            }
                                        },
                                        Ok(None) => send_error(socket, &cipher, "Datei nicht gefunden").await?,
                                        Err(e) => send_error(socket, &cipher, &format!("DB Fehler: {}", e)).await?,
                                    }
                                } else {
                                    send_text(socket, &cipher, "Usage: download <file>").await?;
                                }
                                continue; // Schleife neu starten, da wir schon geantwortet haben
                            }

                            // Alle anderen Befehle (Text Response)
                            let response_text = match cmd.as_str() {
                                "help" => "Befehle: ls, mkdir, cd, upload <file>, cat <file>, whoami, exit".to_string(),
                                "whoami" => format!("User: {} Path: {} (ID: {})", user_short_id, current_path_str, current_dir_id),
                                "ls" => {
                                    match db.list_directory(current_dir_id) {
                                        Ok(nodes) => {
                                            if nodes.is_empty() { "(leer)\n".to_string() }
                                            else {
                                                let mut output = String::new();
                                                for node in nodes {
                                                    if node.node_type == "DIR" { output.push_str(&format!("DIR  {}\n", node.name)); }
                                                    else { output.push_str(&format!("FILE {} ({} bytes)\n", node.name, node.size)); }
                                                }
                                                output
                                            }
                                        },
                                        Err(e) => format!("Fehler: {}", e),
                                    }
                                },
                                "cd" => {
                                    let target = args.get(0).map(|s| s.as_str()).unwrap_or("/");
                                    if target == ".." {
                                        if let Ok(Some(parent)) = db.get_parent_id(current_dir_id) {
                                            current_dir_id = parent;
                                            let end = current_path_str.rfind('/').unwrap_or(0);
                                            current_path_str = if end == 0 { "/".to_string() } else { current_path_str[..end].to_string() };
                                            "OK".to_string()
                                        } else {
                                            current_dir_id = 1; current_path_str = "/".to_string(); "OK".to_string()
                                        }
                                    } else if target == "/" {
                                        current_dir_id = 1; current_path_str = "/".to_string(); "OK".to_string()
                                    } else {
                                        match db.resolve_child_id(current_dir_id, target) {
                                            Ok(Some(id)) => {
                                                if let Ok(true) = db.is_directory(id) {
                                                    current_dir_id = id;
                                                    if current_path_str == "/" { current_path_str = format!("/{}", target); }
                                                    else { current_path_str = format!("{}/{}", current_path_str, target); }
                                                    "OK".to_string()
                                                } else { "Fehler: Kein Ordner".to_string() }
                                            },
                                            Ok(None) => "Fehler: Nicht gefunden".to_string(),
                                            Err(e) => format!("DB Fehler: {}", e),
                                        }
                                    }
                                },
                                "cat" => {
                                    if let Some(filename) = args.get(0) {
                                        match db.resolve_child_id(current_dir_id, filename) {
                                            Ok(Some(id)) => {
                                                match db.get_file_content(id) {
                                                    Ok(data) => String::from_utf8_lossy(&data).to_string(),
                                                    Err(e) => format!("Fehler: {}", e),
                                                }
                                            },
                                            Ok(None) => "Datei nicht gefunden".to_string(),
                                            Err(e) => format!("DB Fehler: {}", e),
                                        }
                                    } else { "Usage: cat <file>".to_string() }
                                },
                                "mkdir" => {
                                    if let Some(name) = args.get(0) {
                                        match db.create_dir(current_dir_id, name, &user_short_id) {
                                            Ok(_) => format!("Ordner '{}' erstellt.", name),
                                            Err(e) => format!("Fehler: {}", e),
                                        }
                                    } else { "Usage: mkdir <name>".to_string() }
                                },
                                _ => format!("Unbekannt: {}", cmd),
                            };

                            send_text(socket, &cipher, &response_text).await?;
                        },
                        _ => {}
                    }
                }
            },
            Err(_) => {
                return Err("Auth failed".into());
            }
        }
    } else {
        return Err("Protocol Error".into());
    }

    Ok(())
}

// --- HELPER FUNKTIONEN ---

async fn send_text(socket: &mut TcpStream, cipher: &Aes256Gcm, text: &str) -> Result<(), Box<dyn std::error::Error>> {
    let packet = Packet {
        header: Header { version: 1, request_id: 0, timestamp: 0, signature: vec![] },
        payload: Payload::StreamChunk { request_id: 0, data: text.as_bytes().to_vec(), is_last: true },
    };
    send_packet_encrypted(socket, &packet, cipher).await
}

async fn send_error(socket: &mut TcpStream, cipher: &Aes256Gcm, text: &str) -> Result<(), Box<dyn std::error::Error>> {
    let packet = Packet {
        header: Header { version: 1, request_id: 0, timestamp: 0, signature: vec![] },
        payload: Payload::Error { code: 500, message: text.to_string() },
    };
    send_packet_encrypted(socket, &packet, cipher).await
}

// 1. Encrypted Send
async fn send_packet_encrypted(
    socket: &mut TcpStream,
    packet: &Packet,
    cipher: &Aes256Gcm
) -> Result<(), Box<dyn std::error::Error>> {
    let plain_data = bincode::serialize(packet)?;
    let nonce = Aes256Gcm::generate_nonce(&mut thread_rng()); // <--- Hier nutzen wir jetzt die korrekte Methode durch AeadCore
    let ciphertext = cipher.encrypt(&nonce, plain_data.as_ref())
        .map_err(|_| "Verschlüsselungsfehler")?;

    socket.write_all(&nonce).await?;
    let len = ciphertext.len() as u32;
    socket.write_all(&len.to_be_bytes()).await?;
    socket.write_all(&ciphertext).await?;
    socket.flush().await?;
    Ok(())
}

// 2. Encrypted Read
async fn read_packet_encrypted(
    socket: &mut TcpStream,
    cipher: &Aes256Gcm
) -> Result<Packet, Box<dyn std::error::Error>> {
    let mut nonce_bytes = [0u8; 12];
    socket.read_exact(&mut nonce_bytes).await?;
    let nonce = Nonce::from_slice(&nonce_bytes);

    let mut len_buf = [0u8; 4];
    socket.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;

    let mut buffer = vec![0u8; len];
    socket.read_exact(&mut buffer).await?;

    let plaintext = cipher.decrypt(nonce, buffer.as_ref())
        .map_err(|_| "Entschlüsselung fehlgeschlagen")?;

    let packet: Packet = bincode::deserialize(&plaintext)?;
    Ok(packet)
}

// 3. Plaintext Send (Nur für Handshake)
async fn send_packet_plain(socket: &mut TcpStream, packet: &Packet) -> Result<(), Box<dyn std::error::Error>> {
    let bytes = bincode::serialize(packet)?;
    let len = bytes.len() as u32;
    socket.write_all(&len.to_be_bytes()).await?;
    socket.write_all(&bytes).await?;
    socket.flush().await?;
    Ok(())
}

// 4. Read N Bytes Helper (Wurde vermisst)
async fn read_n_bytes(stream: &mut TcpStream, n: usize) -> Result<Vec<u8>, std::io::Error> {
    let mut buf = vec![0u8; n];
    stream.read_exact(&mut buf).await?;
    Ok(buf)
}