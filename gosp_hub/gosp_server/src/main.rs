mod vfs;
use vfs::VirtualFileSystem;
use std::sync::{Arc, RwLock};

use tokio::net::{TcpListener, TcpStream};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use gosp_core::{Packet, Header, Payload};
use rand::RngCore;
use std::time::{SystemTime, UNIX_EPOCH};
use ed25519_dalek::{Verifier, Signature, VerifyingKey};
use hex;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let addr = "0.0.0.0:4444";
    let listener = TcpListener::bind(addr).await?;
    println!("🚀 GLOBAL HUB SERVER bereit auf {}", addr);

    let vfs = Arc::new(RwLock::new(VirtualFileSystem::new()));

    loop {
        let (mut socket, peer_addr) = listener.accept().await?;
        println!("➕ Neuer User: {}", peer_addr);

        let vfs_clone = vfs.clone();

        tokio::spawn(async move {
            if let Err(e) = handle_client(&mut socket, vfs_clone).await {
                eprintln!("❌ Verbindung beendet {}: {}", peer_addr, e);
            }
        });
    }
}

async fn handle_client(
    socket: &mut TcpStream,
    vfs: Arc<RwLock<VirtualFileSystem>>
) -> Result<(), Box<dyn std::error::Error>> {

    // --- AUTH PHASE ---
    let mut nonce = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut nonce);

    let challenge = Packet {
        header: Header { version: 1, request_id: 1, timestamp: 0, signature: vec![] },
        payload: Payload::AuthChallenge { nonce },
    };
    send_packet(socket, &challenge).await?;

    let mut len_buf = [0u8; 4];
    socket.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    let mut buffer = vec![0u8; len];
    socket.read_exact(&mut buffer).await?;
    let response: Packet = bincode::deserialize(&buffer)?;

    if let Payload::AuthResponse { public_key, signed_nonce } = response.payload {
        let user_key = VerifyingKey::from_bytes(&public_key)?;

        if signed_nonce.len() != 64 { return Err("Ungültige Signaturlänge".into()); }
        let mut sig_bytes = [0u8; 64];
        sig_bytes.copy_from_slice(&signed_nonce);
        let signature = Signature::from_bytes(&sig_bytes);

        match user_key.verify(&nonce, &signature) {
            Ok(_) => {
                let user_short_id = hex::encode(&public_key[0..4]);
                println!("✅ Login User: {}...", user_short_id);

                let ok_packet = Packet {
                    header: Header { version: 1, request_id: 1, timestamp: 0, signature: vec![] },
                    payload: Payload::Ok,
                };
                send_packet(socket, &ok_packet).await?;

                // --- COMMAND LOOP ---
                let mut current_path = "/".to_string();

                                // Variablen für laufenden Upload
                                let mut upload_filename = String::new();
                                let mut upload_buffer: Vec<u8> = Vec::new();

                                loop {
                                    let mut len_buf = [0u8; 4];
                                    if socket.read_exact(&mut len_buf).await.is_err() { return Ok(()); }
                                    let len = u32::from_be_bytes(len_buf) as usize;
                                    let mut buffer = vec![0u8; len];
                                    socket.read_exact(&mut buffer).await?;
                                    let packet: Packet = bincode::deserialize(&buffer)?;

                                    match packet.payload {
                                        // 1. UPLOAD START (Header)
                                        Payload::FileHeader { filename, total_size } => {
                                            println!("📥 Upload Start: {} ({} Bytes)", filename, total_size);
                                            upload_filename = filename;
                                            upload_buffer.clear(); // Reset
                                            // Kein Response nötig, wir warten auf Daten
                                        },

                                        // 2. UPLOAD DATEN (Chunk)
                                        Payload::FileChunk { offset: _, data } => {
                                            println!("📥 Empfange {} Bytes...", data.len());
                                            upload_buffer.extend(data); // Daten sammeln

                                            // Hier vereinfacht: Wir gehen davon aus, dass nach einem Chunk alles da ist
                                            // (Da unser Client aktuell alles auf einmal sendet).

                                            let response_text = {
                                                let mut fs = vfs.write().unwrap();
                                                // Pfad zusammenbauen
                                                let file_path = if current_path == "/" {
                                                    format!("/{}", upload_filename)
                                                } else {
                                                    format!("{}/{}", current_path, upload_filename)
                                                };

                                                match fs.create_file(&file_path, upload_buffer.clone(), &user_short_id) {
                                                    Ok(msg) => msg,
                                                    Err(e) => format!("Fehler beim Speichern: {}", e),
                                                }
                                            };

                                            // Bestätigung senden
                                            let response = Packet {
                                                header: Header { version: 1, request_id: 0, timestamp: 0, signature: vec![] },
                                                payload: Payload::StreamChunk {
                                                    request_id: 0, data: response_text.as_bytes().to_vec(), is_last: true
                                                },
                                            };
                                            send_packet(socket, &response).await?;

                                            upload_buffer.clear(); // Speicher freigeben
                                        },

                                        // 3. NORMALE BEFEHLE
                                        Payload::CommandRequest { cmd, args } => {
                                            println!("🤖 CMD: {}", cmd);
                                            let response_text = {
                                                let mut fs = vfs.write().unwrap();
                                                match cmd.as_str() {
                                                    "help" => "Befehle: ls, mkdir, cd, upload <file>, cat <file>".to_string(),
                                                    "whoami" => format!("User: {} Path: {}", user_short_id, current_path),
                                                    "ls" => fs.ls(&current_path),
                                                    "mkdir" => { /* ... mkdir code von vorher ... */
                                                        if let Some(name) = args.get(0) {
                                                            let p = if current_path == "/" { format!("/{}", name) } else { format!("{}/{}", current_path, name) };
                                                            fs.mkdir(&p, &user_short_id).unwrap_or_else(|e| e)
                                                        } else { "Name fehlt".into() }
                                                    },
                                                    "cd" => { /* ... cd code von vorher ... */
                                                        if let Some(target) = args.get(0) {
                                                            if target == ".." {
                                                                if current_path != "/" {
                                                                    let end = current_path.rfind('/').unwrap_or(0);
                                                                    current_path = if end == 0 { "/".to_string() } else { current_path[..end].to_string() };
                                                                }
                                                                format!("Pfad: {}", current_path)
                                                            } else {
                                                                let new = if current_path == "/" { format!("/{}", target) } else { format!("{}/{}", current_path, target) };
                                                                if fs.exists(&new) && fs.is_dir(&new) { current_path = new; format!("Pfad: {}", current_path) } else { "Pfad falsch".into() }
                                                            }
                                                        } else { current_path = "/".to_string(); "Root".to_string() }
                                                    },

                                                    // --- NEU: CAT (Datei lesen) ---
                                                    "cat" => {
                                                        if let Some(fname) = args.get(0) {
                                                            let p = if current_path == "/" { format!("/{}", fname) } else { format!("{}/{}", current_path, fname) };
                                                            match fs.read_file(&p) {
                                                                Ok(bytes) => String::from_utf8_lossy(&bytes).to_string(),
                                                                Err(e) => format!("Fehler: {}", e),
                                                            }
                                                        } else { "Dateiname fehlt".into() }
                                                    }

                                                    _ => "Unbekannt".to_string(),
                                                }
                                            };

                                            let response = Packet {
                                                header: Header { version: 1, request_id: 0, timestamp: 0, signature: vec![] },
                                                payload: Payload::StreamChunk {
                                                    request_id: 0, data: response_text.as_bytes().to_vec(), is_last: true
                                                },
                                            };
                                            send_packet(socket, &response).await?;
                                        },
                                        _ => {}
                                    }
                                }
                            }
            Err(_) => {
                return Err("Auth failed".into());
            }
        }
    } else {
        return Err("Protocol Error".into());
    }
    // Diese Zeile wird theoretisch nie erreicht, aber Rust braucht sie für den Typ
    #[allow(unreachable_code)]
    Ok(())
}

async fn send_packet(socket: &mut TcpStream, packet: &Packet) -> Result<(), Box<dyn std::error::Error>> {
    let bytes = bincode::serialize(packet)?;
    let len = bytes.len() as u32;
    socket.write_all(&len.to_be_bytes()).await?;
    socket.write_all(&bytes).await?;
    socket.flush().await?;
    Ok(())
}