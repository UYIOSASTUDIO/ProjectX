mod db; // <--- Wir nutzen jetzt das DB Modul
use db::FileSystemDB;
use std::sync::Arc;

use tokio::net::{TcpListener, TcpStream};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use gosp_core::{Packet, Header, Payload};
use rand::RngCore;
use ed25519_dalek::{Signature, VerifyingKey, Verifier};
use hex;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let addr = "0.0.0.0:4444";
    let listener = TcpListener::bind(addr).await?;
    println!("GLOBAL HUB SERVER (SQLite Backend) bereit auf {}", addr);

    let db = Arc::new(FileSystemDB::new("eklat.db", "storage")?);

    loop {
        let (mut socket, peer_addr) = listener.accept().await?;
        println!("➕ Neuer User: {}", peer_addr);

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

    // --- AUTH PHASE (Bleibt gleich) ---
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
                send_packet(socket, &ok_packet).await?;

                // --- COMMAND LOOP ---

                // WICHTIG: Wir starten bei ID 1 (Root)
                let mut current_dir_id: i64 = 1;
                let mut current_path_str = "/".to_string();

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
                        // 1. UPLOAD START
                        Payload::FileHeader { filename, total_size } => {
                            println!("Upload Start: {} ({} Bytes)", filename, total_size);
                            upload_filename = filename;
                            upload_buffer.clear();
                        },

                        // 2. UPLOAD DATA
                        Payload::FileChunk { offset: _, data } => {
                            println!("Empfange {} Bytes...", data.len());
                            upload_buffer.extend(data);

                            // Speichern in DB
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
                            send_packet(socket, &response).await?;
                            upload_buffer.clear();
                        },

                        // 3. COMMANDS
                        Payload::CommandRequest { cmd, args } => {
                            println!("🤖 CMD: {} Args: {:?}", cmd, args);

                            let response_text = match cmd.as_str() {
                                "help" => "Befehle: ls, mkdir, cd, upload <file>, cat <file>, whoami, exit".to_string(),

                                "whoami" => format!("User: {} Path: {} (ID: {})", user_short_id, current_path_str, current_dir_id),

                                "ls" => {
                                    match db.list_directory(current_dir_id) {
                                        Ok(nodes) => {
                                            if nodes.is_empty() {
                                                "(leer)\n".to_string()
                                            } else {
                                                let mut output = String::new();
                                                for node in nodes {
                                                    if node.node_type == "DIR" {
                                                        output.push_str(&format!("DIR  {}\n", node.name));
                                                    } else {
                                                        output.push_str(&format!("FILE {} ({} bytes)\n", node.name, node.size));
                                                    }
                                                }
                                                output
                                            }
                                        },
                                        Err(e) => format!("Fehler beim Lesen: {}", e),
                                    }
                                },

                                "cd" => {
                                    let target = args.get(0).map(|s| s.as_str()).unwrap_or("/");

                                    if target == ".." {
                                        // Nach oben navigieren
                                        if let Ok(Some(parent)) = db.get_parent_id(current_dir_id) {
                                            current_dir_id = parent;

                                            // String updaten (kosmetisch)
                                            let end = current_path_str.rfind('/').unwrap_or(0);
                                            current_path_str = if end == 0 { "/".to_string() } else { current_path_str[..end].to_string() };
                                            "OK".to_string()
                                        } else {
                                            // Wir sind schon im Root oder Fehler
                                            current_dir_id = 1;
                                            current_path_str = "/".to_string();
                                            "OK".to_string()
                                        }
                                    } else if target == "/" {
                                        current_dir_id = 1;
                                        current_path_str = "/".to_string();
                                        "OK".to_string()
                                    } else {
                                        // Nach unten navigieren
                                        // Wir suchen im aktuellen Ordner nach dem Namen
                                        match db.resolve_child_id(current_dir_id, target) {
                                            Ok(Some(id)) => {
                                                if let Ok(true) = db.is_directory(id) {
                                                    current_dir_id = id;

                                                    // String updaten
                                                    if current_path_str == "/" {
                                                        current_path_str = format!("/{}", target);
                                                    } else {
                                                        current_path_str = format!("{}/{}", current_path_str, target);
                                                    }
                                                    "OK".to_string()
                                                } else {
                                                    "Fehler: Das ist kein Ordner".to_string()
                                                }
                                            },
                                            Ok(None) => "Fehler: Ordner nicht gefunden".to_string(),
                                            Err(e) => format!("DB Fehler: {}", e),
                                        }
                                    }
                                },

                                "download" => {
                                    if let Some(filename) = args.get(0) {
                                        // 1. Datei suchen
                                        match db.resolve_child_id(current_dir_id, filename) {
                                            Ok(Some(id)) => {
                                                if let Ok(true) = db.is_directory(id) {
                                                    "Fehler: Das ist ein Ordner.".to_string()
                                                } else {
                                                    // 2. Daten laden
                                                    match db.get_file_content(id) {
                                                        Ok(data) => {
                                                            println!("Sende Download: {} ({} bytes)", filename, data.len());

                                                            // A. Header senden
                                                            let header = Packet {
                                                                header: Header { version: 1, request_id: 0, timestamp: 0, signature: vec![] },
                                                                payload: Payload::FileHeader {
                                                                    filename: filename.clone(),
                                                                    total_size: data.len() as u64
                                                                }
                                                            };
                                                            send_packet(socket, &header).await?;

                                                            // B. Daten senden (Chunk)
                                                            let chunk = Packet {
                                                                header: Header { version: 1, request_id: 0, timestamp: 0, signature: vec![] },
                                                                payload: Payload::FileChunk { offset: 0, data },
                                                            };
                                                            send_packet(socket, &chunk).await?;

                                                            // C. Abschluss-Nachricht für den Text-Stream
                                                            format!("Download von '{}' gestartet.", filename)
                                                        },
                                                        Err(e) => format!("DB Lesefehler: {}", e),
                                                    }
                                                }
                                            },
                                            Ok(None) => "Datei nicht gefunden.".to_string(),
                                            Err(e) => format!("DB Fehler: {}", e),
                                        }
                                    } else {
                                        "Usage: download <filename>".to_string()
                                    }
                                },

                                "cat" => {
                                    if let Some(filename) = args.get(0) {
                                        // ID der Datei finden
                                        match db.resolve_child_id(current_dir_id, filename) {
                                            Ok(Some(id)) => {
                                                // Inhalt holen
                                                match db.get_file_content(id) {
                                                    Ok(data) => String::from_utf8_lossy(&data).to_string(),
                                                    Err(e) => format!("Fehler beim Lesen: {}", e),
                                                }
                                            },
                                            Ok(None) => "Datei nicht gefunden".to_string(),
                                            Err(e) => format!("DB Fehler: {}", e),
                                        }
                                    } else {
                                        "Usage: cat <filename>".to_string()
                                    }
                                },

                                "mkdir" => {
                                    if let Some(name) = args.get(0) {
                                        match db.create_dir(current_dir_id, name, &user_short_id) {
                                            Ok(_) => format!("Ordner '{}' erstellt.", name),
                                            Err(e) => format!("Fehler: {}", e),
                                        }
                                    } else {
                                        "Usage: mkdir <name>".to_string()
                                    }
                                },

                                _ => format!("Unbekannter Befehl: {}", cmd),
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

async fn send_packet(socket: &mut TcpStream, packet: &Packet) -> Result<(), Box<dyn std::error::Error>> {
    let bytes = bincode::serialize(packet)?;
    let len = bytes.len() as u32;
    socket.write_all(&len.to_be_bytes()).await?;
    socket.write_all(&bytes).await?;
    socket.flush().await?;
    Ok(())
}