mod identity;
use identity::IdentityManager;

use std::io::{self, Write};
use tokio::net::TcpStream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use gosp_core::{Packet, Header, Payload};
use ed25519_dalek::{Signer, VerifyingKey}; // SigningKey kommt aus identity
use std::path::Path;
use std::process::Command;
use std::fs;

// --- NEU: KRYPTO IMPORTS ---
use x25519_dalek::{EphemeralSecret, PublicKey};
use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce
};
use rand::thread_rng; // Für Nonces

use crossterm::{
    execute,
    style::{Color, Print, ResetColor, SetForegroundColor, SetAttribute, Attribute},
    terminal::SetTitle,
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // --- 0. SETUP ---
    execute!(io::stdout(), SetTitle("EKLAT UPLINK (SECURE)"))?;

    // --- 1. IDENTITÄT LADEN ---
    let identity_path = "identity.eklat";

    let signing_key = if Path::new(identity_path).exists() {
        match IdentityManager::load(identity_path) {
            Ok(k) => k,
            Err(e) => {
                println!("Login fehlgeschlagen: {}", e);
                return Ok(());
            }
        }
    } else {
        println!("Keine Identität gefunden.");
        print!("Möchtest du eine neue erstellen? (j/n): ");
        io::stdout().flush()?;
        let mut input = String::new();
        io::stdin().read_line(&mut input)?;

        if input.trim().to_lowercase() == "j" {
            IdentityManager::create_new(identity_path)?
        } else {
            return Ok(());
        }
    };

    let verifying_key: VerifyingKey = signing_key.verifying_key();
    let pub_key_bytes = verifying_key.to_bytes();
    let short_id = hex::encode(&pub_key_bytes[0..4]);

    println!("\nIdentität geladen. ID: {}...", short_id);
    println!("Initialisiere Eklat Uplink...");

    // VERBINDUNG
    let addr = "127.0.0.1:4444";
    let mut stream = TcpStream::connect(addr).await?;
    println!("Verbindung hergestellt. Starte Verschlüsselung...");

    // ==========================================
    // --- NEU: KEY EXCHANGE (HANDSHAKE) ---
    // ==========================================

    // 1. Client Key generieren
    let client_secret = EphemeralSecret::random_from_rng(thread_rng());
    let client_public = PublicKey::from(&client_secret);

    // 2. Client Hello senden (Plaintext)
    let client_hello = Packet {
        header: Header { version: 1, request_id: 0, timestamp: 0, signature: vec![] },
        payload: Payload::ClientHello { public_key: *client_public.as_bytes() },
    };
    send_packet_plain(&mut stream, &client_hello).await?;

    // 3. Server Hello empfangen (Plaintext)
    let len_buf = read_n_bytes(&mut stream, 4).await?;
    let len = u32::from_be_bytes(len_buf.try_into().unwrap()) as usize;
    let buffer = read_n_bytes(&mut stream, len).await?;
    let response: Packet = bincode::deserialize(&buffer)?;

    let server_public_bytes = match response.payload {
        Payload::ServerHello { public_key } => public_key,
        _ => return Err("Handshake Fehler: Server hat kein Hello gesendet.".into()),
    };

    // 4. Shared Secret berechnen
    let server_public = PublicKey::from(server_public_bytes);
    let shared_secret = client_secret.diffie_hellman(&server_public);

    // Cipher initialisieren
    let cipher_key = shared_secret.as_bytes();
    let cipher = Aes256Gcm::new(cipher_key.into());

    println!("✅ Sicherer Tunnel steht. Authentifizierung läuft...");

    // ==========================================
    // --- AB HIER ALLES VERSCHLÜSSELT ---
    // ==========================================

    // --- 2. AUTH LOOP ---
    loop {
        // WICHTIG: read_packet_encrypted statt read_n_bytes
        let packet = read_packet_encrypted(&mut stream, &cipher).await?;

        match packet.payload {
            Payload::AuthChallenge { nonce } => {
                let signature = signing_key.sign(&nonce);
                let resp = Packet {
                    header: Header { version: 1, request_id: 0, timestamp: 0, signature: vec![] },
                    payload: Payload::AuthResponse { public_key: verifying_key.to_bytes(), signed_nonce: signature.to_bytes().to_vec() },
                };
                // WICHTIG: send_packet_encrypted
                send_packet_encrypted(&mut stream, &resp, &cipher).await?;
            },
            Payload::Ok => {
                println!("Zugriff autorisiert.\n");
                break;
            },
            _ => {}
        }
    }

    // --- 3. DIE EKLAT SHELL ---
    let mut current_path = "/".to_string();

    loop {
        // PROMPT
        execute!(
            io::stdout(),
            SetForegroundColor(Color::White), Print("┌──("),
            SetForegroundColor(Color::Red), SetAttribute(Attribute::Bold), Print("root@eklat"),
            SetAttribute(Attribute::Reset), SetForegroundColor(Color::White), Print(")-["),
            SetForegroundColor(Color::Cyan), Print(&current_path),
            SetForegroundColor(Color::White), Print("]\n"),
            SetForegroundColor(Color::White), Print("└─"),
            SetForegroundColor(Color::Red), SetAttribute(Attribute::Bold), Print("# "),
            ResetColor
        )?;
        io::stdout().flush()?;

        let mut input = String::new();
        io::stdin().read_line(&mut input)?;
        let raw_input = input.trim();

        if raw_input.is_empty() { continue; }
        if raw_input == "exit" { break; }

        let commands: Vec<&str> = raw_input.split("&&").collect();

        for cmd_segment in commands {
            let clean_cmd = cmd_segment.trim();
            if clean_cmd.is_empty() { continue; }

            // Wir geben 'cipher' mit an die Funktion!
            let success = handle_single_command(clean_cmd, &mut stream, &cipher, &mut current_path).await?;

            if !success {
                execute!(io::stdout(), SetForegroundColor(Color::Red))?;
                println!("! Kette unterbrochen.");
                execute!(io::stdout(), ResetColor)?;
                break;
            }
        }
    }

    Ok(())
}

// --- LOGIK FUNKTION (Jetzt mit Encryption) ---
async fn handle_single_command(
    input_line: &str,
    stream: &mut TcpStream,
    cipher: &Aes256Gcm, // <--- NEU: Cipher muss durchgereicht werden
    current_path: &mut String
) -> Result<bool, Box<dyn std::error::Error>> {

    // 1. LOKALE COMMAND BRIDGE
    if input_line.starts_with('!') {
        let local_cmd_str = &input_line[1..];
        let parts: Vec<&str> = local_cmd_str.split_whitespace().collect();
        if let Some(exe) = parts.get(0) {
            let args = &parts[1..];
            match Command::new(exe).args(args).output() {
                Ok(output) => {
                    io::stdout().write_all(&output.stdout)?;
                    io::stderr().write_all(&output.stderr)?;
                    return Ok(output.status.success());
                },
                Err(e) => {
                    println!("Fehler: {}", e);
                    return Ok(false);
                },
            }
        }
        return Ok(true);
    }

    // 2. NETZWERK BEFEHLE
    let parts: Vec<&str> = input_line.split_whitespace().collect();
    if parts.is_empty() { return Ok(true); }

    let cmd = parts[0].to_string();
    let args: Vec<String> = parts[1..].iter().map(|s| s.to_string()).collect();

    if cmd == "upload" {
        if let Some(path_str) = args.get(0) {
            let path = Path::new(path_str);
            if !path.exists() {
                println!("Fehler: Pfad nicht gefunden: {:?}", path);
                return Ok(false);
            }
            // Auch hier Cipher durchreichen
            let success = upload_recursive(stream, cipher, path, path.parent()).await?;
            return Ok(success);
        } else {
            println!("Usage: upload <path>");
            return Ok(false);
        }
    }

    // Command senden (Verschlüsselt)
    let packet = Packet {
        header: Header { version: 1, request_id: 2, timestamp: 0, signature: vec![] },
        payload: Payload::CommandRequest { cmd: cmd.clone(), args: args.clone() },
    };
    send_packet_encrypted(stream, &packet, cipher).await?;

    // Antwort empfangen (Verschlüsselt)
    let mut remote_success = true;
    let mut download_file: Option<std::fs::File> = None;
    let mut download_path: String = String::new();

    loop {
        // Encrypted Read
        let response = match read_packet_encrypted(stream, cipher).await {
            Ok(p) => p,
            Err(e) => {
                println!("Verbindungsfehler: {}", e);
                return Ok(false);
            }
        };

        match response.payload {
            Payload::StreamChunk { data, is_last, .. } => {
                let text = String::from_utf8_lossy(&data);
                if download_file.is_none() {
                    print!("{}", text);
                    io::stdout().flush()?;
                } else {
                    println!("Status: {}", text.trim());
                }
                if is_last {
                    if !text.ends_with('\n') && download_file.is_none() { println!(); }
                    break;
                }
            },
            Payload::FileHeader { filename, total_size } => {
                println!("Empfange Datei: {} ({} Bytes)", filename, total_size);
                let local_path = Path::new(&filename);
                match std::fs::File::create(&local_path) {
                    Ok(f) => {
                        download_file = Some(f);
                        download_path = filename;
                    },
                    Err(e) => println!("Fehler Dateierstellung: {}", e),
                }
            },
            Payload::FileChunk { data, .. } => {
                if let Some(ref mut file) = download_file {
                    if let Err(e) = file.write_all(&data) {
                        println!("Fehler beim Schreiben: {}", e);
                    }
                }
            },
            Payload::Error { message, .. } => {
                println!("Remote Fehler: {}", message);
                remote_success = false;
                break;
            },
            Payload::Ok => break,
            _ => break,
        }
    }

    if download_file.is_some() {
        println!("Download abgeschlossen: {}", download_path);
    }

    // Pfad Kosmetik
    if remote_success && cmd == "cd" {
        if let Some(target) = args.get(0) {
            if target == ".." {
                let end = current_path.rfind('/').unwrap_or(0);
                *current_path = if end == 0 { "/".to_string() } else { current_path[..end].to_string() };
            } else {
                if *current_path == "/" {
                    *current_path = format!("/{}", target);
                } else {
                    *current_path = format!("{}/{}", current_path, target);
                }
            }
        } else {
            *current_path = "/".to_string();
        }
    }

    Ok(remote_success)
}

fn upload_recursive<'a>(
    stream: &'a mut TcpStream,
    cipher: &'a Aes256Gcm, // <--- Cipher
    path: &'a Path,
    base: Option<&'a Path>
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<bool, Box<dyn std::error::Error>>> + 'a>> {

    Box::pin(async move {
        if path.is_dir() {
            let entries = match fs::read_dir(path) {
                Ok(e) => e,
                Err(e) => { println!("Read dir error: {}", e); return Ok(false); }
            };
            for entry in entries {
                let entry = entry?;
                // Rekursion: Cipher weitergeben
                if !upload_recursive(stream, cipher, &entry.path(), base).await? {
                    return Ok(false);
                }
            }
        } else {
            let filename = if let Some(base_path) = base {
                path.strip_prefix(base_path).unwrap_or(path).to_string_lossy().to_string()
            } else {
                path.file_name().unwrap().to_string_lossy().to_string()
            };
            println!("Sende: {}", filename);
            if let Err(e) = send_file_data(stream, cipher, path, filename).await {
                println!("Upload Fehler {:?}: {}", path, e);
                return Ok(false);
            }
        }
        Ok(true)
    })
}

async fn send_file_data(
    stream: &mut TcpStream,
    cipher: &Aes256Gcm, // <--- Cipher
    local_path: &Path,
    remote_filename: String
) -> Result<(), Box<dyn std::error::Error>> {

    let data = fs::read(local_path)?;

    // 1. Header (Encrypted)
    let header = Packet {
        header: Header { version: 1, request_id: 3, timestamp: 0, signature: vec![] },
        payload: Payload::FileHeader { filename: remote_filename, total_size: data.len() as u64 }
    };
    send_packet_encrypted(stream, &header, cipher).await?;

    // 2. Data (Encrypted)
    let chunk = Packet {
        header: Header { version: 1, request_id: 3, timestamp: 0, signature: vec![] },
        payload: Payload::FileChunk { offset: 0, data },
    };
    send_packet_encrypted(stream, &chunk, cipher).await?;

    // 3. Warten auf Bestätigung (Encrypted Read)
    let response = read_packet_encrypted(stream, cipher).await?;
    match response.payload {
        Payload::StreamChunk { data, .. } => {
            println!("Server: {}", String::from_utf8_lossy(&data).trim());
        },
        Payload::Error { message, .. } => println!("Server Fehler: {}", message),
        _ => {}
    }

    Ok(())
}

// ==========================================
// --- NEUE HELPER FUNKTIONEN (ENCRYPTION) ---
// ==========================================

async fn send_packet_encrypted(
    stream: &mut TcpStream,
    packet: &Packet,
    cipher: &Aes256Gcm
) -> Result<(), Box<dyn std::error::Error>> {
    let plain_data = bincode::serialize(packet)?;

    // Neue Nonce für jedes Paket!
    let nonce = Aes256Gcm::generate_nonce(&mut thread_rng());
    let ciphertext = cipher.encrypt(&nonce, plain_data.as_ref())
        .map_err(|_| "Encryption failed")?;

    // Format: [Nonce 12B] [Length 4B] [Ciphertext]
    stream.write_all(&nonce).await?;
    let len = ciphertext.len() as u32;
    stream.write_all(&len.to_be_bytes()).await?;
    stream.write_all(&ciphertext).await?;
    stream.flush().await?;

    Ok(())
}

async fn read_packet_encrypted(
    stream: &mut TcpStream,
    cipher: &Aes256Gcm
) -> Result<Packet, Box<dyn std::error::Error>> {
    // 1. Nonce lesen
    let mut nonce_bytes = [0u8; 12];
    stream.read_exact(&mut nonce_bytes).await?;
    let nonce = Nonce::from_slice(&nonce_bytes);

    // 2. Länge lesen
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;

    // 3. Ciphertext lesen
    let mut buffer = vec![0u8; len];
    stream.read_exact(&mut buffer).await?;

    // 4. Decrypt
    let plaintext = cipher.decrypt(nonce, buffer.as_ref())
        .map_err(|_| "Decryption failed (Possible attack!)")?;

    let packet: Packet = bincode::deserialize(&plaintext)?;
    Ok(packet)
}

// Alter send_packet, umbenannt für Klartext-Handshake
async fn send_packet_plain(stream: &mut TcpStream, packet: &Packet) -> Result<(), Box<dyn std::error::Error>> {
    let bytes = bincode::serialize(packet)?;
    let len = bytes.len() as u32;
    stream.write_all(&len.to_be_bytes()).await?;
    stream.write_all(&bytes).await?;
    stream.flush().await?;
    Ok(())
}

async fn read_n_bytes(stream: &mut TcpStream, n: usize) -> Result<Vec<u8>, std::io::Error> {
    let mut buf = vec![0u8; n];
    stream.read_exact(&mut buf).await?;
    Ok(buf)
}