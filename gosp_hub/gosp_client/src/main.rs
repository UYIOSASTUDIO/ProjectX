mod identity;
use identity::IdentityManager;

use std::io::{self, Write, Read}; // Read hinzugefügt
use tokio::net::TcpStream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use gosp_core::{Packet, Header, Payload};
use ed25519_dalek::{Signer, VerifyingKey};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::fs::{self, File}; // File hinzugefügt

use x25519_dalek::{EphemeralSecret, PublicKey};
use aes_gcm::{
    aead::{Aead, KeyInit, AeadCore},
    Aes256Gcm, Nonce
};
use rand::thread_rng;

use crossterm::{
    execute,
    style::{Color, Print, ResetColor, SetForegroundColor, SetAttribute, Attribute},
    terminal::SetTitle,
};

use std::sync::{Arc, atomic::{AtomicBool, Ordering}};
use std::thread;
use std::time::Duration;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // --- 0. SETUP ---
    execute!(io::stdout(), SetTitle("EKLAT UPLINK (SECURE)"))?;

    // --- 1. SYSTEM PFAD LADEN ---
    let app_dir = get_app_dir()?;
    let identity_path = app_dir.join("identity.eklat");

    // --- 2. IDENTITÄT LADEN ---
    let signing_key = if identity_path.exists() {
        // Wir müssen den Pfad in einen String umwandeln für den IdentityManager
        match IdentityManager::load(identity_path.to_str().unwrap()) {
            Ok(k) => k,
            Err(e) => {
                println!("Login fehlgeschlagen: {}", e);
                return Ok(());
            }
        }
    } else {
        println!("Keine Identität gefunden unter: {:?}", identity_path);
        print!("Möchtest du eine neue Identität erstellen? (j/n): ");
        io::stdout().flush()?;
        let mut input = String::new();
        io::stdin().read_line(&mut input)?;

        if input.trim().to_lowercase() == "j" {
            IdentityManager::create_new(identity_path.to_str().unwrap())?
        } else {
            return Ok(());
        }
    };

    let verifying_key: VerifyingKey = signing_key.verifying_key();
    let pub_key_bytes = verifying_key.to_bytes();
    let short_id = hex::encode(&pub_key_bytes[0..4]);

    println!("\nIdentität geladen. ID: {}...", short_id);
    println!("Initialisiere Eklat Uplink...");

    // BOOT SEQUENZ
    println!("\nINITIALISIERE EKLAT UPLINK PROTOKOLL v1.0");
    show_loading_animation("Prüfe Integrität der lokalen Schlüssel", 800).await;
    show_loading_animation("Suche Global Hub Node", 600).await;

    // VERBINDUNG
    let addr = "127.0.0.1:4444";
    let mut stream = TcpStream::connect(addr).await?;

    show_loading_animation("Handshake & Diffie-Hellman Exchange", 1200).await;

    // ==========================================
    // --- KEY EXCHANGE (HANDSHAKE) ---
    // ==========================================

    let client_secret = EphemeralSecret::random_from_rng(thread_rng());
    let client_public = PublicKey::from(&client_secret);

    let client_hello = Packet {
        header: Header { version: 1, request_id: 0, timestamp: 0, signature: vec![] },
        payload: Payload::ClientHello { public_key: *client_public.as_bytes() },
    };
    send_packet_plain(&mut stream, &client_hello).await?;

    let len_buf = read_n_bytes(&mut stream, 4).await?;
    let len = u32::from_be_bytes(len_buf.try_into().unwrap()) as usize;
    let buffer = read_n_bytes(&mut stream, len).await?;
    let response: Packet = bincode::deserialize(&buffer)?;

    let server_public_bytes = match response.payload {
        Payload::ServerHello { public_key } => public_key,
        _ => return Err("Handshake Fehler: Server hat kein Hello gesendet.".into()),
    };

    let server_public = PublicKey::from(server_public_bytes);
    let shared_secret = client_secret.diffie_hellman(&server_public);

    let cipher_key = shared_secret.as_bytes();
    let cipher = Aes256Gcm::new(cipher_key.into());

    println!("Sicherer Tunnel steht. Authentifizierung läuft...");

    // ==========================================
    // --- AB HIER ALLES VERSCHLÜSSELT ---
    // ==========================================

    let mut username: String;

    // --- 2. AUTH LOOP ---
    loop {
        let packet = read_packet_encrypted(&mut stream, &cipher).await?;

        match packet.payload {
            Payload::AuthChallenge { nonce } => {
                let signature = signing_key.sign(&nonce);
                let resp = Packet {
                    header: Header { version: 1, request_id: 0, timestamp: 0, signature: vec![] },
                    payload: Payload::AuthResponse { public_key: verifying_key.to_bytes(), signed_nonce: signature.to_bytes().to_vec() },
                };
                send_packet_encrypted(&mut stream, &resp, &cipher).await?;
            },
            Payload::LoginSuccess { username: u } => {
                username = u;
                println!("Zugriff autorisiert.\n");
                break;
            },
            Payload::Ok => {
                username = "root".to_string();
                println!("Zugriff autorisiert (Legacy Mode).\n");
                break;
            },
            Payload::Error { message, .. } => {
                return Err(format!("Login vom Server abgelehnt: {}", message).into());
            }
            _ => {}
        }
    }

    println!("Login erfolgreich als '{}'!", username);
    println!("Tippe 'help' für Befehle.");

    // --- P2P STORAGE SETUP ---
    let p2p_folder = load_or_setup_p2p_folder();

    if let Some(ref path) = p2p_folder {
        println!("P2P Node Aktiv: {:?}", path);

        let my_files = get_shared_files(path);
        if !my_files.is_empty() {
            println!("Sende Manifest ({} Dateien)...", my_files.len());
            let manifest_packet = Packet {
                header: Header { version: 1, request_id: 0, timestamp: 0, signature: vec![] },
                payload: Payload::ClientManifest { files: my_files }
            };
            send_packet_encrypted(&mut stream, &manifest_packet, &cipher).await?;
        }
    } else {
        println!("Passive Mode (Keine Dateien freigegeben).");
    }
    // -------------------------

    let mut current_path = format!("/users/{}", username);

    loop {
        // PROMPT
        execute!(
            io::stdout(),
            SetForegroundColor(Color::White), Print("┌──("),
            SetForegroundColor(Color::Red), SetAttribute(Attribute::Bold), Print(format!("{}@eklat", username)),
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

            let success = handle_single_command(
                clean_cmd,
                &mut stream,
                &cipher,
                &mut current_path,
                &mut username,
                &p2p_folder
            ).await?;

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

async fn handle_single_command(
    input_line: &str,
    stream: &mut TcpStream,
    cipher: &Aes256Gcm,
    current_path: &mut String,
    current_username: &mut String,
    p2p_folder: &Option<std::path::PathBuf>
) -> Result<bool, Box<dyn std::error::Error>> {

    // 1. LOKALE COMMAND BRIDGE (!cmd)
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

    // 2. INPUT PARSING
    let parts: Vec<&str> = input_line.split_whitespace().collect();
    if parts.is_empty() { return Ok(true); }

    let cmd = parts[0].to_string();
    let args: Vec<String> = parts[1..].iter().map(|s| s.to_string()).collect();

    // 3. SPEZIALFALL: UPLOAD (Recursive Logic)
    if cmd == "upload" {
        if let Some(path_str) = args.get(0) {
            let path = Path::new(path_str);
            if !path.exists() {
                println!("Fehler: Pfad nicht gefunden: {:?}", path);
                return Ok(false);
            }
            // Upload hat eigene Loop-Logik, daher rufen wir es direkt auf
            let success = upload_recursive(stream, cipher, path, path.parent()).await?;
            return Ok(success);
        } else {
            println!("Usage: upload <path>");
            return Ok(false);
        }
    }

    // 4. COMMAND SENDEN
    let packet = Packet {
        header: Header { version: 1, request_id: 2, timestamp: 0, signature: vec![] },
        payload: Payload::CommandRequest { cmd: cmd.clone(), args: args.clone() },
    };
    send_packet_encrypted(stream, &packet, cipher).await?;

    let mut remote_success = true;
    let mut download_file: Option<std::fs::File> = None;
    let mut download_path: String = String::new();

    // 5. ANTWORT LOOP (MIT SPINNER)
    loop {
        // --- SPINNER START ---
        // Wir zeigen den Spinner nur, wenn wir keine Datei downloaden und es ein Befehl ist, der dauern kann
        let show_spinner = (cmd == "search" || cmd == "grep") && download_file.is_none();
        let loading = Arc::new(AtomicBool::new(true));
        let loading_clone = loading.clone();

        if show_spinner {
            thread::spawn(move || {
                let frames = vec!["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"]; // Braille Dots
                let mut i = 0;
                while loading_clone.load(Ordering::SeqCst) {
                    print!("\rRunning Task... {} ", frames[i % frames.len()]);
                    io::stdout().flush().unwrap();
                    thread::sleep(Duration::from_millis(80));
                    i += 1;
                }
                // Zeile löschen wenn fertig
                print!("\r\x1b[K");
                io::stdout().flush().unwrap();
            });
        }
        // --- SPINNER END ---

        // Auf Server warten (Blockiert hier)
        let response_result = read_packet_encrypted(stream, cipher).await;

        // --- SPINNER STOP ---
        loading.store(false, Ordering::SeqCst);
        if show_spinner {
            // Kurze Synchronisations-Pause, damit der Thread sicher die Zeile löscht
            thread::sleep(Duration::from_millis(50));
            // Sicherstellen, dass Cursor am Zeilenanfang ist
            print!("\r");
        }

        let response = match response_result {
            Ok(p) => p,
            Err(e) => {
                println!("Verbindungsfehler: {}", e);
                return Ok(false);
            }
        };

        match response.payload {
            // P2P FILE REQUEST (Jemand will was von uns)
            Payload::P2PFileRequest { filename, request_token } => {
                println!("P2P Anfrage erhalten für: {}", filename);
                if let Some(ref base_path) = p2p_folder {
                    match read_safe_file(base_path, &filename) {
                        Ok(data) => {
                            println!("   >> Sende Datei ({} Bytes)...", data.len());
                            let resp = Packet {
                                header: Header { version: 1, request_id: 0, timestamp: 0, signature: vec![] },
                                payload: Payload::P2PFileResponse { request_token, data }
                            };
                            send_packet_encrypted(stream, &resp, cipher).await?;
                        },
                        Err(e) => {
                            println!("   !! Blockiert/Fehler: {}", e);
                            send_error(stream, cipher, &format!("P2P Fehler: {}", e)).await?;
                        }
                    }
                } else {
                    println!("   !! Fehler: P2P ist deaktiviert.");
                    send_error(stream, cipher, "User hat P2P deaktiviert.").await?;
                }
            },

            // TEXT ANTWORT (Stream)
            Payload::StreamChunk { data, is_last, .. } => {
                let text = String::from_utf8_lossy(&data);

                // Check auf Username-Änderung (Register/Login)
                if (cmd == "register" || cmd == "rename") && !args.is_empty() {
                    let response_lower = text.to_lowercase();
                    if !response_lower.starts_with("fehler") && !response_lower.starts_with("err") {
                        // Wenn der Server "Willkommen" oder "Erfolg" sagt, übernehmen wir den Namen
                        if response_lower.contains("willkommen") || response_lower.contains("erfolg") {
                            *current_username = args[0].clone();
                            // Reset Pfad auf User Home, wenn wir uns gerade registriert haben
                            if cmd == "register" {
                                *current_path = format!("/users/{}", current_username);
                            }
                        }
                    }
                }

                if download_file.is_none() {
                    print!("{}", text);
                    io::stdout().flush()?;
                } else {
                    println!("Status: {}", text.trim());
                }

                if is_last {
                    // Zeilenumbruch am Ende, falls der Text keinen hat
                    if !text.ends_with('\n') && download_file.is_none() { println!(); }
                    break;
                }
            },

            // DATEI DOWNLOAD HEADER
            Payload::FileHeader { filename, total_size, description, tags } => {
                println!("Empfange Datei: {} ({} Bytes)", filename, total_size);
                println!("Info: {} | Tags: {}", description, tags);

                let local_path = Path::new(&filename);
                match std::fs::File::create(&local_path) {
                    Ok(f) => {
                        download_file = Some(f);
                        download_path = filename;
                    },
                    Err(e) => println!("Fehler Dateierstellung: {}", e),
                }
            },

            // DATEI INHALT
            Payload::FileChunk { data, .. } => {
                if let Some(ref mut file) = download_file {
                    if let Err(e) = file.write_all(&data) {
                        println!("Fehler beim Schreiben: {}", e);
                    }
                }
            },

            // FEHLER VOM SERVER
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

    // 6. INTELLIGENTES PFAD UPDATE (Smart CD)
    if remote_success && cmd == "cd" {
        // Welches Ziel hat der User eingegeben? (Default: Root)
        let target = args.get(0).map(|s| s.as_str()).unwrap_or("/");

        // Wir nutzen die neue Funktion, um den Pfad sauber zu berechnen
        // Das entfernt automatisch "..", "//" und unnötigen Ballast.
        *current_path = normalize_path(current_path, target);
    }

    Ok(remote_success)
}

fn upload_recursive<'a>(
    stream: &'a mut TcpStream,
    cipher: &'a Aes256Gcm,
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
    cipher: &Aes256Gcm,
    local_path: &Path,
    remote_filename: String
) -> Result<(), Box<dyn std::error::Error>> {

    let data = fs::read(local_path)?;

    print!("Beschreibung für '{}': ", remote_filename);
    io::stdout().flush()?;
    let mut description = String::new();
    io::stdin().read_line(&mut description)?;

    print!("Tags (z.B. #finance #leak): ");
    io::stdout().flush()?;
    let mut tags = String::new();
    io::stdin().read_line(&mut tags)?;

    let header = Packet {
        header: Header { version: 1, request_id: 3, timestamp: 0, signature: vec![] },
        payload: Payload::FileHeader {
            filename: remote_filename,
            total_size: data.len() as u64,
            description: description.trim().to_string(),
            tags: tags.trim().to_string()
        }
    };
    send_packet_encrypted(stream, &header, cipher).await?;

    let chunk = Packet {
        header: Header { version: 1, request_id: 3, timestamp: 0, signature: vec![] },
        payload: Payload::FileChunk { offset: 0, data },
    };
    send_packet_encrypted(stream, &chunk, cipher).await?;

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
// --- CONFIG & P2P STORAGE MANAGER ---
// ==========================================

const CONFIG_FILE: &str = "node.conf";

// Lädt den Pfad oder fragt den User, falls noch nicht konfiguriert
// Lädt den Pfad oder fragt den User, falls noch nicht konfiguriert
fn load_or_setup_p2p_folder() -> Option<PathBuf> {
    // System Ordner holen
    let app_dir = match get_app_dir() {
        Ok(p) => p,
        Err(_) => return None,
    };
    let config_path = app_dir.join("node.conf");

    // 1. Versuch: Config lesen
    if let Ok(mut file) = File::open(&config_path) {
        let mut path_str = String::new();
        if file.read_to_string(&mut path_str).is_ok() {
            let clean_path = path_str.trim();
            if clean_path.is_empty() || clean_path == "DISABLED" {
                return None;
            }
            let path = PathBuf::from(clean_path);
            if path.exists() && path.is_dir() {
                // Pfad existiert und ist gültig
                return Some(std::fs::canonicalize(path).unwrap());
            } else {
                println!("⚠️ Konfigurierter Pfad existiert nicht mehr. Setup erforderlich.");
            }
        }
    }

    // 2. Setup Dialog
    println!("\n--- P2P NODE SETUP ---");
    println!("Möchtest du einen lokalen Ordner für das Netzwerk freigeben?");
    println!("Falls ja, gib den absoluten Pfad ein (z.B. /Users/Name/Leaks).");
    println!("Falls nein, drücke einfach ENTER.");

    print!("Pfad: ");
    io::stdout().flush().unwrap();
    let mut input = String::new();
    io::stdin().read_line(&mut input).unwrap();
    let input = input.trim();

    if input.is_empty() {
        // User will nicht teilen
        let _ = std::fs::write(&config_path, "DISABLED");
        println!("OK. P2P Modus deaktiviert (Nur Download).");
        return None;
    }

    let path = Path::new(input);
    if !path.exists() {
        println!("Fehler: Pfad existiert nicht. P2P deaktiviert.");
        return None;
    }
    if !path.is_dir() {
        println!("Fehler: Pfad ist kein Ordner. P2P deaktiviert.");
        return None;
    }

    // Pfad speichern
    if let Ok(abs_path) = std::fs::canonicalize(path) {
        let abs_str = abs_path.to_string_lossy();
        if let Err(e) = std::fs::write(&config_path, abs_str.as_bytes()) {
            println!("Konnte Config nicht speichern: {}", e);
        } else {
            println!("✅ Konfiguration gespeichert in: {:?}", config_path);
        }
        return Some(abs_path);
    }

    None
}

// Dateien auflisten (Benötigt jetzt den dynamischen Pfad)
fn get_shared_files(base_path: &Path) -> Vec<String> {
    let mut files = Vec::new();
    if let Ok(entries) = std::fs::read_dir(base_path) {
        for entry in entries {
            if let Ok(entry) = entry {
                let path = entry.path();
                if path.is_file() {
                    // Versteckte Dateien (starten mit .) ignorieren
                    if let Some(name) = path.file_name() {
                        let name_str = name.to_string_lossy().to_string();
                        if !name_str.starts_with('.') {
                            files.push(name_str);
                        }
                    }
                }
            }
        }
    }
    files
}

// BULLETPROOF READ
fn read_safe_file(base_path: &Path, filename: &str) -> Result<Vec<u8>, String> {
    // Ziel konstruieren
    let target_path = base_path.join(filename);

    // Auflösen
    let canonical_target = match std::fs::canonicalize(&target_path) {
        Ok(p) => p,
        Err(_) => return Err("Datei nicht gefunden.".into()),
    };

    // SECURITY CHECK: Ausbruchsversuch?
    if !canonical_target.starts_with(base_path) {
        return Err("SECURITY ALERT: Path Traversal detected.".into());
    }

    match std::fs::read(canonical_target) {
        Ok(data) => Ok(data),
        Err(e) => Err(format!("IO Error: {}", e)),
    }
}

// ==========================================
// --- HELPER FUNKTIONEN (ENCRYPTION) ---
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
    let mut nonce_bytes = [0u8; 12];
    stream.read_exact(&mut nonce_bytes).await?;
    let nonce = Nonce::from_slice(&nonce_bytes);

    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;

    let mut buffer = vec![0u8; len];
    stream.read_exact(&mut buffer).await?;

    let plaintext = cipher.decrypt(nonce, buffer.as_ref())
        .map_err(|_| "Decryption failed (Possible attack!)")?;

    let packet: Packet = bincode::deserialize(&plaintext)?;
    Ok(packet)
}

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

// Neue Helper Funktion für den Client (fehlte vorher)
async fn send_error(stream: &mut TcpStream, cipher: &Aes256Gcm, text: &str) -> Result<(), Box<dyn std::error::Error>> {
    let packet = Packet {
        header: Header { version: 1, request_id: 0, timestamp: 0, signature: vec![] },
        payload: Payload::Error { code: 500, message: text.to_string() },
    };
    send_packet_encrypted(stream, &packet, cipher).await
}

async fn show_loading_animation(text: &str, duration_ms: u64) {
    let frames = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
    let start = std::time::Instant::now();
    let mut i = 0;

    while start.elapsed().as_millis() < duration_ms as u128 {
        print!("\r{} {}...", frames[i % frames.len()], text);
        io::stdout().flush().unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        i += 1;
    }
    println!("\r{}... FERTIG   ", text);
}

// ==========================================
// --- SYSTEM PFAD MANAGER ---
// ==========================================

fn get_app_dir() -> std::io::Result<PathBuf> {
    // 1. Home Verzeichnis finden (Mac/Linux: $HOME, Windows: %USERPROFILE%)
    let home = std::env::var("HOME").or_else(|_| std::env::var("USERPROFILE"))
        .map_err(|_| std::io::Error::new(io::ErrorKind::NotFound, "Konnte Home-Verzeichnis nicht finden."))?;

    // 2. .eklat Ordner anhängen
    let path = PathBuf::from(home).join(".eklat");

    // 3. Erstellen falls nicht existent
    if !path.exists() {
        std::fs::create_dir_all(&path)?;
        println!("⚙️  System-Ordner erstellt: {:?}", path);
    }

    Ok(path)
}

// Pfad logisch auflösen (Client-Side)
fn normalize_path(current: &str, target: &str) -> String {
    // 1. Wenn Ziel absolut ist, resetten wir den Stack
    let mut stack: Vec<&str> = if target.starts_with('/') {
        Vec::new()
    } else {
        current.split('/').filter(|s| !s.is_empty()).collect()
    };

    // 2. Navigation verarbeiten
    for part in target.split('/') {
        if part.is_empty() || part == "." { continue; }
        if part == ".." {
            stack.pop(); // Zurück
        } else {
            stack.push(part); // Rein
        }
    }

    // 3. String bauen
    if stack.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", stack.join("/"))
    }
}