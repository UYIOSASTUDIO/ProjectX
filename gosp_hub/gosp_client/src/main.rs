mod identity; // <--- Das Modul importieren
use identity::IdentityManager;

use std::io::{self, Write};
use tokio::net::TcpStream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use gosp_core::{Packet, Header, Payload};
use ed25519_dalek::{SigningKey, VerifyingKey, Signer};
// use rand ... (Brauchen wir hier nicht mehr direkt)
use std::path::Path;
use std::process::Command;
use std::fs;

// Styling
use crossterm::{
    execute,
    style::{Color, Print, ResetColor, SetForegroundColor, SetAttribute, Attribute},
    terminal::SetTitle,
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // --- 0. SETUP ---
    execute!(io::stdout(), SetTitle("EKLAT UPLINK"))?;

    // --- 1. IDENTITÄT LADEN ODER ERSTELLEN ---
    let identity_path = "identity.eklat"; // Später Pfad zum USB Stick

    let signing_key = if Path::new(identity_path).exists() {
        // Login Versuch
        match IdentityManager::load(identity_path) {
            Ok(k) => k,
            Err(e) => {
                println!("Login fehlgeschlagen: {}", e);
                return Ok(());
            }
        }
    } else {
        // Registrierung
        println!("Keine Identität gefunden.");
        print!("Möchtest du eine neue erstellen? (j/n): ");
        io::stdout().flush()?;
        let mut input = String::new();
        io::stdin().read_line(&mut input)?;

        if input.trim().to_lowercase() == "j" {
            IdentityManager::create_new(identity_path)?
        } else {
            println!("Abbruch.");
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

    println!("Verbindung zu Eklat Core hergestellt.");

    // --- 2. AUTH LOOP ---
    loop {
        let len_buf = read_n_bytes(&mut stream, 4).await?;
        let len = u32::from_be_bytes(len_buf.try_into().unwrap()) as usize;
        let buffer = read_n_bytes(&mut stream, len).await?;
        let packet: Packet = bincode::deserialize(&buffer)?;

        match packet.payload {
            Payload::AuthChallenge { nonce } => {
                let signature = signing_key.sign(&nonce);
                let resp = Packet {
                    header: Header { version: 1, request_id: 0, timestamp: 0, signature: vec![] },
                    payload: Payload::AuthResponse { public_key: verifying_key.to_bytes(), signed_nonce: signature.to_bytes().to_vec() },
                };
                send_packet(&mut stream, &resp).await?;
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
        // PROMPT ZEICHNEN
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

        // INPUT LESEN
        let mut input = String::new();
        io::stdin().read_line(&mut input)?;
        let raw_input = input.trim();

        if raw_input.is_empty() { continue; }
        if raw_input == "exit" { break; }

        // --- NEU: SPLITTING LOGIK FÜR && ---
        // Wir teilen den Input am "&&"
        let commands: Vec<&str> = raw_input.split("&&").collect();

        for cmd_segment in commands {
            let clean_cmd = cmd_segment.trim();
            if clean_cmd.is_empty() { continue; }

            // Wir rufen die Hilfsfunktion auf.
            // Wenn sie false zurückgibt (Fehler), brechen wir die Kette ab via 'break'.
            let success = handle_single_command(clean_cmd, &mut stream, &mut current_path).await?;

            if !success {
                // Optional: Rote Warnung, dass die Kette gestoppt wurde
                execute!(io::stdout(), SetForegroundColor(Color::Red))?;
                println!("! Kette unterbrochen aufgrund eines Fehlers.");
                execute!(io::stdout(), ResetColor)?;
                break;
            }
        }
    }

    Ok(())
}

// --- NEU: DIESE FUNKTION ENTHÄLT JETZT DIE LOGIK ---
// Gibt 'true' zurück bei Erfolg, 'false' bei Fehler (damit && stoppen kann)
async fn handle_single_command(
    input_line: &str,
    stream: &mut TcpStream,
    current_path: &mut String
) -> Result<bool, Box<dyn std::error::Error>> {

    // 1. LOKALE COMMAND BRIDGE (!)
    if input_line.starts_with('!') {
        let local_cmd_str = &input_line[1..];
        println!("LOKAL: {}", local_cmd_str);
        // ... (Dieser Teil bleibt exakt wie vorher) ...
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
                    println!("Fehler bei lokaler Ausführung: {}", e);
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

    // --- NEUE UPLOAD LOGIK ---
    if cmd == "upload" {
        if let Some(path_str) = args.get(0) {
            let path = Path::new(path_str);

            if !path.exists() {
                println!("Fehler: Lokaler Pfad nicht gefunden: {:?}", path);
                return Ok(false);
            }

            println!("Starte Upload für: {:?}", path);

            // Wir rufen eine rekursive Funktion auf, die File oder Ordner handhaben kann
            // base_path ist wichtig, um relative Pfade für den Server zu berechnen
            let success = upload_recursive(stream, path, path.parent()).await?;

            if !success {
                println!("Upload fehlgeschlagen.");
                return Ok(false);
            } else {
                println!("Upload abgeschlossen.");
                // Upload ist client-seitig fertig, wir warten hier nicht auf eine "Gesamt-Bestätigung",
                // da wir pro Datei Packets senden.
                return Ok(true);
            }
        } else {
            println!("Usage: upload <pfad_zur_datei_oder_ordner>");
            return Ok(false);
        }
    }

    // --- NORMALE BEFEHLE (cd, ls, mkdir, etc.) ---
    let packet = Packet {
        header: Header { version: 1, request_id: 2, timestamp: 0, signature: vec![] },
        payload: Payload::CommandRequest { cmd: cmd.clone(), args: args.clone() },
    };
    send_packet(stream, &packet).await?;

    // 4. ANTWORT VOM SERVER EMPFANGEN & ERFOLG PRÜFEN
    let mut remote_success = true;
    let mut download_file: Option<std::fs::File> = None; // Zum Schreiben der Datei
    let mut download_path: String = String::new();

    loop {
        let len_buf = read_n_bytes(stream, 4).await?;
        let len = u32::from_be_bytes(len_buf.try_into().unwrap()) as usize;
        let buffer = read_n_bytes(stream, len).await?;
        let response: Packet = bincode::deserialize(&buffer)?;

        match response.payload {
            // Text-Ausgabe (wie bisher)
            Payload::StreamChunk { data, is_last, .. } => {
                let text = String::from_utf8_lossy(&data);
                // Wenn wir gerade downloaden, wollen wir die "Download gestartet" Nachricht vielleicht unterdrücken oder anders anzeigen
                if download_file.is_none() {
                    print!("{}", text);
                    io::stdout().flush()?;
                } else {
                    println!("Server Status: {}", text.trim());
                }

                if is_last {
                    if !text.ends_with('\n') && download_file.is_none() { println!(); }
                    break;
                }
            },

            // --- NEU: DOWNLOAD HEADER ---
            Payload::FileHeader { filename, total_size } => {
                println!("Empfange Datei: {} ({} Bytes)", filename, total_size);
                // Datei lokal anlegen (im aktuellen lokalen Ordner)
                let local_path = Path::new(&filename);
                match std::fs::File::create(&local_path) {
                    Ok(f) => {
                        download_file = Some(f);
                        download_path = filename;
                    },
                    Err(e) => println!("Fehler beim Erstellen der lokalen Datei: {}", e),
                }
            },

            // --- NEU: DOWNLOAD DATEN ---
            Payload::FileChunk { data, .. } => {
                if let Some(ref mut file) = download_file {
                    use std::io::Write; // Trait für write_all
                    if let Err(e) = file.write_all(&data) {
                        println!("Fehler beim Schreiben: {}", e);
                    } else {
                        // Optional: Fortschrittsanzeige
                    }
                }
            },

            Payload::Error { message, .. } => {
                println!("Remote Fehler: {}", message);
                remote_success = false;
                break;
            },
            Payload::Ok => {
                break;
            }
            _ => break,
        }
    }

    if download_file.is_some() {
        println!("Download abgeschlossen: {}", download_path);
    }

    // Lokales Pfad-Update (nur Kosmetik für Prompt)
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
    path: &'a Path,
    base: Option<&'a Path>
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<bool, Box<dyn std::error::Error>>> + 'a>> {

    Box::pin(async move {
        if path.is_dir() {
            // Ordner: Inhalt auslesen
            // Wir nutzen fs::read_dir (synchron), das ist ok für kleine Clients,
            // blockiert aber kurz den Thread.
            let entries = match fs::read_dir(path) {
                Ok(e) => e,
                Err(e) => {
                    println!("Konnte Ordner nicht lesen {:?}: {}", path, e);
                    return Ok(false);
                }
            };

            for entry in entries {
                let entry = entry?;
                let sub_path = entry.path();
                // Rekursiver Aufruf
                // Da `stream` mutabel ist, müssen wir ihn hier vorsichtig weiterreichen.
                // Durch die Lifetime 'a und async move sollte das klappen.
                if !upload_recursive(stream, &sub_path, base).await? {
                    return Ok(false);
                }
            }
        } else {
            // Datei: Hochladen
            let filename_for_server = if let Some(base_path) = base {
                // Wir wollen relative Pfade: "MeinOrdner/Bild.jpg" statt "/Users/.../MeinOrdner/Bild.jpg"
                path.strip_prefix(base_path)
                    .unwrap_or(path)
                    .to_string_lossy()
                    .to_string()
            } else {
                // Einzelne Datei: Einfach nur der Dateiname
                path.file_name().unwrap().to_string_lossy().to_string()
            };

            println!("Sende: {}", filename_for_server);

            // Fehler abfangen, falls send_file_data fehlschlägt
            if let Err(e) = send_file_data(stream, path, filename_for_server).await {
                println!("Fehler beim Senden von {:?}: {}", path, e);
                return Ok(false);
            }
        }
        Ok(true)
    })
}

// Die eigentliche Byte-Schleuder
async fn send_file_data(stream: &mut TcpStream, local_path: &Path, remote_filename: String) -> Result<(), Box<dyn std::error::Error>> {
    match fs::read(local_path) {
        Ok(data) => {
            // 1. Header senden
            let header = Packet {
                header: Header { version: 1, request_id: 3, timestamp: 0, signature: vec![] },
                payload: Payload::FileHeader {
                    filename: remote_filename,
                    total_size: data.len() as u64
                }
            };
            send_packet(stream, &header).await?;

            // 2. Daten senden
            let chunk = Packet {
                header: Header { version: 1, request_id: 3, timestamp: 0, signature: vec![] },
                payload: Payload::FileChunk { offset: 0, data },
            };
            send_packet(stream, &chunk).await?;

            // --- NEU: WIR WARTEN AUF DIE BESTÄTIGUNG VOM SERVER ---
            // Damit leeren wir den Buffer und verhindern den "Versatz" bei den nächsten Befehlen.
            let len_buf = read_n_bytes(stream, 4).await?;
            let len = u32::from_be_bytes(len_buf.try_into().unwrap()) as usize;
            let buffer = read_n_bytes(stream, len).await?;
            let response: Packet = bincode::deserialize(&buffer)?;

            match response.payload {
                Payload::StreamChunk { data, .. } => {
                    let msg = String::from_utf8_lossy(&data);
                    println!("Server: {}", msg.trim());
                },
                Payload::Error { message, .. } => {
                    println!("Server Fehler: {}", message);
                },
                _ => {}
            }
        },
        Err(e) => println!("Konnte Datei nicht lesen {:?}: {}", local_path, e),
    }
    Ok(())
}

// --- HELPER UNVERÄNDERT ---

async fn send_packet(stream: &mut TcpStream, packet: &Packet) -> Result<(), Box<dyn std::error::Error>> {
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