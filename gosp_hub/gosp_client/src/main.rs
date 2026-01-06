use std::io::{self, Write};
use tokio::net::TcpStream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use gosp_core::{Packet, Header, Payload};
use ed25519_dalek::{SigningKey, VerifyingKey, Signer};
use rand::rngs::OsRng;
use rand::RngCore;
use std::time::{SystemTime, UNIX_EPOCH};
use std::fs;

// Styling & Terminal Control
use crossterm::{
    execute,
    style::{Color, Print, ResetColor, SetForegroundColor, SetAttribute, Attribute},
    terminal::{EnterAlternateScreen, LeaveAlternateScreen, SetTitle}, // <--- WICHTIG: Enter/Leave AlternateScreen
    cursor::MoveTo,
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // --- 0. HARD RESET (Alternate Screen) ---
    // Das ist der Trick: Wir wechseln sofort auf einen neuen Screen-Buffer.
    // Alles was macOS vorher geschrieben hat ("Last login", Befehlspfade), wird ausgeblendet.
    execute!(
        io::stdout(),
        EnterAlternateScreen,            // Neuer Buffer
        MoveTo(0, 0),                    // Cursor nach oben links
        SetTitle("GOSP SECURE TERMINAL") // Fenstertitel
    )?;

    // --- 1. SETUP & AUTH ---
    let mut csprng = OsRng;
    let mut key_bytes = [0u8; 32];
    csprng.fill_bytes(&mut key_bytes);
    let signing_key: SigningKey = SigningKey::from_bytes(&key_bytes);
    let verifying_key: VerifyingKey = signing_key.verifying_key();

    println!("Initialisiere GOSP Uplink...");

    // VERBINDUNG
    let addr = "127.0.0.1:4444";
    let mut stream = TcpStream::connect(addr).await?;

    println!("Verbindung hergestellt. Warte auf Handshake...");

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

    // --- 3. DIE KALI-STYLE SHELL ---
    let mut current_path = "/".to_string();

    loop {
        // PROMPT ZEICHNEN
        execute!(
            io::stdout(),
            SetForegroundColor(Color::Blue), Print("┌──("),
            SetForegroundColor(Color::Red), SetAttribute(Attribute::Bold), Print("ghost@hub"),
            SetAttribute(Attribute::Reset), SetForegroundColor(Color::Blue), Print(")-["),
            SetForegroundColor(Color::White), Print(&current_path),
            SetForegroundColor(Color::Blue), Print("]\n"),
            Print("└─"),
            SetForegroundColor(Color::Red), SetAttribute(Attribute::Bold), Print("# "),
            ResetColor
        )?;
        io::stdout().flush()?;

        // INPUT LESEN
        let mut input = String::new();
        io::stdin().read_line(&mut input)?;
        let input = input.trim();

        if input.is_empty() { continue; }

        // EXIT HANDLER (Wichtig für Cleanup)
        if input == "exit" {
            break;
        }

        let parts: Vec<&str> = input.split_whitespace().collect();
        let cmd = parts[0].to_string();
        let args: Vec<String> = parts[1..].iter().map(|s| s.to_string()).collect();

        // LOKALE TRACKING LOGIK
        if cmd == "cd" {
            if let Some(target) = args.get(0) {
                if target == ".." {
                    let end = current_path.rfind('/').unwrap_or(0);
                    current_path = if end == 0 { "/".to_string() } else { current_path[..end].to_string() };
                } else {
                    if current_path == "/" {
                        current_path = format!("/{}", target);
                    } else {
                        current_path = format!("{}/{}", current_path, target);
                    }
                }
            } else {
                current_path = "/".to_string();
            }
        }

        // UPLOAD LOGIK
        if cmd == "upload" {
             if let Some(filename) = args.get(0) {
                println!("Initialisiere Upload: {}", filename);
                match fs::read(filename) {
                    Ok(data) => {
                        let header = Packet {
                            header: Header { version: 1, request_id: 3, timestamp: 0, signature: vec![] },
                            payload: Payload::FileHeader { filename: filename.to_string(), total_size: data.len() as u64 }
                        };
                        send_packet(&mut stream, &header).await?;
                        let chunk = Packet {
                            header: Header { version: 1, request_id: 3, timestamp: 0, signature: vec![] },
                            payload: Payload::FileChunk { offset: 0, data },
                        };
                        send_packet(&mut stream, &chunk).await?;
                        println!("Datenstrom gesendet.");
                    },
                    Err(e) => println!("Fehler: {}", e),
                }
            }
        } else {
            // NORMALER BEFEHL
            let packet = Packet {
                header: Header { version: 1, request_id: 2, timestamp: 0, signature: vec![] },
                payload: Payload::CommandRequest { cmd, args },
            };
            send_packet(&mut stream, &packet).await?;
        }

        // ANTWORT STREAMEN
        loop {
            let len_buf = read_n_bytes(&mut stream, 4).await?;
            let len = u32::from_be_bytes(len_buf.try_into().unwrap()) as usize;
            let buffer = read_n_bytes(&mut stream, len).await?;
            let response: Packet = bincode::deserialize(&buffer)?;

            match response.payload {
                Payload::StreamChunk { data, is_last, .. } => {
                    let text = String::from_utf8_lossy(&data);
                    print!("{}", text);
                    io::stdout().flush()?;
                    if is_last {
                        if !text.ends_with('\n') { println!(); }
                        break;
                    }
                },
                Payload::Error { message, .. } => {
                    println!("Remote Fehler: {}", message);
                    break;
                },
                _ => break,
            }
        }
    }

    // --- 4. CLEANUP (Zurück zum normalen Terminal) ---
    // Wenn der User "exit" tippt, geben wir das Terminal sauber zurück
    execute!(io::stdout(), LeaveAlternateScreen)?;
    Ok(())
}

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