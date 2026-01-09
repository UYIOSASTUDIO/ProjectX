mod db;
use db::FileSystemDB;
use std::sync::Arc;
use std::time::{Instant, Duration};

use tokio::sync::{mpsc, oneshot};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use std::collections::HashMap;
use std::sync::Mutex;

use tokio::net::{TcpListener, TcpStream};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use gosp_core::{Packet, Header, Payload};
use rand::{RngCore, thread_rng};
use ed25519_dalek::{Signature, VerifyingKey, Verifier};
use hex;

use x25519_dalek::{EphemeralSecret, PublicKey};
use aes_gcm::{
    aead::{Aead, KeyInit, AeadCore},
    Aes256Gcm, Nonce
};

#[derive(Debug)]
enum PeerMessage {
    RequestFile {
        filename: String,
        responder: oneshot::Sender<Option<Vec<u8>>>
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let addr = "0.0.0.0:4444";
    let listener = TcpListener::bind(addr).await?;
    println!("GLOBAL HUB SERVER (P2P Enabled) bereit auf {}", addr);

    let db = Arc::new(FileSystemDB::new("eklat.db", "storage")?);

    let online_users: Arc<Mutex<HashMap<String, Vec<String>>>> = Arc::new(Mutex::new(HashMap::new()));
    let peers: Arc<Mutex<HashMap<String, mpsc::Sender<PeerMessage>>>> = Arc::new(Mutex::new(HashMap::new()));

    loop {
        let (socket, peer_addr) = listener.accept().await?;
        println!("➕ Verbindung: {}", peer_addr);

        let db_clone = db.clone();
        let users_clone = online_users.clone();
        let peers_clone = peers.clone();

        tokio::spawn(async move {
            if let Err(e) = handle_client(socket, db_clone, users_clone, peers_clone).await {
                eprintln!("Verbindung beendet {}: {}", peer_addr, e);
            }
        });
    }
}

// FIX: + Send + Sync hinzugefügt
async fn handle_client(
    mut socket: TcpStream,
    db: Arc<FileSystemDB>,
    online_users: Arc<Mutex<HashMap<String, Vec<String>>>>,
    peers: Arc<Mutex<HashMap<String, mpsc::Sender<PeerMessage>>>>
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {

    println!("🔒 Starte Key Exchange...");

    let server_secret = EphemeralSecret::random_from_rng(thread_rng());
    let server_public = PublicKey::from(&server_secret);

    let len_buf = read_n_bytes(&mut socket, 4).await?;
    let len = u32::from_be_bytes(len_buf.try_into().unwrap()) as usize;
    let buffer = read_n_bytes(&mut socket, len).await?;
    let packet: Packet = bincode::deserialize(&buffer)?;
    let client_public_bytes = match packet.payload {
        Payload::ClientHello { public_key } => public_key, _ => return Err("Proto Err".into()),
    };

    let hello_packet = Packet {
        header: Header { version: 1, request_id: 0, timestamp: 0, signature: vec![] },
        payload: Payload::ServerHello { public_key: *server_public.as_bytes() },
    };
    send_packet_plain(&mut socket, &hello_packet).await?;

    let client_public = PublicKey::from(client_public_bytes);
    let shared_secret = server_secret.diffie_hellman(&client_public);
    let cipher_key = shared_secret.as_bytes();
    let cipher = Aes256Gcm::new(cipher_key.into());

    println!("✅ Tunnel etabliert.");

    let (mut reader, mut writer) = socket.into_split();

    let mut nonce = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut nonce);
    let challenge = Packet {
        header: Header { version: 1, request_id: 1, timestamp: 0, signature: vec![] },
        payload: Payload::AuthChallenge { nonce },
    };
    send_packet_encrypted(&mut writer, &challenge, &cipher).await?;

    let response = read_packet_encrypted(&mut reader, &cipher).await?;

    let (mut current_username, full_key_hex) = if let Payload::AuthResponse { public_key, signed_nonce } = response.payload {
        let user_key = VerifyingKey::from_bytes(&public_key.try_into().unwrap())?;
        if signed_nonce.len() != 64 { return Err("Sig Len".into()); }
        let mut sig_bytes = [0u8; 64]; sig_bytes.copy_from_slice(&signed_nonce);
        let signature = Signature::from_bytes(&sig_bytes);
        user_key.verify(&nonce, &signature)?;

        let hex_key = hex::encode(public_key);
        let short_id = hex::encode(&public_key[0..4]);
        let name = match db.get_username(&hex_key) { Ok(Some(n)) => n, _ => short_id.clone() };
        println!("Login: {} ({})", name, short_id);

        (name, hex_key)
    } else { return Err("Auth Fail".into()); };

    let success_packet = Packet {
        header: Header { version: 1, request_id: 0, timestamp: 0, signature: vec![] },
        payload: Payload::LoginSuccess { username: current_username.clone() }
    };
    send_packet_encrypted(&mut writer, &success_packet, &cipher).await?;

    // --- SESSION SETUP ---

    struct SessionCleaner {
        name: String,
        users: Arc<Mutex<HashMap<String, Vec<String>>>>,
        peers: Arc<Mutex<HashMap<String, mpsc::Sender<PeerMessage>>>>
    }
    impl Drop for SessionCleaner {
        fn drop(&mut self) {
            println!("[-] Disconnect: {}", self.name);
            if let Ok(mut map) = self.users.lock() { map.remove(&self.name); }
            if let Ok(mut map) = self.peers.lock() { map.remove(&self.name); }
        }
    }
    let mut _guard = SessionCleaner { name: current_username.clone(), users: online_users.clone(), peers: peers.clone() };

    let (tx_mailbox, mut rx_mailbox) = mpsc::channel::<PeerMessage>(32);
    peers.lock().unwrap().insert(current_username.clone(), tx_mailbox.clone());
    let mut pending_p2p_requests: HashMap<String, oneshot::Sender<Option<Vec<u8>>>> = HashMap::new();
    let mut pending_self_requests: HashMap<String, String> = HashMap::new();

    let _ = db.create_dir(1, "incoming", "SYSTEM");
    let _ = db.create_dir(1, "users", "SYSTEM");
    let id_users = db.resolve_child_id(1, "users").unwrap().unwrap();
    let _ = db.create_dir(id_users, &current_username, "SYSTEM");
    let id_my_home = db.resolve_child_id(id_users, &current_username).unwrap().unwrap();

    let mut current_dir_id: i64 = id_my_home;
    let mut current_path_str = format!("/users/{}", current_username);

    let mut upload_buffer: Vec<u8> = Vec::new();
    let mut upload_meta = ("".to_string(), "".to_string(), "".to_string());

    let mut requests_this_second = 0;
    let mut last_rate_check = Instant::now();
    const MAX_REQ_PER_SEC: u32 = 20;

    // --- MULTITASKING LOOP ---
    loop {
        if last_rate_check.elapsed() >= Duration::from_secs(1) {
            requests_this_second = 0;
            last_rate_check = Instant::now();
        }

        tokio::select! {
            // A: P2P ANFRAGE
            Some(msg) = rx_mailbox.recv() => {
                match msg {
                    PeerMessage::RequestFile { filename, responder } => {
                        println!("⚡ P2P Anfrage an {}", current_username);
                        let token = format!("req_{}", rand::random::<u32>());
                        pending_p2p_requests.insert(token.clone(), responder);

                        let req = Packet {
                            header: Header { version: 1, request_id: 0, timestamp: 0, signature: vec![] },
                            payload: Payload::P2PFileRequest { filename, request_token: token }
                        };
                        let _ = send_packet_encrypted(&mut writer, &req, &cipher).await;
                    }
                }
            }

            // B: CLIENT PAKET
            result = read_packet_encrypted(&mut reader, &cipher) => {
                let packet = match result { Ok(p) => p, Err(_) => break };

                requests_this_second += 1;
                if requests_this_second > MAX_REQ_PER_SEC { continue; }

                match packet.payload {
                    Payload::P2PFileResponse { request_token, data } => {
                        // A. Check: Ist es eine Self-Request (z.B. cat auf eigene Datei)?
                        if let Some(op_type) = pending_self_requests.remove(&request_token) {
                            if op_type == "cat" {
                                // Direkt anzeigen
                                let content = String::from_utf8_lossy(&data);
                                send_text(&mut writer, &cipher, &content).await?;
                            }
                            // Hier könnten später "download" Self-Requests behandelt werden
                        }
                        // B. Check: Ist es ein Relay (jemand anderes wartet)?
                        else if let Some(responder) = pending_p2p_requests.remove(&request_token) {
                            let _ = responder.send(Some(data));
                        }
                    },

                    Payload::ClientManifest { files } => {
                        online_users.lock().unwrap().insert(current_username.clone(), files);
                    },

                    Payload::FileHeader { filename, description, tags, .. } => {
                        upload_meta = (filename, description, tags);
                        upload_buffer.clear();
                    },

                    Payload::FileChunk { data, .. } => {
                        upload_buffer.extend(data);
                        let id_inc = db.resolve_child_id(1, "incoming").unwrap().unwrap();
                        let msg = match db.create_file(id_inc, &upload_meta.0, &upload_buffer, &current_username, &upload_meta.1, &upload_meta.2) {
                            Ok(_) => "Upload OK".to_string(),
                            Err(e) => format!("Err: {}", e)
                        };
                        send_text(&mut writer, &cipher, &msg).await?;
                        upload_buffer.clear();
                    },

                    Payload::CommandRequest { cmd, args } => {
                        // REGISTER
                        if cmd == "register" {
                            if let Some(desired_name) = args.get(0) {
                                if desired_name.len() > 20 || desired_name.len() < 3 {
                                    send_text(&mut writer, &cipher, "Name muss 3-20 Zeichen sein.").await?; continue;
                                }
                                match db.register_user(&full_key_hex, desired_name) {
                                    Ok(msg) => {
                                        if !msg.starts_with("Fehler") {
                                            online_users.lock().unwrap().remove(&current_username);
                                            peers.lock().unwrap().remove(&current_username);

                                            current_username = desired_name.clone();
                                            _guard.name = current_username.clone();

                                            peers.lock().unwrap().insert(current_username.clone(), tx_mailbox.clone());
                                        }
                                        send_text(&mut writer, &cipher, &msg).await?;
                                    },
                                    Err(e) => send_text(&mut writer, &cipher, &format!("Err: {}", e)).await?,
                                }
                            } else { send_text(&mut writer, &cipher, "Usage: register <Name>").await?; }
                            continue;
                        }

                        // RENAME
                        if cmd == "rename" {
                            if let Some(new_name) = args.get(0) {
                                if new_name.len() > 20 || new_name.len() < 3 {
                                    send_text(&mut writer, &cipher, "Name muss 3-20 Zeichen sein.").await?; continue;
                                }
                                match db.change_username(&full_key_hex, new_name) {
                                    Ok(msg) => {
                                        if msg.starts_with("Erfolg") {
                                            let mut map_users = online_users.lock().unwrap();
                                            let existing_files = map_users.remove(&current_username);
                                            peers.lock().unwrap().remove(&current_username);

                                            current_username = new_name.clone();
                                            _guard.name = current_username.clone();

                                            peers.lock().unwrap().insert(current_username.clone(), tx_mailbox.clone());
                                            if let Some(f) = existing_files {
                                                map_users.insert(current_username.clone(), f);
                                            }
                                        }
                                        send_text(&mut writer, &cipher, &msg).await?;
                                    },
                                    Err(e) => send_text(&mut writer, &cipher, &format!("Err: {}", e)).await?,
                                }
                            } else { send_text(&mut writer, &cipher, "Usage: rename <NewName>").await?; }
                            continue;
                        }

                        // DOWNLOAD
                        if cmd == "download" {
                            if let Some(filename) = args.get(0) {
                                let is_p2p_path = current_path_str.starts_with("/users/") && current_path_str.len() > 7;
                                let target_user = if is_p2p_path { &current_path_str[7..] } else { "" };

                                if is_p2p_path && target_user != current_username {
                                    // P2P
                                    println!("Initiator: {} -> {}", current_username, target_user);
                                    let maybe_tx = {
                                        peers.lock().unwrap().get(target_user).cloned()
                                    };

                                    if let Some(target_tx) = maybe_tx {
                                        let (resp_tx, resp_rx) = oneshot::channel();
                                        let msg = PeerMessage::RequestFile { filename: filename.clone(), responder: resp_tx };

                                        if target_tx.send(msg).await.is_ok() {
                                            send_text(&mut writer, &cipher, "Verbinde zu Node...").await?;
                                            match resp_rx.await {
                                                Ok(Some(file_data)) => {
                                                    let h = Packet {
                                                        header: Header{version:1,request_id:0,timestamp:0,signature:vec![]},
                                                        payload: Payload::FileHeader {
                                                            filename: filename.clone(),
                                                            total_size: file_data.len() as u64,
                                                            description: "P2P Transfer".into(), tags: "#p2p".into()
                                                        }
                                                    };
                                                    send_packet_encrypted(&mut writer, &h, &cipher).await?;
                                                    let c = Packet { header: Header{version:1,request_id:0,timestamp:0,signature:vec![]}, payload: Payload::FileChunk { offset: 0, data: file_data } };
                                                    send_packet_encrypted(&mut writer, &c, &cipher).await?;
                                                    send_text(&mut writer, &cipher, &format!("OK: {}", filename)).await?;
                                                },
                                                _ => send_error(&mut writer, &cipher, "Node Fehler/Datei weg.").await?,
                                            }
                                        } else { send_error(&mut writer, &cipher, "Node nicht erreichbar.").await?; }
                                    } else { send_error(&mut writer, &cipher, "Node ist offline.").await?; }
                                    continue;
                                }

                                // DB DOWNLOAD
                                match db.resolve_child_id(current_dir_id, filename) {
                                    Ok(Some(id)) => {
                                         if let Ok(Some(node)) = db.get_node_info(id) {
                                             if let Ok(data) = db.get_file_content(id) {
                                                let h = Packet { header: Header{version:1,request_id:0,timestamp:0,signature:vec![]}, payload: Payload::FileHeader { filename: filename.clone(), total_size: data.len() as u64, description: node.description, tags: node.tags } };
                                                send_packet_encrypted(&mut writer, &h, &cipher).await?;
                                                let c = Packet { header: Header{version:1,request_id:0,timestamp:0,signature:vec![]}, payload: Payload::FileChunk { offset: 0, data } };
                                                send_packet_encrypted(&mut writer, &c, &cipher).await?;
                                                send_text(&mut writer, &cipher, &format!("OK: {}", filename)).await?;
                                             } else { send_error(&mut writer, &cipher, "Read Err").await?; }
                                         }
                                    },
                                    _ => send_error(&mut writer, &cipher, "404").await?,
                                }
                            }
                            continue;
                        }

                        // LS
                        if cmd == "ls" {

                            // 1. VIRTUAL ROOT
                            if current_path_str == "/archive" {
                                let out = format!(
                                    "Standort: /archive (VIRTUAL INDEX)\n\n\
                                     [DIR]  country/   (Geografische Sortierung)\n\
                                     [DIR]  date/      (Chronologisch)\n\
                                     [DIR]  filetype/  (Nach Endung)\n\
                                     \n[HINT] Smart Navigation:\n\
                                     Nutze 'cd #tag', um Filter zu ketten.\n\
                                     Beispiel: cd #finance -> cd #leaks"
                                );
                                send_text(&mut writer, &cipher, &out).await?;
                                continue;
                            }

                            // 2. VIRTUAL DEEP DIVE
                            if current_path_str.starts_with("/archive") {
                                // Pfad zerlegen (ohne leere Strings)
                                let parts: Vec<&str> = current_path_str.split('/').filter(|s| !s.is_empty()).collect();
                                // parts[0] ist "archive"

                                let mut nodes = Vec::new();
                                let mut virtual_dirs = Vec::new();

                                // CHECK: Ist es eine Tag-Kette? (Startet das erste Segment nach archive mit #?)
                                // Pfad: /archive/#finance/#leaks -> parts: ["archive", "#finance", "#leaks"]
                                if parts.len() > 1 && parts[1].starts_with('#') {
                                    // TAG CHAIN MODE
                                    // Wir sammeln alle Tags aus dem Pfad
                                    let tags: Vec<&str> = parts[1..].to_vec(); // Alles nach "archive"

                                    if let Ok(n) = db.get_nodes_by_multi_tags(tags) {
                                        nodes = n;
                                    }
                                }
                                // STANDARD KATEGORIEN (country, date, filetype)
                                else if parts.len() > 1 {
                                    let category = parts[1]; // "country", "date", ...

                                    // A. COUNTRY
                                    if category == "country" {
                                        if parts.len() == 2 {
                                            // /archive/country -> Liste Länder
                                            if let Ok(countries) = db.get_available_countries() {
                                                for c in countries { virtual_dirs.push(c); }
                                            }
                                        } else {
                                            // /archive/country/GERMANY -> Liste Dateien
                                            let country = parts[2];
                                            if let Ok(n) = db.get_nodes_by_country(country) { nodes = n; }
                                        }
                                    }
                                    // B. DATE
                                    else if category == "date" {
                                        if parts.len() == 2 {
                                            if let Ok(years) = db.get_available_years() { for y in years { virtual_dirs.push(y); } }
                                        } else {
                                            let year = parts[2];
                                            let month = parts.get(3).map(|s| *s);
                                            if let Ok(n) = db.get_nodes_by_date_sql(year, month, None) { nodes = n; }
                                        }
                                    }
                                    // C. FILETYPE
                                    else if category == "filetype" {
                                        if parts.len() == 2 {
                                            if let Ok(exts) = db.get_available_extensions() { for e in exts { virtual_dirs.push(e); } }
                                        } else {
                                            let ext = parts[2];
                                            if let Ok(n) = db.get_nodes_by_extension(ext) { nodes = n; }
                                        }
                                    }
                                }

                                // OUTPUT
                                let mut out = String::from(format!("Standort: {} (FILTER ACTIVE)\n", current_path_str));

                                if !virtual_dirs.is_empty() {
                                    out.push_str("SUB-KATEGORIEN:\n");
                                    for d in &virtual_dirs { out.push_str(&format!("[DIR]  {}\n", d)); }
                                    out.push_str("\n");
                                }

                                if !nodes.is_empty() {
                                    out.push_str(&format!("{:<6} {:<4} {:<8} {:<12} {:<20} {}\n", "ID", "TYP", "SIZE", "OWNER", "NAME", "INFO"));
                                    out.push_str(&format!("{:-<6} {:-<4} {:-<8} {:-<12} {:-<20} {}\n", "", "", "", "", "", "----"));
                                    for n in nodes {
                                        let size_str = format!("{}b", n.size);
                                        let mut meta = String::new();
                                        if !n.tags.is_empty() { meta.push_str(&format!("[{}] ", n.tags)); }
                                        if meta.len() > 40 { meta = format!("{}...", &meta[0..37]); }
                                        out.push_str(&format!("{:<6} {:<4} {:<8} {:<12} {:<20} {}\n",
                                            n.id, "FILE", size_str, n.owner, n.name, meta));
                                    }
                                } else if virtual_dirs.is_empty() {
                                    out.push_str("(Keine Treffer für diesen Filter)");
                                }

                                send_text(&mut writer, &cipher, &out).await?;
                                continue;
                            }

                            if current_dir_id == id_users {
                                let info = "Standort: /users (CLOAKED)\n\n[SYSTEM NOTICE]: User-Verzeichnis ist geschützt.\nUm zu deinem Workspace zu gelangen: cd <dein_name>";
                                send_text(&mut writer, &cipher, info).await?;
                            } else {
                                let is_user_home = current_path_str.starts_with("/users/") && current_path_str.len() > 7;
                                let display_nodes = match db.list_directory(current_dir_id) {
                                    Ok(n) => n,
                                    Err(_) => Vec::new(),
                                };

                                let mut p2p_files_count = 0;
                                if is_user_home {
                                    let target_user = &current_path_str[7..];
                                    let map = online_users.lock().unwrap();
                                    if let Some(files) = map.get(target_user) {
                                        p2p_files_count = files.len();
                                    }
                                }

                                if display_nodes.is_empty() && p2p_files_count == 0 && !is_user_home {
                                    let empty_msg = format!("Standort: {}\n(Dieser Ordner ist leer)", current_path_str);
                                    send_text(&mut writer, &cipher, &empty_msg).await?;
                                } else {
                                    let mut out = String::from(format!("Standort: {}\n", current_path_str));
                                    out.push_str(&format!("{:<6} {:<4} {:<8} {:<12} {:<20} {}\n", "ID", "TYP", "SIZE", "OWNER", "NAME", "INFO"));
                                    out.push_str(&format!("{:-<6} {:-<4} {:-<8} {:-<12} {:-<20} {}\n", "", "", "", "", "", "----"));

                                    for n in display_nodes {
                                        let size_str = if n.node_type == "DIR" { "<DIR>".to_string() } else { format!("{}b", n.size) };
                                        let marker = if n.owner == current_username { "*" } else { " " };
                                        let mut meta = String::new();
                                        if !n.tags.is_empty() { meta.push_str(&format!("[{}] ", n.tags)); }
                                        if !n.description.is_empty() { meta.push_str(&n.description); }
                                        if meta.len() > 40 { meta = format!("{}...", &meta[0..37]); }

                                        out.push_str(&format!("{:<6} {:<4} {:<8} {:<12} {}{:<19} {}\n",
                                                              n.id, n.node_type, size_str, n.owner, marker, n.name, meta));
                                    }

                                    if is_user_home {
                                        let target_user = &current_path_str[7..];
                                        let map = online_users.lock().unwrap();
                                        if let Some(files) = map.get(target_user) {
                                            if !files.is_empty() {
                                                out.push_str("--- REMOTE NODE FILES (LIVE) ---\n");
                                                for filename in files {
                                                    out.push_str(&format!("{:<6} {:<4} {:<8} {:<12} {:<20} {}\n",
                                                                          "LIVE", "P2P", "???", target_user, filename, "[Remote Hosted]"));
                                                }
                                            }
                                        } else if target_user != current_username {
                                            out.push_str(&format!("\n⚠️  Node '{}' ist offline oder im Stealth Mode.\n", target_user));
                                        }
                                    }
                                    send_text(&mut writer, &cipher, &out).await?;
                                }
                            }
                            continue;
                        }

                        // --- ULTIMATE CD ---
                        if cmd == "cd" {
                            let target = args.get(0).map(|s| s.as_str()).unwrap_or("/");

                            // 1. PFAD BERECHNEN (String Normalisierung)
                            // Hier wird aus "/archive/../users/test" automatisch "/users/test"
                            let new_path_str = normalize_path(&current_path_str, target);

                            // 2. WOHIN GEHT DIE REISE?

                            // FALL A: Root
                            if new_path_str == "/" {
                                current_dir_id = 1;
                                current_path_str = "/".into();
                                send_text(&mut writer, &cipher, "OK").await?;
                                continue;
                            }

                            // FALL B: VIRTUELLER BEREICH (Archive)
                            if new_path_str.starts_with("/archive") {
                                // Wir akzeptieren JEDEN Pfad im Archiv als gültig, solange er logisch ist.
                                // Das erlaubt "/archive/#finance/#leaks" ohne Prüfung.
                                // Die Prüfung passiert erst beim 'ls'.

                                // Kleiner Check für Root Archive ID
                                if new_path_str == "/archive" {
                                    if let Ok(Some(id)) = db.resolve_child_id(1, "archive") {
                                        current_dir_id = id;
                                    } else {
                                        current_dir_id = 0;
                                    }
                                } else {
                                    current_dir_id = 0; // Wir sind in der Matrix
                                }

                                current_path_str = new_path_str;
                                send_text(&mut writer, &cipher, "OK (Filter Set)").await?;
                                continue;
                            }

                            // FALL C: PHYSISCHER BEREICH (DB Walk)
                            // Wir versuchen, den neuen Pfad in der DB zu finden.
                            // Wir zerlegen den sauberen Pfad (z.B. "/users/test" -> ["users", "test"])
                            let parts: Vec<&str> = new_path_str.split('/').filter(|s| !s.is_empty()).collect();
                            let mut walk_id = 1; // Start bei Root
                            let mut valid_db_path = true;

                            for part in &parts {
                                match db.resolve_child_id(walk_id, part) {
                                    Ok(Some(child_id)) => {
                                        // Ist es ein Ordner?
                                        if let Ok(Some(n)) = db.get_node_info(child_id) {
                                            if n.node_type == "DIR" {
                                                walk_id = child_id;
                                            } else { valid_db_path = false; break; } // Datei im Weg
                                        } else { valid_db_path = false; break; }
                                    },
                                    _ => { valid_db_path = false; break; } // Nicht in DB
                                }
                            }

                            if valid_db_path {
                                // Pfad existiert komplett in der DB!
                                current_dir_id = walk_id;
                                current_path_str = new_path_str;
                                send_text(&mut writer, &cipher, "OK").await?;
                            } else {
                                // FALL D: HYBRID / P2P JUMP
                                // Der Pfad ist nicht in der DB (z.B. User "test" existiert noch nicht als Ordner),
                                // aber er liegt unter /users/. Wir erlauben den Sprung für P2P.
                                if new_path_str.starts_with("/users/") && parts.len() >= 2 {
                                    // Wir versuchen zumindest die ID von "users" zu setzen, damit 'ls' funktioniert
                                    if let Ok(Some(uid)) = db.resolve_child_id(1, "users") {
                                        current_dir_id = uid;
                                    } else {
                                        current_dir_id = 0;
                                    }
                                    current_path_str = new_path_str;
                                    send_text(&mut writer, &cipher, "OK (Node)").await?;
                                } else {
                                    send_error(&mut writer, &cipher, "Pfad nicht gefunden").await?;
                                }
                            }
                            continue;
                        }

                        if cmd == "mkdir" {
                            if current_dir_id == 1 || current_dir_id == id_users {
                                send_text(&mut writer, &cipher, "Hier keine Schreibrechte.").await?; continue;
                            }
                            if let Some(name) = args.get(0) {
                                match db.create_dir(current_dir_id, name, &current_username) {
                                    Ok(_) => send_text(&mut writer, &cipher, "Erstellt").await?,
                                    Err(e) => send_text(&mut writer, &cipher, &format!("Err: {}", e)).await?
                                }
                            }
                            continue;
                        }

                        if cmd == "archive" {
                             if let Some(id_str) = args.get(0) {
                                if let Ok(target_id) = id_str.parse::<i64>() {
                                    match db.archive_node(target_id, &current_username) {
                                        Ok(msg) => send_text(&mut writer, &cipher, &msg).await?,
                                        Err(e) => send_text(&mut writer, &cipher, &format!("Err: {}", e)).await?,
                                    }
                                }
                             }
                             continue;
                        }

                        match cmd.as_str() {
                            "help" => send_text(&mut writer, &cipher, "Befehle: ls, cd, download, upload, register, mkdir, rm, cat, search, whoami, exit").await?,
                            "whoami" => send_text(&mut writer, &cipher, &format!("User: {}", current_username)).await?,
                            "rm" => {
                                if let Some(name) = args.get(0) {
                                    match db.delete_node(current_dir_id, name, &current_username) {
                                        Ok(msg) => send_text(&mut writer, &cipher, &msg).await?,
                                        Err(e) => send_text(&mut writer, &cipher, &format!("DB: {}", e)).await?,
                                    }
                                }
                            },
                           "cat" => {
                            if let Some(fname) = args.get(0) {
                                // 1. P2P CHECK
                                let is_p2p_path = current_path_str.starts_with("/users/") && current_path_str.len() > 7;
                                let target_user = if is_p2p_path { &current_path_str[7..] } else { "" };

                                if is_p2p_path {
                                    // FALL A: ZUGRIFF AUF SICH SELBST (Anti-Deadlock Fix)
                                    if target_user == current_username {
                                        let token = format!("self_{}", rand::random::<u32>());
                                        // Wir merken uns: Wenn Token zurückkommt, ist es für "cat"
                                        pending_self_requests.insert(token.clone(), "cat".to_string());

                                        // Anfrage senden
                                        let req = Packet {
                                            header: Header { version: 1, request_id: 0, timestamp: 0, signature: vec![] },
                                            payload: Payload::P2PFileRequest { filename: fname.clone(), request_token: token }
                                        };
                                        send_packet_encrypted(&mut writer, &req, &cipher).await?;

                                        // WICHTIG: Wir warten NICHT. Wir brechen hier ab.
                                        // Die Anzeige passiert im Loop (Schritt 2), sobald die Daten da sind.
                                        continue;
                                    }

                                    // FALL B: FREMDZUGRIFF (Wie bisher)
                                    let maybe_tx = peers.lock().unwrap().get(target_user).cloned();
                                    if let Some(target_tx) = maybe_tx {
                                        let (resp_tx, resp_rx) = oneshot::channel();
                                        let msg = PeerMessage::RequestFile { filename: fname.clone(), responder: resp_tx };

                                        if target_tx.send(msg).await.is_ok() {
                                            match resp_rx.await {
                                                Ok(Some(data)) => {
                                                    let content = String::from_utf8_lossy(&data);
                                                    send_text(&mut writer, &cipher, &content).await?;
                                                },
                                                _ => send_error(&mut writer, &cipher, "Datei nicht gefunden oder Node offline.").await?,
                                            }
                                        } else { send_error(&mut writer, &cipher, "Node nicht erreichbar.").await?; }
                                    } else { send_error(&mut writer, &cipher, "Node ist offline.").await?; }
                                    continue;
                                }

                                // 2. NORMALE DB ABFRAGE
                                match db.resolve_child_id(current_dir_id, fname) {
                                    Ok(Some(id)) => {
                                        if let Ok(Some(n)) = db.get_node_info(id) {
                                            if n.is_public || n.owner == current_username {
                                                match db.get_file_content(id) {
                                                    Ok(d) => send_text(&mut writer, &cipher, &String::from_utf8_lossy(&d)).await?,
                                                    Err(_) => send_error(&mut writer, &cipher, "Read Err").await?
                                                }
                                            } else { send_error(&mut writer, &cipher, "Zugriff verweigert").await? }
                                        } else { send_error(&mut writer, &cipher, "Node Fehler").await? }
                                    },
                                    _ => send_error(&mut writer, &cipher, "404 - Datei nicht gefunden").await?
                                }
                            } else { send_text(&mut writer, &cipher, "Usage: cat <file>").await?; }
                        },
                            "search" => {
                                // Argumente parsen
                                // Wir müssen die args (Vec<String>) an den Parser übergeben
                                // Aber `args` ist hier `Vec<String>`.

                                let query = db::SearchQuery::parse(args.clone());

                                // Feedback senden (damit man weiß, was passiert)
                                if query.deep_search {
                                    send_text(&mut writer, &cipher, "Start Deep-Search... (Das kann dauern)").await?;
                                }

                                match db.execute_complex_search(query) {
                                    Ok(results) => {
                                        let count = results.len();

                                        if count == 0 {
                                            send_text(&mut writer, &cipher, "[-] Keine Treffer gefunden.").await?;
                                        } else {
                                            let mut out = String::from("\n"); // Leerzeile für Abstand
                                            out.push_str("--- ARCHIV SUCHERGEBNISSE ---\n");
                                            out.push_str(&format!("{:<6} {:<10} {:<20} {}\n", "ID", "OWNER", "NAME", "TAGS"));
                                            out.push_str(&format!("{:-<6} {:-<10} {:-<20} {}\n", "", "", "", ""));

                                            for r in results {
                                                // Tags kürzen für schöne Tabelle
                                                let tags = if r.tags.len() > 30 { format!("{}...", &r.tags[0..27]) } else { r.tags };
                                                out.push_str(&format!("{:<6} {:<10} {:<20} {}\n", r.id, r.owner, r.name, tags));
                                            }

                                            // FOOTER MIT ZUSAMMENFASSUNG
                                            out.push_str("----------------------------------------\n");
                                            out.push_str(&format!("[+] Analyse beendet. {} Treffer im System.", count));

                                            send_text(&mut writer, &cipher, &out).await?;
                                        }
                                    },
                                    Err(e) => send_error(&mut writer, &cipher, &format!("Search Err: {}", e)).await?,
                                }
                            },
                            "log" => {
                                match db.get_recent_logs(10) {
                                    Ok(logs) => {
                                        let output = if logs.is_empty() { "Keine Logs.".to_string() } else { logs.join("\n") };
                                        send_text(&mut writer, &cipher, &output).await?;
                                    },
                                    Err(e) => send_text(&mut writer, &cipher, &format!("Log Fehler: {}", e)).await?,
                                }
                            },
                            _ => send_text(&mut writer, &cipher, &format!("Unbekannt: {}", cmd)).await?,
                        }
                    },
                    _ => {}
                }
            }
        }
    }
    Ok(())
}

// FIX: + Send + Sync hinzugefügt
async fn send_packet_encrypted(writer: &mut OwnedWriteHalf, packet: &Packet, cipher: &Aes256Gcm) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let plain_data = bincode::serialize(packet)?;
    let nonce = Aes256Gcm::generate_nonce(&mut thread_rng());
    let ciphertext = cipher.encrypt(&nonce, plain_data.as_ref()).map_err(|_| "Enc Err")?;
    writer.write_all(&nonce).await?;
    let len = ciphertext.len() as u32;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(&ciphertext).await?;
    writer.flush().await?;
    Ok(())
}

// FIX: + Send + Sync hinzugefügt
async fn read_packet_encrypted(reader: &mut OwnedReadHalf, cipher: &Aes256Gcm) -> Result<Packet, Box<dyn std::error::Error + Send + Sync>> {
    let mut nonce_bytes = [0u8; 12];
    reader.read_exact(&mut nonce_bytes).await?;
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    let mut buffer = vec![0u8; len];
    reader.read_exact(&mut buffer).await?;
    let plaintext = cipher.decrypt(Nonce::from_slice(&nonce_bytes), buffer.as_ref()).map_err(|_| "Dec Err")?;
    Ok(bincode::deserialize(&plaintext)?)
}

// FIX: + Send + Sync hinzugefügt
async fn send_text(writer: &mut OwnedWriteHalf, cipher: &Aes256Gcm, text: &str) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let p = Packet { header: Header { version: 1, request_id: 0, timestamp: 0, signature: vec![] }, payload: Payload::StreamChunk { request_id: 0, data: text.as_bytes().to_vec(), is_last: true } };
    send_packet_encrypted(writer, &p, cipher).await
}

// FIX: + Send + Sync hinzugefügt
async fn send_error(writer: &mut OwnedWriteHalf, cipher: &Aes256Gcm, text: &str) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let p = Packet { header: Header { version: 1, request_id: 0, timestamp: 0, signature: vec![] }, payload: Payload::Error { code: 500, message: text.to_string() } };
    send_packet_encrypted(writer, &p, cipher).await
}

// FIX: + Send + Sync hinzugefügt
async fn send_packet_plain(stream: &mut TcpStream, packet: &Packet) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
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

// Hilfsfunktion: Pfade logisch auflösen (z.B. aus "/a/b/../c" mach "/a/c")
fn normalize_path(current: &str, target: &str) -> String {
    // 1. Wenn Ziel absolut ist (startet mit /), ignorieren wir den aktuellen Pfad
    let mut stack: Vec<&str> = if target.starts_with('/') {
        Vec::new()
    } else {
        current.split('/').filter(|s| !s.is_empty()).collect()
    };

    // 2. Teile verarbeiten
    for part in target.split('/') {
        if part.is_empty() || part == "." { continue; }
        if part == ".." {
            stack.pop(); // Einen Schritt zurück
        } else {
            stack.push(part); // Einen Schritt rein
        }
    }

    // 3. Zusammenbauen
    if stack.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", stack.join("/"))
    }
}