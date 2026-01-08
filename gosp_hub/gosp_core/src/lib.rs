use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Debug)]
pub struct Packet {
    pub header: Header,
    pub payload: Payload,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct Header {
    pub version: u8,
    pub request_id: u64,
    pub timestamp: i64,
    pub signature: Vec<u8>,
}

#[derive(Serialize, Deserialize, Debug)]
pub enum Payload {
    ClientHello { public_key: [u8; 32] },
    ServerHello { public_key: [u8; 32] },

    AuthChallenge { nonce: [u8; 32] },
    AuthResponse { public_key: [u8; 32], signed_nonce: Vec<u8> },

    CommandRequest { cmd: String, args: Vec<String> },

    StreamChunk { request_id: u64, data: Vec<u8>, is_last: bool },

    // --- UPDATE: JETZT MIT METADATEN ---
    FileHeader {
        filename: String,
        total_size: u64,
        description: String, // Neu: Was ist das?
        tags: String         // Neu: #kategorie #sektor
    },
    FileChunk { offset: u64, data: Vec<u8> },

    LoginSuccess { username: String },

    // --- NEU FÜR P2P ---

    // Client sendet Liste seiner Dateien an Server (beim Login oder Update)
    ClientManifest { files: Vec<String> },

    // Server fragt Client: "Hast du diese Datei?"
    P2PFileRequest { filename: String, request_token: String },

    // Client sendet Datei-Inhalt an Server (als Antwort auf Request)
    P2PFileResponse { request_token: String, data: Vec<u8> }, // Einfachheitshalber erstmal ganzes File

    Error { code: u16, message: String },
    Ok,
}