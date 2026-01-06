use serde::{Deserialize, Serialize};

// --- Container Struktur ---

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

// --- Payload Definitionen ---

#[derive(Serialize, Deserialize, Debug)]
pub enum Payload {
    // 1. Handshake & Auth
    AuthChallenge {
        nonce: [u8; 32]
    },
    AuthResponse {
        public_key: [u8; 32],
        signed_nonce: Vec<u8>
    },

    // 2. Befehle
    CommandRequest {
        cmd: String,
        args: Vec<String>
    },

    // 3. Datenstrom (Antworten vom Server)
    StreamChunk {
        request_id: u64,
        data: Vec<u8>,
        is_last: bool
    },

    // 4. --- NEU: Datei Upload ---
    FileHeader {
        filename: String,
        total_size: u64,
    },
    FileChunk {
        offset: u64, // Falls wir später resume supporten wollen
        data: Vec<u8>,
    },

    // 5. Status
    Error {
        code: u16,
        message: String
    },

    Ok, 
}