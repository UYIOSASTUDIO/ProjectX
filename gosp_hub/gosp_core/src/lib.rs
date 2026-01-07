// gosp_core/src/lib.rs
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
    // --- 1. SCHRITT: KEY EXCHANGE (Neu!) ---
    ClientHello { public_key: [u8; 32] },
    ServerHello { public_key: [u8; 32] },

    // --- 2. SCHRITT: AUTH (Bestehend) ---
    // (Aber jetzt läuft das schon verschlüsselt!)
    AuthChallenge { nonce: [u8; 32] },
    AuthResponse { public_key: [u8; 32], signed_nonce: Vec<u8> },

    // --- 3. DATEN ---
    CommandRequest { cmd: String, args: Vec<String> },

    StreamChunk { request_id: u64, data: Vec<u8>, is_last: bool },

    FileHeader { filename: String, total_size: u64 },
    FileChunk { offset: u64, data: Vec<u8> },

    Error { code: u16, message: String },
    Ok,
}