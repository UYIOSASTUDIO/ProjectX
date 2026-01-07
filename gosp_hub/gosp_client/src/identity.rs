use ed25519_dalek::SigningKey;
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use aes_gcm::{
    aead::{Aead, KeyInit, OsRng as AeadOsRng, AeadCore},
    Aes256Gcm
};
use pbkdf2::pbkdf2;
use hmac::Hmac;
use sha2::Sha256;
use std::fs;
use std::path::Path;
use std::io::{self, Write};

// So speichern wir die Datei auf dem USB-Stick
#[derive(Serialize, Deserialize)]
struct EncryptedIdentity {
    salt: Vec<u8>,   // Zufallsdaten gegen Rainbow-Tables
    nonce: Vec<u8>,  // Einmal-Nummer für AES
    ciphertext: Vec<u8>, // Der verschlüsselte Key
}

pub struct IdentityManager;

impl IdentityManager {
    // Erstellt neue Identität und speichert sie verschlüsselt
    pub fn create_new(path: &str) -> Result<SigningKey, Box<dyn std::error::Error>> {
        println!("\n--- NEUE IDENTITÄT ERSTELLEN ---");
        println!("ACHTUNG: Deine Identität ist dein einziger Zugang.");
        println!("Verlierst du die Datei oder das Passwort, sind deine Daten WEG.");

        // 1. Passwort abfragen
        print!("Wähle ein starkes Passwort: ");
        io::stdout().flush()?;
        let mut password = String::new();
        io::stdin().read_line(&mut password)?;
        let password = password.trim();

        if password.len() < 8 {
            return Err("Passwort zu kurz! Mindestens 8 Zeichen.".into());
        }

        // 2. Keypair generieren (Der "Secret Service Proof" Teil)
        let mut csprng = OsRng;
        let mut key_bytes = [0u8; 32];
        csprng.fill_bytes(&mut key_bytes);
        let signing_key = SigningKey::from_bytes(&key_bytes);

        // 3. Verschlüsselung vorbereiten (PBKDF2 + AES-GCM)
        let mut salt = [0u8; 16];
        csprng.fill_bytes(&mut salt);

        // Aus Passwort und Salt einen 32-Byte Key ableiten (dauert kurz, das ist gut!)
        let mut derived_key = [0u8; 32];
        pbkdf2::<Hmac<Sha256>>(password.as_bytes(), &salt, 600_000, &mut derived_key);

        let cipher = Aes256Gcm::new(&derived_key.into());
        let nonce = Aes256Gcm::generate_nonce(&mut AeadOsRng); // 96-bits; unique per message

        // Den Private Key verschlüsseln
        let ciphertext = cipher.encrypt(&nonce, key_bytes.as_ref())
            .map_err(|_| "Verschlüsselung fehlgeschlagen")?;

        // 4. Datei schreiben
        let id_file = EncryptedIdentity {
            salt: salt.to_vec(),
            nonce: nonce.to_vec(),
            ciphertext,
        };

        let encoded = bincode::serialize(&id_file)?;
        fs::write(path, encoded)?;

        println!("Identität gesichert in '{}'.", path);
        Ok(signing_key)
    }

    // Lädt und entschlüsselt Identität
    pub fn load(path: &str) -> Result<SigningKey, Box<dyn std::error::Error>> {
        println!("\n--- LOGIN ---");
        println!("Identitäts-Datei gefunden: {}", path);

        let data = fs::read(path).map_err(|_| "Konnte Datei nicht lesen")?;
        let id_file: EncryptedIdentity = bincode::deserialize(&data)?;

        print!("Passwort eingeben: ");
        io::stdout().flush()?;
        let mut password = String::new();
        io::stdin().read_line(&mut password)?;
        let password = password.trim();

        // Key wiederherstellen
        let mut derived_key = [0u8; 32];
        pbkdf2::<Hmac<Sha256>>(password.as_bytes(), &id_file.salt, 600_000, &mut derived_key);

        let cipher = Aes256Gcm::new(&derived_key.into());
        let nonce = aes_gcm::Nonce::from_slice(&id_file.nonce);

        // Entschlüsseln
        let plaintext = cipher.decrypt(nonce, id_file.ciphertext.as_ref())
            .map_err(|_| "Falsches Passwort oder Datei beschädigt!")?;

        // Key Objekt bauen
        let key_bytes: [u8; 32] = plaintext.try_into().map_err(|_| "Key Format Fehler")?;
        let signing_key = SigningKey::from_bytes(&key_bytes);

        Ok(signing_key)
    }
}