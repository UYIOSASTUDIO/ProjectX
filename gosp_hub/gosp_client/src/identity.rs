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
use std::io::{self, Write};
// NEUE IMPORTS FÜR MULTITHREADING
use std::thread;
use std::sync::mpsc;
use std::time::Duration;

#[derive(Serialize, Deserialize, Clone)] // Clone hinzugefügt für Thread-Transfer
struct EncryptedIdentity {
    salt: Vec<u8>,
    nonce: Vec<u8>,
    ciphertext: Vec<u8>,
}

pub struct IdentityManager;

impl IdentityManager {
    // Helper für die Animation (damit wir den Code nicht doppelt schreiben)
    fn animate_while_working<T, F>(work: F, loading_text: &str) -> Result<T, Box<dyn std::error::Error>>
    where
        T: Send + 'static,
        F: FnOnce() -> Result<T, String> + Send + 'static
    {
        let (tx, rx) = mpsc::channel();

        // 1. Arbeiter-Thread starten
        thread::spawn(move || {
            let result = work();
            // Ergebnis an den Hauptthread senden
            let _ = tx.send(result);
        });

        // 2. Animations-Loop im Hauptthread
        let frames = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
        let mut i = 0;

        loop {
            // Prüfen, ob der Arbeiter fertig ist (ohne zu blockieren)
            match rx.try_recv() {
                Ok(result) => {
                    // Fertig! Zeile sauber machen und Ergebnis zurückgeben
                    print!("\r{}... FERTIG   \n", loading_text);
                    io::stdout().flush()?;
                    return result.map_err(|e| e.into());
                },
                Err(mpsc::TryRecvError::Empty) => {
                    // Noch nicht fertig -> Frame zeichnen und kurz warten
                    print!("\r{} {}...", frames[i % frames.len()], loading_text);
                    io::stdout().flush()?;
                    thread::sleep(Duration::from_millis(80));
                    i += 1;
                },
                Err(mpsc::TryRecvError::Disconnected) => {
                    return Err("Hintergrund-Thread abgestürzt".into());
                }
            }
        }
    }

    pub fn create_new(path: &str) -> Result<SigningKey, Box<dyn std::error::Error>> {
        println!("\n--- NEUE IDENTITÄT ERSTELLEN ---");
        println!("ACHTUNG: Deine Identität ist dein einziger Zugang.");

        print!("Wähle ein starkes Passwort: ");
        io::stdout().flush()?;
        let mut password = String::new();
        io::stdin().read_line(&mut password)?;
        let password = password.trim().to_string();

        if password.len() < 8 {
            return Err("Passwort zu kurz! Mindestens 8 Zeichen.".into());
        }

        let path_owned = path.to_string();

        // Startet Animation + Arbeit
        let signing_key = Self::animate_while_working(move || {
            let mut csprng = OsRng;
            // 1. Echten Key erstellen
            let mut key_bytes = [0u8; 32];
            csprng.fill_bytes(&mut key_bytes);
            let signing_key = SigningKey::from_bytes(&key_bytes);

            // 2. Salt generieren
            let mut salt = [0u8; 16];
            csprng.fill_bytes(&mut salt);

            // 3. Key ableiten (Rechenintensiv!)
            let mut derived_key = [0u8; 32];
            pbkdf2::<Hmac<Sha256>>(password.as_bytes(), &salt, 200_000, &mut derived_key);

            // 4. Verschlüsseln
            let cipher = Aes256Gcm::new(&derived_key.into());
            let nonce = Aes256Gcm::generate_nonce(&mut AeadOsRng);

            let ciphertext = cipher.encrypt(&nonce, key_bytes.as_ref())
                .map_err(|_| "Verschlüsselung fehlgeschlagen".to_string())?;

            // 5. Speichern
            let id_file = EncryptedIdentity {
                salt: salt.to_vec(),
                nonce: nonce.to_vec(),
                ciphertext,
            };

            let encoded = bincode::serialize(&id_file).map_err(|e| e.to_string())?;
            fs::write(&path_owned, encoded).map_err(|e| e.to_string())?;

            // WICHTIG: Wir geben den Key direkt zurück, damit wir nicht neu laden müssen!
            Ok(signing_key)
        }, "Generiere kryptografischen Schlüssel")?;

        println!("Identität gesichert in '{}'.", path);
        Ok(signing_key)
    }

    pub fn load(path: &str) -> Result<SigningKey, Box<dyn std::error::Error>> {
        println!("\n--- LOGIN ---");
        println!("Identitäts-Datei gefunden: {}", path);

        let data = fs::read(path).map_err(|_| "Konnte Datei nicht lesen")?;
        let id_file: EncryptedIdentity = bincode::deserialize(&data)?;

        print!("Passwort eingeben: ");
        io::stdout().flush()?;
        let mut password = String::new();
        io::stdin().read_line(&mut password)?;
        let password = password.trim().to_string(); // In String umwandeln für Move in Thread

        // HIER STARTET DIE MAGIE
        // Wir bewegen alle notwendigen Daten in den Thread
        let salt = id_file.salt.clone();
        let nonce_vec = id_file.nonce.clone();
        let ciphertext = id_file.ciphertext.clone();

        Self::animate_while_working(move || {
            let mut derived_key = [0u8; 32];

            // Die BLOCKIERENDE Operation (dauert 3-5s):
            pbkdf2::<Hmac<Sha256>>(password.as_bytes(), &salt, 200_000, &mut derived_key);

            let cipher = Aes256Gcm::new(&derived_key.into());
            let nonce = aes_gcm::Nonce::from_slice(&nonce_vec);

            let plaintext = cipher.decrypt(nonce, ciphertext.as_ref())
                .map_err(|_| "Falsches Passwort oder Datei beschädigt!".to_string())?;

            let key_bytes: [u8; 32] = plaintext.try_into().map_err(|_| "Key Format Fehler".to_string())?;
            let signing_key = SigningKey::from_bytes(&key_bytes);

            Ok(signing_key)
        }, "Entschlüssele Identität")
    }
}