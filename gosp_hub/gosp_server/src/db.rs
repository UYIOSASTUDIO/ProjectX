use rusqlite::{params, Connection, Result, OptionalExtension};
use std::sync::{Arc, Mutex};
use std::fs;
use std::path::Path;
use sha2::{Sha256, Digest}; // Hashing Library
use std::io::Write;

pub struct FileSystemDB {
    conn: Arc<Mutex<Connection>>,
    storage_path: String, // Wo liegen die echten Dateien?
}

#[derive(Debug)]
pub struct FileNode {
    pub id: i64,
    pub parent_id: Option<i64>,
    pub name: String,
    pub node_type: String,
    pub size: usize,
    // data Feld existiert hier nicht mehr, da es auf Disk liegt
}

impl FileSystemDB {
    pub fn new(db_path: &str, storage_dir: &str) -> Result<Self> {
        // 1. Storage Ordner erstellen, falls nicht existent
        fs::create_dir_all(storage_dir).map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;

        let conn = Connection::open(db_path)?;

        // 2. Neue Tabelle: Statt 'data' speichern wir 'physical_hash'
        conn.execute(
            "CREATE TABLE IF NOT EXISTS nodes (
                id INTEGER PRIMARY KEY,
                parent_id INTEGER,
                name TEXT NOT NULL,
                type TEXT NOT NULL,
                owner TEXT,
                physical_hash TEXT,
                size INTEGER,
                created_at INTEGER DEFAULT (strftime('%s', 'now')),
                UNIQUE(parent_id, name)
            )",
            [],
        )?;

        // Root erstellen
        conn.execute(
            "INSERT OR IGNORE INTO nodes (id, parent_id, name, type, owner)
             VALUES (1, NULL, '/', 'DIR', 'SYSTEM')",
            [],
        )?;

        Ok(FileSystemDB {
            conn: Arc::new(Mutex::new(conn)),
            storage_path: storage_dir.to_string(),
        })
    }

    // --- NAVIGATION (Bleibt fast gleich) ---

    pub fn resolve_child_id(&self, parent_id: i64, name: &str) -> Result<Option<i64>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT id FROM nodes WHERE parent_id = ? AND name = ?",
            params![parent_id, name],
            |row| row.get(0)
        ).optional()
    }

    pub fn is_directory(&self, id: i64) -> Result<bool> {
        let conn = self.conn.lock().unwrap();
        let type_str: String = conn.query_row("SELECT type FROM nodes WHERE id = ?", params![id], |row| row.get(0))?;
        Ok(type_str == "DIR")
    }

    pub fn get_parent_id(&self, current_id: i64) -> Result<Option<i64>> {
        let conn = self.conn.lock().unwrap();
        conn.query_row("SELECT parent_id FROM nodes WHERE id = ?", params![current_id], |row| row.get(0)).optional()
    }

    pub fn get_name(&self, id: i64) -> Result<String> {
        let conn = self.conn.lock().unwrap();
        conn.query_row("SELECT name FROM nodes WHERE id = ?", params![id], |row| row.get(0))
    }

    pub fn list_directory(&self, dir_id: i64) -> Result<Vec<FileNode>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT id, name, type, size FROM nodes WHERE parent_id = ?")?;

        let rows = stmt.query_map(params![dir_id], |row| {
            Ok(FileNode {
                id: row.get(0)?,
                parent_id: Some(dir_id),
                name: row.get(1)?,
                node_type: row.get(2)?,
                size: row.get(3).unwrap_or(0),
            })
        })?;

        let mut result = Vec::new();
        for row in rows { result.push(row?); }
        Ok(result)
    }

    // --- FILE I/O (Das ist neu!) ---

    // Holt Inhalt einer Datei: Liest Hash aus DB -> Liest Datei von Disk
    pub fn get_file_content(&self, file_id: i64) -> Result<Vec<u8>> {
        let conn = self.conn.lock().unwrap();

        // Hash holen
        let hash: Option<String> = conn.query_row(
            "SELECT physical_hash FROM nodes WHERE id = ?",
            params![file_id],
            |row| row.get(0)
        )?;

        if let Some(h) = hash {
            // Pfad zusammenbauen: storage/<hash>
            let file_path = Path::new(&self.storage_path).join(h);

            // Datei lesen
            match fs::read(file_path) {
                Ok(data) => Ok(data),
                Err(e) => {
                    println!("CRITICAL ERROR: Datei fehlt auf Disk! {}", e);
                    Ok(b"ERROR: File Corrupted (Missing on Disk)".to_vec())
                }
            }
        } else {
            Ok(Vec::new()) // Leere Datei oder Ordner
        }
    }

    pub fn create_dir(&self, parent_id: i64, name: &str, owner: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO nodes (parent_id, name, type, owner) VALUES (?, ?, 'DIR', ?)",
            params![parent_id, name, owner],
        )?;
        Ok(())
    }

    // Speichert Datei: Berechnet Hash -> Schreibt auf Disk -> Schreibt Metadaten in DB
    pub fn create_file(&self, parent_id: i64, name: &str, data: &[u8], owner: &str) -> Result<()> {
        // 1. Hash berechnen (SHA256)
        let mut hasher = Sha256::new();
        hasher.update(data);
        let result = hasher.finalize();
        let hash_string = hex::encode(result);

        // 2. Datei physisch speichern (falls noch nicht da)
        let file_path = Path::new(&self.storage_path).join(&hash_string);
        if !file_path.exists() {
            println!("💾 Schreibe neuen Blob auf Disk: {}", hash_string);
            if let Err(e) = fs::File::create(&file_path).and_then(|mut f| f.write_all(data)) {
                return Err(rusqlite::Error::ToSqlConversionFailure(Box::new(e)));
            }
        } else {
            println!("♻️ Deduplizierung: Blob existiert schon, spare Speicherplatz.");
        }

        // 3. Datenbank Eintrag
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO nodes (parent_id, name, type, owner, physical_hash, size)
             VALUES (?, ?, 'FILE', ?, ?, ?)",
            params![parent_id, name, owner, hash_string, data.len()],
        )?;

        Ok(())
    }
}