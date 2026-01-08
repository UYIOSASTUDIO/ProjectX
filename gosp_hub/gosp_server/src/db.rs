use r2d2::Pool;
use r2d2_sqlite::SqliteConnectionManager;
use rusqlite::{params, Result, OptionalExtension};
use std::fs;
use std::path::{Path, PathBuf};
use sha2::{Sha256, Digest};
use std::io::Write;
use uuid::Uuid;

const USER_QUOTA_LIMIT: usize = 100 * 1024 * 1024;

pub struct FileSystemDB {
    pool_auth: Pool<SqliteConnectionManager>,
    pool_data: Pool<SqliteConnectionManager>,
    pool_audit: Pool<SqliteConnectionManager>,
    storage_path: String,
}

#[derive(Debug)]
pub struct FileNode {
    pub id: i64,
    pub parent_id: Option<i64>,
    pub name: String,
    pub node_type: String,
    pub owner: String,
    pub is_public: bool,
    pub size: usize,
    // NEU: Metadaten
    pub description: String,
    pub tags: String,
}

impl FileSystemDB {
    pub fn new(base_path: &str, storage_dir: &str) -> Result<Self, Box<dyn std::error::Error>> {
        fs::create_dir_all(storage_dir)?;
        fs::create_dir_all(format!("{}/temp", storage_dir))?;

        let pool_auth = Self::init_pool(&format!("{}_auth.db", base_path))?;
        let pool_data = Self::init_pool(&format!("{}_data.db", base_path))?;
        let pool_audit = Self::init_pool(&format!("{}_audit.db", base_path))?;

        // AUTH DB
        pool_auth.get()?.execute(
            "CREATE TABLE IF NOT EXISTS users (
                public_key TEXT PRIMARY KEY,
                username TEXT UNIQUE NOT NULL,
                reputation INTEGER DEFAULT 0,
                used_storage INTEGER DEFAULT 0,
                created_at INTEGER DEFAULT (strftime('%s', 'now'))
            )", []
        )?;

        // DATA DB (MIT NEUEN SPALTEN)
        pool_data.get()?.execute(
            "CREATE TABLE IF NOT EXISTS nodes (
                id INTEGER PRIMARY KEY,
                parent_id INTEGER,
                name TEXT NOT NULL,
                type TEXT NOT NULL,
                owner TEXT NOT NULL,
                is_public BOOLEAN DEFAULT 1,
                physical_hash TEXT,
                size INTEGER,
                description TEXT DEFAULT '',
                tags TEXT DEFAULT '',
                created_at INTEGER DEFAULT (strftime('%s', 'now')),
                UNIQUE(parent_id, name)
            )", []
        )?;

        pool_data.get()?.execute(
            "INSERT OR IGNORE INTO nodes (id, parent_id, name, type, owner, is_public, description, tags)
             VALUES (1, NULL, '/', 'DIR', 'SYSTEM', 1, 'Root Directory', '')", []
        )?;

        // AUDIT DB
        pool_audit.get()?.execute(
            "CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY,
                username TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT NOT NULL,
                details TEXT,
                timestamp INTEGER DEFAULT (strftime('%s', 'now'))
            )", []
        )?;

        let id_root = 1;
        let readme_name = "ReadMe.txt";

        // Check, ob sie schon existiert
        let readme_exists: i64 = pool_data.get()?.query_row(
            "SELECT COUNT(*) FROM nodes WHERE parent_id = ? AND name = ?",
            params![id_root, readme_name],
            |r| r.get(0)
        ).unwrap_or(0);

        if readme_exists == 0 {
            // ÄNDERUNG: Wir benutzen r#""# statt b"", damit Umlaute (ä,ö,ü) erlaubt sind!
            let content_str = r#"
========================================================================
                       E K L A T   N E T W O R K
                     Global Open Research Archive
========================================================================

WILLKOMMEN IM SYSTEM.

Dies ist kein Spielplatz. Dies ist ein Werkzeug zur Archivierung und
Analyse von Daten, die der Öffentlichkeit zugänglich sein sollten.

STRUKTUR:
---------
1. /incoming
   Hier landen ALLE neuen Uploads. Dieser Bereich ist volatil.
   Die Community prüft die Daten auf Echtheit und Relevanz.

2. /archive
   Verifizierte Datensätze.
   Schreibgeschützt (WORM). Was hier liegt, ist Geschichte.
   Zugang über Tags (z.B. 'cd /archive/finance').

3. /users
   Dein persönlicher Workspace.

BEFEHLE:
--------
- upload <file>    : Daten einspeisen (erfordert Tags & Beschreibung)
- search <keyword> : Das Archiv durchsuchen
- archive <id>     : Eine Datei von /incoming ins Archiv überführen
- log              : System-Aktivitäten einsehen

VERHALTENSREGELN:
-----------------
Wissen ist frei, aber Qualität ist Pflicht.
Spam, Fakes oder irrelevante Daten werden entfernt.

EOF
"#;

            let content = content_str.as_bytes();

            let mut hasher = Sha256::new(); hasher.update(content); let hash_string = hex::encode(hasher.finalize());

            // Pfad berechnen (manuell, da wir 'self' hier noch nicht fertig haben)
            let mut path = std::path::PathBuf::from(storage_dir);
            if hash_string.len() >= 4 { path.push(&hash_string[0..2]); path.push(&hash_string[2..4]); }
            fs::create_dir_all(&path)?;
            path.push(&hash_string);

            if !path.exists() {
                let mut f = fs::File::create(&path)?;
                f.write_all(content)?;
            }

            // 2. DB Eintrag
            pool_data.get()?.execute(
                "INSERT INTO nodes (parent_id, name, type, owner, is_public, physical_hash, size, description, tags)
             VALUES (?, ?, 'FILE', 'SYSTEM', 1, ?, ?, 'System Manifesto & Manual', '#system #manual #help')",
                params![id_root, readme_name, hash_string, content.len()]
            )?;

            println!("📄 System: ReadMe.txt wurde generiert.");
        }

        Ok(FileSystemDB { pool_auth, pool_data, pool_audit, storage_path: storage_dir.to_string() })
    }

    fn init_pool(path: &str) -> Result<Pool<SqliteConnectionManager>, Box<dyn std::error::Error>> {
        let manager = SqliteConnectionManager::file(path)
            .with_init(|c| c.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;"));
        let pool = Pool::new(manager)?;
        Ok(pool)
    }

    fn get_sharded_path(&self, hash: &str) -> PathBuf {
        let mut path = PathBuf::from(&self.storage_path);
        if hash.len() >= 4 { path.push(&hash[0..2]); path.push(&hash[2..4]); }
        path.push(hash);
        path
    }

    fn log_event(&self, username: &str, action: &str, target: &str, details: &str) {
        if let Ok(conn) = self.pool_audit.get() {
            let _ = conn.execute("INSERT INTO audit_log (username, action, target, details) VALUES (?, ?, ?, ?)", params![username, action, target, details]);
        }
    }

    pub fn get_recent_logs(&self, limit: usize) -> Result<Vec<String>> {
        let conn = self.pool_audit.get().unwrap();
        let mut stmt = conn.prepare("SELECT timestamp, username, action, target, details FROM audit_log ORDER BY id DESC LIMIT ?")?;
        let rows = stmt.query_map(params![limit], |row| {
            let ts: i64 = row.get(0)?;
            let user: String = row.get(1)?;
            let act: String = row.get(2)?;
            let tgt: String = row.get(3)?;
            let det: String = row.get(4)?;
            Ok(format!("[{}] {} : {} -> {} ({})", ts, user, act, tgt, det))
        })?;
        let mut logs = Vec::new(); for r in rows { logs.push(r?); } Ok(logs)
    }

    // --- USER MANAGEMENT ---
    pub fn get_username(&self, public_key: &str) -> Result<Option<String>> {
        self.pool_auth.get().unwrap().query_row("SELECT username FROM users WHERE public_key = ?", params![public_key], |row| row.get(0)).optional()
    }

    pub fn register_user(&self, public_key: &str, username: &str) -> Result<String> {
        let conn_auth = self.pool_auth.get().unwrap();
        let exists: i64 = conn_auth.query_row("SELECT COUNT(*) FROM users WHERE username = ?", params![username], |r| r.get(0)).unwrap_or(0);
        if exists > 0 { return Ok(format!("Fehler: Name '{}' vergeben.", username)); }
        let key_exists: i64 = conn_auth.query_row("SELECT COUNT(*) FROM users WHERE public_key = ?", params![public_key], |r| r.get(0)).unwrap_or(0);
        if key_exists > 0 { return Ok("Fehler: Schon registriert.".into()); }

        conn_auth.execute("INSERT INTO users (public_key, username, used_storage) VALUES (?, ?, 0)", params![public_key, username])?;

        let short_id = if public_key.len() >= 8 { &public_key[0..8] } else { public_key };
        let count = self.pool_data.get().unwrap().execute("UPDATE nodes SET owner = ? WHERE owner = ?", params![username, short_id])?;

        self.log_event(username, "REGISTER", "SELF", &format!("Migration: {}", count));
        Ok(format!("Willkommen, {}. {} Dateien übernommen.", username, count))
    }

    pub fn change_username(&self, public_key: &str, new_name: &str) -> Result<String> {
        let conn_auth = self.pool_auth.get().unwrap();
        let old_name: Option<String> = conn_auth.query_row("SELECT username FROM users WHERE public_key = ?", params![public_key], |r| r.get(0)).optional()?;
        let old_name = match old_name { Some(n) => n, None => return Ok("Nicht registriert.".into()) };
        let exists: i64 = conn_auth.query_row("SELECT COUNT(*) FROM users WHERE username = ?", params![new_name], |r| r.get(0)).unwrap_or(0);
        if exists > 0 { return Ok(format!("Name '{}' vergeben.", new_name)); }

        conn_auth.execute("UPDATE users SET username = ? WHERE public_key = ?", params![new_name, public_key])?;
        let moved = self.pool_data.get().unwrap().execute("UPDATE nodes SET owner = ? WHERE owner = ?", params![new_name, old_name])?;
        self.log_event(&old_name, "RENAME", new_name, &format!("Moved: {}", moved));
        Ok(format!("Erfolg: Identität gewechselt zu '{}'.", new_name))
    }

    fn check_quota(&self, owner: &str, new_bytes: usize) -> Result<bool> {
        let used: usize = self.pool_auth.get().unwrap().query_row("SELECT used_storage FROM users WHERE username = ?", params![owner], |r| r.get(0)).unwrap_or(0);
        if used + new_bytes > USER_QUOTA_LIMIT { Ok(false) } else { Ok(true) }
    }

    fn update_quota(&self, owner: &str, delta: i64) -> Result<()> {
        self.pool_auth.get().unwrap().execute("UPDATE users SET used_storage = MAX(0, used_storage + ?) WHERE username = ?", params![delta, owner])?;
        Ok(())
    }

    // --- FILESYSTEM & RESEARCH ENGINE ---

    pub fn resolve_child_id(&self, parent_id: i64, name: &str) -> Result<Option<i64>> {
        self.pool_data.get().unwrap().query_row("SELECT id FROM nodes WHERE parent_id = ? AND name = ?", params![parent_id, name], |r| r.get(0)).optional()
    }

    pub fn get_node_info(&self, id: i64) -> Result<Option<FileNode>> {
        self.pool_data.get().unwrap().query_row(
            "SELECT id, parent_id, name, type, owner, is_public, size, description, tags FROM nodes WHERE id = ?",
            params![id],
            |row| Ok(FileNode {
                id: row.get(0)?, parent_id: row.get(1)?, name: row.get(2)?, node_type: row.get(3)?, owner: row.get(4)?, is_public: row.get(5)?, size: row.get(6).unwrap_or(0),
                description: row.get(7).unwrap_or_default(), tags: row.get(8).unwrap_or_default()
            })
        ).optional()
    }

    pub fn get_parent_id(&self, current_id: i64) -> Result<Option<i64>> {
        self.pool_data.get().unwrap().query_row("SELECT parent_id FROM nodes WHERE id = ?", params![current_id], |r| r.get(0)).optional()
    }

    pub fn list_directory(&self, dir_id: i64) -> Result<Vec<FileNode>> {
        let conn = self.pool_data.get().unwrap();
        let mut stmt = conn.prepare("SELECT id, name, type, owner, is_public, size, description, tags FROM nodes WHERE parent_id = ?")?;
        let rows = stmt.query_map(params![dir_id], |row| {
            Ok(FileNode {
                id: row.get(0)?, parent_id: Some(dir_id), name: row.get(1)?, node_type: row.get(2)?, owner: row.get(3)?, is_public: row.get(4)?, size: row.get(5).unwrap_or(0),
                description: row.get(6).unwrap_or_default(), tags: row.get(7).unwrap_or_default()
            })
        })?;
        let mut result = Vec::new(); for row in rows { result.push(row?); } Ok(result)
    }

    // --- NEU: SEARCH ENGINE ---
    pub fn search_nodes(&self, query: &str) -> Result<Vec<FileNode>> {
        let conn = self.pool_data.get().unwrap();
        // Suche in Name, Beschreibung und Tags (Case Insensitive dank SQL)
        let pattern = format!("%{}%", query);
        let mut stmt = conn.prepare(
            "SELECT id, parent_id, name, type, owner, is_public, size, description, tags
             FROM nodes
             WHERE name LIKE ?1 OR description LIKE ?1 OR tags LIKE ?1
             LIMIT 50"
        )?;

        let rows = stmt.query_map(params![pattern], |row| {
            Ok(FileNode {
                id: row.get(0)?, parent_id: row.get(1)?, name: row.get(2)?, node_type: row.get(3)?, owner: row.get(4)?, is_public: row.get(5)?, size: row.get(6).unwrap_or(0),
                description: row.get(7).unwrap_or_default(), tags: row.get(8).unwrap_or_default()
            })
        })?;

        let mut result = Vec::new(); for row in rows { result.push(row?); } Ok(result)
    }

    pub fn get_file_content(&self, file_id: i64) -> Result<Vec<u8>> {
        let conn = self.pool_data.get().unwrap();
        let hash: Option<String> = conn.query_row("SELECT physical_hash FROM nodes WHERE id = ?", params![file_id], |r| r.get(0))?;
        if let Some(h) = hash {
            let file_path = self.get_sharded_path(&h);
            match fs::read(file_path) { Ok(d) => Ok(d), Err(_) => Ok(b"ERROR: Missing File".to_vec()) }
        } else { Ok(Vec::new()) }
    }

    pub fn create_dir(&self, parent_id: i64, name: &str, owner: &str) -> Result<()> {
        self.pool_data.get().unwrap().execute("INSERT INTO nodes (parent_id, name, type, owner, is_public) VALUES (?, ?, 'DIR', ?, 1)", params![parent_id, name, owner])?;
        self.log_event(owner, "MKDIR", name, &format!("Parent: {}", parent_id));
        Ok(())
    }

    // --- UPDATE: CREATE FILE NIMMT JETZT METADATEN ---
    pub fn create_file(&self, parent_id: i64, name: &str, data: &[u8], owner: &str, description: &str, tags: &str) -> Result<String> {
        if !self.check_quota(owner, data.len()).unwrap_or(true) {
            self.log_event(owner, "UPLOAD_FAIL", name, "Quota exceeded");
            return Ok(format!("FEHLER: Quota voll! (Limit: {} MB)", USER_QUOTA_LIMIT / 1024 / 1024));
        }

        let mut old_size: usize = 0;
        if let Some(existing_id) = self.resolve_child_id(parent_id, name)? {
            if let Some(node) = self.get_node_info(existing_id)? {
                if node.owner != owner {
                    self.log_event(owner, "UPLOAD_DENIED", name, &format!("Owned by {}", node.owner));
                    return Ok(format!("FEHLER: Gehört '{}'.", node.owner));
                }
                old_size = node.size;
            }
        }

        let mut hasher = Sha256::new(); hasher.update(data); let hash_string = hex::encode(hasher.finalize());
        let final_path = self.get_sharded_path(&hash_string);

        if !final_path.exists() {
            if let Some(parent) = final_path.parent() { fs::create_dir_all(parent).map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?; }
            let temp_filename = Uuid::new_v4().to_string();
            let temp_path = Path::new(&self.storage_path).join("temp").join(temp_filename);
            {
                let mut f = fs::File::create(&temp_path).map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
                f.write_all(data).map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
                f.sync_all().map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
            }
            fs::rename(&temp_path, &final_path).map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
        }

        // DB Insert mit DESCRIPTION und TAGS
        self.pool_data.get().unwrap().execute(
            "INSERT OR REPLACE INTO nodes (parent_id, name, type, owner, is_public, physical_hash, size, description, tags) VALUES (?, ?, 'FILE', ?, 1, ?, ?, ?, ?)",
            params![parent_id, name, owner, hash_string, data.len(), description, tags]
        )?;

        let delta = (data.len() as i64) - (old_size as i64);
        let _ = self.update_quota(owner, delta);

        self.log_event(owner, "UPLOAD", name, &format!("Tags: {}", tags));
        Ok(format!("Archiviert: {} ({} bytes)", name, data.len()))
    }

    pub fn delete_node(&self, parent_id: i64, name: &str, user_req: &str) -> Result<String> {
        let conn_data = self.pool_data.get().unwrap();

        let archive_id: i64 = conn_data.query_row(
            "SELECT id FROM nodes WHERE parent_id = 1 AND name = 'archive'",
            [],
            |r| r.get(0)
        ).unwrap_or(0);

        if parent_id == archive_id && user_req != "admin" {
            // Enterprise Rule: WORM (Write Once Read Many)
            self.log_event(user_req, "DELETE_FAIL", name, "Versuch, Archiv zu manipulieren");
            return Ok("VERWEIGERT: Archivierte Akten sind unveränderlich. Wende dich an den SysAdmin.".to_string());
        }

        let node_opt = conn_data.query_row("SELECT id, owner, type, size FROM nodes WHERE parent_id = ? AND name = ?", params![parent_id, name],
                                           |row| Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?, row.get::<_, String>(2)?, row.get::<_, usize>(3)?))).optional()?;

        if let Some((id, owner, ntype, size)) = node_opt {
            if owner != user_req && user_req != "admin" { return Ok(format!("Fehler: Gehört {}", owner)); }
            if ntype == "DIR" {
                let c: i64 = conn_data.query_row("SELECT COUNT(*) FROM nodes WHERE parent_id = ?", params![id], |r| r.get(0))?;
                if c > 0 { return Ok("Fehler: Ordner nicht leer".to_string()); }
            }
            conn_data.execute("DELETE FROM nodes WHERE id = ?", params![id])?;
            if ntype == "FILE" { let _ = self.update_quota(&owner, -(size as i64)); }
            self.log_event(user_req, "DELETE", name, &format!("Type: {}", ntype));
            Ok("Gelöscht.".to_string())
        } else { Ok("Nicht gefunden".to_string()) }
    }

    // --- NEU: ARCHIVE BEFEHL ---
    pub fn archive_node(&self, node_id: i64, user_acting: &str) -> Result<String> {
        let conn = self.pool_data.get().unwrap();

        // 1. Node Infos holen
        let node = match self.get_node_info(node_id)? {
            Some(n) => n,
            None => return Ok("Fehler: ID nicht gefunden.".to_string()),
        };

        // 2. Sicherheits-Checks
        if node.node_type == "DIR" {
            return Ok("Fehler: Du kannst nur Dateien archivieren, keine Ordner.".to_string());
        }

        // 3. Qualitäts-Check (Research Tool Standard!)
        if node.description.is_empty() || node.tags.is_empty() {
            return Ok("ABGELEHNT: Archivierung erfordert Tags und Beschreibung. Nutze Metadaten-Editoren (später).".to_string());
        }

        // 4. Ziel-Ordner finden (/archive)
        // Wir suchen die ID des Ordners 'archive' im Root (Parent 1)
        let archive_id: i64 = conn.query_row(
            "SELECT id FROM nodes WHERE parent_id = 1 AND name = 'archive'",
            [],
            |r| r.get(0)
        ).unwrap_or(0);

        if archive_id == 0 { return Ok("Systemfehler: /archive Ordner fehlt.".to_string()); }

        // 5. Verschieben (Update Parent ID)
        // Wir ändern einfach den 'parent_id' auf den Archiv-Ordner.
        let result = conn.execute(
            "UPDATE nodes SET parent_id = ? WHERE id = ?",
            params![archive_id, node_id]
        );

        match result {
            Ok(_) => {
                self.log_event(user_acting, "ARCHIVE", &node.name, &format!("Node ID: {}", node_id));
                Ok(format!("Erfolg: '{}' (ID: {}) wurde ins Archiv überführt.", node.name, node_id))
            },
            Err(e) => Ok(format!("Fehler beim Verschieben: {}", e)) // Meistens Name-Kollision im Archiv
        }
    }
}