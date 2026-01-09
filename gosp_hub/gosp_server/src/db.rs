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

// --- SEARCH ENGINE STRUCTS ---

#[derive(Debug, Clone)]
pub struct SearchQuery {
    pub keywords: Vec<String>,      // Textsuche im Namen/Beschreibung
    pub tags: Vec<String>,          // #tags (müssen vorhanden sein)
    pub negated_tags: Vec<String>,  // -#tags (dürfen NICHT vorhanden sein)
    pub owner: Option<String>,      // user:name
    pub filetype: Option<String>,   // filetype:pdf
    pub min_match: u8,              // --mm 50 (Prozent)
    pub force_partial: bool,        // -f (Keine 100% Treffer anzeigen)
    pub deep_search: bool,          // --deep (Inhaltssuche)
    pub export: bool,               // --export (Ergebnis speichern)
    // Später: Date Range, Size Range...
}

impl SearchQuery {
    pub fn new() -> Self {
        Self {
            keywords: Vec::new(),
            tags: Vec::new(),
            negated_tags: Vec::new(),
            owner: None,
            filetype: None,
            min_match: 100, // Standard: 100% Match bei Tags
            force_partial: false,
            deep_search: false,
            export: false,
        }
    }

    // Der Parser: Verwandelt "search --deep #finance user:admin" in ein Struct
    pub fn parse(args: Vec<String>) -> Self {
        let mut query = SearchQuery::new();

        for arg in args {
            // 1. Flags (Müssen am Anfang stehen oder zwischendrin)
            if arg == "--deep" { query.deep_search = true; continue; }
            if arg == "--export" { query.export = true; continue; }
            if arg == "-f" { query.force_partial = true; continue; }

            // 2. Min Match Parameter (Parsing wäre hier komplexer im Loop,
            // wir nehmen vereinfacht an, user schreibt --mm:50 oder wir fixen das gleich)
            if arg.starts_with("--mm:") || arg.starts_with("--min-match:") {
                let val_str = arg.split(':').nth(1).unwrap_or("100");
                query.min_match = val_str.parse().unwrap_or(100);
                continue;
            }

            // 3. Negations (-#tag)
            if arg.starts_with("-#") {
                query.negated_tags.push(arg[2..].to_string()); // Ohne -# speichern
                continue;
            }

            // 4. Tags (#tag)
            if arg.starts_with('#') {
                query.tags.push(arg.to_string());
                continue;
            }

            // 5. Dorks (user:..., filetype:...)
            if arg.starts_with("user:") {
                query.owner = Some(arg[5..].to_string());
                continue;
            }
            if arg.starts_with("filetype:") {
                query.filetype = Some(arg[9..].to_string());
                continue;
            }

            // 6. Keywords (Alles andere)
            // Ignoriere alleinstehende --mm Flags wenn wir sie nicht als Key:Value parsen
            if !arg.starts_with("--") {
                query.keywords.push(arg);
            }
        }

        // Auto-Logic: Wenn Min-Match gesetzt ist, aber < 100, macht es keinen Sinn
        // ohne Tags. Aber das handhaben wir in der Engine.
        query
    }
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

        // PERFORMANCE INDIZES (WICHTIG FÜR ARCHIV STRUKTUR)
        // Beschleunigt /archive/tags/...
        pool_data.get()?.execute(
            "CREATE INDEX IF NOT EXISTS idx_nodes_tags ON nodes(tags)", []
        )?;
        // Beschleunigt /archive/date/...
        pool_data.get()?.execute(
            "CREATE INDEX IF NOT EXISTS idx_nodes_created_at ON nodes(created_at)", []
        )?;
        // Beschleunigt /archive/filetype/...
        pool_data.get()?.execute(
            "CREATE INDEX IF NOT EXISTS idx_nodes_name ON nodes(name)", []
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

    // ==========================================
    // --- VIRTUAL FILESYSTEM ENGINE (VFS) ---
    // ==========================================

    // Für /archive/tags/[TAG]
    pub fn get_nodes_by_tag(&self, tag: &str) -> Result<Vec<FileNode>> {
        let conn = self.pool_data.get().unwrap();
        // Wir suchen nach dem Tag. % sorgt für Wildcards (z.B. "#finance" findet auch "#finance #leak")
        // Wir filtern nur Files, keine Ordner.
        let pattern = format!("%{}%", tag);
        let mut stmt = conn.prepare(
            "SELECT id, parent_id, name, type, owner, is_public, size, description, tags
             FROM nodes
             WHERE type='FILE' AND tags LIKE ? ORDER BY name ASC"
        )?;

        let rows = stmt.query_map(params![pattern], |row| {
            Ok(FileNode {
                id: row.get(0)?, parent_id: row.get(1)?, name: row.get(2)?, node_type: row.get(3)?,
                owner: row.get(4)?, is_public: row.get(5)?, size: row.get(6).unwrap_or(0),
                description: row.get(7).unwrap_or_default(), tags: row.get(8).unwrap_or_default()
            })
        })?;

        let mut result = Vec::new();
        for row in rows { result.push(row?); }
        Ok(result)
    }

    // Für /archive/filetype/[EXT]
    pub fn get_nodes_by_extension(&self, ext: &str) -> Result<Vec<FileNode>> {
        let conn = self.pool_data.get().unwrap();
        // Wir suchen Dateien, die auf .ext enden
        let pattern = format!("%.{}", ext);
        let mut stmt = conn.prepare(
            "SELECT id, parent_id, name, type, owner, is_public, size, description, tags
             FROM nodes
             WHERE type='FILE' AND name LIKE ? ORDER BY name ASC"
        )?;

        let rows = stmt.query_map(params![pattern], |row| {
            Ok(FileNode {
                id: row.get(0)?, parent_id: row.get(1)?, name: row.get(2)?, node_type: row.get(3)?,
                owner: row.get(4)?, is_public: row.get(5)?, size: row.get(6).unwrap_or(0),
                description: row.get(7).unwrap_or_default(), tags: row.get(8).unwrap_or_default()
            })
        })?;

        let mut result = Vec::new();
        for row in rows { result.push(row?); }
        Ok(result)
    }

    // BESSERE VERSION OHNE RUST DATE MATH (Nutzt SQLite Engine)
    // BESSERE VERSION OHNE RUST DATE MATH (Nutzt SQLite Engine)
    pub fn get_nodes_by_date_sql(&self, year: &str, month: Option<&str>, day: Option<&str>) -> Result<Vec<FileNode>> {
        let conn = self.pool_data.get().unwrap();

        // Wir bauen das Pattern: '2024-%' oder '2024-01-%'
        let mut pattern = format!("{}-", year);
        if let Some(m) = month {
            pattern.push_str(m);
            pattern.push('-');
            if let Some(d) = day {
                pattern.push_str(d);
            } else {
                pattern.push('%');
            }
        } else {
            pattern.push('%');
        }

        let mut stmt = conn.prepare(
            "SELECT id, parent_id, name, type, owner, is_public, size, description, tags
             FROM nodes
             WHERE type='FILE' AND date(created_at, 'unixepoch') LIKE ? ORDER BY created_at DESC"
        )?;

        let rows = stmt.query_map(params![pattern], |row| {
            Ok(FileNode {
                id: row.get(0)?, parent_id: row.get(1)?, name: row.get(2)?, node_type: row.get(3)?,
                owner: row.get(4)?, is_public: row.get(5)?, size: row.get(6).unwrap_or(0),
                description: row.get(7).unwrap_or_default(), tags: row.get(8).unwrap_or_default()
            })
        })?;

        let mut result = Vec::new();
        for row in rows { result.push(row?); }
        Ok(result)
    }

    // --- VFS HELPER: LISTING CATEGORIES ---

    // Gibt alle Jahre zurück, in denen Dateien liegen (für /archive/date)
    pub fn get_available_years(&self) -> Result<Vec<String>> {
        let conn = self.pool_data.get().unwrap();
        // SQLite Extraktion des Jahres aus dem Timestamp
        let mut stmt = conn.prepare(
            "SELECT DISTINCT strftime('%Y', datetime(created_at, 'unixepoch')) as year
             FROM nodes WHERE type='FILE' ORDER BY year DESC"
        )?;
        let rows = stmt.query_map([], |row| row.get(0))?;
        let mut res = Vec::new(); for r in rows { res.push(r?); } Ok(res)
    }

    // Gibt alle Extensions zurück (für /archive/filetype)
    // Achtung: SQLite hat kein string split, wir machen das simpel über suffix parsing in Rust oder SQL like
    // Wir holen einfach alle Namen und parsen in Rust (bei <100k files ok, sonst Cache nötig)
    pub fn get_available_extensions(&self) -> Result<Vec<String>> {
        let conn = self.pool_data.get().unwrap();
        let mut stmt = conn.prepare("SELECT name FROM nodes WHERE type='FILE'")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;

        let mut exts = std::collections::HashSet::new();
        for r in rows {
            if let Ok(name) = r {
                if let Some(idx) = name.rfind('.') {
                    if idx + 1 < name.len() {
                        exts.insert(name[idx+1..].to_lowercase());
                    }
                }
            }
        }
        let mut res: Vec<String> = exts.into_iter().collect();
        res.sort();
        Ok(res)
    }

    // Gibt Unique Tags zurück (für /archive/tags)
    // Sehr simpler Parser für "#tag1 #tag2" Strings
    pub fn get_available_tags(&self) -> Result<Vec<String>> {
        let conn = self.pool_data.get().unwrap();
        let mut stmt = conn.prepare("SELECT tags FROM nodes WHERE type='FILE' AND tags != ''")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;

        let mut unique_tags = std::collections::HashSet::new();
        for r in rows {
            if let Ok(tag_line) = r {
                // Split by space
                for t in tag_line.split_whitespace() {
                    if t.starts_with('#') {
                        unique_tags.insert(t.to_string());
                    }
                }
            }
        }
        let mut res: Vec<String> = unique_tags.into_iter().collect();
        res.sort();
        Ok(res)
    }

    // --- MULTI-TAG ENGINE ---

    // Findet Dateien, die ALLE angegebenen Tags besitzen (AND Verknüpfung)
    pub fn get_nodes_by_multi_tags(&self, tags: Vec<&str>) -> Result<Vec<FileNode>> {
        if tags.is_empty() { return Ok(Vec::new()); }

        let conn = self.pool_data.get().unwrap();

        // Wir bauen den Query dynamisch:
        // SELECT ... WHERE tags LIKE '%#tag1%' AND tags LIKE '%#tag2%' ...
        let mut query = String::from("SELECT id, parent_id, name, type, owner, is_public, size, description, tags FROM nodes WHERE type='FILE'");

        // Für jeden Tag hängen wir ein AND an
        for _ in 0..tags.len() {
            query.push_str(" AND tags LIKE ?");
        }
        query.push_str(" ORDER BY name ASC");

        let mut stmt = conn.prepare(&query)?;

        // Wir bauen die Parameter-Liste
        // (Jeder Tag muss mit % umschlossen werden für LIKE)
        let patterns: Vec<String> = tags.iter().map(|t| format!("%{}%", t)).collect();

        // Rusqlite Workaround für dynamische Parameter-Anzahl
        let mut params: Vec<&dyn rusqlite::ToSql> = Vec::new();
        for p in &patterns { params.push(p); }

        let rows = stmt.query_map(params.as_slice(), |row| {
            Ok(FileNode {
                id: row.get(0)?, parent_id: row.get(1)?, name: row.get(2)?, node_type: row.get(3)?,
                owner: row.get(4)?, is_public: row.get(5)?, size: row.get(6).unwrap_or(0),
                description: row.get(7).unwrap_or_default(), tags: row.get(8).unwrap_or_default()
            })
        })?;

        let mut result = Vec::new();
        for row in rows { result.push(row?); }
        Ok(result)
    }

    // --- COUNTRY ENGINE ---

    // Listet alle Länder auf, die im System bekannt sind.
    // Da wir noch keine feste 'country' Spalte haben, scannen wir die Tags nach bekannten Ländern.
    // Das ist ein Workaround, bis wir echte Metadaten-Felder haben.
    pub fn get_available_countries(&self) -> Result<Vec<String>> {
        // Liste der Länder, die wir als "Ordner" anzeigen wollen
        let known_countries = vec![
            "germany", "usa", "russia", "china", "france", "uk", "brazil", "india", "japan", "switzerland"
        ];

        let conn = self.pool_data.get().unwrap();
        // Wir prüfen, welche dieser Länder-Tags tatsächlich in Verwendung sind
        let mut active_countries = Vec::new();

        for country in known_countries {
            // Checken ob mindestens 1 Datei diesen Tag hat
            let pattern = format!("%#{}%", country);
            let count: i64 = conn.query_row(
                "SELECT COUNT(*) FROM nodes WHERE type='FILE' AND tags LIKE ?",
                params![pattern],
                |r| r.get(0)
            ).unwrap_or(0);

            if count > 0 {
                active_countries.push(country.to_string());
            }
        }
        // Großschreibung für schöne Ordnernamen
        let formatted: Vec<String> = active_countries.iter().map(|s| s.to_uppercase()).collect();
        Ok(formatted)
    }

    // Listet Dateien eines Landes
    pub fn get_nodes_by_country(&self, country_name: &str) -> Result<Vec<FileNode>> {
        // Wir suchen einfach nach dem Tag #countryname (lowercase)
        let tag = format!("#{}", country_name.to_lowercase());
        self.get_nodes_by_tag(&tag)
    }

    // --- ULTIMATE SEARCH ENGINE ---

    // --- ULTIMATE SEARCH ENGINE ---

    pub fn execute_complex_search(&self, query: SearchQuery) -> Result<Vec<FileNode>> {
        let conn = self.pool_data.get().unwrap();

        // 1. PHASE: METADATA FETCH
        // Wir holen alles (File Type) und filtern in Rust.
        let mut stmt = conn.prepare(
            "SELECT id, parent_id, name, type, owner, is_public, size, description, tags, physical_hash
             FROM nodes WHERE type='FILE'"
        )?;

        let rows = stmt.query_map([], |row| {
            Ok((FileNode {
                id: row.get(0)?, parent_id: row.get(1)?, name: row.get(2)?, node_type: row.get(3)?,
                owner: row.get(4)?, is_public: row.get(5)?, size: row.get(6).unwrap_or(0),
                description: row.get(7).unwrap_or_default(), tags: row.get(8).unwrap_or_default()
            }, row.get::<_, Option<String>>(9)?))
        })?;

        let mut results = Vec::new();

        // 2. PHASE: INTELLIGENT FILTERING
        for row in rows {
            let (node, phys_hash) = row?;
            let mut keep = true;

            // A. DORKS (user:, filetype:)
            if let Some(ref owner) = query.owner {
                if &node.owner != owner { keep = false; }
            }
            if let Some(ref ft) = query.filetype {
                if !node.name.to_lowercase().ends_with(&format!(".{}", ft.to_lowercase())) { keep = false; }
            }
            if !keep { continue; }

            // B. NEGATIONS (-#tag)
            for neg_tag in &query.negated_tags {
                if node.tags.contains(&format!("#{}", neg_tag)) {
                    keep = false; break;
                }
            }
            if !keep { continue; }

            // C. TAG MATCHING LOGIC
            if !query.tags.is_empty() {
                let mut matches = 0;
                for req_tag in &query.tags {
                    if node.tags.contains(req_tag) { matches += 1; }
                }

                let total_req = query.tags.len();

                // SPEZIAL-LOGIK: --mm:0 bedeutet EXCLUSION (Keiner der Tags darf da sein)
                if query.min_match == 0 {
                    if matches > 0 { keep = false; }
                }
                // STANDARD-LOGIK: Mindestens X Prozent Übereinstimmung
                else {
                    let percentage = (matches as f32 / total_req as f32) * 100.0;
                    if percentage < (query.min_match as f32) {
                        keep = false;
                    }
                    // -f Force Partial (Perfekte Treffer ausblenden)
                    if query.force_partial && matches == total_req {
                        keep = false;
                    }
                }
            }
            if !keep { continue; }

            // D. KEYWORD SEARCH (Deep vs. Shallow)
            if !query.keywords.is_empty() {
                let mut keyword_hit = false;

                if query.deep_search {
                    // --- DEEP SEARCH (CONTENT) ---
                    if let Some(hash) = &phys_hash {
                        let path = self.get_sharded_path(hash);
                        // Wir lesen die Datei "Lossy" (erlaubt Text-Suche auch in Binaries/PDF Fragmenten)
                        if let Ok(content) = fs::read(path) {
                            let content_str = String::from_utf8_lossy(&content).to_lowercase();
                            // Check: Sind ALLE Keywords im Text? (AND Verknüpfung)
                            let mut all_found = true;
                            for kw in &query.keywords {
                                if !content_str.contains(&kw.to_lowercase()) {
                                    all_found = false; break;
                                }
                            }
                            if all_found { keyword_hit = true; }
                        }
                    }
                } else {
                    // --- SHALLOW SEARCH (METADATA) ---
                    let full_text = format!("{} {}", node.name, node.description).to_lowercase();
                    let mut all_found = true;
                    for kw in &query.keywords {
                        if !full_text.contains(&kw.to_lowercase()) {
                            all_found = false; break;
                        }
                    }
                    if all_found { keyword_hit = true; }
                }

                if !keyword_hit { keep = false; }
            }

            if keep {
                results.push(node);
            }
        }

        Ok(results)
    }
}