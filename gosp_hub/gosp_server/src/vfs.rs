use std::collections::HashMap;

// Typen für unser System
#[derive(Clone, Debug)]
pub enum NodeType {
    Folder,
    File { size: u64, content: Vec<u8> }, // JETZT NEU: content speichert die Daten
}

#[derive(Clone, Debug)]
pub struct Node {
    pub name: String,
    pub node_type: NodeType,
    pub created_by: String,
}

pub struct VirtualFileSystem {
    nodes: HashMap<String, Node>,
}

impl VirtualFileSystem {
    pub fn new() -> Self {
        let mut vfs = VirtualFileSystem {
            nodes: HashMap::new(),
        };
        vfs.nodes.insert("/".to_string(), Node {
            name: "/".to_string(),
            node_type: NodeType::Folder,
            created_by: "SYSTEM".to_string(),
        });
        vfs
    }

    pub fn mkdir(&mut self, path: &str, owner: &str) -> Result<String, String> {
        if self.nodes.contains_key(path) {
            return Err("Ordner existiert bereits.".to_string());
        }
        let name = path.split('/').last().unwrap_or("?").to_string();
        self.nodes.insert(path.to_string(), Node {
            name,
            node_type: NodeType::Folder,
            created_by: owner.to_string(),
        });
        Ok(format!("Ordner erstellt: {}", path))
    }

    // --- NEU: Datei erstellen / überschreiben ---
    pub fn create_file(&mut self, path: &str, data: Vec<u8>, owner: &str) -> Result<String, String> {
        let name = path.split('/').last().unwrap_or("?").to_string();
        let size = data.len() as u64;

        self.nodes.insert(path.to_string(), Node {
            name,
            node_type: NodeType::File { size, content: data },
            created_by: owner.to_string(),
        });
        Ok(format!("Datei gespeichert: {} ({} Bytes)", path, size))
    }

    // --- NEU: Datei lesen ---
    pub fn read_file(&self, path: &str) -> Result<Vec<u8>, String> {
        if let Some(node) = self.nodes.get(path) {
            match &node.node_type {
                NodeType::File { content, .. } => Ok(content.clone()),
                NodeType::Folder => Err("Das ist ein Ordner, keine Datei.".to_string()),
            }
        } else {
            Err("Datei nicht gefunden.".to_string())
        }
    }

    pub fn ls(&self, current_path: &str) -> String {
        let mut output = String::new();
        let is_root = current_path == "/";

        for (path, node) in &self.nodes {
            if path == "/" { continue; }

            if let Some(rest) = path.strip_prefix(current_path) {
                let clean_rest = if is_root { rest } else { rest.strip_prefix("/").unwrap_or(rest) };

                if !clean_rest.contains('/') && !clean_rest.is_empty() {
                     let info = match &node.node_type {
                        NodeType::Folder => "📁 DIR ".to_string(),
                        NodeType::File { size, .. } => format!("📄 {:<4}", size), // Größe anzeigen
                    };
                    output.push_str(&format!("{} {}  (Owner: {}...)\n", info, node.name, &node.created_by[0..4]));
                }
            }
        }
        if output.is_empty() { return "(leer)\n".to_string(); }
        output
    }

    pub fn exists(&self, path: &str) -> bool { self.nodes.contains_key(path) }

    pub fn is_dir(&self, path: &str) -> bool {
        if let Some(node) = self.nodes.get(path) {
            matches!(node.node_type, NodeType::Folder)
        } else { false }
    }
}