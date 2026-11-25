-- Sovereign Memory SQLite FTS5 + sqlite-vec (vec0) Interoperability Schema
-- Version: 1.0.0
-- Security Note: Sovereign Memory never stores unencrypted databases on disk by default.
-- This schema is generated on demand via `sovereign-memory export-sqlite` for local
-- offline SQLite tooling, analytical queries, and portable backups.

PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;

CREATE TABLE IF NOT EXISTS memories (
    rowid INTEGER PRIMARY KEY AUTOINCREMENT,
    id TEXT NOT NULL UNIQUE,
    source_type TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    app_name TEXT NOT NULL,
    window_title TEXT NOT NULL,
    title TEXT NOT NULL,
    content TEXT NOT NULL,
    source_path TEXT,
    line_anchor TEXT,
    content_hash TEXT NOT NULL,
    dhash INTEGER,
    tags_json TEXT NOT NULL DEFAULT '[]',
    redactions_applied INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_memories_timestamp ON memories(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_memories_source_type ON memories(source_type);
CREATE INDEX IF NOT EXISTS idx_memories_app_name ON memories(app_name);
CREATE INDEX IF NOT EXISTS idx_memories_content_hash ON memories(content_hash);

-- Full-Text Search (BM25) using SQLite FTS5 with Porter stemming and Unicode61 tokenizer.
CREATE VIRTUAL TABLE IF NOT EXISTS memories_fts USING fts5(
    title,
    content,
    app_name,
    window_title,
    content='memories',
    content_rowid='rowid',
    tokenize='porter unicode61'
);

CREATE TRIGGER IF NOT EXISTS memories_ai AFTER INSERT ON memories BEGIN
    INSERT INTO memories_fts(rowid, title, content, app_name, window_title)
    VALUES (new.rowid, new.title, new.content, new.app_name, new.window_title);
END;

CREATE TRIGGER IF NOT EXISTS memories_ad AFTER DELETE ON memories BEGIN
    INSERT INTO memories_fts(memories_fts, rowid, title, content, app_name, window_title)
    VALUES ('delete', old.rowid, old.title, old.content, old.app_name, old.window_title);
END;

CREATE TRIGGER IF NOT EXISTS memories_au AFTER UPDATE ON memories BEGIN
    INSERT INTO memories_fts(memories_fts, rowid, title, content, app_name, window_title)
    VALUES ('delete', old.rowid, old.title, old.content, old.app_name, old.window_title);
    INSERT INTO memories_fts(rowid, title, content, app_name, window_title)
    VALUES (new.rowid, new.title, new.content, new.app_name, new.window_title);
END;

-- Portable embedding storage compatible with stock SQLite (including node:sqlite).
CREATE TABLE IF NOT EXISTS memory_embeddings (
    memory_id INTEGER PRIMARY KEY REFERENCES memories(rowid) ON DELETE CASCADE,
    dims INTEGER NOT NULL DEFAULT 128,
    embedding_json TEXT NOT NULL
);

-- Native vector similarity virtual table for sqlite-vec (load sqlite-vec extension before executing):
--   .load vec0
CREATE VIRTUAL TABLE IF NOT EXISTS memories_vec USING vec0(
    memory_id INTEGER PRIMARY KEY,
    embedding float[128]
);
