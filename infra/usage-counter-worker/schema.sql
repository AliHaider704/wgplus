CREATE TABLE IF NOT EXISTS active_installs (
    install_hash TEXT PRIMARY KEY,
    platform TEXT NOT NULL,
    app_version TEXT NOT NULL,
    version_code INTEGER NOT NULL,
    os_major TEXT NOT NULL,
    bucket_ts INTEGER NOT NULL,
    last_seen_ts INTEGER NOT NULL
);
