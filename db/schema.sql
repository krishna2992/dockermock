CREATE TABLE IF NOT EXISTS images (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    tag TEXT NOT NULL,
    json_data TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, 
    gid TEXT UNIQUE NOT NULL,
    UNIQUE(name, tag)
);

CREATE TABLE IF NOT EXISTS containers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT UNIQUE NOT NULL,                        -- Container name (hostname)
    image_id INTEGER REFERENCES images(id) ON DELETE SET NULL,
    status TEXT CHECK (status IN ('created', 'running', 'stopped', 'paused', 'exited')) 
           DEFAULT 'created',
    pid INTEGER DEFAULT -1,                                      -- PID of running process (if applicable)
    config_json TEXT,                                 -- Full OCI config JSON blob
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    started_at TIMESTAMP,
    exited_at TIMESTAMP,
    exit_code INTEGER, 
    project TEXT, 
    service TEXT, 
    gid TEXT UNIQUE NOT NULL
);


CREATE TABLE IF NOT EXISTS allocated_subnets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    subnet TEXT NOT NULL,
    prefix INTEGER NOT NULL,
    UNIQUE(subnet, prefix)
);

CREATE TABLE IF NOT EXISTS networks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name VARCHAR(255) NOT NULL,
    driver VARCHAR(100) DEFAULT 'bridge', -- bridge, host, overlay, macvlan, none
    subnet VARCHAR(32),
    prefix INTEGER,
    labels TEXT DEFAULT '{}',
    created_at TIMESTAMP  DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(name)
);

CREATE TABLE IF NOT EXISTS container_networks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    network_id INTEGER NOT NULL,
    container_id INTEGER NOT NULL,
    ip_address TEXT NOT NULL,
    UNIQUE(network_id, container_id),  -- prevent duplicate entries
    FOREIGN KEY (network_id) REFERENCES networks(id),
    FOREIGN KEY (container_id) REFERENCES containers(id)
);

CREATE TABLE IF NOT EXISTS volumes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT UNIQUE NOT NULL,                        -- Volume name (must be unique)
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,   -- When the volume was created
    driver TEXT DEFAULT 'zfs',                        -- Volume driver (e.g., zfs, nullfs, etc.)
    path TEXT NOT NULL,                               -- Host path where the volume is mounted/stored
    labels TEXT,                                      -- Optional metadata (stored as JSON string)
    options TEXT                                      -- Driver-specific config (stored as JSON string)
);

CREATE TABLE IF NOT EXISTS volume_containers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    volume_id INTEGER NOT NULL,
    container_id INTEGER NOT NULL,
    UNIQUE(volume_id, container_id),                   -- prevent duplicate entries
    FOREIGN KEY (volume_id) REFERENCES volumes(id),
    FOREIGN KEY (container_id) REFERENCES containers(id)
);
