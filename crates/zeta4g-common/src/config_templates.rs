//! Canonical generated server configuration templates.

pub const DEFAULT_CORE_TOML: &str = r#"# Zeta4G Core Configuration

[logging]
level = "info"
format = "json"
directory = "~/.zeta4g/logs"

[storage]
data_dir = "~/.zeta4g/databases"
# Optional positive per-database admission limit. Omit to disable.
# memory_limit_bytes = 1073741824

[data_protection]
# Required in production. The root must already contain an owner-only
# .zeta4g-protected-volume marker with this exact identity.
volume_root = ""
volume_identity = ""

[data_protection.wal]
key_id = ""
version = 1
file = ""

[data_protection.snapshot]
key_id = ""
version = 1
file = ""

[data_protection.backup]
key_id = ""
version = 1
file = ""

[data_protection.audit_seal]
key_id = ""
version = 1
file = ""

[transaction]
timeout_ms = 5000
lock_wait_ms = 1000

[wal]
max_segment_size = 67108864
max_segments = 10
flush_interval = 100
"#;

pub const DEFAULT_SERVER_TOML: &str = r#"# Zeta4G Server Configuration

[runtime]
profile = "production"

[http]
bind = "127.0.0.1"
port = 9044
max_connections = 10000
request_timeout_secs = 30
max_body_size = 16777216
compression = true
keep_alive_timeout_secs = 60
timezone = "local"

[bolt]
bind = "127.0.0.1"
port = 9045
max_connections = 1000
connection_timeout_secs = 30
auth_required = true
default_database = "zeta4g"

[grpc]
bind = "127.0.0.1"
port = 9046

[transport]
mode = "production-tls"
generation = 1
trust_domain = ""
cluster_id = ""
server_name = ""
server_cert_ref = ""
server_key_ref = ""
server_roots_ref = ""
server_crls_ref = ""
workload_cert_ref = ""
workload_key_ref = ""
workload_roots_ref = ""
workload_crls_ref = ""

[auth]
enabled = true
jwt_signing_key_file = ""
jwt_key_id = "key-1"
jwt_key_version = 1
access_token_ttl_secs = 3600
refresh_token_ttl_secs = 604800
"#;
