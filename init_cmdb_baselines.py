import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent / "itsm_cab.db"

conn = sqlite3.connect(DB_PATH)
cur = conn.cursor()

cur.executescript("""
CREATE TABLE IF NOT EXISTS cmdb_baselines (
    baseline_id INTEGER PRIMARY KEY AUTOINCREMENT,
    ci_id TEXT NOT NULL,
    check_type TEXT NOT NULL,      -- 'tcp_port' or 'systemd_service'
    target_value TEXT NOT NULL,    -- e.g., '22', '3306', 'nftables.service'
    expected_state TEXT NOT NULL,  -- 'LISTEN' or 'active'
    description TEXT NOT NULL,
    UNIQUE(ci_id, check_type, target_value)
);

CREATE TABLE IF NOT EXISTS cmdb_drift_events (
    drift_id INTEGER PRIMARY KEY AUTOINCREMENT,
    ci_id TEXT NOT NULL,
    drift_type TEXT NOT NULL,      -- 'UNAUTHORIZED_PORT', 'MISSING_PORT', 'SERVICE_DOWN'
    detail TEXT NOT NULL,
    rfc_id TEXT,
    status TEXT NOT NULL DEFAULT 'OPEN',
    detected_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    resolved_at TIMESTAMP
);

-- CI-002: debian-kvm-host baselines
INSERT OR IGNORE INTO cmdb_baselines (ci_id, check_type, target_value, expected_state, description) VALUES
('CI-002', 'tcp_port', '22', 'LISTEN', 'OpenSSH administrative daemon'),
('CI-002', 'tcp_port', '53', 'LISTEN', 'Libvirt virtual network DNS (dnsmasq)'),
('CI-002', 'tcp_port', '631', 'LISTEN', 'CUPS local print daemon'),
('CI-002', 'tcp_port', '3306', 'LISTEN', 'MariaDB National Crime Lake database'),
('CI-002', 'tcp_port', '5201', 'LISTEN', 'iperf3 network telemetry server'),
('CI-002', 'systemd_service', 'nftables.service', 'active', 'Zero-Trust kernel firewall ruleset'),
('CI-002', 'systemd_service', 'soar-state-reconciler.service', 'active', 'SOAR kernel/CMDB state reconciler'),
('CI-002', 'systemd_service', 'mariadb.service', 'active', 'MariaDB database engine'),
('CI-002', 'systemd_service', 'ssh.service', 'active', 'SSH remote management service');

-- CI-001: dc1-raspi4 baselines (audited via SSH when reachable)
INSERT OR IGNORE INTO cmdb_baselines (ci_id, check_type, target_value, expected_state, description) VALUES
('CI-001', 'tcp_port', '22', 'LISTEN', 'OpenSSH management'),
('CI-001', 'tcp_port', '53', 'LISTEN', 'Samba AD DNS service'),
('CI-001', 'tcp_port', '88', 'LISTEN', 'Kerberos KDC'),
('CI-001', 'tcp_port', '135', 'LISTEN', 'MSRPC Endpoint Mapper'),
('CI-001', 'tcp_port', '139', 'LISTEN', 'NetBIOS Session Service'),
('CI-001', 'tcp_port', '389', 'LISTEN', 'LDAP Directory Service'),
('CI-001', 'tcp_port', '445', 'LISTEN', 'SMB / CIFS File & SYSVOL'),
('CI-001', 'tcp_port', '464', 'LISTEN', 'Kerberos kpasswd'),
('CI-001', 'tcp_port', '636', 'LISTEN', 'LDAPS Secure Directory'),
('CI-001', 'tcp_port', '3268', 'LISTEN', 'Global Catalog LDAP'),
('CI-001', 'tcp_port', '3269', 'LISTEN', 'Global Catalog LDAPS'),
('CI-001', 'systemd_service', 'suricata.service', 'active', 'Suricata IDS engine'),
('CI-001', 'systemd_service', 'samba-ad-dc.service', 'active', 'Samba Active Directory Domain Controller');

-- CI-003: win-srv-2022 baselines (audited via TCP socket probes when VM is running)
INSERT OR IGNORE INTO cmdb_baselines (ci_id, check_type, target_value, expected_state, description) VALUES
('CI-003', 'tcp_port', '135', 'LISTEN', 'Windows RPC Endpoint Mapper'),
('CI-003', 'tcp_port', '139', 'LISTEN', 'NetBIOS Session Service'),
('CI-003', 'tcp_port', '445', 'LISTEN', 'Windows SMB Server'),
('CI-003', 'tcp_port', '3389', 'LISTEN', 'Remote Desktop Protocol (RDP)'),
('CI-003', 'tcp_port', '5985', 'LISTEN', 'WinRM HTTP Management');
""")

conn.commit()
conn.close()
print("[+] Seeded cmdb_baselines and cmdb_drift_events in itsm_cab.db")
