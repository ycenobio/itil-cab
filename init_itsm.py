import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent / "itsm_cab.db"

conn = sqlite3.connect(DB_PATH)
cur = conn.cursor()

cur.executescript("""
CREATE TABLE IF NOT EXISTS cmdb_cis (
    ci_id TEXT PRIMARY KEY,
    ci_name TEXT NOT NULL,
    ci_type TEXT NOT NULL,
    ip_address TEXT NOT NULL,
    criticality TEXT NOT NULL,
    owner TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS change_requests (
    rfc_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    change_type TEXT NOT NULL,
    risk_level TEXT NOT NULL,
    change_owner TEXT NOT NULL,
    related_incident TEXT,
    affected_cis TEXT NOT NULL,
    business_justification TEXT NOT NULL,
    implementation_plan TEXT NOT NULL,
    backout_plan TEXT NOT NULL,
    verification_plan TEXT NOT NULL,
    maintenance_window TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'DRAFT',
    cab_notes TEXT,
    pir_summary TEXT,
    idempotency_key TEXT UNIQUE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

INSERT OR IGNORE INTO cmdb_cis VALUES
('CI-001', 'dc1-raspi4', 'Domain Controller / Suricata IDS', '192.168.50.10', 'TIER-1 CRITICAL', 'Yovanny Cenobio'),
('CI-002', 'debian-kvm-host', 'Linux KVM Host & SIEM / CrimeLake Node', '192.168.50.2', 'TIER-1 CRITICAL', 'Yovanny Cenobio'),
('CI-003', 'win-srv-2022', 'Windows Server 2022 Member Server', '192.168.50.20', 'TIER-2 HIGH', 'Yovanny Cenobio'),
('CI-004', 'kali-sec-vm', 'Penetration Testing & Validation Node', '10.10.10.75', 'TIER-3 LAB', 'Yovanny Cenobio');
""")

conn.commit()
conn.close()
print(f"[+] Initialized CMDB & ITSM Change Database at: {DB_PATH}")
