import argparse
import sqlite3
from pathlib import Path

DB_PATH = Path.home() / "projects" / "itil-cab" / "itsm_cab.db"

def get_conn():
    return sqlite3.connect(DB_PATH)

def seed_initial_rfc():
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("""
        INSERT OR REPLACE INTO change_requests (
            rfc_id, title, change_type, risk_level, change_owner, related_incident,
            affected_cis, business_justification, implementation_plan, backout_plan,
            verification_plan, maintenance_window, status
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        "RFC-20261219-001",
        "Network Containment & DNS Hardening on dc1-raspi4 and debian-kvm-host",
        "Normal",
        "Medium",
        "Yovanny Cenobio",
        "INC-20261219-1021",
        "CI-001 (dc1-raspi4), CI-002 (debian-kvm-host)",
        "Remediate P1 incident INC-20261219-1021 by blocking unauthorized recon/exploit probes from 10.10.10.0/24 and locking down Active Directory DNS AXFR zone transfers.",
        "1. Apply ufw deny rules on CI-001 and CI-002 blocking inbound traffic from 10.10.10.0/24.\n2. Restrict Samba AD DNS zone transfers on CI-001.\n3. Update SIEM_DATABASE_RUNBOOK.md and ccna/runbook.md.",
        "Flush newly added ufw rules using 'sudo ufw delete' if legitimate lab management traffic is disrupted.",
        "Run nmap/dig probe from CI-004 (10.10.10.75) to confirm TCP/53 AXFR and TCP/1433 probes are dropped while SSH/AD auth remains intact.",
        "2026-12-19 06:00 - 06:30 CST (30 mins)",
        "SUBMITTED_FOR_CAB"
    ))
    conn.commit()
    conn.close()
    print("[+] Submitted RFC-20261219-001 for CAB review.")

def view_rfc(rfc_id: str):
    conn = get_conn()
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute("SELECT * FROM change_requests WHERE rfc_id = ?", (rfc_id,))
    row = cur.fetchone()
    conn.close()
    if not row:
        print(f"[!] RFC {rfc_id} not found.")
        return
    print("=" * 68)
    for key in row.keys():
        print(f"{key.upper():<22}: {row[key]}")
    print("=" * 68)

def update_rfc(rfc_id: str, status: str | None = None, backout: str | None = None,
               cab_notes: str | None = None, pir: str | None = None):
    conn = get_conn()
    cur = conn.cursor()
    if status:
        cur.execute("UPDATE change_requests SET status = ? WHERE rfc_id = ?", (status, rfc_id))
    if backout:
        cur.execute("UPDATE change_requests SET backout_plan = ? WHERE rfc_id = ?", (backout, rfc_id))
    if cab_notes:
        cur.execute("UPDATE change_requests SET cab_notes = ? WHERE rfc_id = ?", (cab_notes, rfc_id))
    if pir:
        cur.execute("UPDATE change_requests SET pir_summary = ? WHERE rfc_id = ?", (pir, rfc_id))
    conn.commit()
    conn.close()
    print(f"[+] Updated {rfc_id}.")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="ITIL Change Management & CAB CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("seed", help="Create initial RFC-20261219-001")
    v = sub.add_parser("view", help="View RFC details")
    v.add_argument("rfc_id")
    u = sub.add_parser("update", help="Update RFC fields")
    u.add_argument("rfc_id")
    u.add_argument("--status")
    u.add_argument("--backout")
    u.add_argument("--cab-notes")
    u.add_argument("--pir")

    args = parser.parse_args()
    if args.cmd == "seed":
        seed_initial_rfc()
        view_rfc("RFC-20261219-001")
    elif args.cmd == "view":
        view_rfc(args.rfc_id)
    elif args.cmd == "update":
        update_rfc(args.rfc_id, args.status, args.backout, args.cab_notes, args.pir)
        view_rfc(args.rfc_id)
