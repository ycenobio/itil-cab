import re
import sqlite3
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent / "itsm_cab.db"
LOG_FILE = Path("/var/log/crime-lake/soar_actions.log")


def get_live_blocklist() -> set[str]:
    proc = subprocess.run(
        ["sudo", "-n", "/usr/sbin/nft", "list", "set", "inet", "zero_trust_lab", "soar_blocklist"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Failed to query nftables: {proc.stderr.strip()}")
    return set(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", proc.stdout))


def get_protected_ips(conn: sqlite3.Connection) -> set[str]:
    cur = conn.cursor()
    cur.execute("SELECT ip_address FROM soar_exceptions")
    return {row[0] for row in cur.fetchall()}


def reconcile() -> int:
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    live_ips = get_live_blocklist()

    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    protected_ips = get_protected_ips(conn)

    cur.execute("""
        SELECT rfc_id, title, cab_notes FROM change_requests
        WHERE change_type = 'Emergency'
          AND status = 'EMERGENCY_EXECUTED'
          AND title LIKE 'Emergency SOAR Containment: Block % via nftables'
    """)
    active_rfcs = {}
    for rfc_id, title, notes in cur.fetchall():
        match = re.search(r"Block (\d+\.\d+\.\d+\.\d+) via nftables", title)
        if match:
            active_rfcs[match.group(1)] = (rfc_id, notes or "")

    adopted = 0
    restored = 0

    # Case A: Partial-apply crash (in nftables kernel set, missing from itsm_cab.db)
    for ip in sorted(live_ips - set(active_rfcs.keys()) - protected_ips):
        now = datetime.now(timezone.utc)
        rfc_id = f"RFC-EMERG-{now.strftime('%Y%m%d-%H%M%S')}"
        cur.execute("""
            INSERT OR IGNORE INTO change_requests (
                rfc_id, title, change_type, risk_level, change_owner, related_incident,
                affected_cis, business_justification, implementation_plan, backout_plan,
                verification_plan, maintenance_window, status, cab_notes
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            rfc_id,
            f"Emergency SOAR Containment: Block {ip} via nftables",
            "Emergency",
            "High",
            "SOAR-Reconciler (Yovanny Cenobio)",
            f"SOAR-RECONCILE-{now.strftime('%Y%m%d-%H%M')}",
            "CI-002 (debian-kvm-host), CI-001 (dc1-raspi4)",
            "State reconciliation adopted active kernel block after interrupted execution.",
            f"1. Verified {ip} already active in 'inet zero_trust_lab soar_blocklist' (0 duplicate rules added).",
            f"sudo nft delete element inet zero_trust_lab soar_blocklist {{ {ip} }}",
            f"sudo nft get element inet zero_trust_lab soar_blocklist {{ {ip} }}",
            f"Reconciled at {ts}",
            "EMERGENCY_EXECUTED",
            f"[{ts}] RECONCILED_PARTIAL_APPLY: Adopted live nftables element into {rfc_id} without duplicating kernel rule."
        ))
        adopted += 1
        msg = f"[{ts}] RECONCILED_PARTIAL_APPLY: Adopted {ip} into {rfc_id} (1 kernel rule, 1 RFC)."
        print(f"[+] {msg}")
        with LOG_FILE.open("a", encoding="utf-8") as fh:
            fh.write(f"{msg}\n")

    # Case B: Kernel flush / host reboot (in itsm_cab.db as EMERGENCY_EXECUTED, missing from nftables)
    for ip in sorted(set(active_rfcs.keys()) - live_ips - protected_ips):
        rfc_id, prev_notes = active_rfcs[ip]
        subprocess.run(
            ["sudo", "-n", "/usr/sbin/nft", "add", "element", "inet", "zero_trust_lab", "soar_blocklist", f"{{ {ip} timeout 900s }}"],
            check=True,
        )
        note = f"[{ts}] RECONCILED_KERNEL_DRIFT: Re-applied missing nftables block for {ip} under {rfc_id}."
        cur.execute(
            "UPDATE change_requests SET cab_notes = ? WHERE rfc_id = ?",
            (f"{prev_notes}\n{note}".strip(), rfc_id),
        )
        restored += 1
        print(f"[+] {note}")
        with LOG_FILE.open("a", encoding="utf-8") as fh:
            fh.write(f"{note}\n")

    conn.commit()
    conn.close()

    if adopted == 0 and restored == 0:
        print(f"[*] State Clean: nftables soar_blocklist ({len(live_ips)} active) matches itsm_cab.db ({len(active_rfcs)} active RFCs).")
    return 0


if __name__ == "__main__":
    sys.exit(reconcile())
