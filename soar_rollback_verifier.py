import argparse
import re
import sqlite3
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent / "itsm_cab.db"
LOG_FILE = Path("/var/log/crime-lake/soar_actions.log")


def get_blocklist_entries() -> list[str]:
    proc = subprocess.run(
        ["sudo", "-n", "/usr/sbin/nft", "list", "set", "inet", "zero_trust_lab", "soar_blocklist"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Failed to query nftables set: {proc.stderr.strip()}")
    return re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", proc.stdout)


def verify_admin_recovery(blocked_ips: set[str]) -> tuple[bool, list[str]]:
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("SELECT ip_address, ci_name FROM soar_exceptions")
    protected = cur.fetchall()
    conn.close()

    violations = [f"{ip} ({ci})" for ip, ci in protected if ip in blocked_ips]
    return (len(violations) == 0, violations)


def run_rollback_and_verify(target_ip: str, simulate_failure: bool = False) -> int:
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    entries_before = get_blocklist_entries()
    rule_count = entries_before.count(target_ip)
    admin_ok, violations = verify_admin_recovery(set(entries_before))

    print(f"[*] Pre-Rollback Audit for {target_ip}:")
    print(f"    - Active nftables rules matching {target_ip}: {rule_count} (Expected: 1)")
    print(f"    - Admin recovery access intact: {admin_ok} (Violations: {violations})")

    if rule_count != 1 or not admin_ok:
        print("[!] Invariant check failed prior to rollback.")
        return 2

    if simulate_failure:
        print(f"[!] Simulating failed rollback command on {target_ip} (skipping nft delete)...")
    else:
        subprocess.run(
            ["sudo", "-n", "/usr/sbin/nft", "delete", "element", "inet", "zero_trust_lab", "soar_blocklist", f"{{ {target_ip} }}"],
            capture_output=True,
            text=True,
            check=False,
        )

    entries_after = get_blocklist_entries()
    still_blocked = target_ip in entries_after
    admin_ok_after, _ = verify_admin_recovery(set(entries_after))

    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("""
        SELECT rfc_id, cab_notes FROM change_requests
        WHERE change_type = 'Emergency' AND title LIKE ?
        ORDER BY created_at DESC LIMIT 1
    """, (f"%Block {target_ip} via nftables%",))
    row = cur.fetchone()

    if still_blocked:
        status = "ROLLBACK_FAILED_ESCALATED"
        note_append = f"[{ts}] INDEPENDENT_ROLLBACK_CHECK: FAILED — {target_ip} remains in soar_blocklist; admin recovery verified={admin_ok_after}."
        exit_code = 1
        print(f"[!] ROLLBACK VERIFICATION FAILED: {target_ip} still active; escalated ticket to {status}.")
    else:
        status = "CLOSED_ROLLED_BACK"
        note_append = f"[{ts}] INDEPENDENT_ROLLBACK_CHECK: PASSED — {target_ip} cleanly removed; admin recovery verified={admin_ok_after}."
        exit_code = 0
        print(f"[+] ROLLBACK VERIFICATION PASSED: {target_ip} cleanly removed; RFC set to {status}.")

    if row:
        rfc_id, prev_notes = row[0], row[1] or ""
        cur.execute(
            "UPDATE change_requests SET status = ?, cab_notes = ? WHERE rfc_id = ?",
            (status, f"{prev_notes}\n{note_append}".strip(), rfc_id),
        )
        conn.commit()
    conn.close()

    with LOG_FILE.open("a", encoding="utf-8") as fh:
        fh.write(f"{note_append}\n")

    return exit_code


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Independent SOAR Rollback & Idempotency Verifier")
    parser.add_argument("target_ip", help="IPv4 address to verify/rollback")
    parser.add_argument("--simulate-failure", action="store_true", help="Simulate a failed rollback execution")
    args = parser.parse_args()
    sys.exit(run_rollback_and_verify(args.target_ip, args.simulate_failure))
