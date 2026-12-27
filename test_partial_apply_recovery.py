import os
import re
import signal
import sqlite3
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "itsm_cab.db"
TEST_IP_SINGLE = "10.10.10.251"
TEST_IP_DOUBLE = "10.10.10.252"
TEST_IP_EXPIRED = "10.10.10.253"


def count_nft_entries(ip: str) -> int:
    proc = subprocess.run(
        ["sudo", "-n", "/usr/sbin/nft", "list", "set", "inet", "zero_trust_lab", "soar_blocklist"],
        capture_output=True, text=True, check=True,
    )
    return re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", proc.stdout).count(ip)


def count_active_rfcs(ip: str) -> int:
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("""
        SELECT COUNT(*) FROM change_requests
        WHERE change_type = 'Emergency'
          AND status = 'EMERGENCY_EXECUTED'
          AND title LIKE ?
    """, (f"%Block {ip} via nftables%",))
    count = cur.fetchone()[0]
    conn.close()
    return count


def test_single_sigkill_and_replay() -> None:
    print(f"\n=== Test 1: Single SIGKILL Partial-Apply & Replay Idempotency ({TEST_IP_SINGLE}) ===")
    pid = os.fork()
    if pid == 0:
        subprocess.run(
            ["sudo", "-n", "/usr/sbin/nft", "add", "element", "inet", "zero_trust_lab", "soar_blocklist", f"{{ {TEST_IP_SINGLE} timeout 900s }}"],
            check=True,
        )
        os.kill(os.getpid(), signal.SIGKILL)

    _, status = os.waitpid(pid, 0)
    assert os.WIFSIGNALED(status) and os.WTERMSIG(status) == signal.SIGKILL
    print(f"[1] Post-SIGKILL state: nft_rules={count_nft_entries(TEST_IP_SINGLE)}, db_rfcs={count_active_rfcs(TEST_IP_SINGLE)}")

    subprocess.run([sys.executable, str(BASE_DIR / "soar_state_reconciler.py")], check=True)
    subprocess.run(["/usr/local/bin/soar-block-ip", TEST_IP_SINGLE, "900", "Post-crash duplicate alert replay"], check=True)

    assert count_nft_entries(TEST_IP_SINGLE) == 1
    assert count_active_rfcs(TEST_IP_SINGLE) == 1
    subprocess.run([sys.executable, str(BASE_DIR / "soar_rollback_verifier.py"), TEST_IP_SINGLE], check=True)
    print("[+] PASS Test 1: Single crash + duplicate alert replay converged cleanly.")


def test_double_crash_mid_reconciliation() -> None:
    print(f"\n=== Test 2: Second SIGKILL Crash Mid-Reconciliation ({TEST_IP_DOUBLE}) ===")
    pid1 = os.fork()
    if pid1 == 0:
        subprocess.run(
            ["sudo", "-n", "/usr/sbin/nft", "add", "element", "inet", "zero_trust_lab", "soar_blocklist", f"{{ {TEST_IP_DOUBLE} timeout 900s }}"],
            check=True,
        )
        os.kill(os.getpid(), signal.SIGKILL)
    os.waitpid(pid1, 0)

    pid2 = os.fork()
    if pid2 == 0:
        subprocess.run(
            ["sudo", "-n", "/usr/sbin/nft", "list", "set", "inet", "zero_trust_lab", "soar_blocklist"],
            capture_output=True, text=True, check=True,
        )
        os.kill(os.getpid(), signal.SIGKILL)
    _, status2 = os.waitpid(pid2, 0)
    assert os.WIFSIGNALED(status2) and os.WTERMSIG(status2) == signal.SIGKILL
    print(f"[1] Post-2nd-SIGKILL state: nft_rules={count_nft_entries(TEST_IP_DOUBLE)}, db_rfcs={count_active_rfcs(TEST_IP_DOUBLE)}")

    subprocess.run([sys.executable, str(BASE_DIR / "soar_state_reconciler.py")], check=True)
    assert count_nft_entries(TEST_IP_DOUBLE) == 1
    assert count_active_rfcs(TEST_IP_DOUBLE) == 1

    subprocess.run([sys.executable, str(BASE_DIR / "soar_rollback_verifier.py"), TEST_IP_DOUBLE], check=True)
    print("[+] PASS Test 2: Double-crash mid-reconciliation converged to 1 kernel rule and 1 RFC.")


def test_expired_block_on_restart() -> None:
    print(f"\n=== Test 3: Expired TTL Block on Service Restart ({TEST_IP_EXPIRED}) ===")
    expired_created = (datetime.now(timezone.utc) - timedelta(minutes=25)).strftime("%Y-%m-%d %H:%M:%S")
    rfc_id = "RFC-EMERG-TEST-EXPIRED-TTL"

    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("DELETE FROM change_requests WHERE rfc_id = ?", (rfc_id,))
    cur.execute("""
        INSERT INTO change_requests (
            rfc_id, title, change_type, risk_level, change_owner, related_incident,
            affected_cis, business_justification, implementation_plan, backout_plan,
            verification_plan, maintenance_window, status, cab_notes, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        rfc_id,
        f"Emergency SOAR Containment: Block {TEST_IP_EXPIRED} via nftables",
        "Emergency",
        "High",
        "Test-Harness",
        "INC-TEST-TTL",
        "CI-002",
        "Regression test for expired TTL block on host/service restart.",
        "nft add element timeout 900s",
        "nft delete element",
        "nft get element",
        "Test Window",
        "EMERGENCY_EXECUTED",
        "Applied with timeout 900s",
        expired_created,
    ))
    conn.commit()
    conn.close()

    subprocess.run([sys.executable, str(BASE_DIR / "soar_state_reconciler.py")], check=True)

    nft_count = count_nft_entries(TEST_IP_EXPIRED)
    active_count = count_active_rfcs(TEST_IP_EXPIRED)
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("SELECT status FROM change_requests WHERE rfc_id = ?", (rfc_id,))
    row = cur.fetchone()
    cur.execute("DELETE FROM change_requests WHERE rfc_id = ?", (rfc_id,))
    conn.commit()
    conn.close()

    assert nft_count == 0, f"Expired IP should not be re-injected into nftables, found {nft_count}"
    assert active_count == 0, f"Expired RFC should no longer be EMERGENCY_EXECUTED, found {active_count}"
    assert row is not None and row[0] == "CLOSED", f"Expected RFC status CLOSED, got {row}"
    print("[+] PASS Test 3: Expired TTL block was closed cleanly without re-banning in nftables.")


def main() -> int:
    test_single_sigkill_and_replay()
    test_double_crash_mid_reconciliation()
    test_expired_block_on_restart()
    print("\n[SUCCESS] All 3 SOAR state reconciliation regression tests passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
