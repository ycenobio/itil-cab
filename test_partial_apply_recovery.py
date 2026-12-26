import os
import re
import signal
import sqlite3
import subprocess
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "itsm_cab.db"
TEST_IP = "10.10.10.251"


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


def main() -> int:
    print(f"=== Partial-Apply Crash & State Reconciliation Regression Test ({TEST_IP}) ===")

    # 1. Simulate worker applying kernel rule and crashing with SIGKILL before DB commit
    pid = os.fork()
    if pid == 0:
        subprocess.run(
            ["sudo", "-n", "/usr/sbin/nft", "add", "element", "inet", "zero_trust_lab", "soar_blocklist", f"{{ {TEST_IP} timeout 900s }}"],
            check=True,
        )
        os.kill(os.getpid(), signal.SIGKILL)  # Simulate hard crash prior to itsm_cab.db write

    _, status = os.waitpid(pid, 0)
    assert os.WIFSIGNALED(status) and os.WTERMSIG(status) == signal.SIGKILL
    print(f"[1] Simulated SIGKILL after kernel nft add: nft_rules={count_nft_entries(TEST_IP)}, db_rfcs={count_active_rfcs(TEST_IP)} (Split-brain confirmed)")

    # 2. Simulate service restart running startup state reconciliation
    subprocess.run([sys.executable, str(BASE_DIR / "soar_state_reconciler.py")], check=True)
    print(f"[2] Post-restart reconciliation complete:  nft_rules={count_nft_entries(TEST_IP)}, db_rfcs={count_active_rfcs(TEST_IP)}")

    # 3. Replay duplicate SOAR alert to verify idempotency after reconciliation
    subprocess.run(["/usr/local/bin/soar-block-ip", TEST_IP, "900", "Post-crash duplicate alert replay"], check=True)
    nft_count = count_nft_entries(TEST_IP)
    rfc_count = count_active_rfcs(TEST_IP)
    print(f"[3] Post-alert replay idempotency check:   nft_rules={nft_count} (Expected: 1), db_rfcs={rfc_count} (Expected: 1)")

    assert nft_count == 1, f"Expected 1 nftables rule, got {nft_count}"
    assert rfc_count == 1, f"Expected 1 active RFC, got {rfc_count}"

    # 4. Clean up via independent rollback verifier
    subprocess.run([sys.executable, str(BASE_DIR / "soar_rollback_verifier.py"), TEST_IP], check=True)
    print("[+] PASS: Partial-apply crash recovered cleanly with zero duplicate rules or RFC tickets.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
