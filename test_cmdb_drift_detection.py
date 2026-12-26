import socket
import sqlite3
import subprocess
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "itsm_cab.db"
ROGUE_PORT = 9999


def get_open_drift_count() -> int:
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("SELECT COUNT(*) FROM cmdb_drift_events WHERE ci_id = 'CI-002' AND status = 'OPEN' AND detail LIKE ?", (f"%TCP/{ROGUE_PORT}%",))
    cnt = cur.fetchone()[0]
    conn.close()
    return cnt


def main() -> int:
    print(f"=== CMDB Drift Detection & Auto-Resolution Regression Test (TCP/{ROGUE_PORT}) ===")

    # 1. Start temporary unauthorized TCP listener on 127.0.0.1:9999
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", ROGUE_PORT))
    srv.listen(1)
    print(f"[1] Started rogue listener on 127.0.0.1:{ROGUE_PORT}")

    # 2. Run auditor -> must detect drift and open 1 RFC
    subprocess.run([sys.executable, str(BASE_DIR / "cmdb_drift_auditor.py")], check=True)
    open_after_detect = get_open_drift_count()
    print(f"[2] Post-detection open drift count: {open_after_detect} (Expected: 1)")
    assert open_after_detect == 1, f"Expected 1 open drift event, got {open_after_detect}"

    # 3. Re-run auditor while drift persists -> must NOT duplicate RFC
    subprocess.run([sys.executable, str(BASE_DIR / "cmdb_drift_auditor.py")], check=True)
    open_after_replay = get_open_drift_count()
    print(f"[3] Post-replay deduplication count: {open_after_replay} (Expected: 1)")
    assert open_after_replay == 1, f"Duplicate drift ticket created: {open_after_replay}"

    # 4. Terminate rogue listener and re-run auditor -> must auto-resolve drift
    srv.close()
    print(f"[4] Terminated rogue listener on 127.0.0.1:{ROGUE_PORT}")
    subprocess.run([sys.executable, str(BASE_DIR / "cmdb_drift_auditor.py")], check=True)
    open_after_fix = get_open_drift_count()
    print(f"[5] Post-remediation open drift count: {open_after_fix} (Expected: 0)")
    assert open_after_fix == 0, f"Drift failed to auto-resolve: {open_after_fix}"

    # Clean up test RFC so itsm_cab.db stays clean
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("DELETE FROM change_requests WHERE title LIKE ?", (f"%TCP/{ROGUE_PORT}%",))
    cur.execute("DELETE FROM cmdb_drift_events WHERE detail LIKE ?", (f"%TCP/{ROGUE_PORT}%",))
    conn.commit()
    conn.close()

    print("[+] PASS: CMDB drift detected, deduplicated, and auto-resolved cleanly.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
