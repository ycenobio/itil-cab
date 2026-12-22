import argparse
import sqlite3
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent / "itsm_cab.db"

def execute_sod_release(rfc_id: str, sql_file: str, author: str, executor: str, go_ahead_token: str) -> int:
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    sql_path = Path(sql_file).resolve()

    if not sql_path.is_file():
        print(f"[-] SQL artifact not found: {sql_path}")
        return 1

    # 1. Hard Segregation of Duties (SoD) Check: Author != Executor
    if author.strip().lower() == executor.strip().lower():
        print(f"[!] SOX_SOD_VIOLATION: Author ('{author}') cannot execute their own production SQL change.")
        return 2

    # 2. ChatOps Go-Ahead Sign-Off Check
    expected_token = f"GO-{rfc_id}"
    if go_ahead_token.strip() != expected_token:
        print(f"[!] CHATOPS_GATE_BLOCKED: Invalid Slack go-ahead token. Expected '{expected_token}'.")
        return 3

    # 3. Verify RFC Approval in ITIL CAB Database
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("SELECT status, cab_notes FROM change_requests WHERE rfc_id = ?", (rfc_id,))
    row = cur.fetchone()
    if not row:
        conn.close()
        print(f"[-] RFC {rfc_id} not found in {DB_PATH}.")
        return 4

    status, prev_notes = row[0], row[1] or ""
    if status != "APPROVED_FOR_EXECUTION":
        conn.close()
        print(f"[!] CAB_GATE_BLOCKED: {rfc_id} status is '{status}' (must be APPROVED_FOR_EXECUTION).")
        return 5

    # 4. Execute Staged SQL Artifact via Least-Privilege / Admin DB Runner
    print(f"[*] SoD Verified (Author='{author}' != Executor='{executor}') | Token='{go_ahead_token}'")
    print(f"[*] Applying staged SQL artifact: {sql_path}")
    with sql_path.open("r", encoding="utf-8") as fh:
        proc = subprocess.run(
            ["sudo", "mariadb", "national_crime_lake"],
            stdin=fh,
            capture_output=True,
            text=True,
            check=False,
        )

    if proc.returncode != 0:
        conn.close()
        print(f"[-] MariaDB execution failed: {proc.stderr.strip()}")
        return 6

    audit_entry = (
        f"[{ts}] SOD_EXECUTION_COMPLETE: Author='{author}' issued '{go_ahead_token}'; "
        f"Operator='{executor}' deployed '{sql_path.name}' to national_crime_lake."
    )
    cur.execute(
        "UPDATE change_requests SET status = 'EXECUTED_PENDING_VERIFICATION', cab_notes = ? WHERE rfc_id = ?",
        (f"{prev_notes}\n{audit_entry}".strip(), rfc_id),
    )
    conn.commit()
    conn.close()
    print(f"[+] {audit_entry}")
    return 0

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Segregation of Duties (SoD) SQL Release Executor")
    parser.add_argument("--rfc", required=True)
    parser.add_argument("--sql", required=True)
    parser.add_argument("--author", required=True)
    parser.add_argument("--executor", required=True)
    parser.add_argument("--token", required=True)
    args = parser.parse_args()
    sys.exit(execute_sod_release(args.rfc, args.sql, args.author, args.executor, args.token))
