import re
import socket
import sqlite3
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent / "itsm_cab.db"
LOG_FILE = Path("/var/log/crime-lake/cmdb_drift.log")

# Known desktop/ephemeral ports on debian-kvm-host to ignore so desktop apps don't trigger false drift
LOCAL_IGNORED_PORTS = {38000, 39000, 54723, 62689}
# High-risk / backdoor ports probed on Windows Server 2022
WIN_ROGUE_PROBE_PORTS = [21, 23, 4444, 5555, 8080, 8888, 9001, 9999]


def log_msg(msg: str) -> None:
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    line = f"[{ts}] {msg}"
    print(line)
    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    with LOG_FILE.open("a", encoding="utf-8") as fh:
        fh.write(f"{line}\n")


def parse_ss_tcp_ports(ss_output: str) -> set[int]:
    ports = set()
    for line in ss_output.splitlines():
        parts = line.split()
        if not parts:
            continue
        # Handle both 'ss -tln' (with Netid column) and 'ss -tlnH' (State is col 0, Local Addr is col 3)
        local_addr = parts[3] if len(parts) >= 4 else ""
        match = re.search(r":(\d+)$", local_addr)
        if match:
            ports.add(int(match.group(1)))
    return ports


def tcp_port_open(ip: str, port: int, timeout: float = 0.6) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        return sock.connect_ex((ip, port)) == 0


def audit_local_debian(baselines: list[tuple]) -> list[tuple[str, str]]:
    findings = []
    ss_proc = subprocess.run(["ss", "-tlnH"], capture_output=True, text=True, check=True)
    live_ports = parse_ss_tcp_ports(ss_proc.stdout) - LOCAL_IGNORED_PORTS

    expected_ports = {int(val) for ctype, val, _ in baselines if ctype == "tcp_port"}
    for port in sorted(live_ports - expected_ports):
        findings.append(("UNAUTHORIZED_PORT", f"Unexpected listening TCP/{port} on debian-kvm-host"))
    for port in sorted(expected_ports - live_ports):
        findings.append(("MISSING_PORT", f"Baseline TCP/{port} not listening on debian-kvm-host"))

    for ctype, svc, _ in baselines:
        if ctype == "systemd_service":
            proc = subprocess.run(["systemctl", "is-active", svc], capture_output=True, text=True, check=False)
            state = proc.stdout.strip()
            if state != "active":
                findings.append(("SERVICE_DOWN", f"Baseline service {svc} is '{state}' (expected 'active')"))
    return findings


def audit_remote_raspi(ip: str, baselines: list[tuple]) -> tuple[bool, list[tuple[str, str]]]:
    ssh_test = subprocess.run(
        ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=3", f"yovanny@{ip}", "ss -tlnH"],
        capture_output=True, text=True, check=False,
    )
    if ssh_test.returncode != 0:
        return False, []

    findings = []
    live_ports = parse_ss_tcp_ports(ssh_test.stdout)
    expected_ports = {int(val) for ctype, val, _ in baselines if ctype == "tcp_port"}

    for port in sorted(live_ports - expected_ports):
        findings.append(("UNAUTHORIZED_PORT", f"Unexpected listening TCP/{port} on dc1-raspi4 ({ip})"))
    for port in sorted(expected_ports - live_ports):
        findings.append(("MISSING_PORT", f"Baseline TCP/{port} not listening on dc1-raspi4 ({ip})"))

    services = [val for ctype, val, _ in baselines if ctype == "systemd_service"]
    if services:
        svc_cmd = " && ".join([f"echo {s}:$(systemctl is-active {s})" for s in services])
        svc_proc = subprocess.run(
            ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=3", f"yovanny@{ip}", svc_cmd],
            capture_output=True, text=True, check=False,
        )
        for line in svc_proc.stdout.splitlines():
            if ":" in line:
                svc, state = line.split(":", 1)
                if state.strip() != "active":
                    findings.append(("SERVICE_DOWN", f"Baseline service {svc} on dc1-raspi4 is '{state.strip()}'"))
    return True, findings


def audit_windows_vm(ip: str, baselines: list[tuple]) -> tuple[bool, list[tuple[str, str]]]:
    expected_ports = [int(val) for ctype, val, _ in baselines if ctype == "tcp_port"]
    open_expected = [p for p in expected_ports if tcp_port_open(ip, p)]
    if not open_expected:
        return False, []  # VM is currently powered off / suspended

    findings = []
    for port in sorted(set(expected_ports) - set(open_expected)):
        findings.append(("MISSING_PORT", f"Baseline Windows AD/Mgmt TCP/{port} unreachable on win-srv-2022 ({ip})"))
    for rogue_port in WIN_ROGUE_PROBE_PORTS:
        if tcp_port_open(ip, rogue_port):
            findings.append(("UNAUTHORIZED_PORT", f"Unauthorized open port TCP/{rogue_port} detected on win-srv-2022 ({ip})"))
    return True, findings


def sync_drift_and_rfc(conn: sqlite3.Connection, ci_id: str, ci_name: str, findings: list[tuple[str, str]]) -> None:
    cur = conn.cursor()
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    now = datetime.now(timezone.utc)

    cur.execute("SELECT drift_id, drift_type, detail, rfc_id FROM cmdb_drift_events WHERE ci_id = ? AND status = 'OPEN'", (ci_id,))
    open_events = {(row[1], row[2]): (row[0], row[3]) for row in cur.fetchall()}
    current_set = set(findings)

    # 1. Auto-resolve drift items that have been remediated
    for key, (drift_id, rfc_id) in open_events.items():
        if key not in current_set:
            cur.execute("UPDATE cmdb_drift_events SET status = 'RESOLVED', resolved_at = ? WHERE drift_id = ?", (ts, drift_id))
            log_msg(f"DRIFT_RESOLVED [{ci_id} / {ci_name}]: {key[1]} (Linked RFC: {rfc_id})")

    # 2. Record new drift items and open deduplicated Emergency/Remediation RFC
    for drift_type, detail in findings:
        if (drift_type, detail) in open_events:
            log_msg(f"DRIFT_STILL_OPEN [{ci_id} / {ci_name}]: {detail}")
            continue

        rfc_id = f"RFC-DRIFT-{now.strftime('%Y%m%d-%H%M%S')}-{ci_id}"
        cur.execute("""
            INSERT OR IGNORE INTO change_requests (
                rfc_id, title, change_type, risk_level, change_owner, related_incident,
                affected_cis, business_justification, implementation_plan, backout_plan,
                verification_plan, maintenance_window, status, cab_notes
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            rfc_id,
            f"CMDB Drift Remediation ({ci_name}): {detail}",
            "Emergency",
            "High",
            "CMDB-Drift-Auditor (Yovanny Cenobio)",
            f"DRIFT-{now.strftime('%Y%m%d-%H%M')}",
            f"{ci_id} ({ci_name})",
            f"Automated CMDB baseline audit detected configuration drift: {detail}",
            f"1. Inspect process/service responsible for: {detail}\n2. Terminate unauthorized listener or restore baseline service.",
            "Re-enable service or update cmdb_baselines via approved CAB RFC if change is legitimate.",
            "Re-run python3 ~/projects/itil-cab/cmdb_drift_auditor.py and confirm DRIFT_RESOLVED.",
            f"Immediate Drift Triage ({ts})",
            "DRAFT",
            f"[{ts}] AUTO_OPENED_BY_CMDB_AUDITOR: {detail}"
        ))
        cur.execute(
            "INSERT INTO cmdb_drift_events (ci_id, drift_type, detail, rfc_id, status) VALUES (?, ?, ?, ?, 'OPEN')",
            (ci_id, drift_type, detail, rfc_id),
        )
        log_msg(f"DRIFT_DETECTED [{ci_id} / {ci_name}]: {detail} -> Opened {rfc_id}")


def main() -> int:
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("SELECT ci_id, ci_name, ip_address FROM cmdb_cis WHERE ci_id IN ('CI-001', 'CI-002', 'CI-003') ORDER BY ci_id")
    cis = cur.fetchall()

    for ci_id, ci_name, ip in cis:
        cur.execute("SELECT check_type, target_value, expected_state FROM cmdb_baselines WHERE ci_id = ?", (ci_id,))
        baselines = cur.fetchall()

        if ci_id == "CI-002":
            findings = audit_local_debian(baselines)
            sync_drift_and_rfc(conn, ci_id, ci_name, findings)
            if not findings:
                log_msg(f"BASELINE_CLEAN [{ci_id} / {ci_name}]: All {len(baselines)} port/service checks passed.")
        elif ci_id == "CI-001":
            reachable, findings = audit_remote_raspi(ip, baselines)
            if not reachable:
                log_msg(f"CI_OFFLINE_SKIPPED [{ci_id} / {ci_name}]: Host {ip} unreachable via SSH (powered off or disconnected).")
                continue
            sync_drift_and_rfc(conn, ci_id, ci_name, findings)
            if not findings:
                log_msg(f"BASELINE_CLEAN [{ci_id} / {ci_name}]: All {len(baselines)} port/service checks passed.")
        elif ci_id == "CI-003":
            reachable, findings = audit_windows_vm(ip, baselines)
            if not reachable:
                log_msg(f"CI_OFFLINE_SKIPPED [{ci_id} / {ci_name}]: VM {ip} unreachable (powered off or suspended).")
                continue
            sync_drift_and_rfc(conn, ci_id, ci_name, findings)
            if not findings:
                log_msg(f"BASELINE_CLEAN [{ci_id} / {ci_name}]: All {len(baselines)} port checks passed.")

    conn.commit()
    conn.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
