[![ITIL CAB CI](https://github.com)](https://github.com)

# ITIL Change Management, CMDB & CAB Workflow CLI (`itil-cab`)
**Author:** Yovanny Cenobio  
**Focus:** ITIL 4 Change Enablement, Configuration Management (CMDB), & Infrastructure Hardening

## Overview
A SQLite-backed Change Advisory Board (CAB) and Configuration Management Database (CMDB) CLI built to enforce structured change control, backout planning, and Post-Implementation Reviews (PIR) across a multi-node homelab (`dc1-raspi4` Samba AD DC and `debian-kvm-host`).

## Architecture & Modules
- **`init_itsm.py`**: Initializes the SQLite CMDB & Change Management schema (`itsm_cab.db`) tracking Configuration Items (`CI-001` through `CI-004`) and Requests for Change (`RFC`).
- **`rfc_manager.py`**: CLI workflow tool (`seed`, `view`, `update`) managing RFC lifecycle states (`DRAFT` -> `APPROVED_FOR_EXECUTION` -> `CLOSED_SUCCESSFUL`), RTO-bounded backout plans, CAB approvals, and PIR variance documentation.

## Usage
```bash
python3 init_itsm.py
python3 rfc_manager.py seed
python3 rfc_manager.py view RFC-20261219-001
```

## Sprint 15: Automated Batch & NAS Incident Ingestion (`incidents` Table)
- **Cross-Node Telemetry Integration:** Wired `preprod-batch-ops` (`batchctl.py`) NAS I/O errors over `UDP/5514` to `dc1` (`siem_detector.py` rule `BATCH_NAS_FAILURE`).
- **Least-Privilege SOAR Bridge:** Extended `/usr/local/bin/soar-block-ip` with a parameterized `LOG_INCIDENT` subcommand invoked over `dc1-siem-soar` SSH forced-command restrictions.
- **ITIL Incident Lifecycle:** Automatically creates `INC-YYYYMMDD-HHMMSS` rows in `itsm_cab.db` (`incidents` table) assigned to `L2-Storage-and-Batch-Ops` and linked to generated L2 escalation reports (`/opt/crime-lake-siem/incidents/L2_ESC_*.md`).

## Sprint 16: Closed-Loop Incident Auto-Resolution (`RESOLVED`)
- **Automated Incident Closure:** When `batchctl rerun <JOB_ID>` succeeds on `debian`, `resolve_open_nas_incidents()` updates matching `OPEN` `BATCH_NAS_FAILURE` tickets in `itsm_cab.db` to `RESOLVED` with UTC `resolved_at` timestamps and appends closure telemetry to the `dc1` L2 escalation report.
