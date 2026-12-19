[![ITIL CAB CI](https://github.com)](https://github.com)](https://github.com)](https://github.com)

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
