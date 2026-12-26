# ServiceNow Change Request Record: RFC-20261221-001 (CHG003021)

## 1. Change Control Summary

| Field | Value |
| :--- | :--- |
| **Change Number** | `RFC-20261221-001` (`CHG003021`) |
| **Type / Category** | Normal / Hardware Infrastructure |
| **State** | `Authorize` (Awaiting Hardware Delivery) |
| **Risk / Impact** | Low Risk / Low Impact (Scheduled Lab Maintenance Window) |
| **Configuration Item (CI)** | `CI-002` — `debian-kvm-host` (HP EliteBook 850 G2) |
| **Assignment Group** | Infrastructure & Virtualization Engineering |
| **Change Owner** | Yovanny Cenobio |
| **Planned Window** | 15 Minutes (Upon Delivery) |

---

## 2. Justification & Scope
* **Business / Engineering Justification:** Expand hypervisor physical RAM from **8 GB (Single-Channel)** to **16 GB (Dual-Channel)** to eliminate memory pressure and disk swap latency when running concurrent KVM virtual machines (`win2k22`, `Kali-Attacker`) alongside Suricata/SIEM and SOAR services.
* **Hardware Specification:** Add 1x 8 GB Samsung DDR3L-1600 PC3L-12800S SO-DIMM (`M471B1G73EB0-YK0`) into empty Memory Slot 2.

---

## 3. Pre-Change Baseline ("Before" State)
### 3.1 Photographic Evidence — Before Installation
* **Photo 1 (`evidence/RFC-20261221-001/01_before_chassis_open.jpg`):** *[Insert photo of HP EliteBook 850 G2 bottom service bay open showing existing 8 GB SO-DIMM in Slot 1 and empty Slot 2]*
* **Photo 2 (`evidence/RFC-20261221-001/02_new_dimm_label.jpg`):** *[Insert close-up photo of incoming Samsung M471B1G73EB0-YK0 module label]*

### 3.2 System Telemetry — Before (`before_baseline.txt`)
*(Captured automatically from `CI-002` prior to hardware installation — see `evidence/RFC-20261221-001/before_baseline.txt`)*

---

## 4. Implementation Plan
1. **Graceful Workload Shutdown:** Run `lab-down` (or `virsh shutdown`) to cleanly power down active KVM guests (`win2k22`, `Kali-Attacker`) and verify via `virsh list --all`.
2. **Host Power-Down & Isolation:** Shut down `debian-kvm-host` (`sudo shutdown -h now`), unplug AC power adapter, release the bottom service latch, and disconnect/remove the battery.
3. **ESD-Safe Hardware Installation:** Discharge static electricity against the metal chassis frame. Insert the new 8 GB DDR3L SO-DIMM into **Slot 2** at a 30-degree angle until gold contacts are fully seated, then press down gently until both side retention clips lock into place.
4. **Reassembly & Boot:** Reconnect battery, reinstall bottom service cover, plug in AC adapter, and power on the host.

---

## 5. Backout / Rollback Plan
* **Trigger Conditions:** Host fails POST (beeps/blinking Caps Lock LED), OS kernel panic on boot, or `dmidecode` reports memory capacity mismatch/instability within 10 minutes of power-on.
* **Backout Steps:**
  1. Power off `debian-kvm-host` immediately (hold power button for 5 seconds if hung at POST).
  2. Unplug AC adapter, open service cover, and disconnect the battery.
  3. Spread the retention clips on **Slot 2** outward and remove the newly installed SO-DIMM.
  4. Reconnect battery, close cover, and power on `debian-kvm-host` using the original validated 8 GB DIMM in Slot 1.
  5. Run `free -h` and `verify-lab.sh` to confirm baseline operational recovery, then update `RFC-20261221-001` status to `CLOSED_BACKED_OUT`.

---

## 6. Post-Implementation Verification ("After" State)
### 6.1 Photographic Evidence — After Installation
* **Photo 3 (`evidence/RFC-20261221-001/03_after_dual_dimm.jpg`):** *[Insert photo showing both 8 GB SO-DIMMs securely locked into Slot 1 and Slot 2 before closing cover]*

### 6.2 Post-Change Verification Checks
- [ ] `free -h` confirms `~15Gi`–`16Gi` total usable memory and `0B` swap used at idle.
- [ ] `sudo dmidecode -t memory` confirms two `8192 MB` DDR3 modules operating at `1600 MT/s` in **Dual-Channel** mode.
- [ ] `verify-lab.sh` and `lab-up` confirm `win2k22` and `Kali-Attacker` boot cleanly with full `dc1-raspi4` AD/SIEM connectivity.

---

## 7. Post-Implementation Review (PIR) & Sign-Off
* **Final RFC Status:** `PENDING_EXECUTION` *(Update to `CLOSED_SUCCESSFUL` upon verification)*
* **PIR Notes:** *[To be completed post-installation]*
