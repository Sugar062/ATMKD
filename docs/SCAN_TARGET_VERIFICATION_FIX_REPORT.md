# Scan / Target Verification fix — 2026-12-16

**Implemented; regression and initial GUI/hardware checks completed. Collector remains NOT-READY.** Managed-first retained. No driver investigation, cooldown, reset/reload, Level 3, commit/push/merge.

## Confirmed causes

- `scan_with_recovery` treated historical Monitor RX degradation as a reason to invoke privileged `recover-v1` before Managed scan. Existing diagnostics contain 24 historical `scan_health` events, including RX silence. This caused unnecessary Monitor authorization during Scan Networks even though Managed scanning could work.
- `_verify_target` previously required the BSSID in one forced Managed scan and immediately raised `AP no longer available in USB scan. Scan again before recovery.` The reported AP thử nghiệm failure.json confirms this pre-capture stage. Missing one scan row prevented actual Monitor/Beacon verification. The reason NetworkManager omitted that row (cache, RF, timing, etc.) is not established; AP disappearance or driver failure is not proven.

## Changed files and flows

- `collector/recovery.py`: normal Scan acquires the shared USB lease, validates USB selection, performs one Managed scan, returns the list. Historical degradation is advisory only. No recovery/helper/Monitor probe is triggered by old diagnostics, no selected AP dependency, no elevation for empty results. Execution/adapter failures propagate separately rather than silently escalating.
- `collector/linux.py`: stores a process-local, monotonic, 10-second scan metadata hint bound to USB device path/PHY/MAC and normalized BSSID. It is guidance, never current frame evidence.
- `collector/live.py`: Start uses a matching recent hint after current USB/capability validation; otherwise at most two Managed target observations. Match by BSSID, never another AP with the same SSID. Observed channel/frequency updates target metadata. If neither scan contains the target, an enabled last-known frequency can guide real Monitor Beacon verification instead of immediately failing. Unsupported frequency/changed USB stops safely. A channel change discovered during recovery stops the old-frequency session with refreshed metadata retained for bounded retry.
- `application/wifi_evidence/workflow.py`: verified target channel/frequency updates collection provenance before evidence inspection.
- `tests/conftest.py`, `tests/test_automatic_recovery.py`, new `tests/test_scan_target_fix.py`: isolated hint state; updated Scan policy and focused target/auth/provenance tests. No test deletion or disabling.

The existing initial readiness plus two Level 1 restarts remains bounded. RX silence uses Automatic Recovery; positive RX without target is classified separately and does not trigger hardware escalation. After successful readiness/recovery, the same helper, Monitor session and USB lock continue straight into main capture. No intermediate Managed transition or Scan. Automatic Level 2 remains disabled; no new engine/retry/cooldown.

Polkit remains required for privileged Assessment operations. Helper return 126/127 before initialization becomes authorization cancelled/denied, releases the lease and permits retry. No root GUI, sudoers or authentication-policy changes. GUI progress now uses selected-network/target-Beacon wording; the obsolete scan-before-recovery rejection is removed from this path.

## Software validation and output contract

Full suite: **462 passed, 3 skipped** (baseline 449/3). New cases cover missing-first/reappearing target, missing-both Beacon fallback, BSSID case, changed channel/provenance, another BSSID with same SSID, stale degradation/empty Managed Scan without recovery, hint expiry/identity, Polkit 126/127 lease release, and same-session readiness-to-capture. Existing RX failure/positive-RX/no-target, concurrency/cancel, Complete/Partial and gate tests also pass.

Complete/Partial consent policy and Output Quality Gate remain unchanged. No AI schema, Evidence contract, KB/RAG, provider, Import/Export or dataset changes. Both new complete folders were checked again with existing output and AI-input validators, manifest inventory and six-file contract. Failed/cancelled attempts have no Complete manifest or fake PCAPNG.

## Actual GUI / hardware checks

Normal user GUI launched with `bash scripts/run_ubuntu.sh`; real pkexec/Polkit helper path, no sudo RF wrapper. Wi-Fi credentials entered by user directly in desktop dialog. Kernel observed **7.0.0-44-generic**, USB **2357:010c / rtl8xxxu / USB thử nghiệm**. Authorized target **BSSID đã ẩn**, channel **8 / 2447 MHz**, confirmed before capture. No USB replug/reset/reload between acquisitions.

Three explicit GUI Scans with existing degraded diagnostics returned **11, 11, 13 BSSIDs**, with no privileged recovery/helper/Polkit. A Scan immediately after the new RX failure returned **15 BSSIDs**, also without privileged recovery. Managed success is explicitly not a guarantee of future Monitor RX.

One initial hardware cycle was retained in full, followed by a Cancel check; no extra cycles to force success:

| GUI operation / folder suffix | Readiness RX delta | Result |
| --- | --- | --- |
| Passive `08-54-12__e29406` | 0, 0, 0 | Failed RX after bounded Level 1 attempts; main capture not started |
| Connected `08-56-31__d0b8b7` | 0, 12 (1 target Beacon) | Same-session Level 1 recovery; completed/verified, 261 frames, six valid files |
| Passive after Connected `08-59-15__37cfb6` | 18 (1 target Beacon) | 151 frames, six valid files |
| Cancel `09-01-04__65f029` | Cancel during target readiness | GUI returned idle; cancelled archive, restoration acknowledged, lease released |

Among the two initial RX-silent acquisitions, **one recovered and one failed**; this tiny sample does not establish reliability. The completed Connected confirms actual verified connection, not Partial. No AP-missing-row or moved-channel case was reproduced on authorized hardware; those branches are software-validated. Actual Polkit dismissal was not forced while authorization was valid; 126/127 handling is software-validated. Existing GUI → Polkit → helper behavior was retained and exercised by Assessment; Scan no longer invokes that unnecessary path.

## Preservation, final state and limits

- **747/747 pre-existing Assessment files retain identical SHA-256**, including user-created records. Existing unrelated source changes were preserved against the task-start snapshot. No old Assessment modified or removed.
- Final USB: restored Managed/disconnected, NM-managed yes/state 30, supplicant disconnected, zero temporary profiles, shared lock available. No active capture/helper; GUI idle. Read-only privileged final inspection only, not an RF bypass.
- Internal-card route/DNS snapshot matches baseline; no configuration of wlp2s0, default routes or DNS. Installed privileged helper unchanged.
- Private evidence/checkpoints: ghi chép cục bộ. Diagnostic captures did not save credentials or private traffic payload.

The unnecessary Scan authorization and premature Managed-row rejection are fixed. Intermittent real Monitor RX silence remains; one bounded recovery failed in this cycle. Level 2 hardware acceptance remains pending. **Collector overall NOT-READY; no claim of a complete USB/driver fix.**
