# APT38 — Apache Caldera Adversary Emulation Package

## 1. Objective and intelligence basis

This package creates a Windows-focused Caldera adversary profile informed by MITRE ATT&CK group **APT38 (G0082)**. MITRE describes APT38 as a North Korean state-sponsored group specializing in financial cyber operations, active since at least 2014, with targeting that includes banks, financial institutions, casinos, cryptocurrency exchanges, SWIFT endpoints and ATMs. MITRE also notes overlap among North Korean activity clusters.

**This is an ATT&CK-informed emulation profile, not a claim to reproduce an entire APT38 intrusion or malware family.** It selects only existing local Windows-compatible Atomic and Stockpile abilities that map to documented APT38 techniques and that can be bounded to a disposable lab. The profile references 15 existing ability UUIDs across 14 unique ATT&CK technique IDs. The definitions remain in their original plugin directories.

Intelligence baseline: MITRE ATT&CK APT38, G0082, current group page (consulted 3 December 2026). The group page includes procedures for PowerShell, Windows command shell, Windows services, Registry Run Keys, system and user discovery, file discovery, network-share discovery, local collection, local staging, and ZIP archiving.

## 2. Deliverables

- `APT38.yml` — native Caldera adversary profile.
- `ABILITY_MANIFEST.csv` — selected ability UUIDs, plugin, exact source path, ATT&CK mapping, SHA-256 validation hash, evidence rationale, and excluded candidate matches.
- `install.sh` — validation-first installer; it copies only `APT38.yml` into Stockpile's adversary directory.
- `README.md` — this document.

## 3. How the mapping was performed

The supplied `red_abilities.csv` inventory was treated as the local ability catalogue. Candidate matches were filtered by:
1. ATT&CK technique ID appears on the MITRE APT38 group page.
2. Ability has a Windows platform declaration.
3. Ability is visible in the supplied runtime inventory and is available to the red-team/APP side.
4. The actual ability YAML name, UUID, technique ID, platform and source path are retained.
5. Candidate behavior and prerequisites are reviewed; exact technique-ID match alone is not enough to justify inclusion.

The supplied APT29 package was used as the packaging pattern: stable adversary UUID, `atomic_ordering`, a manifest with source paths and hashes, and an installer that validates local definitions before installing the profile. No APT29 identifiers or ability UUIDs were reused as APT38 mappings.

## 4. Selected lifecycle mapping

| Stage | ATT&CK | Existing Caldera ability | Plugin | UUID | Why selected / constraints |
|---|---|---|---|---|---|
| Execution | T1059.001 | PowerShell Command Execution | Atomic | `2f5e819a0fdae54834fa85a0b797d302` | Existing test prints a benign PowerShell message. |
| Execution | T1059.003 | Writes text to a file and displays it. | Atomic | `e0d7856bf28741789ecf1e0654d96995` | Creates a harmless marker file and removes it in cleanup. |
| Persistence | T1547.001 | Add Executable Shortcut Link to User Startup Folder | Atomic | `1f15ab22c39a9b6bb2bb0d77276dfcb3` | Creates a Calculator shortcut in the current user's Startup folder; cleanup removes it. |
| Discovery | T1082 | Find OS Version | Stockpile | `b6b105b9-41dc-490b-bc5c-80d699b82ce8` | Read-only OS version discovery. |
| Discovery | T1033 | Current User | Stockpile | `bd527b63-9f9e-46e0-9816-b8434d2b8989` | Runs `whoami`; read-only. |
| Discovery | T1057 | Process Discovery - Get-Process | Atomic | `1d48fc4147a7bcd47bdf60db7dde9640` | Read-only process enumeration. |
| Discovery | T1518 | Applications Installed | Atomic | `b5fe84fa9fb8216512867a039a61db20` | Reads installed-application registry entries. |
| Discovery | T1012 | Query Registry | Stockpile | `2488245e-bcbd-405d-920e-2de27db882b3` | Read-only query of Windows CurrentVersion. |
| Discovery | T1049 | Find System Network Connections | Stockpile | `638fb6bb-ba39-4285-93d1-7e4775b033a8` | Read-only `netstat` and TCP connection enumeration. |
| Discovery | T1135 | View available share drives | Atomic | `670f7a429a198da72915103c264bded4` | Runs `net share` to list local shares. |
| Discovery | T1083 | File and Directory Discovery | Stockpile | `1c353eb4-29ab-4dfe-88ed-f34f5a60848e` | Requires `host.system.path`; set this to a lab-only directory. |
| Collection | T1005 | Find files | Stockpile | `90c2efaa-8205-480d-8bb6-61d90dbaf81b` | Uses `file.sensitive.extension`; searches under `C:\\Users`, so use a disposable VM with synthetic data only. |
| Staging | T1074.001 | Create local staging directory | Stockpile | `6469befa-748a-4b9c-a96d-f191fde47d89` | Creates local `staged` directory and emits `host.dir.staged`. |
| Staging | T1074.001 | Stage sensitive files | Stockpile | `4e97e699-93d7-4040-b5a3-2e906a58199e` | Uses discovered `host.file.path` and `host.dir.staged`; synthetic data only. |
| Archive | T1560.001 | Compress staged directory | Stockpile | `300157e5-f4ad-4569-b533-9d1fa0e74d74` | Creates a local ZIP; no exfiltration is configured. |

The manifest has one row per selected ability plus separate non-selected candidate rows documenting important coverage gaps and exclusions.

## 5. APT38 techniques not included in the default profile

APT38's MITRE profile is much broader than this Windows lab profile. Examples include brute force (T1110), clipboard collection (T1115), browser information discovery (T1217), credential theft (T1555), tool/EDR impairment (T1685), log clearing (T1685.005), destructive impact (T1485, T1486, T1561.002), exfiltration (T1041, T1048.002, T1567), and cross-platform macOS/Linux techniques.

These are intentionally not operationalized in this package. Some matching local abilities exist, but the corresponding behavior is either privacy-invasive, destructive, security-control impairing, dependent on external infrastructure, or outside the Windows-only lab scope. They are not silently treated as covered.

### Important candidate matches deliberately excluded

- **T1543.003 — Windows Service:** local Atomic candidates exist, but the most direct installation ability stages an executable payload and creates/starts a service. It is not included in the default operation until the payload, service behavior and cleanup have been validated on a disposable snapshot.
- **T1566.001 — Attachment:** the local ability downloads an Atomic Red Team macro-enabled test attachment from GitHub. It is excluded from the default sequence because it requires external access and is only a delivery simulation.
- **T1566.002 — Link:** the local ability automates keyboard input on the interactive Windows desktop and launches Calculator. It is documented as an optional manual demonstration, not part of the unattended default sequence.
- **T1071.001 — Web protocols:** the local malicious-user-agent test sends requests to `google.com`; it is excluded to keep the operation self-contained and avoid external beaconing.
- **T1217 — Browser information:** candidate abilities enumerate bookmarks/history; excluded because that accesses personal browsing data.
- **T1115 — Clipboard data:** candidate abilities read clipboard contents; excluded because clipboard contents may contain secrets.
- **T1105 — Ingress tool transfer:** local candidates require file transfer from external or remote locations; excluded from this self-contained profile.

A technique absent from the selected sequence is **not** evidence that APT38 did not use it. It means the package did not select a suitable, bounded local Windows ability for it.

## 6. Installation

### Prerequisites

- Existing Caldera checkout at `~/caldera` (or supply its path as the first argument).
- Stockpile and Atomic plugin directories present and enabled.
- Python 3 and PyYAML available in Caldera's virtual environment.
- The selected ability YAMLs already present in the local plugin inventory. The installer validates these exact files and their hashes; it does not download or reinstall abilities.
- A disposable Windows 10/11 VM with a trusted Sandcat agent in the intended group.

### Install

From the directory containing the four package files:

```bash
chmod +x install.sh
./install.sh ~/caldera
```

If your Caldera repository is elsewhere:

```bash
./install.sh /absolute/path/to/caldera
```

If Python auto-detection does not find the Caldera virtual environment:

```bash
CALDERA_PYTHON=~/caldera/.venv/bin/python ./install.sh ~/caldera
```

Expected successful output includes validation of 15 existing Windows abilities, followed by installation of `APT38.yml` into:

`~/caldera/plugins/stockpile/data/adversaries/APT38.yml`

The installer refuses to install if any selected ability is missing, has a different UUID/name/ATT&CK ID/platform, or its SHA-256 hash differs from the manifest. It copies only the adversary profile.

Restart the Caldera server after installation so Stockpile reloads the profile.

## 7. Operation setup

1. Confirm the Windows Sandcat agent is **Alive** and **Trusted**.
2. Confirm its group matches the group selected in the operation (the lab agent previously used `red`).
3. Open **Operations → New Operation**.
4. Select **APT38 - Financial Operations Emulation**.
5. Select the Windows agent group and an appropriate planner (Atomic is suitable for the ordered profile).
6. Start the operation and inspect each link's output.

### Required facts for collection/staging

- Set `host.system.path` to a dedicated lab directory, for example `C:\\APT38-Lab\\Data`, before running T1083.
- Set `file.sensitive.extension` to an extension used only by synthetic test files (for example `txt`) before T1005.
- Seed only dummy files in the disposable VM. The T1005 Stockpile ability searches under `C:\\Users` for the chosen extension, so do not run it on a personal or production endpoint.
- T1074.001 creates `staged` and records `host.dir.staged`. The Stage sensitive files ability needs the discovered `host.file.path` facts and the staging directory fact.
- The archive ability consumes the `host.dir.staged` fact and creates a local ZIP. It does not send the archive anywhere.

Some planners may require facts to be seeded before operation execution. Check the operation's fact view and ability requirements; an ordered profile does not guarantee every link will succeed automatically.

## 8. Cleanup and rollback

- The T1059.003 marker file has an ability cleanup command.
- The T1547.001 Startup shortcut has an ability cleanup command.
- The staging and archive abilities define cleanup commands. Review operation cleanup and verify the `staged` directory and ZIP are removed.
- Take a VM snapshot before running persistence or collection abilities. Revert the snapshot after evidence collection if cleanup is incomplete.
- Do not run on university, personal, or production endpoints. Do not add real credentials, browser profiles, clipboard contents, financial documents, or external exfiltration destinations.

## 9. Validation and limitations

- **15 selected ability references; 14 unique ATT&CK technique IDs.**
- All selected ability UUIDs, names, technique IDs, Windows platform declarations, source paths and source-file SHA-256 hashes are validated at installation time.
- Profile uses the local Atomic and Stockpile inventory supplied for this project. Local inventory state can differ from another Caldera checkout or plugin revision.
- Hash validation is intentionally strict. If an ability YAML is updated, regenerate/review the manifest hash and mapping before installation.
- `atomic_ordering` is a single ordered list. It does not guarantee every ability succeeds: facts, planner behavior, agent executor support, privileges, payload prerequisites, endpoint state and cleanup all matter.
- This profile is a bounded emulation of selected APT38 procedures, not a complete reproduction of malware, campaigns, or the group's full ATT&CK footprint.

## 10. References

- MITRE ATT&CK — APT38 (G0082): https://attack.mitre.org/groups/G0082/
- MITRE ATT&CK — PowerShell (T1059.001): https://attack.mitre.org/techniques/T1059/001/
- MITRE ATT&CK — Windows Command Shell (T1059.003): https://attack.mitre.org/techniques/T1059/003/
- MITRE ATT&CK — Registry Run Keys / Startup Folder (T1547.001): https://attack.mitre.org/techniques/T1547/001/
- MITRE ATT&CK — Windows Service (T1543.003): https://attack.mitre.org/techniques/T1543/003/
- MITRE ATT&CK — Data from Local System (T1005): https://attack.mitre.org/techniques/T1005/
- MITRE ATT&CK — Local Data Staging (T1074/001): https://attack.mitre.org/techniques/T1074/001/
- MITRE ATT&CK — Archive via Utility (T1560/001): https://attack.mitre.org/techniques/T1560/001/
- Apache Caldera documentation: https://caldera.readthedocs.io/
