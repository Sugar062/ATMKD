# Secure Wave Analyzer - AI Edition V2

A Windows desktop tool for **Wi-Fi security configuration assessment**, extending [Stipenlufi/Secure-Wave-Analyzer](https://github.com/Stipenlufi/Secure-Wave-Analyzer).

Python 3.12+, Tkinter/ttk and SQLite. The approved design remains **12 criteria / 18 rules**, Quick9 / Advanced18 and **LOW / MEDIUM / HIGH** from grouped requirement findings. No scores, IDS, attack detection, model training or EXE packaging.

## Run

```powershell
cd C:/Users/SUGARLAP/Secure-Wave-Analyzer
.venv-phase0/Scripts/python.exe app.py
```

For a fresh environment:

```powershell
python -m venv .venv
.venv/Scripts/python.exe -m pip install -r requirements.txt
.venv/Scripts/python.exe app.py
```

The launcher supports the new src/secure_wave package automatically. No system-wide PYTHONPATH change is needed. Database and virtual environments stay in place.

## Main workflow

**Wi-Fi Scanner → Select network → Security Assessment → Analyze Network**

Quick checks scan evidence; Advanced accepts optional router settings or CSV/JSON/PCAP metadata. Overview explains strengths, risks, improvements and missing information. Technical Details retains every rule and its evidence.

Include AI Analysis is optional. A redacted preview and explicit confirmation precede each inference request. Chat Completions and Responses use separate wire adapters; JSON modes and SSE are optional capabilities. Offline Security Rules always remain available. No automatic inference retry or protocol fallback.

Settings provides Basic / Advanced configuration, Fetch Models and explicit TOML import. API keys and custom header secrets use Windows Credential Manager or session memory, never plaintext SQLite. A model catalog or text connection test does not prove structured-analysis support.

Assessment History includes Scan History and direct Preview/Export/Compare. PDF reports start with a readable summary and retain a technical appendix; CSV/JSON serve technical analysis.

## Verify

```powershell
.venv-phase0/Scripts/python.exe -m pytest -q
.venv-phase0/Scripts/python.exe tools/validate_design.py
.venv-phase0/Scripts/python.exe tools/startup_check.py
.venv-phase0/Scripts/python.exe tools/verify_v2.py
```

Synthetic demo, isolated from your database:

```powershell
.venv-phase0/Scripts/python.exe tools/demo_scenario.py wpa2-pmf-improvement
```

Native and Netsh were rechecked on this Windows laptop:20BSSIDs during audit; the final post-refactor scan returned10 each, and Netsh parsed all10BSSID lines. Counts can vary with visibility/cache. Real AI provider compatibility, including Xingchi, is **not claimed** without a successful authorized live test. Automated API tests use synthetic HTTP responses. Npcap/TShark/Nmap remain optional and are not installed automatically.

No Risk Findings Detected differs from Insufficient Evidence. Risk=null is not LOW; PASS never certifies absolute safety.

## Documentation

Student guides are in Vietnamese; the UI is English.

- [Upgrade Report V2](docs/UPGRADE_REPORT_V2.md) - changes, every affected file, screenshots and verification limits.
- [User Guide](docs/user/user_guide.md), [Installation](docs/user/installation.md), [API Configuration](docs/user/api_configuration.md).
- [Project Status](docs/PROJECT_STATUS.md), [Source Code Map](docs/developer/source_code_map.md), [Architecture](docs/developer/architecture.md).
- [Security Criteria](docs/research/security_criteria.md), [Rules Catalog](docs/research/security_rules_catalog.md), [References](docs/research/references.md).
- [Testing](docs/developer/testing_guide.md), [Troubleshooting](docs/user/troubleshooting.md).
- [Archived upstream README](docs/archive/upstream/README.md) and historical phase records are retained.

MIT: see [LICENSE](LICENSE). The inherited OUI resource retains data/oui_vendors_ATTRIBUTION.txt.
