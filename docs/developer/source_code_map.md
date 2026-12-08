# Source Code Map V2

| Cần sửa | Đọc đâu và luồng liên quan | Kiểm thử |
|---|---|---|
| Menu/style | gui/main_window.pygiữ6routes;gui/components.pychứacontrols/DocumentView/Tooltip;gui/workers.pyqueue |test_upgrade_workflow_ui.py;tools/verify_v2.py |
| AI Settings | gui/pages/settings.pyBasic/Advanced/Fetch/TOML/headers/diagnostics |test_api_v2.py;UI tests |
| APIwire | src/secure_wave/ai/provider.py:ChatCompletionsAdapter/ResponsesAdaptervàOpenAICompatibleHTTP |test_api_v2.py,test_ai_v02.py |
| Credentials/TOML | ai/credentials.pysession/CredManager;ai/config_import.pyexplicitfileimport;khôngtìmconfigngoàiworkspace |test_api_v2.py,test_additional_cases_v02.py |
| Prompt/schema | ai/prompt.pySYSTEM/PROMPT_VERSION/build_payload/validate_response;khônggửirawidentifiers |test_ai_v02.py |
| Analyze Network | gui/pages/assessment.pyanalyze→application/service.pyassess→preview→analyze_ai;RetryAIgiữID |test_upgrade_workflow_ui.py |
| Overview/friendlylabels | application/presentation.pyoverview/overall_result/field_label/rule_name;khôngsửarules |presentationtests;PDF tests |
| Manual/Import | gui/pages/assessment.pyManualDialog/ImportDialog/EvidenceDialog→normalization/evidence.py/importers/metadata.py |test_evidence_import_v02.py |
| Wi-Fi scan/details | gui/pages/scanner.py→collectors/scanner.py→native_wifi.py/netsh_scanner.py;PHYmappingđãđốichiếuMicrosoft |test_collectors_v02.py |
| Rules/risk | src/secure_wave/security/catalog.pyvàassessment.py;vẫncatalogapproved |test_rules_v02.py,test_additional_cases_v02.py |
| History/Compare | gui/pages/history.pyđọcselectedID;application/presentation.pycomparisonđánhdấuscopechange |test_upgrade_workflow_ui.py |
| SQLite | database/edition_repository.pyaibảngschema1;metadata/provenancetrongJSON;khônglưukey |test_edition_repository.py,test_upgrade_persistence_reports.py |
| PDF/CSV/JSON | src/secure_wave/reports/security_report.py;core/edition_reports.pyfacadecompatibility |test_reports_v02.py |
| Localinventory | gui/pages/devices.py→collectors/local_devices.py;vendorLookupgốc |scopefixtures/manualauthorizedtests |

Các đườngai/application/collectors/...trongbảngtươngđốivớisrc/secure_wave. Mỗicomponentnhậnevidencesnapshotđãvalidate;rulesgiữnguyênbusinesslogic. SửaOverviewkhôngđổikếtquảengine. Muốnthêmfieldphảisửaallowlist/parser/schema/form/tests/docs;khôngtựthêmcriterionngoàiphạmvi.

Entryapp.pyvàtoolschủđộngthêmroot/src;pytest.inicópythonpath=.src. KhôngcầnPYTHONPATHtoànmáyhoặccàipackageeditable. ActiveGUIđãtáchmỗitrangmộtfile;legacyGUIởarchivechỉđọclịchsử,khôngchạytrựctiếp.
