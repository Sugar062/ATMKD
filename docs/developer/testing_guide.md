# Testing Guide V2

Baseline thực tế trước sửa:172passed, khôngfailed/skipped;Junit.local/upgrade-v2/baseline.xml. Khôngdùngcon số171trongtài liệu cũlàmbaseline.53testsgốcgiữnguyênnộidungvàkhôngxóatestđểpass.

```powershell
.venv-phase0/Scripts/python.exe -m pytest -q
.venv-phase0/Scripts/python.exe tools/validate_design.py
.venv-phase0/Scripts/python.exe tools/startup_check.py
.venv-phase0/Scripts/python.exe tools/smoke_edition.py
.venv-phase0/Scripts/python.exe tools/verify_v2.py
```

API:tests/test_api_v2.pyvàtest_ai_v02.py dùngsyntheticHTTP,khôngkeythật. GUI:tests/test_upgrade_workflow_ui.py dùngTkthật/DBriêng,HTTPmock,kiểmtracancel/unconfigured/error/success/doubleclick/retry/exportselected. MỗimoduleGUItestdùngmộtTclinterpreterđểtránhlỗidiscovery/finalizerkhitạonhiềuroottrênWindows. Headlesshostcóthểskipcólýdo;receiptcuốighiđúngsốskip.

Reports:test_reports_v02.pyvàtest_upgrade_persistence_reports.pykiểmtraatomicfailure/JSONroundtrip/secrets/rawdataappendix. PDFcầnrender/xemtrựcquan;dùngPDFiumđãcó,khôngtựcàiPoppler. VerifyV2 --capture-uichỉPrintWindowđúngPIDcủaapp,syntheticdata;khôngchụptùytiệncửasổdesktop.

HardwareV2:Native20BSSIDcompletednotification;Netshraw20dòng/parsed20. LịchsửcũcóNetsh1nhưngkhôngcórawoutputcũđểkếtluậnparserbug. Nativefallbackvàlocalpermissionscầnmanualcóphạmviđúng. KhôngtựchạyLANprobe;Npcap/TShark/Nmapchưacó.

Fixturesan toàn:tools/demo_scenario.pyvớicácscenarioởtests/fixtures/assessment_scenarios.synthetic.json. Khônglàscanthật,khônglàmdịuchínhsáchrouterthật. AIerror/successGUIcóthểthửpytest-kerror/successkhôngmấtphí. LiveAPIchỉkhingườidùngnhậpkeyvàconfirmUI.

Tấtcảkếtquả/sốtestvàgiới hạn cuốiở[Upgrade Report](../UPGRADE_REPORT_V2.md). KhônggiảlậpnetworksuccesskhiAPIlỗi. ĐừngdiễngiảiPASScủahardening/observationhoặcN/A/outofscopequathànhsafe.
