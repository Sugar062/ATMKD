# Developer Guide V2

Bắtđầu ởapp.py→gui/main_window.py→gui/pages/*.py. Launcherchỉthêmroot/srcvàoPythonpathcủaprocess. Pytestđọcpytest.ini;toolscóROOT/src. KhôngcầnsửaPYTHONPATHtoànmáyhoặcmôitrườngCodex.

src/secure_wave chứa application/domain/collectors/importers/normalization/security/ai/reports/infrastructure. GUI và database/core/utils/config được giữroot để giảm rủi ro với legacy imports/tests. Khôngép mọi mã vào src khi chưa cần. core/edition_reports.py làcompatibilityfacade;codeexportthậtởsrc/secure_wave/reports/security_report.py.

GUIlogic đã tách từngtrang,components dùnglại,workerqueue táchriêng. Presentationviewmodels dựngplainEnglish/compare, khôngchạyrulesngầm. Snapshotđổilàmworkingresultmấthiệulực;historykhôngđổi. RetryAIgiữresultID,service Saveidempotent;khôngtạoassessmentthứhai.

ProviderSettings lưumetadata/capabilities;key/headerssecretởCredManagerhoặcsession. TOMLchỉđọcfileđượcchọn/previewconfirmed;khôngexecute/scanconfigtựđộng. Thêmprovidergiao thức khác cầnadapter/mocks,khôngchungmộtbodyvàkhôngautofallback.

ĐừngsửarulesđểđổimàuOverview. security/assessment.pybusinessconditionsđãđốichiếuASTtrướcsau. 53tests gốc giữnguyên. Thaycriteria/rulethựcphảicólýdo/oracle/version/doc;khôngmởrộngđềtàisangIDS/pentest.

Kiểmthử:pytest,tools/validate_design.py,tools/startup_check.py,tools/verify_v2.py. V2tests mới gồmtest_api_v2.py,test_upgrade_workflow_ui.py,test_upgrade_persistence_reports.py vàregressionNetsh. Screenshotchỉdùngtools/ui_capture.pyPrintWindowđúngPID,syntheticdata,khôngdesktopcapturetùytiện.

Lịchsửtrongdocs/phases/archivekhônglàhướngdẫnruntimehiệnhành. FilemapđầyđủởUPGRADE_REPORT_V2.md. Đừngchạylạimigrationtoolonetimeđãarchive. GiữLICENSE/OUIattribution,DB/backups/venv;khôngtựpushhoặccàisystemtool.
