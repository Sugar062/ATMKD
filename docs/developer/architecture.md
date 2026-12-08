# Kiến trúc V2

Kếthừaapp.py/MainWindow/Tkinter/ttk/palette/SQLite vàmodulecore/utils/databasegốcđangđượctestsửdụng. CácmoduleAIEditionđượcgomvàosrc/secure_wave,khôngtạoframeworkmới.

| Tầng | File/vịtrí | Trách nhiệm |
|---|---|---|
| Launcher | app.py | Thêm srcvàopathprocess, logging/bootstrapDB, mởGUI |
| Presentation | gui/main_window.py, gui/pages/*, gui/components.py, gui/workers.py |6pages/Overview/Technical/preview/workerqueue |
| Application | src/secure_wave/application/service.py, presentation.py |OrchestrationvàplainEnglishviewmodels,khôngđổirules |
| Domain/collection | src/secure_wave/domain, collectors |Native/Netsh/RSN/localdiscovery/TShark |
| Evidence | src/secure_wave/importers, normalization |Boundedpreview/import/source/conflict/validation |
| Security | src/secure_wave/security |12criteria/18rulesmaxseverityapproved, logicgiữnguyên |
| AI | src/secure_wave/ai |2wireadapters/sharedHTTP/JSONvalidator/TOML/securecredentials |
| Persistence | database/edition_repository.py |Schema1cũ,snapshotbấtbiến,AIoutcomes/history/settings |
| Reports | src/secure_wave/reports/security_report.py |PlainEnglishPDF+technicalappendix/CSV/JSON |
| Compatibility | core/edition_reports.py |Re-exportgiữimportpathcũvàtests |
| Resources | data/oui* vàconfig/settings.py |Giữattribution/pathDB |

```mermaid
flowchart TD
 U[Analyze Network] --> P[Validate snapshot]
 P --> R[Offline rules]
 R --> D[Save one immutable assessment]
 D --> O[Overview and Technical Details]
 O --> C{Include AI and provider configured?}
 C -->|No| S[Record skipped or unavailable]
 C -->|Yes| V[Preview endpoint and minimized metadata]
 V --> A{User confirms?}
 A -->|No| S
 A -->|Yes| API[One explicit Chat or Responses request]
 API --> J[Validate complete response schema and references]
 J --> E[Link explanation or failure to same assessment]
 E --> H[History and direct export]
 S --> H
```

Longjobsởworker;mainthreadpollqueue/after. Progresschỉhiệnkhicóviệc,chờconfirmationkhônganimate. Busyguardvàanalysis_in_progresschặnclicktrùng. AIretrykhôngquét/chạyruleshoặctạoassessmentmới. SettingsSavekhônggọimodel;mọirequestcópreview/consent.

LegacyGUI8pagesvàupstreamGUIkhôngcònđượcMainWindow/testimportnênarchiveởdocs/archive/legacy_gui. Coderuntimelegacycore/database/utilsđangdùngbởitests/vendor/historykhôngxóa. Khôngarchivecodeđangđượcimport. KhôngđổiDBlocation/venv/Gitmetadata.
