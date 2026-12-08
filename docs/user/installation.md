# Cài đặt và bảo toàn dữ liệu

GiữPython/Tkinter/SQLite/Windows. Entry point vẫn `python app.py`; launcherthêmworkspace/srcvàoimportpathcủachínhprocess, khôngsửaCodexconfighoặcmôitrườnghệthống.

```powershell
cd C:/Users/SUGARLAP/Secure-Wave-Analyzer
.venv-phase0/Scripts/python.exe app.py
```

Nếu cài mới: Python3.12+ → tạo.venv → pipinstall-rrequirements.txt → pythonapp.py. Khôngđổitên/dichuyểnvirtualenvironmentđangdùng. Npcap/Nmap/Wireshark-TSharklàtùychọn, appkhôngtựcàihoặctựchạyAdministrator.

Databasevẫnlàdata/secure_wave.db. V2khôngđổischema; settingsJSONcũđượcbổsungdefaultkhiđọc. Backup trướcupgradeđượcgiữ.local/upgrade-v2/user_database_backup.db vàhash/countsởdatabase_before.json. Backupmigrationcũdata/secure_wave.before-ai-edition.dbgiữnguyên.

Khôiphụcnếucần: đóngappvàmọikếtnốiDB, sao lưubảnDBhiệntại, dùngsqlitebackupAPIhoặccopybảnbackupđãkiểmtra sangđườngdẫnDB. KhôngghithẳngđèDBđangmở; giữWAL/SHMliênquannếucó. Khôngcầnrestorekhivẫnhoạtđộngbìnhthường.
