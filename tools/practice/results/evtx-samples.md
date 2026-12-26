# EVTX-ATTACK-SAMPLES — Trawl Evaluation

Tested on `main` (`a0d42e2`, after PR #35) with no code or rule changes against [sbousseaden/EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) (**278** `.evtx` files), kept outside the repository and treated as untrusted data. No sample files or verbatim log payloads are committed or copied here. (Counts and per-file results are identical to `79747f5`.)

- **Repository licence**: **GNU General Public License v3.0 (GPL-3.0)** (`LICENSE.GPL` in the upstream repository). Because of the GPL-3.0 licence and untrusted-data handling rules, no sample files or raw event text from the repository are included in Trawl.
- **How tested**: Each `.evtx` file was parsed by `docs/evidence/evtx.js` and evaluated individually by `docs/worker.js` using the file's primary Windows channel name so `from` matches real Windows log paths. File-existence findings that fire solely because a log file is present (`event-logs`, `sysmon`, `ps-logs`, `rdp-logs`, `defender`, `bits`) were excluded so only real event-driven findings count as hits.
- **Totals (278 files)**:
  - **Parse failures**: **0** (all 278 `.evtx` files parsed cleanly, including multi-megabyte and 29,109-record logs).
  - **Hits (at least one real finding)**: **119** (**69** with a strong weight-3 finding). However, **21** of these 119 hits were incidental or unrelated to the actual attack (see Section 5).
  - **Misses (no real finding)**: **159** (**104** produced parsed Trawl events; **55** had records but 0 mapped Trawl events).
- **Breakdown of the 159 misses**:
  - **Trawl should catch this**: **72**
  - **needs a log most machines do not keep**: **60**
  - **ordinary on its own**: **25**
  - **not a Windows attack record**: **2**

---

## 1. All 159 Missed Files

| # | File | ATT&CK technique | Event IDs | Classification |
|---:|---|---|---|---|
| 1 | `AutomatedTestingTools/Malware/rundll32_cmd_schtask.evtx` | T1053.005 Scheduled Task / T1218.011 Rundll32 | Sysmon:13, Sysmon:12, Sysmon:1, Sysmon:11, Sysmon:10 | needs a log most machines do not keep |
| 2 | `AutomatedTestingTools/Malware/rundll32_hollowing_wermgr_masquerading.evtx` | T1055.012 Process Hollowing | Sysmon:1, Sysmon:10, Sysmon:12 | Trawl should catch this |
| 3 | `AutomatedTestingTools/Malware/sideloading_injection_persistence_run_key.evtx` | T1574.002 DLL Side-Loading / T1547.001 Run Key | Sysmon:10, Sysmon:1, Sysmon:13, Sysmon:7 | needs a log most machines do not keep |
| 4 | `Command and Control/tunna_iis_rdp_smb_tunneling_sysmon_3.evtx` | T1572 Protocol Tunneling (IIS -> RDP) | Sysmon:3 | needs a log most machines do not keep |
| 5 | `Credential Access/4794_DSRM_password_change_t1098.evtx` | T1098 Account Manipulation (DSRM Password) | Security:4794 | Trawl should catch this |
| 6 | `Credential Access/CA_4624_4625_LogonType2_LogonProc_chrome.evtx` | T1555.003 Credentials from Web Browsers | Security:4624, Security:4625 | ordinary on its own |
| 7 | `Credential Access/CA_Mimikatz_Memssp_Default_Logs_Sysmon_11.evtx` | T1547.005 Security Support Provider (MemSSP) | Sysmon:11 | needs a log most machines do not keep |
| 8 | `Credential Access/CA_PetiPotam_etw_rpc_efsr_5_6.evtx` | T1187 Forced Authentication (PetitPotam) | ETW-RPC:6, ETW-RPC:5, ETW-RPC:14, ETW-RPC:1, ETW-RPC:16, ETW-RPC:0 (+1 more) | needs a log most machines do not keep |
| 9 | `Credential Access/CA_hashdump_4663_4656_lsass_access.evtx` | T1003.001 LSASS Memory (Object Access) | Security:4656, Security:4663 | needs a log most machines do not keep |
| 10 | `Credential Access/CA_keepass_KeeThief_Get-KeePassDatabaseKey.evtx` | T1555.005 Password Managers (KeePass Injection) | Sysmon:8 | Trawl should catch this |
| 11 | `Credential Access/CA_protectedstorage_5145_rpc_masterkey.evtx` | T1555.004 Windows Credential Manager (DPAPI RPC) | Security:5145 | Trawl should catch this |
| 12 | `Credential Access/CA_teamviewer-dumper_sysmon_10.evtx` | T1003 OS Credential Dumping (TeamViewer Memory) | Sysmon:10 | needs a log most machines do not keep |
| 13 | `Credential Access/LsassSilentProcessExit_process_exit_monitor_3001_lsass.evtx` | T1003.001 LSASS Memory (SilentProcessExit) | Application:3001 | Trawl should catch this |
| 14 | `Credential Access/MSSQL_multiple_failed_logon_EventID_18456.evtx` | T1110 Brute Force (MSSQL) | Application:18456 | ordinary on its own |
| 15 | `Credential Access/Sysmon13_MachineAccount_Password_Hash_Changed_via_LsarSetSecret.evtx` | T1098 Account Manipulation (Machine Account Secret) | Sysmon:12, Sysmon:13 | needs a log most machines do not keep |
| 16 | `Credential Access/Sysmon_13_Local_Admin_Password_Changed.evtx` | T1098 Account Manipulation (SAM Admin Password) | Sysmon:13 | needs a log most machines do not keep |
| 17 | `Credential Access/etw_rpc_zerologon.evtx` | T1068 Exploitation for Privilege Escalation (Zerologon) | ETW-RPC:6 | needs a log most machines do not keep |
| 18 | `Credential Access/sysmon17_18_kekeo_tsssp_default_np.evtx` | T1558 Steal or Forge Kerberos Tickets (Kekeo) | Sysmon:18, Sysmon:17 | needs a log most machines do not keep |
| 19 | `Credential Access/sysmon_13_keylogger_directx.evtx` | T1056.001 Keylogging (DirectInput) | Sysmon:13, Sysmon:1 | needs a log most machines do not keep |
| 20 | `Defense Evasion/DE_EventLog_Service_Crashed.evtx` | T1562.002 Disable Windows Event Logging (Crash) | Sysmon:1 | ordinary on its own |
| 21 | `Defense Evasion/DE_KernelDebug_and_TestSigning_ON_Security_4826.evtx` | T1553.006 Code Signing Policy Modification (BCD) | Security:4826 | Trawl should catch this |
| 22 | `Defense Evasion/DE_Powershell_CLM_Disabled_Sysmon_12.evtx` | T1562.001 Impair Defenses (PS CLM Disabled) | Sysmon:12 | Trawl should catch this |
| 23 | `Defense Evasion/DE_ProcessHerpaderping_Sysmon_11_10_1_7.evtx` | T1036 Masquerading (Process Herpaderping) | Sysmon:11, Sysmon:10, Sysmon:1, Sysmon:7 | needs a log most machines do not keep |
| 24 | `Defense Evasion/DE_UAC_Disabled_Sysmon_12_13.evtx` | T1548.002 Bypass UAC (EnableLUA=0) | Sysmon:1, Sysmon:12, Sysmon:13 | Trawl should catch this |
| 25 | `Defense Evasion/DE_WinEventLogSvc_Crash_System_7036.evtx` | T1562.002 Disable Windows Event Logging | System:7036 | ordinary on its own |
| 26 | `Defense Evasion/DE_remote_eventlog_svc_crash_byt3bl33d3r_sysmon_17_1_3.evtx` | T1562.002 Disable Windows Event Logging (Remote) | Sysmon:3, Sysmon:1, Sysmon:18, Sysmon:17 | needs a log most machines do not keep |
| 27 | `Defense Evasion/DE_renamed_psexec_service_sysmon_17_18.evtx` | T1036.003 Rename System Utilities (PsExec Pipes) | Sysmon:18, Sysmon:17 | needs a log most machines do not keep |
| 28 | `Defense Evasion/Sysmon_10_Evasion_Suspicious_NtOpenProcess_CallTrace.evtx` | T1055 Process Injection (Unknown CallTrace) | Sysmon:10 | needs a log most machines do not keep |
| 29 | `Defense Evasion/Sysmon_12_DE_AntiForensics_MRU_DeleteKey.evtx` | T1112 Modify Registry (MRU Deletion) | Sysmon:12 | needs a log most machines do not keep |
| 30 | `Defense Evasion/Win_4985_T1186_Process_Doppelganging.evtx` | T1055.013 Process Doppelganging | Security:4985 | needs a log most machines do not keep |
| 31 | `Defense Evasion/de_PsScriptBlockLogging_disabled_sysmon12_13.evtx` | T1562.001 Impair Defenses (ScriptBlockLogging Off) | Sysmon:13, Sysmon:12 | Trawl should catch this |
| 32 | `Defense Evasion/de_hiding_files_via_attrib_cmdlet.evtx` | T1564.001 Hidden Files and Directories (`attrib +h`) | Sysmon:1 | ordinary on its own |
| 33 | `Defense Evasion/de_portforward_netsh_rdp_sysmon_13_1.evtx` | T1090.001 Internal Proxy (`netsh portproxy`) | Sysmon:1, Sysmon:13 | Trawl should catch this |
| 34 | `Defense Evasion/de_powershell_execpolicy_changed_sysmon_13.evtx` | T1059.001 PowerShell (ExecutionPolicy Registry) | Sysmon:13 | ordinary on its own |
| 35 | `Defense Evasion/de_sysmon_13_VBA_Security_AccessVBOM.evtx` | T1112 Modify Registry (Office AccessVBOM) | Sysmon:13 | needs a log most machines do not keep |
| 36 | `Defense Evasion/de_unmanagedpowershell_psinject_sysmon_7_8_10.evtx` | T1055 Process Injection (Unmanaged PowerShell) | Sysmon:8, Sysmon:10, Sysmon:7 | Trawl should catch this |
| 37 | `Defense Evasion/process_suspend_sysmon_10_ga_800.evtx` | T1562.001 Impair Defenses (Process Suspend) | Sysmon:10 | needs a log most machines do not keep |
| 38 | `Defense Evasion/sideloading_wwlib_sysmon_7_1_11.evtx` | T1574.002 DLL Side-Loading (`wwlib.dll`) | Sysmon:11, Sysmon:1, Sysmon:7 | needs a log most machines do not keep |
| 39 | `Defense Evasion/sysmon_10_1_ppid_spoofing.evtx` | T1134.004 Parent PID Spoofing | Sysmon:1, Sysmon:10 | needs a log most machines do not keep |
| 40 | `Discovery/4799_remote_local_groups_enumeration.evtx` | T1069.001 Local Groups Discovery | Security:4799 | ordinary on its own |
| 41 | `Discovery/Discovery_Remote_System_NamedPipes_Sysmon_18.evtx` | T1046 / T1135 Remote Named Pipe Discovery | Sysmon:18 | needs a log most machines do not keep |
| 42 | `Discovery/discovery_UEFI_Settings_rweverything_sysmon_6.evtx` | T1082 System Information Discovery (`RwDrv.sys`) | Sysmon:6 | needs a log most machines do not keep |
| 43 | `Discovery/discovery_enum_shares_target_sysmon_3_18.evtx` | T1135 Network Share Discovery (`srvsvc`) | Sysmon:18, Sysmon:3 | ordinary on its own |
| 44 | `Discovery/discovery_local_user_or_group_windows_security_4799_4798.evtx` | T1087.001 / T1069.001 Local Account/Group Discovery | Security:4798, Security:4799 | ordinary on its own |
| 45 | `Discovery/discovery_sysmon_18_Invoke_UserHunter_NetSessionEnum_DC-srvsvc.evtx` | T1033 System Owner/User Discovery (`srvsvc`) | Sysmon:18 | ordinary on its own |
| 46 | `Discovery/discovery_sysmon_3_Invoke_UserHunter_SourceMachine.evtx` | T1033 System Owner/User Discovery (LDAP/SMB) | Sysmon:3 | ordinary on its own |
| 47 | `Execution/Exec_sysmon_meterpreter_reversetcp_msipackage.evtx` | T1218.007 Msiexec | Sysmon:1, Sysmon:2, Sysmon:13, Sysmon:7 | ordinary on its own |
| 48 | `Execution/Exec_via_cpl_Application_Experience_EventID_17_ControlPanelApplet.evtx` | T1218.002 Control Panel (`.cpl` from Downloads) | AppExp-PCA:17 | Trawl should catch this |
| 49 | `Execution/Sysmon_meterpreter_ReflectivePEInjection_to_notepad_.evtx` | T1055.001 Reflective DLL/PE Injection | Sysmon:8, Sysmon:10, Sysmon:1, Sysmon:3 | Trawl should catch this |
| 50 | `Execution/evasion_execution_imageload_wuauclt_lolbas.evtx` | T1218 System Binary Proxy Execution (`wuauclt`) | Sysmon:1, Sysmon:7 | Trawl should catch this |
| 51 | `Execution/exec_driveby_cve-2018-15982_sysmon_1_10.evtx` | T1189 Drive-by Compromise (`iexplore` -> `cmd`) | Sysmon:1, Sysmon:10 | Trawl should catch this |
| 52 | `Execution/exec_msxsl_xsl_sysmon_1_7.evtx` | T1220 XSL Script Processing (`msxsl.exe`) | Sysmon:1, Sysmon:7 | Trawl should catch this |
| 53 | `Execution/exec_sysmon_1_11_lolbin_rundll32_shdocvw_openurl.evtx` | T1218.011 Rundll32 (`shdocvw.dll,OpenURL`) | Sysmon:11, Sysmon:1 | Trawl should catch this |
| 54 | `Execution/exec_sysmon_1_ftp.evtx` | T1218 System Binary Proxy Execution (`ftp` -> `cmd`) | Sysmon:1 | Trawl should catch this |
| 55 | `Execution/exec_sysmon_1_lolbin_pcalua.evtx` | T1202 Indirect Command Execution (`pcalua.exe -a`) | Sysmon:1 | Trawl should catch this |
| 56 | `Execution/revshell_cmd_svchost_sysmon_1.evtx` | T1059.003 Command Shell (`svchost` -> `cmd`) | Sysmon:1 | Trawl should catch this |
| 57 | `Execution/rogue_msi_url_1040_1042.evtx` | T1218.007 Msiexec (Remote HTTP MSI) | Application:1040, Application:1042 | Trawl should catch this |
| 58 | `Execution/susp_explorer_exec_root_cmdline_@rimpq_@CyberRaiju.evtx` | T1202 Indirect Command Execution (`explorer /root,`) | Sysmon:13, Sysmon:1, Sysmon:7 | Trawl should catch this |
| 59 | `Execution/sysmon_1_11_rundll32_cpl_ostap.evtx` | T1218.002 Control Panel (`control`/`rundll32` `.cpl`) | Sysmon:1, Sysmon:11 | Trawl should catch this |
| 60 | `Execution/sysmon_mshta_sharpshooter_stageless_meterpreter.evtx` | T1218.005 Mshta (`.hta` from user folder) | Sysmon:1, Sysmon:3 | Trawl should catch this |
| 61 | `Execution/sysmon_vbs_sharpshooter_stageless_meterpreter.evtx` | T1059.005 Visual Basic (`iexplore` -> `wscript`) | Sysmon:1, Sysmon:7, Sysmon:3 | Trawl should catch this |
| 62 | `Execution/sysmon_zipexec.evtx` | T1059.007 JavaScript (`cscript //e:jscript`) | Sysmon:1, Sysmon:11 | Trawl should catch this |
| 63 | `Lateral Movement/DFIR_RDP_Client_TimeZone_RdpCoreTs_104_example.evtx` | None (DFIR reference example of RDP timezone event) | RdpCoreTS:104 | not a Windows attack record |
| 64 | `Lateral Movement/ImpersonateUser-via local Pass The Hash Sysmon and Security.evtx` | T1550.002 Pass the Hash (Local NTLM) | Sysmon:3, Sysmon:1, Security:4624, Security:5145, Sysmon:18 | ordinary on its own |
| 65 | `Lateral Movement/LM_DCOM_MSHTA_LethalHTA_Sysmon_3_1.evtx` | T1021.003 Distributed Component Object Model (`mshta -Embedding`) | Sysmon:1, Sysmon:3 | Trawl should catch this |
| 66 | `Lateral Movement/LM_ImageLoad_NFSH_Sysmon_7.evtx` | T1547.005 Security Support Provider (LSASS DLL Load) | Sysmon:7 | needs a log most machines do not keep |
| 67 | `Lateral Movement/LM_NewShare_Added_Sysmon_12_13.evtx` | T1021.002 SMB/Windows Admin Shares (New Share) | Sysmon:13, Sysmon:12 | needs a log most machines do not keep |
| 68 | `Lateral Movement/LM_PowershellRemoting_sysmon_1_wsmprovhost.evtx` | T1021.006 Windows Remote Management (`wsmprovhost`) | Sysmon:1 | Trawl should catch this |
| 69 | `Lateral Movement/LM_WMI_4624_4688_TargetHost.evtx` | T1047 Windows Management Instrumentation (Remote WMI) | Security:4624, Security:4688 | ordinary on its own |
| 70 | `Lateral Movement/LM_add_new_namedpipe_tp_nullsession_registry_turla_like_ttp.evtx` | T1112 Modify Registry (`NullSessionPipes`) | Sysmon:13 | needs a log most machines do not keep |
| 71 | `Lateral Movement/LM_dcom_shwnd_shbrwnd_mmc20_failed_traces_system_10016.evtx` | T1021.003 DCOM (Failed Permission Event 10016) | System:10016 | ordinary on its own |
| 72 | `Lateral Movement/LM_impacket_docmexec_mmc_sysmon_01.evtx` | T1021.003 DCOM (`mmc -Embedding` -> `cmd`) | Sysmon:1, Sysmon:3 | Trawl should catch this |
| 73 | `Lateral Movement/LM_regsvc_DirectoryServiceExtPt_Lsass_NTDS_AdamXpn.evtx` | T1547 / T1021 Remote Registry (`DirectoryServiceExtPt`) | Sysmon:3, Sysmon:18, Sysmon:13, Sysmon:12 | needs a log most machines do not keep |
| 74 | `Lateral Movement/LM_sysmon_1_12_13_3_tsclient_SharpRdp.evtx` | T1021.001 Remote Desktop Protocol (SharpRDP) | Sysmon:12, Sysmon:1, Sysmon:13, Sysmon:3 | ordinary on its own |
| 75 | `Lateral Movement/LM_sysmon_3_12_13_1_SharpRDP.evtx` | T1021.001 Remote Desktop Protocol (SharpRDP) | Sysmon:12, Sysmon:13, Sysmon:1, Sysmon:3 | ordinary on its own |
| 76 | `Lateral Movement/LM_sysmon_3_DCOM_ShellBrowserWindow_ShellWindows.evtx` | T1021.003 DCOM (`explorer.exe` inbound RPC) | Sysmon:3 | needs a log most machines do not keep |
| 77 | `Lateral Movement/LM_sysmon_remote_task_src_powershell.evtx` | T1053.005 Scheduled Task (Remote Source) | Sysmon:3, Sysmon:7 | ordinary on its own |
| 78 | `Lateral Movement/LM_winrm_exec_sysmon_1_winrshost.evtx` | T1021.006 Windows Remote Management (`winrshost` -> `cmd`) | Sysmon:1 | Trawl should catch this |
| 79 | `Lateral Movement/LM_wmi_PoisonHandler_Mr-Un1k0d3r_sysmon_1_13.evtx` | T1047 WMI (`WmiPrvSE` -> `rundll32` -> `cmd`) | Sysmon:1, Sysmon:13 | Trawl should catch this |
| 80 | `Lateral Movement/LM_wmiexec_impacket_sysmon_whoami.evtx` | T1047 WMI (`WmiPrvSE` -> `cmd /Q /c ... ADMIN$`) | Sysmon:1, Sysmon:3 | Trawl should catch this |
| 81 | `Lateral Movement/MSSQL_15281_xp_cmdshell_exec_failed_attempt.evtx` | T1505.001 SQL Stored Procedures (`xp_cmdshell` Attempt) | Application:15281 | Trawl should catch this |
| 82 | `Lateral Movement/RemotePowerShell_MS_Windows-Remote_Management_EventID_169.evtx` | T1021.006 Windows Remote Management (WinRM Auth 169) | WinRM:169, WinRM:193 | Trawl should catch this |
| 83 | `Lateral Movement/dfir_rdpsharp_target_RdpCoreTs_168_68_131.evtx` | T1021.001 Remote Desktop Protocol (SharpRDP Target) | RdpCoreTS:131, RdpCoreTS:168, RdpCoreTS:68 | ordinary on its own |
| 84 | `Lateral Movement/lm_remote_registry_sysmon_1_13_3.evtx` | T1021 Remote Services (RemoteRegistry Start) | Sysmon:1, Sysmon:12, Sysmon:13, Sysmon:3 | ordinary on its own |
| 85 | `Lateral Movement/lm_sysmon_18_remshell_over_namedpipe.evtx` | T1021.002 SMB Named Pipe Remote Shell | Sysmon:1, Sysmon:10, Sysmon:18, Sysmon:3 | needs a log most machines do not keep |
| 86 | `Lateral Movement/powercat_revShell_sysmon_1_3.evtx` | T1059.001 PowerShell Reverse Shell (Powercat) | Sysmon:1, Sysmon:10, Sysmon:3 | ordinary on its own |
| 87 | `Lateral Movement/sharprdp_sysmon_7_mstscax.dll.evtx` | T1021.001 Remote Desktop Protocol (SharpRDP Source) | Sysmon:7, Sysmon:1 | Trawl should catch this |
| 88 | `Lateral Movement/smb_bi_auth_conn_spoolsample.evtx` | T1187 Forced Authentication (SpoolSample SMB) | Sysmon:3 | ordinary on its own |
| 89 | `Lateral Movement/spoolsample_5145.evtx` | T1187 Forced Authentication (SpoolSample `spoolss`) | Security:5145 | Trawl should catch this |
| 90 | `Lateral Movement/wmi_remote_registry_sysmon.evtx` | T1047 WMI Remote Registry | Sysmon:12, Sysmon:3, Sysmon:1, Sysmon:7, Sysmon:13 | ordinary on its own |
| 91 | `Other/emotet/exec_emotet_ps_4104.evtx` | T1059.001 / T1027 Obfuscated PowerShell (Emotet 4104) | PS-Op:4104 | Trawl should catch this |
| 92 | `Other/emotet/exec_emotet_ps_800_get-item.evtx` | T1059.001 / T1027 Obfuscated PowerShell (Emotet 800) | Windows PowerShell:800 | Trawl should catch this |
| 93 | `Other/emotet/exec_emotet_ps_800_invoke-item.evtx` | T1059.001 / T1027 Obfuscated PowerShell (Emotet 800) | Windows PowerShell:800 | Trawl should catch this |
| 94 | `Other/emotet/exec_emotet_ps_800_new-item.evtx` | T1059.001 / T1027 Obfuscated PowerShell (Emotet 800) | Windows PowerShell:800 | Trawl should catch this |
| 95 | `Other/emotet/exec_emotet_ps_800_new-object.evtx` | T1059.001 / T1027 Obfuscated PowerShell (Emotet 800) | Windows PowerShell:800 | Trawl should catch this |
| 96 | `Other/emotet/exec_emotet_sysmon_1.evtx` | T1059.001 PowerShell Spawning Temp Executable (Emotet) | Sysmon:1 | Trawl should catch this |
| 97 | `Other/maldoc_mshta_via_shellbrowserwind_rundll32.evtx` | T1218.005 Mshta (`.hta` from `Users\Public`) | Security:4663, Sysmon:1 | Trawl should catch this |
| 98 | `Other/rdpcorets_148_mst120_bluekeep_rpdscan_full.evtx` | T1210 Exploitation of Remote Services (BlueKeep `MS_T120`) | RdpCoreTS:148, RdpCoreTS:72, RdpCoreTS:132, RdpCoreTS:227, RdpCoreTS:143, RdpCoreTS:135 (+27 more) | Trawl should catch this |
| 99 | `Persistence/Persistence_Shime_Microsoft-Windows-Application-Experience_Program-Telemetry_500.evtx` | T1546.011 Application Shimming (AppExp 500) | AppExp-Telem:500 | Trawl should catch this |
| 100 | `Persistence/Persistence_Winsock_Catalog Change EventId_1.evtx` | T1546 Event Triggered Execution (Winsock LSP) | Winsock-WS2HELP:1 | Trawl should catch this |
| 101 | `Persistence/evasion_persis_hidden_run_keyvalue_sysmon_13.evtx` | T1547.001 Registry Run Keys (Hidden Value) | Sysmon:13 | Trawl should catch this |
| 102 | `Persistence/persist_turla_outlook_backdoor_comhijack.evtx` | T1546.015 Component Object Model Hijacking | Sysmon:13 | needs a log most machines do not keep |
| 103 | `Persistence/persist_valid_account_guest_rid_hijack.evtx` | T1098 Account Manipulation (Guest RID Hijack) | Sysmon:13 | Trawl should catch this |
| 104 | `Persistence/persistence_accessibility_features_osk_sysmon1.evtx` | T1546.008 Accessibility Features (`osk` -> `whoami`) | Sysmon:1, Sysmon:12 | Trawl should catch this |
| 105 | `Persistence/persistence_hidden_local_account_sysmon.evtx` | T1136.001 Create Local Account (Hidden `$` SAM Key) | Sysmon:13 | needs a log most machines do not keep |
| 106 | `Persistence/persistence_pendingGPO_sysmon_13.evtx` | T1484.001 Group Policy Modification (PendingGPO) | Sysmon:13 | needs a log most machines do not keep |
| 107 | `Persistence/persistence_startup_UserShellStartup_Folder_Changed_sysmon_13.evtx` | T1547.001 Startup Folder Registry Redirect | Sysmon:13 | Trawl should catch this |
| 108 | `Persistence/sysmon_13_1_persistence_via_winlogon_shell.evtx` | T1547.004 Winlogon Helper DLL / Shell | Sysmon:1, Sysmon:7, Sysmon:5, Sysmon:11, Sysmon:13 | Trawl should catch this |
| 109 | `Persistence/sysmon_1_persist_bitsjob_SetNotifyCmdLine.evtx` | T1197 BITS Jobs (`svchost` -> `cmd`/`regsvr32`) | Sysmon:1, Sysmon:3 | Trawl should catch this |
| 110 | `Persistence/sysmon_1_smss_child_proc_bootexecute_setupexecute.evtx` | T1547.001 BootExecute (`smss.exe` -> `cmd.exe`) | Sysmon:1 | Trawl should catch this |
| 111 | `Persistence/sysmon_local_account_creation_and_added_admingroup_12_13.evtx` | T1136.001 Create Local Account (SAM Registry) | Sysmon:13, Sysmon:12 | needs a log most machines do not keep |
| 112 | `Privilege Escalation/4765_sidhistory_add_t1178.evtx` | T1134.005 SID-History Injection (Security 4765) | Security:4661, Security:4765, Security:4658 | Trawl should catch this |
| 113 | `Privilege Escalation/CVE-2020-0796_SMBV3Ghost_LocalPrivEsc_Sysmon_3_1_10.evtx` | T1068 SMBGhost PrivEsc (`winlogon` -> `cmd`) | Sysmon:3, Sysmon:10, Sysmon:1 | Trawl should catch this |
| 114 | `Privilege Escalation/EfsPotato_sysmon_17_18_privesc_seimpersonate_to_system.evtx` | T1134.001 Token Impersonation (EfsPotato) | Sysmon:7, Sysmon:1, Sysmon:18, Sysmon:3, Sysmon:17, Sysmon:5 | Trawl should catch this |
| 115 | `Privilege Escalation/Invoke_TokenDuplication_UAC_Bypass4624.evtx` | T1548.002 Bypass UAC (Token Duplication 4624 Type 9) | Security:4624 | ordinary on its own |
| 116 | `Privilege Escalation/PrivEsc_CVE-2020-1313_Sysmon_13_UScheduler_Cmdline.evtx` | T1068 Exploitation for Privilege Escalation (USO `UScheduler`) | Sysmon:13 | needs a log most machines do not keep |
| 117 | `Privilege Escalation/PrivEsc_Imperson_NetSvc_to_Sys_Decoder_Sysmon_1_17_18.evtx` | T1134.001 Token Impersonation (Named Pipe) | Sysmon:1, Sysmon:17, Sysmon:18, Sysmon:3 | needs a log most machines do not keep |
| 118 | `Privilege Escalation/PrivEsc_NetSvc_SessionToken_Retrival_via_localSMB_Auth_5145.evtx` | T1134.001 Token Impersonation (Local SMB Pipe) | Security:5145 | needs a log most machines do not keep |
| 119 | `Privilege Escalation/RogueWinRM.evtx` | T1134.001 Token Impersonation (RogueWinRM) | Sysmon:1, Sysmon:3, Sysmon:5 | Trawl should catch this |
| 120 | `Privilege Escalation/Sysmon_13_1_UACBypass_SDCLTBypass.evtx` | T1548.002 Bypass UAC (`sdclt` Registry Hijack) | Sysmon:1, Sysmon:10, Sysmon:13 | Trawl should catch this |
| 121 | `Privilege Escalation/Sysmon_13_1_UAC_Bypass_EventVwrBypass.evtx` | T1548.002 Bypass UAC (`eventvwr` `mscfile` Hijack) | Sysmon:1, Sysmon:13, Sysmon:10 | Trawl should catch this |
| 122 | `Privilege Escalation/Sysmon_UACME_22.evtx` | T1548.002 Bypass UAC (UACME #22) | Sysmon:1, Sysmon:7, Sysmon:11, Sysmon:10, Sysmon:5 | needs a log most machines do not keep |
| 123 | `Privilege Escalation/Sysmon_UACME_23.evtx` | T1548.002 Bypass UAC (UACME #23) | Sysmon:1, Sysmon:11 | needs a log most machines do not keep |
| 124 | `Privilege Escalation/Sysmon_UACME_30.evtx` | T1548.002 Bypass UAC (UACME #30) | Sysmon:1, Sysmon:7, Sysmon:11 | needs a log most machines do not keep |
| 125 | `Privilege Escalation/Sysmon_UACME_32.evtx` | T1548.002 Bypass UAC (UACME #32) | Sysmon:1, Sysmon:11 | needs a log most machines do not keep |
| 126 | `Privilege Escalation/Sysmon_UACME_33.evtx` | T1548.002 Bypass UAC (UACME #33 `fodhelper`/`ms-settings`) | Sysmon:1, Sysmon:13, Sysmon:12, Sysmon:5 | Trawl should catch this |
| 127 | `Privilege Escalation/Sysmon_UACME_34.evtx` | T1548.002 Bypass UAC (UACME #34 `Environment\windir`) | Sysmon:1, Sysmon:13, Sysmon:12, Sysmon:5 | Trawl should catch this |
| 128 | `Privilege Escalation/Sysmon_UACME_36_FileCreate.evtx` | T1548.002 Bypass UAC (UACME #36 `wusa`) | Sysmon:1, Sysmon:5, Sysmon:11 | needs a log most machines do not keep |
| 129 | `Privilege Escalation/Sysmon_UACME_37_FileCreate.evtx` | T1548.002 Bypass UAC (UACME #37 `wusa`) | Sysmon:1, Sysmon:11, Sysmon:5 | needs a log most machines do not keep |
| 130 | `Privilege Escalation/Sysmon_UACME_38.evtx` | T1548.002 Bypass UAC (UACME #38) | Sysmon:1, Sysmon:11, Sysmon:3, Sysmon:10 | needs a log most machines do not keep |
| 131 | `Privilege Escalation/Sysmon_UACME_39.evtx` | T1548.002 Bypass UAC (UACME #39) | Sysmon:1, Sysmon:11, Sysmon:7 | needs a log most machines do not keep |
| 132 | `Privilege Escalation/Sysmon_UACME_41.evtx` | T1548.002 Bypass UAC (UACME #41) | Sysmon:1, Sysmon:5 | needs a log most machines do not keep |
| 133 | `Privilege Escalation/Sysmon_UACME_43.evtx` | T1548.002 Bypass UAC (UACME #43) | Sysmon:1, Sysmon:5 | needs a log most machines do not keep |
| 134 | `Privilege Escalation/Sysmon_UACME_45.evtx` | T1548.002 Bypass UAC (UACME #45 `exefile` Hijack) | Sysmon:1, Sysmon:13, Sysmon:12, Sysmon:5 | Trawl should catch this |
| 135 | `Privilege Escalation/Sysmon_UACME_53.evtx` | T1548.002 Bypass UAC (UACME #53 `Folder` `DelegateExecute`) | Sysmon:1, Sysmon:12, Sysmon:13, Sysmon:5 | Trawl should catch this |
| 136 | `Privilege Escalation/Sysmon_UACME_54.evtx` | T1548.002 Bypass UAC (UACME #54) | Sysmon:1, Sysmon:5, Sysmon:11, Sysmon:10 | needs a log most machines do not keep |
| 137 | `Privilege Escalation/Sysmon_UACME_56.evtx` | T1548.002 Bypass UAC (UACME #56 `AppX` Hijack) | Sysmon:1, Sysmon:13, Sysmon:5 | Trawl should catch this |
| 138 | `Privilege Escalation/Sysmon_UACME_63.evtx` | T1548.002 Bypass UAC (UACME #63) | Sysmon:1, Sysmon:10, Sysmon:7 | needs a log most machines do not keep |
| 139 | `Privilege Escalation/Sysmon_UACME_64.evtx` | T1548.002 Bypass UAC (UACME #64) | Sysmon:7, Sysmon:12, Sysmon:1, Sysmon:23, Sysmon:11, Sysmon:5 (+2 more) | needs a log most machines do not keep |
| 140 | `Privilege Escalation/Sysmon_uacme_58.evtx` | T1548.002 Bypass UAC (UACME #58 `Environment\windir`) | Sysmon:1, Sysmon:13, Sysmon:11 | Trawl should catch this |
| 141 | `Privilege Escalation/UACME_59_Sysmon.evtx` | T1548.002 Bypass UAC (UACME #59) | Sysmon:10, Sysmon:1 | needs a log most machines do not keep |
| 142 | `Privilege Escalation/UACME_61_Changepk.evtx` | T1548.002 Bypass UAC (UACME #61 `Launcher.SystemSettings`) | Sysmon:13, Sysmon:1 | Trawl should catch this |
| 143 | `Privilege Escalation/privesc_KrbRelayUp_windows_4624.evtx` | T1558 / T1134 KrbRelayUp (Kerberos Type 3) | Security:4624 | ordinary on its own |
| 144 | `Privilege Escalation/privesc_registry_symlink_CVE-2020-1377.evtx` | T1068 Exploitation for Privilege Escalation (Registry Symlink) | Sysmon:11, Sysmon:12, Sysmon:13 | needs a log most machines do not keep |
| 145 | `Privilege Escalation/privesc_rotten_potato_from_webshell_metasploit_sysmon_1_8_3.evtx` | T1134.001 Token Impersonation (`w3wp` -> `notepad` Injection) | Sysmon:3, Sysmon:1, Sysmon:10, Sysmon:8 | Trawl should catch this |
| 146 | `Privilege Escalation/privesc_spoolfool_mahdihtm_sysmon_1_11_7_13.evtx` | T1068 Exploitation for Privilege Escalation (SpoolFool) | Sysmon:1, Sysmon:11, Sysmon:13, Sysmon:7 | needs a log most machines do not keep |
| 147 | `Privilege Escalation/privesc_spoolsv_spl_file_write_sysmon11.evtx` | T1068 Exploitation for Privilege Escalation (Print Spooler) | Sysmon:11, Sysmon:1, Sysmon:13, Sysmon:4, Sysmon:10, Sysmon:7 | needs a log most machines do not keep |
| 148 | `Privilege Escalation/privesc_sysmon_cve_20201030_spooler.evtx` | T1068 Exploitation for Privilege Escalation (CVE-2020-1030) | Sysmon:13, Sysmon:1, Sysmon:7 | needs a log most machines do not keep |
| 149 | `Privilege Escalation/privesc_unquoted_svc_sysmon_1_11.evtx` | T1574.009 Unquoted Service Path (`C:\program.exe`) | Sysmon:1, Sysmon:11 | needs a log most machines do not keep |
| 150 | `Privilege Escalation/sysmon_11_1_15_WScriptBypassUAC.evtx` | T1548.002 Bypass UAC (`wscript` Manifest / `wusa`) | Sysmon:1, Sysmon:11, Sysmon:15 | needs a log most machines do not keep |
| 151 | `Privilege Escalation/sysmon_11_1_7_uacbypass_cliconfg.evtx` | T1548.002 Bypass UAC (`cliconfg` DLL Hijack) | Sysmon:1, Sysmon:11, Sysmon:7 | needs a log most machines do not keep |
| 152 | `Privilege Escalation/sysmon_13_1_12_11_perfmonUACBypass.evtx` | T1548.002 Bypass UAC (`Volatile Environment\SYSTEMROOT`) | Sysmon:1, Sysmon:13, Sysmon:11, Sysmon:12 | Trawl should catch this |
| 153 | `Privilege Escalation/sysmon_13_1_compmgmtlauncherUACBypass.evtx` | T1548.002 Bypass UAC (`CompMgmtLauncher` `mscfile`) | Sysmon:1, Sysmon:13 | Trawl should catch this |
| 154 | `Privilege Escalation/sysmon_13_1_meterpreter_getsystem_NamedPipeImpersonation.evtx` | T1134.001 Token Impersonation (`services` -> `cmd /c echo > \\.\pipe\`) | Sysmon:13, Sysmon:1 | Trawl should catch this |
| 155 | `Privilege Escalation/sysmon_1_13_11_cmstp_ini_uacbypass.evtx` | T1218.003 CMSTP (`cmstp.exe /au`) | Sysmon:1, Sysmon:11, Sysmon:13 | Trawl should catch this |
| 156 | `Privilege Escalation/sysmon_1_13_UACBypass_AppPath_Control.evtx` | T1548.002 Bypass UAC (`sdclt` App Paths) | Sysmon:1, Sysmon:13 | Trawl should catch this |
| 157 | `Privilege Escalation/sysmon_1_7_elevate_uacbypass_sysprep.evtx` | T1548.002 Bypass UAC (`sysprep`) | Sysmon:1, Sysmon:10, Sysmon:7 | needs a log most machines do not keep |
| 158 | `Privilege Escalation/win10_4703_SeDebugPrivilege_enabled.evtx` | T1134 Access Token Manipulation (`SeDebugPrivilege`) | Security:4703 | needs a log most machines do not keep |
| 159 | `UACME_59_Sysmon.evtx` | Duplicate of `Privilege Escalation/UACME_59_Sysmon.evtx` | Sysmon:10, Sysmon:1 | not a Windows attack record |

---

## 2. "Trawl should catch this" Grouped by Missing Event or Rule (72 files)

Each of the **72** `Trawl should catch this` files is assigned to its primary missing event or rule below (counts sum to **72**).

| Group | Missing event or rule | Log source | Files fixed |
|---|---|---|---:|
| G_PARENTS | Suspicious parent-child process chains (Security 4688 / Sysmon 1) | Process creation (Security 4688 when enabled, or Sysmon 1) | 12 |
| G_SYSMON_UAC | Sysmon 12/13 UAC-bypass registry hijacks | Sysmon 12/13 (optional log, already collected when present) | 12 |
| G_LOLBIN | Missing LOLBIN / proxy-execution patterns in `ev-proxy` (Security 4688 / Sysmon 1) | Process creation (Security 4688 when enabled, or Sysmon 1) | 9 |
| G_LM_PARENTS | Remote lateral-movement host parents (`WmiPrvSE`, `wsmprovhost`, `winrshost`, DCOM `-Embedding`) | Process creation (Security 4688 when enabled, or Sysmon 1) | 6 |
| G_PS_OBF_800 | Classic `Windows PowerShell` Event 800 & string-concatenation obfuscation in 4104 | Default Windows logs (`Windows PowerShell` Event 800 and `PowerShell/Operational` Event 4104) | 5 |
| G_INJECT | `ev-injected` misses trusted-path injectors (`powershell.exe`, `w3wp.exe`) in Sysmon 8 | Sysmon 8 (already parsed by `evtx.js` as `kind: "injected"`) | 4 |
| G_SYSMON_REG_PERS | Sysmon 13 high-value persistence registry writes (Winlogon, Run, Startup, SAM RID) | Sysmon 13 (optional log, already collected when present) | 4 |
| G_SYSMON_REG_DEF | Sysmon 12/13 defense-impairment registry writes (UAC, PS Logging, PS CLM) | Sysmon 12/13 (optional log, already collected when present) | 3 |
| G_TOOL_NAMES | Missing offensive tool names in `tool-attack` (Security 4688 / Sysmon 1) | Process creation (Security 4688 when enabled, or Sysmon 1) | 3 |
| G_DC_SEC | Domain Controller high-signal Security events (`4794` DSRM password, `4765` SID History) | Default Windows Security log on Domain Controllers | 2 |
| G_PIPES_5145 | Additional sensitive RPC named pipes in Security `5145` (`spoolss`, `protected_storage`) | Security 5145 (already parsed by `evtx.js` for `svcctl`/`atsvc`/`winreg`) | 2 |
| G_APPEXP | Default Application Experience logs (`Program-Compatibility-Assistant:17` `.cpl`, `Program-Telemetry:500` shims) | Default Windows logs (`Application-Experience/Program-Compatibility-Assistant` and `Program-Telemetry`) | 2 |
| G_APP_LSASS | LSASS SilentProcessExit monitoring in Application log (`ProcessExitMonitor` Event 3001) | Default Windows `Application` log | 1 |
| G_BOOT_4826 | Boot configuration tampering in Security `4826` (TestSigning / KernelDebug) | Default Windows `Security` log (Win10 / Server 2016+) | 1 |
| G_NETSH_PROXY | Abbreviated `netsh interface portproxy` commands (Security 4688 / Sysmon 1) | Process creation (Security 4688 when enabled, or Sysmon 1) | 1 |
| G_MSI_URL | Remote HTTP/HTTPS MSI installation in Application log (`MsiInstaller` 1040/1042) | Default Windows `Application` log | 1 |
| G_SQL_XPCMD | Blocked `xp_cmdshell` execution attempt in Application log (`MSSQL` Event 15281) | Default Windows `Application` log on SQL Server hosts | 1 |
| G_WINRM_169 | Inbound WinRM authentication in `WinRM/Operational` Event 169 | Default Windows `Microsoft-Windows-WinRM/Operational` log | 1 |
| G_BLUEKEEP | BlueKeep (`MS_T120`) RDP virtual-channel probe in `RdpCoreTS/Operational` Event 148 | Default Windows `Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational` log | 1 |
| G_WINSOCK | Winsock LSP catalog change in `Winsock-WS2HELP/Operational` Event 1 | Default Windows `Microsoft-Windows-Winsock-WS2HELP/Operational` log | 1 |

---

## 3. Detection Details by Group (Fields, Ordinary Lookalikes, and How to Tell Them Apart)

### Suspicious parent-child process chains (Security 4688 / Sysmon 1) (`G_PARENTS` — 12 files)
- **Log source**: Process creation (Security 4688 when enabled, or Sysmon 1)
- **Exact fields showing the attack**: Parent process image (`ParentProcessName` in 4688 / `ParentImage` in Sysmon 1) paired with child image (`NewProcessName` / `Image`) and `CommandLine`: e.g. `smss.exe`, `winlogon.exe`, `svchost.exe`, `services.exe`, `wuauclt.exe`, `iexplore.exe`, `ftp.exe`, `osk.exe`, or `rundll32.exe` spawning `cmd.exe`, `powershell.exe`, `wscript.exe`, `regsvr32.exe`, `whoami.exe`, or `wermgr.exe`; or `powershell.exe` launching a random executable from `AppData\Local\Temp`.
- **What an ordinary machine records that looks similar**: `services.exe` routinely starts service executables, `svchost.exe` starts Windows helper binaries (e.g., `WerFault.exe`, `dllhost.exe`, `mobsync.exe`), and `explorer.exe` launches user programs. Software updaters occasionally run PowerShell scripts that invoke signed installers from `%TEMP%`.
- **How to tell them apart**: Match specific high-risk parent-child pairs rather than broad parent names: system/boot/accessibility parents (`smss.exe`, `winlogon.exe`, `osk.exe`, `wuauclt.exe`, `ftp.exe`) should never spawn interactive shells or recon tools (`cmd.exe`, `powershell.exe`, `whoami.exe`); `services.exe` spawning `cmd.exe /c echo ... > \\.\pipe\...` is the Meterpreter `getsystem` signature; `svchost.exe` spawning `regsvr32.exe` with an HTTP URL or bare `cmd.exe` (outside a normal updater) stands out from normal service hosts.

### Sysmon 12/13 UAC-bypass registry hijacks (`G_SYSMON_UAC` — 12 files)
- **Log source**: Sysmon 12/13 (optional log, already collected when present)
- **Exact fields showing the attack**: Sysmon Event 13 (`RegistryEvent` Value Set) `TargetObject` and `Details`, paired with `Image`: writes under `HKU\*\Software\Classes\{mscfile,ms-settings,exefile,Folder,AppX*,Launcher.SystemSettings}\shell\{open,runas}\command` (including `DelegateExecute`), `HKU\*\Environment\windir`, `HKU\*\Volatile Environment\SYSTEMROOT`, or `HKCU\Software\Microsoft\Windows\CurrentVersion\App Paths\control.exe`.
- **What an ordinary machine records that looks similar**: Normal user software registers file associations for its own custom extensions or ProgIDs under `HKCU\Software\Classes`, and installers occasionally append to `HKCU\Environment\PATH`.
- **How to tell them apart**: Legitimate software does not override built-in Windows auto-elevate handlers (`mscfile`, `ms-settings`, `Launcher.SystemSettings`, `exefile\shell\runas`), set an empty `DelegateExecute` alongside a shell command, or overwrite `windir`/`SYSTEMROOT` in a user's `Environment` or `Volatile Environment` key.

### Missing LOLBIN / proxy-execution patterns in `ev-proxy` (Security 4688 / Sysmon 1) (`G_LOLBIN` — 9 files)
- **Log source**: Process creation (Security 4688 when enabled, or Sysmon 1)
- **Exact fields showing the attack**: Child image (`NewProcessName` / `Image`) and `CommandLine` in process creation: `mshta.exe` executing a `.hta` under `Users\` / `Public\` / `AppData\`; `rundll32.exe` invoking `shdocvw.dll,OpenURL` or `Shell32.dll,Control_RunDLL` on a `.cpl` in a user folder; `pcalua.exe -a <path>`; `cmstp.exe /au` or `/ni /s`; `msxsl.exe`; `explorer.exe /root,<target>`; and `cscript.exe //e:jscript`.
- **What an ordinary machine records that looks similar**: Windows runs `rundll32.exe Shell32.dll,Control_RunDLL` for built-in Control Panel applets under `C:\Windows\System32\*.cpl`, `explorer.exe` without `/root,` for normal desktop/folder opens, and `cscript.exe` for routine enterprise login/admin scripts.
- **How to tell them apart**: Require the abuse flag or untrusted target path: `Control_RunDLL` pointing to a `.cpl` outside `System32`/`SysWOW64`; `mshta.exe` targeting `.hta` in `Users\`/`Temp\`/`ProgramData\` or a URL; `pcalua.exe` with `-a`; `cmstp.exe` with `/au` or `/s`; `explorer.exe` with `/root,`; and `rundll32.exe` calling `shdocvw.dll,OpenURL`.

### Remote lateral-movement host parents (`WmiPrvSE`, `wsmprovhost`, `winrshost`, DCOM `-Embedding`) (`G_LM_PARENTS` — 6 files)
- **Log source**: Process creation (Security 4688 when enabled, or Sysmon 1)
- **Exact fields showing the attack**: `ParentProcessName`/`ParentImage` is `WmiPrvSE.exe`, `wsmprovhost.exe`, `winrshost.exe`, or a DCOM host started with `-Embedding` (`mmc.exe -Embedding`, `mshta.exe -Embedding`), and child `Image`/`CommandLine` is `cmd.exe`, `powershell.exe`, `rundll32.exe`, or recon commands (`hostname`, `ipconfig`, `whoami`, output redirected to `\\127.0.0.1\ADMIN$`).
- **What an ordinary machine records that looks similar**: Monitoring agents, SCCM/MECM, and management tools occasionally query WMI (`WmiPrvSE.exe`) or run scheduled WinRM automation (`wsmprovhost.exe`).
- **How to tell them apart**: `WmiPrvSE.exe` spawning `cmd.exe` (especially `/Q /c ... 1> \\127.0.0.1\ADMIN$\__...`) or `rundll32.exe`, `mmc.exe -Embedding` spawning `cmd.exe`, and `mshta.exe -Embedding` are strong lateral-movement indicators; `winrshost.exe` or `wsmprovhost.exe` spawning shells/recon commands are worth flagging.

### Classic `Windows PowerShell` Event 800 & string-concatenation obfuscation in 4104 (`G_PS_OBF_800` — 5 files)
- **Log source**: Default Windows logs (`Windows PowerShell` Event 800 and `PowerShell/Operational` Event 4104)
- **Exact fields showing the attack**: In `Windows PowerShell` (classic log, kept by default) Event 800, `Data[0]` (pipeline command line) and `Data[2]` (`CommandInvocation` / `ParameterBinding`); in `PowerShell/Operational` Event 4104, `ScriptBlockText`. Attack signal: heavy string-concatenation/tick obfuscation (multiple quoted fragments joined with `+` inside `&(...)` or `.(...)`) combined with temp-folder staging or `New-Object`.
- **What an ordinary machine records that looks similar**: Normal PowerShell profiles and admin scripts log routine cmdlets (`Get-Item`, `New-Object`, `Set-Location`) in Event 800 and Event 4104 with plain cmdlet names and simple string interpolation.
- **How to tell them apart**: Do not flag plain `Get-Item` or `New-Item`; read Event 800 through the same `ev-powershell` filters as Event 4104, and add an obfuscation check for call-operator invocation of concatenated strings (e.g., `&('...'+'...')` or high density of short quoted fragments joined by `+`).

### `ev-injected` misses trusted-path injectors (`powershell.exe`, `w3wp.exe`) in Sysmon 8 (`G_INJECT` — 4 files)
- **Log source**: Sysmon 8 (already parsed by `evtx.js` as `kind: "injected"`)
- **Exact fields showing the attack**: Sysmon Event 8 (`CreateRemoteThread`): `SourceImage`, `TargetImage`, `StartFunction`, `StartModule`. Currently `ev-injected` requires `ODD_PLACE.test(SourceImage)`, so `powershell.exe` or `w3wp.exe` injecting a remote thread into `notepad.exe` or `KeePass.exe` is dropped.
- **What an ordinary machine records that looks similar**: `csrss.exe`, `wininit.exe`, `svchost.exe`, `services.exe`, debuggers (`vsdbg.exe`), and antivirus engines legitimately create remote threads in other processes (often with a known `StartModule` like `ntdll.dll` / `kernel32.dll`).
- **How to tell them apart**: Flag Sysmon 8 when `SourceImage` is a scripting/server binary (`powershell.exe`, `pwsh.exe`, `cmd.exe`, `wscript.exe`, `cscript.exe`, `mshta.exe`, `w3wp.exe`, `rundll32.exe`) or when `TargetImage` is a sensitive process (`lsass.exe`, `KeePass.exe`, `explorer.exe`, `notepad.exe`) and `StartModule` is empty/unbacked.

### Sysmon 13 high-value persistence registry writes (Winlogon, Run, Startup, SAM RID) (`G_SYSMON_REG_PERS` — 4 files)
- **Log source**: Sysmon 13 (optional log, already collected when present)
- **Exact fields showing the attack**: Sysmon Event 13 `TargetObject` and `Details`: writes to `...\Windows NT\CurrentVersion\Winlogon\{Shell,Userinit}`, `...\CurrentVersion\Run\*` (including unnamed/hidden values), `...\Explorer\User Shell Folders\Startup`, or `HKLM\SAM\SAM\Domains\Account\Users\000001F5\F` (Guest RID hijack) by a non-`lsass.exe` process.
- **What an ordinary machine records that looks similar**: Legitimate installers write signed executables to `Run` keys, and `lsass.exe` updates SAM `Users\*` keys during normal password or account changes.
- **How to tell them apart**: Winlogon `Shell`/`Userinit` changes, `User Shell Folders\Startup` redirects, hidden/empty-name `Run` values, and any process other than `lsass.exe` writing to `HKLM\SAM\SAM\Domains\Account\Users\*\F` are high-signal persistence/tampering events.

### Sysmon 12/13 defense-impairment registry writes (UAC, PS Logging, PS CLM) (`G_SYSMON_REG_DEF` — 3 files)
- **Log source**: Sysmon 12/13 (optional log, already collected when present)
- **Exact fields showing the attack**: Sysmon Events 12/13 `TargetObject` and `Details`: `...\Policies\System\EnableLUA` set to `DWORD (0x00000000)`, `...\PowerShell\ScriptBlockLogging\EnableScriptBlockLogging` set to `0` or deleted, or `...\Session Manager\Environment\__PSLockdownPolicy` deleted or set to `0`.
- **What an ordinary machine records that looks similar**: Group Policy (`svchost.exe`) applies security baselines by setting `EnableScriptBlockLogging` to `1` or `EnableLUA` to `1`.
- **How to tell them apart**: Only flag disabling values (`0`) or key/value deletions on these three defense controls (`EnableLUA`, `EnableScriptBlockLogging`, `__PSLockdownPolicy`), never enabling (`1`).

### Missing offensive tool names in `tool-attack` (Security 4688 / Sysmon 1) (`G_TOOL_NAMES` — 3 files)
- **Log source**: Process creation (Security 4688 when enabled, or Sysmon 1)
- **Exact fields showing the attack**: Process image/command (`Image` / `NewProcessName` / `CommandLine`) containing known offensive tool binaries: `EfsPotato.exe`, `RogueWinRM.exe`, `SharpRDP.exe`.
- **What an ordinary machine records that looks similar**: None of these three binaries exist on an ordinary Windows machine or in standard commercial software.
- **How to tell them apart**: Direct filename match in Trawl's existing offensive-tool list (alongside `PrintSpoofer.exe` and `RoguePotato.exe`, which Trawl already catches).

### Domain Controller high-signal Security events (`4794` DSRM password, `4765` SID History) (`G_DC_SEC` — 2 files)
- **Log source**: Default Windows Security log on Domain Controllers
- **Exact fields showing the attack**: Security Event `4794` (`SubjectUserName`, `SubjectDomainName` — attempt to set Directory Services Restore Mode administrator password) and Security Event `4765` (`TargetUserName`, `TargetSid`, `SourceSid`, `SubjectUserName` — SID History added to an account).
- **What an ordinary machine records that looks similar**: DSRM password rotation is a rare, planned DC maintenance event; SID History (`4765`) occurs only during planned Active Directory domain migrations using ADMT.
- **How to tell them apart**: Both events are rare enough on normal DCs that every occurrence is worth surfacing as a finding so an investigator can verify whether planned maintenance or a domain migration was underway.

### Additional sensitive RPC named pipes in Security `5145` (`spoolss`, `protected_storage`) (`G_PIPES_5145` — 2 files)
- **Log source**: Security 5145 (already parsed by `evtx.js` for `svcctl`/`atsvc`/`winreg`)
- **Exact fields showing the attack**: Security Event `5145` with `ShareName` = `\\*\IPC$` and `RelativeTargetName` matching `spoolss` (Print Spooler / SpoolSample coerced auth) or `protected_storage` (DPAPI remote masterkey/backup-key RPC), plus `IpAddress` and `SubjectUserName`.
- **What an ordinary machine records that looks similar**: Domain workstations connect to `spoolss` on print servers to print; Windows clients occasionally contact `protected_storage` on a DC when a user's DPAPI masterkey is backed up or recovered.
- **How to tell them apart**: On a Domain Controller or server that is not a print server, inbound `spoolss` over `IPC$` from a workstation/server account is the SpoolSample/PrinterBug signature; `protected_storage` from an unexpected non-DC or newly created account warrants review alongside `ev-control-pipe`.

### Default Application Experience logs (`Program-Compatibility-Assistant:17` `.cpl`, `Program-Telemetry:500` shims) (`G_APPEXP` — 2 files)
- **Log source**: Default Windows logs (`Application-Experience/Program-Compatibility-Assistant` and `Program-Telemetry`)
- **Exact fields showing the attack**: PCA Event `17`: `ExePath` ending in `.cpl` outside `C:\Windows\System32\`/`SysWOW64\` with `ResolverName` = `ControlPanelApplet`. Program-Telemetry Event `500`: `ExePath`, `FixID`, `FixName` (custom compatibility shim applied to a system binary such as `osk.exe`).
- **What an ordinary machine records that looks similar**: PCA Event `17` logs routine compatibility shims for older installers (`WrpKeyMitigation`), and Program-Telemetry Event `500` logs built-in Microsoft shims for legacy third-party apps.
- **How to tell them apart**: For PCA 17, filter specifically on `ResolverName == "ControlPanelApplet"` with `ExePath` in a user-writable folder (`Users\`, `Downloads\`, `Temp\`, `ProgramData\`). For Event 500, flag shims targeting core Windows system binaries in `System32\` (e.g., `osk.exe`, `sethc.exe`, `services.exe`, `winlogon.exe`).

### LSASS SilentProcessExit monitoring in Application log (`ProcessExitMonitor` Event 3001) (`G_APP_LSASS` — 1 file)
- **Log source**: Default Windows `Application` log
- **Exact fields showing the attack**: `Application` log, Provider `Microsoft-Windows-ProcessExitMonitor`, Event `3001`: `param1` (monitored process) = `...\lsass.exe`, `param2` (monitor/dumper process).
- **What an ordinary machine records that looks similar**: Event 3001 is almost never logged on ordinary machines; when used by developers, `param1` is an application binary being debugged, never `lsass.exe`.
- **How to tell them apart**: Any `Microsoft-Windows-ProcessExitMonitor` Event 3001 whose `param1` ends with `\lsass.exe` is an unambiguous credential-dumping / SilentProcessExit abuse signal.

### Boot configuration tampering in Security `4826` (TestSigning / KernelDebug) (`G_BOOT_4826` — 1 file)
- **Log source**: Default Windows `Security` log (Win10 / Server 2016+)
- **Exact fields showing the attack**: Security Event `4826` (`Boot Configuration Data` loaded at boot): `LoadOptions`, `TestSigning`, `KernelDebug`, `DisableIntegrityChecks`, `AdvancedOptions`.
- **What an ordinary machine records that looks similar**: Windows logs Event `4826` on every normal boot with `LoadOptions: "-"` and debugging/test-signing flags off (`%%1843` / No).
- **How to tell them apart**: Only flag Event `4826` when `TestSigning`, `KernelDebug`, or `DisableIntegrityChecks` is enabled (`%%1842` / Yes) or `LoadOptions` contains `TESTSIGNING`, `DEBUG`, or `NOINTEGRITYCHECKS`.

### Abbreviated `netsh interface portproxy` commands (Security 4688 / Sysmon 1) (`G_NETSH_PROXY` — 1 file)
- **Log source**: Process creation (Security 4688 when enabled, or Sysmon 1)
- **Exact fields showing the attack**: `Image` = `netsh.exe` and `CommandLine` using valid `netsh` prefix abbreviations (e.g., `netsh i p a v ...` for `interface portproxy add v4tov4`) with `listena`/`listenp`/`connecta`/`connectp`.
- **What an ordinary machine records that looks similar**: `netsh` is used normally for Wi-Fi, firewall, or interface queries (`netsh interface ip show`, `netsh wlan show`), not `portproxy add`.
- **How to tell them apart**: Match `netsh` with abbreviated `i\w*\s+p\w*\s+a\w*\s+v\w*` plus `listen` or `connect` parameters (and `PortProxy\v4tov4` in registry/Sysmon 13) so shortened attacker syntax is caught just like full `interface portproxy add`.

### Remote HTTP/HTTPS MSI installation in Application log (`MsiInstaller` 1040/1042) (`G_MSI_URL` — 1 file)
- **Log source**: Default Windows `Application` log
- **Exact fields showing the attack**: `Application` log, Provider `MsiInstaller`, Event `1040` (beginning transaction) or `1042` (ending transaction): `Data[0]` (package path) starting with `http://` or `https://`.
- **What an ordinary machine records that looks similar**: Ordinary MSI installations log local paths (`C:\Windows\Installer\...`, `C:\Program Files\...`, or `C:\Users\...\Downloads\...`) in Events `1040`/`1042`.
- **How to tell them apart**: Only flag `MsiInstaller` `1040`/`1042` when `Data[0]` is a remote URL (`^https?://`), which is rare in normal IT operations and a classic `msiexec /i http://...` execution vector.

### Blocked `xp_cmdshell` execution attempt in Application log (`MSSQL` Event 15281) (`G_SQL_XPCMD` — 1 file)
- **Log source**: Default Windows `Application` log on SQL Server hosts
- **Exact fields showing the attack**: `Application` log, Provider `MSSQL*`, Event `15281` (SQL Server blocked access to a disabled component): `Data[1]` or `Data[2]` containing `xp_cmdshell`.
- **What an ordinary machine records that looks similar**: Event `15281` can appear for other disabled SQL features (`Ole Automation Procedures`, `Database Mail XPs`) during application misconfiguration, rarely for `xp_cmdshell`.
- **How to tell them apart**: Filter Event `15281` specifically to `xp_cmdshell` (complementing Trawl's existing `ev-sql-shell` rule for Event `15457` when `xp_cmdshell` is enabled).

### Inbound WinRM authentication in `WinRM/Operational` Event 169 (`G_WINRM_169` — 1 file)
- **Log source**: Default Windows `Microsoft-Windows-WinRM/Operational` log
- **Exact fields showing the attack**: `WinRM/Operational` Event `169`: `username` and `authenticationMechanism` (user authenticated before WSMan shell creation).
- **What an ordinary machine records that looks similar**: Server management consoles (Server Manager, Ansible, monitoring) authenticate over WinRM from admin workstations.
- **How to tell them apart**: Parse Event `169` into Trawl's `remote-shell` events alongside Event `91` (`ev-remote-shell-in`), preserving `username` and `authenticationMechanism` (especially `NTLM` or non-admin/unexpected accounts) so WinRM lateral movement is visible even when Event `91` is absent.

### BlueKeep (`MS_T120`) RDP virtual-channel probe in `RdpCoreTS/Operational` Event 148 (`G_BLUEKEEP` — 1 file)
- **Log source**: Default Windows `Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational` log
- **Exact fields showing the attack**: `RdpCoreTS/Operational` Event `148` (`ChannelName` = `MS_T120`), paired with `RdpCoreTS` Event `131` (`ClientIP`) from the same session/time.
- **What an ordinary machine records that looks similar**: Normal RDP connections open standard channels (`rdpdr`, `cliprdr`, `rdpsnd`, `drdynvc`, `rdpinpt`) and never bind `MS_T120` via client channel negotiation.
- **How to tell them apart**: Any `RdpCoreTS` Event `148` with `ChannelName == "MS_T120"` is a high-confidence indicator of BlueKeep (CVE-2019-0708) scanning or exploitation.

### Winsock LSP catalog change in `Winsock-WS2HELP/Operational` Event 1 (`G_WINSOCK` — 1 file)
- **Log source**: Default Windows `Microsoft-Windows-Winsock-WS2HELP/Operational` log
- **Exact fields showing the attack**: `Winsock-WS2HELP/Operational` Event `1`: `LSPName`, `Installer`, `GUID`, `Catalog`.
- **What an ordinary machine records that looks similar**: VPN clients, proxy tools, and older antivirus/firewall suites occasionally install a Winsock Layered Service Provider (LSP), though modern Windows deprecates LSPs in favor of WFP.
- **How to tell them apart**: Winsock LSP registration is rare on modern Windows; surfacing Event `1` with `LSPName` and `Installer` lets an investigator immediately verify whether the registered LSP belongs to approved security/VPN software.

---

## 4. Top 8 Recommendations (Most Useful First, Preferring Default Windows Logs)

Ordered by real-world investigative value on standard Windows machines (preferring logs Windows keeps by default over Sysmon):

1. **Classic `Windows PowerShell` Event 800 + string-concatenation obfuscation in Event 4104 (`G_PS_OBF_800`, 5 files)** — Both logs are kept by default on Windows. Reading Event 800 through the existing `ev-powershell` pipeline catches PowerShell activity on older/default systems where 4104 is absent, and detecting concatenated call-operator obfuscation closes a common Emotet/loader blind spot.
2. **Remote HTTP/HTTPS MSI installs in `Application` (`MsiInstaller` 1040/1042) + LSASS SilentProcessExit (`ProcessExitMonitor` 3001) + blocked `xp_cmdshell` (`MSSQL` 15281) (`G_MSI_URL`, `G_APP_LSASS`, `G_SQL_XPCMD`, 3 files)** — All three live in the default `Application` log, have near-zero false positives when filtered to `^https?://`, `\\lsass.exe`, and `xp_cmdshell`, and catch high-impact initial access, credential dumping, and SQL RCE attempts.
3. **Domain Controller Security events `4794` (DSRM password change) and `4765` (SID History added), plus Security `4826` (TestSigning/KernelDebug enabled at boot) (`G_DC_SEC`, `G_BOOT_4826`, 3 files)** — All are default `Security` log events with very low baseline noise and high attacker signal on DCs and compromised hosts.
4. **Expand `ev-proxy` LOLBINs and abbreviated `netsh portproxy` in process creation (`G_LOLBIN`, `G_NETSH_PROXY`, 10 files)** — Works identically on default-enabled `Security` 4688 (when process auditing is on) and Sysmon 1. Adding `mshta` user-path `.hta`, `rundll32` `shdocvw.dll,OpenURL` / user-path `.cpl`, `pcalua -a`, `cmstp /au`, `explorer /root,`, `msxsl`, `cscript //e:jscript`, and abbreviated `netsh i p a v` fixes 10 samples cleanly.
5. **Suspicious parent-child and lateral-movement host chains (`G_PARENTS`, `G_LM_PARENTS`, 18 files)** — Works on both `Security` 4688 and Sysmon 1. Flagging high-risk parents (`WmiPrvSE`, `winrshost`, `wsmprovhost`, `mmc -Embedding`, `mshta -Embedding`, `smss`, `winlogon`, `osk`, `wuauclt`, `iexplore`, `ftp`, and `services` spawning `cmd /c echo > \\.\pipe\`) covers 18 execution, persistence, privesc, and lateral-movement samples.
6. **Default `WinRM/Operational` Event 169 + `RdpCoreTS/Operational` Event 148 (`MS_T120`) + `Application-Experience` (`PCA:17` user `.cpl` & `Program-Telemetry:500` system shims) (`G_WINRM_169`, `G_BLUEKEEP`, `G_APPEXP`, 4 files)** — All are enabled by default on Windows and require only narrow, high-precision field checks.
7. **Broaden `ev-injected` (Sysmon 8) beyond `ODD_PLACE` sources (`G_INJECT`, 4 files)** — Trawl already parses Sysmon 8; allowing trusted-path scripting/server injectors (`powershell.exe`, `w3wp.exe`, `rundll32.exe`) into `ev-injected` is a small rule fix with high impact whenever Sysmon is present.
8. **Sysmon 12/13 high-signal registry rules (UAC hijacks, defense-off, Winlogon/Run/SAM RID) (`G_SYSMON_UAC`, `G_SYSMON_REG_PERS`, `G_SYSMON_REG_DEF`, 19 files)** — Requires Sysmon (not installed by default), so ranked below default Windows logs, but adds the largest single Sysmon coverage jump if Trawl ever adds Sysmon 12/13 parsing.

---

## 5. Audit of the 119 Hits: Findings Not About the Actual Attack

Of the **119** files that produced a real finding, **21** did **not** catch the sample's actual attack technique (they only fired on an unrelated lab artifact or side effect):

### A. Incidental `ev-log-cleared` only (16 files)
In these 16 samples, the lab cleared the `Security` (Event 1102) or `System` (Event 104) log immediately before running the attack so the capture would stay small. Trawl flagged only the log clear and missed the attack itself:

| # | File | Actual attack in sample | What Trawl flagged instead |
|---:|---|---|---|
| 1 | `Credential Access/ACL_ForcePwd_SPNAdd_User_Computer_Accounts.evtx` | AD ACL force-password / SPN abuse (`5136`/`4662`/`4738`) | `ev-log-cleared` (Security 1102) |
| 2 | `Credential Access/CA_chrome_firefox_opera_4663.evtx` | Browser credential file read (`4663`) | `ev-log-cleared` (Security 1102) |
| 3 | `Credential Access/Zerologon_CVE-2020-1472_DFIR_System_NetLogon_Error_EventID_5805.evtx` | Zerologon Netlogon failure (`System:5805`) | `ev-log-cleared` (System 104) |
| 4 | `Credential Access/Zerologon_VoidSec_CVE-2020-1472_4626_LT3_Anonym_follwedby_4742_DC_Anony_DC.evtx` | Zerologon anonymous DC computer-account reset (`4624` + `4742`) | `ev-log-cleared` (Security 1102) |
| 5 | `Credential Access/kerberos_pwd_spray_4771.evtx` | Kerberos pre-authentication password spray (`4771`) | `ev-log-cleared` (Security 1102) |
| 6 | `Defense Evasion/DE_suspicious_remote_eventlog_svc_access_5145.evtx` | Remote `eventlog` named-pipe access (`5145`) | `ev-log-cleared` (Security 1102) |
| 7 | `Discovery/dicovery_4661_net_group_domain_admins_target.evtx` | Domain Admins SAM/AD handle enumeration (`4661`) | `ev-log-cleared` (1102) + `ev-share` (`SYSVOL`/`IPC$`) |
| 8 | `Discovery/discovery_bloodhound.evtx` | BloodHound RPC/pipe enumeration (`5145`) | `ev-log-cleared` (Security 1102) |
| 9 | `Lateral Movement/LM_4624_mimikatz_sekurlsa_pth_source_machine.evtx` | Pass-the-Hash Type 9 logon (`4624` `seclogon`) | `ev-log-cleared` (Security 1102) |
| 10 | `Lateral Movement/LM_WMIC_4648_rpcss.evtx` | WMIC explicit-credential lateral movement (`4648`/`4688`) | `ev-log-cleared` (Security 1102) |
| 11 | `Lateral Movement/net_share_drive_5142.evtx` | New network share created (`5142`) | `ev-log-cleared` (Security 1102) |
| 12 | `Persistence/persistence_security_dcshadow_4742.evtx` | DCShadow SPN/computer-object modification (`4742`/`4662`) | `ev-log-cleared` (Security 1102) |
| 13 | `Privilege Escalation/4624 LT3 AnonymousLogon Localhost - JuicyPotato.evtx` | JuicyPotato localhost Type 3 `ANONYMOUS LOGON` (`4624`) | `ev-log-cleared` (Security 1102) |
| 14 | `Privilege Escalation/NTLM2SelfRelay-med0x2e-security_4624_4688.evtx` | NTLM relay to self (`4624`/`4688`) | `ev-log-cleared` (Security 1102) |
| 15 | `Privilege Escalation/Runas_4624_4648_Webshell_CreateProcessAsUserA.evtx` | Webshell `CreateProcessAsUserA` (`4624`/`4648`) | `ev-log-cleared` (Security 1102) |
| 16 | `Privilege Escalation/security_4624_4673_token_manip.evtx` | Token manipulation (`4673`/`4611`) | `ev-log-cleared` (Security 1102) |

### B. Other incidental or side-effect hits (5 files)

| # | File | Actual attack in sample | What Trawl flagged instead |
|---:|---|---|---|
| 1 | `Command and Control/bits_openvpn.evtx` | BITS transfer used for OpenVPN/C2 staging | `ev-bits` flagged 31 background MSN news/Imgur image URLs from the host's BITS history rather than an OpenVPN binary/config |
| 2 | `Defense Evasion/sysmon_2_11_evasion_timestomp_MACE.evtx` | MACE file timestomping (`Sysmon:2`) | `startup` flagged the script created in the Startup folder; `ev-backdated-log` missed the timestomp because `explorer.exe` is excluded as a benign archiver/syncer |
| 3 | `Discovery/discovery_meterpreter_ps_cmd_process_listing_sysmon_10.evtx` | Meterpreter `ps` process listing (`Sysmon:10` across 52 processes) | `ev-lsass` fired as a side effect of `ps` opening `lsass.exe` alongside every other process (useful signal, though not credential dumping) |
| 4 | `Persistence/persistence_sysmon_11_13_1_shime_appfix.evtx` | Application Compatibility Shim (`sdbinst.exe` / `.sdb` under `AppCompatFlags\Custom`) | `tool-psexec` and `odd-program` flagged the lab's PsExec/terminal harness rather than the `sdbinst.exe` shim installation |
| 5 | `Privilege Escalation/eop_appcontainer_il_broker_filewrite.evtx` | AppContainer / Integrity-Level broker arbitrary file write | `odd-program` flagged the proof-of-concept executable name/path only, not the broker file-write exploit |
