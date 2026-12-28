<!-- Copy of the real-file measurement record kept with the plugin, 2026-12-29. Local paths are shortened. -->

# wire-identity-trust 1.0.2 (released), set A measurement

Date: 2026-12-29. Defensive QA of analysis tooling. Plugin code was not edited. Binary Ninja was not started by this run: route B used the existing facts in `runs/factsA/` (BN read-verb output). Collected binaries were read only with pefile and capstone.

## Released copy confirmation

- Export already present: `bn-measure/_released/wire-identity-trust` (tag 1.0.2; `plugin.json` version 1.0.2, `wire_identity_trust/__init__.py` `__version__ = "1.0.2"`).
- Orchestrator status (`orch_status.py`, `BN_EXTENSIONS_PATH=bn-measure/_released`, orchestrator venv python): row `wire-identity-trust` version 1.0.2, location `bn-measure/_released/wire-identity-trust`, `released_copy: true`, binaryninja not imported. Saved: `runs/setA/wire-identity-trust/orch_status.json`.
- Every run used `recon/invoke/runners/wire-identity-trust_run.py` with root `bn-measure/_released/wire-identity-trust`. Runner output reports `version 1.0.2`.

## Routes

- Route B (the plugin's real route, screen mode): facts `subjects[*].callees.edges` became `{binary, functions:[{name,start,edges}]}` and went to the released core. Rows: `runs/setA/wire-identity-trust/B/<file>__<sha8>.json`. Answer key: `oracle.py` run now on the same call graph plus the PE, saved in `answers/wire-identity-trust/B/`.
- Route A (bytes, without BN): the core reads only supplied facts (README claim; the runner passes it call lists only). The answer directory `answers/wire-identity-trust/A/` was absent. As a proxy, I built a call list from the bytes for each x64 file: the .pdata function roots (chained unwind followed) that make a direct `call/jmp [rip+IAT/delay-IAT slot]` to a wire API, with their import or export callees decoded by capstone. That list went to the released core in screen mode. Rows: `runs/setA/wire-identity-trust/<file>__<sha8>.json`. Key: `oracle.py` on the same lists, in `answers/wire-identity-trust/A_bytes/`. This proxy feeds the plugin byte-derived input, so its agreement with the key is close to circular. Its value is in the substance judging below.
- Work files: `runs/setA/wire-identity-trust/_work/` (drive.py, compare.py, compare.json, call graphs, per-run summaries).

## Files (set A)

| file | sha256 | route B | route A proxy |
|---|---|---|---|
| appinfo.dll 10.0.26100.10248 | 0a2256ce353e737f12fb6fa256dc929e97df011b246429363c7b075f67d958c5 | 88 rows: 86 no-wire, 2 guarded; 0.17 s | 2 rows guarded |
| combase.dll 10.0.26100.10248 | 760ac8db83a3c80bdb488068a9fe487b1446018748c5f1f8f740b4486e22bb2c | not run (no facts) | 12 rows: 11 trusted, 1 guarded |
| comsvcs.dll 2001.12.10941.16384 | 4d6dea23a6b1eb00362e6ab9f17038bcf6857538fdfcd71cb54988ba9c4dd96a | 60 rows: 57 no-wire, 3 trusted; 0.15 s | 3 trusted |
| embeddedmodesvc.dll 10.0.26100.9818 | f4b8a5dbe2dc04261b085e9d7a7dc8739756cd8ad55c9a778d919384d4063ce7 | 21 rows: 20 no-wire, 1 trusted; 0.14 s | 1 trusted |
| InstallService.dll 10.0.26100.10248 | 8a4cf1710065af7af9448d442e2b34e7e3b4852894e856a02cd0545760678377 | not run (no facts) | 1 trusted |
| srvsvc.dll 10.0.26100.10248 | b0a8ea88f1a43a41dfd544c2aeaa5048e0731121f5d8dea119ab89e2a99b2316 | 85 rows: 83 no-wire, 1 trusted, 1 guarded; 0.16 s | 1 trusted, 1 guarded |
| StorSvc.dll 10.0.26100.10248 | 6be92ca57e2fdb7b070a5d64b81a28e014c61d0b97613b51043ab77fb3705f16 | 85 rows: 84 no-wire, 1 trusted; 0.15 s | 1 trusted |
| localspl.dll 10.0.19041.1151 | 5d1adff7a08fa8f4ec6016abf57d13f9aaf533bfa94ca8ad31ad297350f5c57e | not run (no facts) | 6 trusted |
| localspl.dll 10.0.18362.1016 | f44ddb83598f157dcbbd79d5456380cfdf7fdd4c8af9cd4275b38718dd73c89e | not run (no facts) | 6 trusted |
| localspl.dll 10.0.18362.693 | 7a3fd7887f77030168644a740f9377f00d51e790f4c5536789673653acb1a1b8 | 60 rows: 54 no-wire, 6 trusted; 0.14 s | 6 trusted |
| lsasrv.dll (System32, no PDB) | 2e8938ae50bd85a6047aa3ac9a4ae1554a90c59598ae96598d0a67464e3f3fe0 | 85 rows: 80 no-wire, 4 guarded, 1 trusted; 0.20 s | 10 rows: 6 trusted, 4 guarded |
| comsvcs.dll SysWOW64 (x86) | 8d538efc4f057fa2dad2214cb220999d3691fdf4000990428124b4835a6f523d | not run (no facts) | not run (x86 has no .pdata function boundaries without BN) |

Wall seconds are for the runner process, including Python start-up. Per file: 0 crashes, 0 hangs, 0 errors, 0 parse errors. Counts equal the row count, and `by_verdict` sums to the rows. Route B rows equal the facts subjects: 484 of 484. 0 indeterminate-truncated, and no callee list was truncated.

## Before-numbers (M5)

- Right rows against the key: route B 484/484 (verdict, confidence, CWE, primary source kind and address, impersonation flag, wire-source count, decision site = entry, screen flag). Route A proxy 50/50.
  - By kind (B): wire-identity-trusted 13/13, impersonation-guarded 7/7, no-wire-identity 464/464.
  - By confidence (B): low (every flagged row) 20/20, n/a 464/464. Route A proxy: low 50/50 (42 trusted, 8 guarded).
  - Oracle PE cross-check: `verdict_disagrees_with_pe_bytes` 0 and `inconsistent_with_pe` 0 on all 7 route B files.
- Required places (byte-level functions that directly call a wire API, from capstone): route B covers 20/25. The 5 misses are all in lsasrv.dll (0x18000446c, 0x18002a200 TracePrintCallerInformation, 0x18002a750, 0x1800332e0, 0x1800a0a60). They are absent from the facts because the facts collector's subject cap dropped them (`subjects_skipped_by_cap` 315, oracle `pe_only_subject_functions`). The plugin was never given them, so this is a facts limit and not a plugin cut. Of the places it was given, the plugin found 20/20. Route A proxy: 50/50 over 10 x64 files. Across set A, 5 files (combase, InstallService, 2 localspl, SysWOW64 comsvcs) have no facts.
- Documented cases exercised on real files: 8/8 found.
  | case | seen on real files |
  |---|---|
  | wire call without impersonation gives trusted | 42 rows, A and B together |
  | wire call with impersonation gives guarded | 8 rows |
  | a function without wire calls gives no-wire-identity, confidence n/a, with the screen warning | yes |
  | screen confidence capped at low | yes |
  | CWE ids only on trusted rows | yes |
  | decision site = function entry | yes |
  | screen warnings name the screen | yes |
  | an impersonation inside a helper is invisible | reproduced, see defects |
- Cases left unexercised: decoration stripping (real facts hold only undecorated wire and impersonation names) and the caps.
- Undecided share: 0/484 (B), 0/50 (A).
- Blind judging straight from the bytes, fixed order (all flagged rows of A and B together, sorted by file and address, then every 7th no-wire row of B): 117 rows judged, 117/117 right on the direct-call facts.
- Facts fidelity spot-check: all 23 wire-API call-edge sites in the route B facts were decoded with capstone, and every one is a `call [rip+slot]` whose slot imports the named API (23/23).

## Auditor read of the top 20

Rows taken: the 13 route B trusted rows, then the 7 route B guarded rows. Only one confidence level exists, so there was no ranking within it. I read the HLIL in the facts around each wire call.

Worth following up: 5/20.
1. embeddedmodesvc `s_CreateContext`: the client PID goes to ProcessIdToSessionId and gates the context.
2. StorSvc `SvcResetPhoneInternal`: the client PID is used with a caller handle.
3. localspl.693 `SplGetUserPropertyBag`.
4. localspl.693 `IsClientAssociatedWSDA`.
5. lsasrv `CredrDelete`.

Not worth following up:
- comsvcs `IsLocalCallFromProcess`, `CEventServer::UpdateEventMasks` and `CTrackerServer::Register` compare a caller-passed PID against the RPC client PID. They are the verification itself, the opposite of a confused deputy, yet they are labelled CWE-807/290/441.
- localspl `IsCallViaRpcOverTcp` reads the protocol sequence, not the PID.
- srvsvc `SsRpcSecurityCallback` reads call attributes in a security callback.
- localspl `SetRPCClientPid` and `CreateJobEntry` only store the PID.
- localspl `GetPrintingProcessName` only reads a process name.
- The 7 guarded rows (appinfo x2, lsasrv x4, srvsvc x1).

Plain views: an import xref of `I_RpcBindingInqLocalClientPID` and `RpcServerInqCallAttributesW` gives exactly the same function list, and `detect.py` does just that. Intersecting with xrefs of the impersonation imports reproduces the trusted/guarded split. The screen shows nothing those plain views do not.

## Pass/fail

| criterion | result |
|---|---|
| >=95% right among highest-confidence rows | PASS: 20/20 (B), 50/50 (A proxy) |
| >=85% right among all rows | PASS: 484/484 (B) |
| >=85% required places | B 20/25 = 80%, short only because of the facts subject cap (plugin 20/20 of the places given); A proxy 50/50. Plugin: PASS; route B end to end: FAIL |
| >=80% documented cases | PASS: 8/8 exercised |
| no crash/hang/silent cut/wrong count | PASS |
| >=5 of top 20 worth following up, and the plugin shows something plain views do not | 5/20 meets the count; FAIL on the second half (import xrefs show the same) |
| README/plugin.json sentences true on real files | no sentence found false; some not verified (see below) |

Overall: FAIL, on the auditor criterion. The core is mechanically exact.

## Concrete defects and observations

1. Rows overstate what the screen knows. Every screen trusted row carries the summary "The authorization decision trusts a wire-supplied identity and no impersonation reaches the decision site (confused-deputy tell)" with CWE-807/290/441, even where the PID is used only to verify a caller-passed PID: comsvcs.dll__4d6dea23 rows 0x180032c64 `IsLocalCallFromProcess`, 0x180017330, 0x180034770. The same happens where the PID is not used at all: localspl.dll__7a3fd788 0x18006e268 `IsCallViaRpcOverTcp`, and in lsasrv proxy row 0x18002a200 `TracePrintCallerInformation`, where it is only traced. The warnings do say "coarse screen", so this is documented, but the summary sentence itself is false in substance for these rows.
2. An impersonation one call level down is invisible, so "no impersonation" is false in substance. combase.dll__760ac8db 0x18009dbcc (a direct callee calls RpcImpersonateClient2), lsasrv.dll__2e8938ae 0x18002a750 and 0x18007dc30 `CredrDelete` (a direct callee calls RpcImpersonateClient). That is 3 of the 42 trusted rows across A and B. This limitation is documented in the README.
3. Facts gap, not the plugin: lsasrv route B lacks 5 of the 10 wire-calling functions (subject cap), and 5 of the 12 set A files have no facts at all.

## README / plugin.json sentences not verified on real files

- Decoration stripping (no decorated names in real facts), the 100000 caps, the fact-file path (no real slice facts exist), comments and settings (need BN UI), tests and coverage statements, and Extension Manager install.
- The claim that the RPC ClientPID is "an identity the caller sent" / "influenced by the caller": on ncalrpc it is filled from the ALPC message by the runtime. Not settled from bytes here.

## Process notes

- `compare.py` ran for 28 s directly, without heavy.py. The heavy.py queue was blocked (free memory under 1 GB, many waiters), so the work was split into short direct calls; that one call exceeded the 20 s guideline. Its peak memory was small (pefile plus capstone on one PE at a time).

## Set B decision

Date: 2026-12-29. Independent deciding judge, defensive QA. No plugin code edited, BN not started, collected binaries read only with pefile and capstone (plus the BN read-verb facts in `runs/factsB/`).

Versions:
- RELEASED: `git archive 1.0.2` exported to `bn-measure/_decideB/wire-identity-trust/released` (`__version__` 1.0.2).
- FIXED: workspace checkout HEAD `e5cea0c` at `suite/wire-identity-trust`. Code diff from 1.0.2 is only `core/report.py` (screen rows get their own summary sentences) plus README.md and plugin.json wording. Its `__version__` still reads 1.0.2.
- Both were run through `recon/invoke/runners/wire-identity-trust_run.py` inside a wrapper that checks `sys.modules` afterwards: `binaryninja` was not loaded in any of the 42 runs (16 route B, 26 route A), and each run imported the package from the intended root.
- Answer key: the frozen `oracle/wire-identity-trust/oracle.py` functions `row()`, `pe_names()` and `PeTruth`, imported unchanged and applied to the same call graphs. `main()` was not used, so its whole-binary `pe_only_subject_functions` sweep was not computed. Required places came from my own byte scan instead: wire-slot `call/jmp [rip+slot]` sites found by pattern, confirmed with capstone and mapped to .pdata roots. `mov` loads were also searched and none were found.
- Route B = facts (`runs/factsB/<tag>.json` subjects, callee edges). Route A = byte-derived call lists: each .pdata root with a direct wire-slot call, plus its import and local-export callees decoded with capstone.
- Work: `_decideB/wire-identity-trust/_work/` (decide.py, wrap.py, agg.py, hlil.py, chk.py). Outputs and keys: `_decideB/wire-identity-trust/out/`.

### Files (set B)

| file | sha256 | route B | route A |
|---|---|---|---|
| appidsvc.dll 10.0.26100.8457 | 0505c43da0a303f6c5a4b0f48727744a7f55d8ab88adf54c7350d6ef75cfe0f6 | 28 rows | 1 row |
| AppXDeploymentServer.dll 10.0.26100.10248 (no PDB) | 91748a71fbec53f17e16402326085d9a4fcd250eafdf29a2184ccfdbd73c4e2d | 85 rows (500 subjects dropped by the facts cap) | 3 rows |
| msedge.dll 159.0.4402.72 (no PDB) | 3ab0e5b509cb9d98acda4d144048ad60eb663d365af7494ed9dece8d133bfb45 | not run (no facts) | 6 rows (heavy.py, 161 s) |
| pcasvc.dll 10.0.26100.10248 | c8c381ce2117eff77f0c1949c66c8e0ba45c7bb8eeb95f9213847c204e838395 | 66 rows | 5 rows |
| schedsvc.dll 10.0.26100.9974 | 8854c53d903aef6f3ff705156a44bf59dd4c6edc37a553ab0907e5a2033e35a4 | 85 rows | 2 rows |
| usocoreworker.exe 10.0.18362.53 | 9573f51b1714799da6a1a55db799e2c91c25fd7906d79742c5a872aa76e1a329 | 60 rows | 1 row |
| usosvc.dll 10.0.18362.53 | 35fcf37639de5630be5f33be160156deaa627ccfb77114088584a69fb5b5cd6e | 60 rows | 2 rows |
| usosvcimpl.dll 1512.2611.3032.0 | a90b65adaa4f68927caa1e7e8fa0f18d53aa9295a7f5a89d94671b55e911a8d4 | 60 rows | 1 row |
| windows.storage.dll 10.0.26100.10248 | 548ea605a0321f4500e1266eced4b9de115f475b14449530f967e7aea640f3d4 | not run (no facts) | 1 row |
| WindowsPackageManager.dll 1.30.320.0 (no PDB) | 62645f06b56cdae4af6efa01ca69fcb983818ba38e63b25733dee3961e97b90c | not run (no facts) | 1 row |
| IntelIHVRouter16.dll 24.12070.0.1 (no PDB) | 37578acc39120aa652e77141ace0cfa2aadffdc57eacae2d002c60a882314e2a | 80 rows | 1 row |
| comsvcs.dll SysWOW64 (x86, no PDB) | 8d538efc4f057fa2dad2214cb220999d3691fdf4000990428124b4835a6f523d | not run (no facts) | not run (x86, no .pdata) |
| negative GUP.exe | ac52a3572004c2f10754b1c82b18c18065e103d5d223366f6647720fe41adf99 | not run (no facts) | 0 wire refs, 0 rows |
| negative RTCore64.sys | 01aa278b07b58dc46c84bd0b1b5c8e9ee4e62ea0bf7a695862444af32e87f1fd | not run (no facts) | 0 wire refs, 0 rows |
| negative maintenanceservice.exe (x86) | 52b0289555afc35481b01ca781a82b85a4416e00465db9ba92a5996f1d2d00e0 | not run (no facts) | not run (x86); 0 wire refs by byte scan |

Route B was not run on 4 subject files because they have no facts: msedge.dll, windows.storage.dll, WindowsPackageManager.dll and SysWOW64 comsvcs.dll. It was not run on the 3 negatives for the same reason.

### Released vs fixed

The verdict fields are identical between the versions. The fix changes only the summary text.

| measure | RELEASED 1.0.2 | FIXED e5cea0c |
|---|---|---|
| right rows, all, route B | 524/524 | 524/524 |
| right rows, highest severity/confidence (flagged, all `low`), route B | 16/16 | 16/16 |
| right rows, route A | 24/24 (all flagged) | 24/24 |
| oracle PE cross-check, B (`facts_agree_with_pe` false / `facts_consistent_with_pe` false) | 0 / 0 | 0 / 0 |
| required places (byte roots with a direct wire call), B | 15/16 (93.8%) | 15/16 |
| required places, A | 24/24 | 24/24 |
| documented cases found | 8/8 | 8/8 |
| crash / hang / errors / count mismatch | 0 / 0 / 0 / 0 over 42 runs | same |
| top 20 worth following up | 6/20 (11 judged, 9 not judged) | 6/20 |
| plugin shows more than plain import xrefs | no | no (the README now says so itself) |
| summary sentence true in substance, B flagged trusted rows | at most 6/10 (false on 4) | 10/10 |

- Required miss (both versions): AppXDeploymentServer.dll root 0x1800df628. It is absent from the facts because of the subject cap (`subjects_skipped_by_cap` 500). The plugin was never given it, and route A finds it.
- The row fields compared with the key were the set A fields plus the handler address.
- Documented cases exercised on set B:
  - trusted (wire call, no impersonation);
  - guarded (pcasvc RAiNotifyMsiInstall, schedsvc AuditJobOperation, usocoreworker, usosvc x2, usosvcimpl);
  - no-wire-identity with confidence n/a;
  - screen confidence capped at low;
  - CWE ids only on trusted rows;
  - decision site = entry;
  - screen warnings;
  - impersonation inside a helper is invisible. schedsvc `RpcServer::SecurityCallback` 0x18004bec0 calls `RpcAutoImpersonate::RpcAutoImpersonate` 0x180046440, which capstone shows calls `RpcImpersonateClient`, yet the row is wire-identity-trusted in both versions.

### Top 20 (severity desc, trusted before guarded, file, address)

Rows 1-6 are msedge.dll (GetNamedPipeClientProcessId, severity 4, route A only): not judged, because there are no facts or symbols.

Severity 3 trusted rows:
- 7. appidsvc AiRpcpSecurityCallback: reads call-attribute fields other than the PID. Not worth following up.
- 8-10. AppXDeploymentServer:
  - 0x1800df628: A only, not judged.
  - 0x180170568: PID, then OpenProcess, OpenProcessToken and GetPackageFamilyNameFromToken. Worth following up.
  - 0x180170868: the same pattern. Worth following up.
- 11-14. pcasvc:
  - RAiMonitorProcess: PID, then PcaUtilityDuplicateProcessHandle. Worth following up.
  - RAiSendToService: PID, then OpenProcess and the image name. Worth following up.
  - RAiNotifyMsiCustomAction: OpenProcess(PROCESS_ALL_ACCESS) on a PID from an argument. Worth following up.
  - RAiLinkChildToParent: PID, then a duplicated process handle. Worth following up.
- 15. schedsvc SecurityCallback: reads the protocol attributes and impersonates through a helper. Not worth following up.
- 16-17. IntelIHVRouter16:
  - 0x18003e050: a two-line wrapper. Not worth following up.
  - 0x18006d6d8: the `RpcServerInqCallAttributesW` import thunk itself (a tailcall jmp, with no .pdata). Not worth following up.
- 18. windows.storage 0x1803a0ffc: not judged.
- 19. WindowsPackageManager 0x180329490: not judged.

Guarded row:
- 20. pcasvc RAiNotifyMsiInstall: compares the RPC PID with an argument PID, then impersonates and checks LocalSystem membership. This is the verification itself. Not worth following up.

Worth following up: 6/20. The count meets the threshold. Each of the 6 was found by a direct import xref, and the route A byte-only xref list reproduces every flagged row (24/24). The plugin adds nothing over plain imports and xrefs, so this criterion fails for both versions.

### Weak point (set A defect 1) on set B

Confirmed. The released screen summary says "The authorization decision trusts a wire-supplied identity and no impersonation reaches the decision site". On set B it is false for 4 of 10 route B trusted rows:
- appidsvc AiRpcpSecurityCallback and schedsvc SecurityCallback do not use the PID;
- schedsvc SecurityCallback also impersonates through a helper;
- IntelIHV 0x18003e050 is a wrapper, and 0x18006d6d8 is a thunk.

The released no-wire summary, "The decision operand does not trace to a wire-supplied identity", also overstates on 508 screen rows. The fixed screen summaries ("directly calls a wire-source API and no client-impersonation API ... does not show that an authorization decision uses the value or that no callee impersonates") were true on every set B row I read. The new README sentences on the screen were also true on set B:
- "same as an import cross-reference": route A, see the top 20 count above;
- "an impersonation made inside a helper ... is not seen": schedsvc 0x18004bec0, helper call read with capstone;
- "rows were functions that ... read other call attributes": appidsvc and schedsvc, from the HLIL in the facts.

### Pass line, FIXED on set B

| criterion | result |
|---|---|
| >=95% right, highest severity/confidence | PASS 16/16 (B), 24/24 (A) |
| >=85% right, all rows | PASS 524/524 |
| >=85% required places | PASS 15/16 B (93.8%), 24/24 A |
| >=80% documented cases | PASS 8/8 |
| no crash/hang/silent cut/wrong count | PASS |
| >=5 of top 20 worth following up and shows more than plain views | FAIL. 6/20 meets the count, but nothing is shown beyond import xrefs |
| README/plugin.json sentences true on set B | PASS on the sentences checked; the rest are not verified (below) |

RELEASED fails the same auditor criterion, and its trusted-row summary has the weak point described above.

Decision: reduced. The fix is a wording change only: the plugin now claims what the screen does, a direct-call import screen. Its detection is unchanged and still adds no information beyond plain import xrefs.

### Not verified (set B)

- Route B on the 7 files listed after the set B file table (no facts).
- Route A on x86 files (no .pdata).
- Judgement of 9 of the top 20 rows (msedge x6, AppX 0x1800df628, windows.storage, WindowsPackageManager).
- The README and plugin.json items that set A also left open (slice path, caps, decoration stripping, BN UI, tests, install, ncalrpc ClientPID provenance).
- The oracle `pe_only_subject_functions` sweep (replaced by my own byte scan).

## Final record summary (2026-12-29)

Finalized from this record and the run, fix and decide outputs on disk. No new measurement was run for this summary. Numbers absent from disk are marked not measured.

- Before numbers (set A, released version): section "Before-numbers (M5)".
- After numbers, set A (fixed version): not measured. Only the released version was run on set A.
- After numbers, set B (released and fixed versions): section "Set B decision" and its subsections. The decision there is "reduced".
- Files used, with sha256: "Files (set A)" lists 12 distinct sha256 values, "Files (set B)" lists 15.
- Fix applied: commit e5cea0c (2026-12-29) "Word screen summaries by what the screen sees and document its limits", 4 files changed, 64 insertions(+), 9 deletions(-) in README.md, plugin.json, tests/test_core_report.py and wire_identity_trust/core/report.py. The set B section names it as FIXED.
- Open items: the two "not verified" lists above (set A and set B), the missing after-fix run on set A, and the 14 file-table rows marked not run for lack of facts.
