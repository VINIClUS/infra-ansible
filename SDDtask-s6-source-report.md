# S6 source handoff — 2026-11-08

Task: approved Task 7 / S6 new Linux and Windows pilot clients, owned OUs and scoped GPO source only.
Worktree: /home/vinicius/.codex/worktrees/samba-ad-s6-pilots/infra-ansible
Branch: codex/samba-ad-s6-pilots
Base: 97f8e7e086e3f107401b5eb35ff4017dde21ff34
Stable head: be6d610443c7e9a8185feb47a7e169bad756f97d
SHA-256 of git diff --binary BASE HEAD: 152b12e8e1902707a0cf93f1ae742bec0294be95e6f3bddcc58116cef88282f2
Draft PR: https://github.com/VINIClUS/infra-ansible/pull/47

## Mini-plan and outcomes

1. Read Task 7, Global Constraints, Review Focus and existing S1/S3/S4 contracts. Created the app-native isolated worktree from the requested immutable base. No changes to another branch or worktree.
2. Added meaningful RED cases before the implementation: the first executable pytest run failed 6 tests for the absent S6 module and passed 1 automatic-main isolation check. Initial `python` alias was absent; used python3 thereafter.
3. Added typed pilot qualification and fresh clone UUID binding to S1. Windows cannot inherit Linux or DC qualification. Existing S1/DC/CA consumers retain their guards. Added UUID collision checking.
4. Implemented default-disabled exact-limit/tag manual role; fresh PVE/QGA ownership and nonce guard; public TLS/asset probes before the protected credential reference is opened; qm guest exec --pass-stdin transport; generic failures and bounded timeouts.
5. Implemented live two-DC package/SID/levels/schema/DRS/SYSVOL checks; DC01-only owned OU and atomic new computer account reservation; native Linux and Windows joins with GUID readbacks and no automatic rejoin/adoption; native both-DC authentication/SYSVOL/policy acceptance paths.
6. Added focused failure-ordering, drift, role, transport and policy tests; ran regressions, YAML/Ansible lint, Python compile and Windows AST parser. Pushed and opened draft PR only. Root owns independent review, integration and any runtime work.

## Rulings and boundaries

- Linux prepare is allowed before DC02 solely to prepare the new owned S4 protocol-test driver. It takes no join credential and performs no LDAP/GPO mutation. All membership and policy flows retain the fresh two-DC gate.
- Initial Windows scope is actual Server 2025 Standard/Datacenter x86-64 build 26100, with observed activation and support date. No invented license keys or entitlement claims. Windows 11 is not qualified because S1 still rejects unmanaged TPM/EFI devices.
- GPMC/LDAP are used, not Get-AD*, ADWS or WinRM. Current Samba wiki documents GPMC/SYSVOL support.
- Microsoft baseline is an explicit reviewed Registry.pol subset, with full archive/file pins, Microsoft publisher/source provenance and an allowlist. No downloaded script execution, blind baseline import, Default Domain Policy mutation, encrypted LAPS, WHfB, AES-only or complete NTLM disablement.
- Credential JSON is read from protected root-owned mode-0600 transient /run references populated by the approved private Vault workflow. It is sent through qm stdin only, never argv, EncodedCommand, Base64 secret arguments, logs, pvesh input-data or Proxmox token extraction. Public certificates only cross the PKI boundary.
- No production infrastructure, networks, SSH targets, real guests, services, global packages, Vault secrets, keys or tickets were accessed/changed. Only public official documentation and local synthetic tests/parser checks were used. No merge or sibling source edit.
- Backup, DR, external custody and full municipal inventory are outside the delivery gates. Migration and existing workstations remain outside this work.

## Verification commands and observed results

- `rtk proxy python3 -m pytest -q tests/test_samba_ad_pilots.py` initial RED: 6 failed / 1 passed, missing module as expected.
- `rtk proxy python3 -m pytest -q tests/test_samba_ad_pilots.py tests/test_samba_ad_guest.py tests/test_samba_ad_ca_substrate.py tests/test_samba_ad_guest_probe.py tests/test_samba_ad_s2_lifecycle.py tests/test_samba_ad_domain_role.py` final: 140 passed in 9.10s. Includes real local disabled/manual Ansible guard checks, Python bootstrap loading and PowerShell AST parsing. No real DC/client execution.
- `rtk proxy yamllint roles/samba_ad_pilots roles/samba_ad_guest/tasks/main.yml playbooks/samba-ad-pilots.yml`: exit 0.
- `rtk proxy ansible-lint roles/samba_ad_pilots roles/samba_ad_guest playbooks/samba-ad-pilots.yml`: 0 failures, 0 warnings, production profile; 10 files processed of 11 encountered.
- `rtk proxy python3 -m py_compile tools/samba_ad/pilot_substrate.py tools/samba_ad/pilots.py tools/samba_ad/pilots_dc.py tools/samba_ad/pilot_linux.py tools/samba_ad/guest.py`: exit 0; changed Linux helper recompiled after final TLS hardening.
- `rtk proxy git diff --check`: exit 0.
- PowerShell parser command uses `[System.Management.Automation.Language.Parser]::ParseFile` only; exit 0, no native backend execution.
- `rtk proxy gh api user --jq .login`: VINIClUS. Normal authenticated CLI used per root correction; no token inspected or printed.
- `rtk proxy git push -u origin codex/samba-ad-s6-pilots`, subsequent normal push, `rtk proxy gh pr create --draft ... --body-file /tmp/samba-ad-s6-pr-body.md`: draft PR 47. No merge.

Context7 resolve-library-id returned monthly quota exceeded. Official current primary references fetched successfully: qm manual (--pass-stdin forwards stdin/input-data, 1 MiB cap), Samba 4.25.1 DRS source, Samba Group Policy wiki, Microsoft Server 2025 lifecycle/Security Compliance Toolkit/Add-Computer/Set-GPRegistryValue/gpupdate, and adcli docs. References are linked in docs/samba-ad-s6.md.

## Native gaps and review focus

No runtime pass is claimed. Real approved image/generalization/license facts, target-node template qualification, signed/version-pinned offline client packages, Microsoft baseline/RSAT assets, PKI pins, private protected credential material and both deployed DCs remain absent. Public fixtures are explicitly synthetic and must never become operational receipts.

Native review/application must verify account-reuse hardening for the reserved owned account, actual Windows RSAT feature payload availability, GPMC impersonation behavior against Samba, actual gpresult DCName schema/selection, S5 propagation of new GPT/Registry.pol files, and real Linux SSSD/PAM/Kerberos results. DC Locator selecting a different DC fails acceptance; the code does not invent proof. The baseline implementation is a limited explicit subset, not complete Microsoft baseline coverage. Additional settings require a reviewed parser/allowlist extension. Source tests are not OS/support/transport acceptance.

Protected report is local and untracked, mode 0600. Independent reviewer should review the immutable Git head/diff above, not treat this report as an acceptance receipt.


## Source review fix round 1/5 — final source handoff

FIXBASE: be6d610443c7e9a8185feb47a7e169bad756f97d
Final stable head: eccc5e1c919ca3d337b6a1164e9f8717633ee5e5
SHA-256 of raw `git diff --binary FIXBASE HEAD`: 584f9e9bff44e8222a13a438e02dd03dad5023bd506d79bcfefef099513e1a0d
Draft PR: https://github.com/VINIClUS/infra-ansible/pull/47
Fix commits: 74bd709540505593dbbd0899023d4499dcfd8d70 and eccc5e1c919ca3d337b6a1164e9f8717633ee5e5; both normally pushed, without rebase, force push or merge.

This appendix supersedes the original report's rejected Registry.pol-subset scope and its statements that additional baseline settings are out of scope. The implementation now requires the complete pinned Microsoft Server 2025 v2602 WSMember selection, not a caller-selected subset. No OS contract change was authorized.

### Findings addressed

- F1 (P1), reverse GPO scope: LDAP searches cover the domain subtree and Sites configuration subtree through the declared DC. Canonical GUID matching rejects links outside the exact pilot OU, duplicate links and disabled/enforced links. All existing target GPOs are checked before first mutation and again before each import/link. Existing owned GPOs require exact files and links without reimport/reset. Mocked-boundary tests exercise the actual guard and verify writes are not reached.
- F2 (P2), PAM authorization: Linux calls libpam pam_start for sshd, pam_acct_mgmt and pam_end directly. Only successful actual return codes pass; conversation requests fail closed. sssctl output does not supply authorization evidence. Tests cover denial codes 6, 7 and 12 and successful authorization.
- F3 (P2), scoped RSoP: XML parsing requires the fixed Microsoft RSoP namespace, exact scoped GPO GUID, enabled/valid/filter-allowed and no access denial, matching native RSOP_GPO version and authorization, successful fresh RSOP_ExtensionStatus and the requested DC. DTDs/external resolution are rejected; benign LocalGPO records cannot satisfy AD GUIDs. Reviewed private computer/user sample hashes and review reference bind to the template artifact and are mandatory for policy. RSoP may be null for prepare/join/verify, allowing real corpus capture after membership. No synthetic fixture is qualified native evidence.
- F4 (P2), full baseline: all six vendor WSMember components are mandatory: Member Server, IE Computer, Domain Security, Credential Guard, Defender and IE User. The catalog covers 360 records: 274 registry, 62 security and 24 audit. Only the S4-authorized PasswordHistorySize 24→30 and LockoutBadCount 3→10 substitutions are made, with original values and transformed INF hashes checked. Caller-selected settings/components/files/exclusions are rejected. The full archive and every extracted file are pinned; prepared backups are validated before controlled Import-GPO into new owned GPOs. Vendor scripts never execute. Six component GPOs and owned loopback Merge are restricted to the pilot OU; existing GPOs receive exact readback only. Acceptance checks full SYSVOL/GPT through both DCs, machine registry, merged secedit export, auditpol, running Credential Guard/HVCI, loaded-profile user registry and fresh computer/user RSoP/CIM. Deferred encrypted LAPS/WHfB/AES-only/NTLM-off controls are absent from this selected pinned release; there is no blanket omission. Public bootstrap code is compressed to fit Windows arguments; private payload and credentials remain stdin-only.
- F5 (P2), UUID identity: uuid.UUID canonicalization rejects missing/invalid identities and detects case-equivalent collisions against both other VMs and source template UUIDs. Pilot-only behavior preserves DC/CA paths. Real reconciliation tests use a fake API for uppercase, invalid, missing and valid-distinct identities.
- F6 (P2), pre-DC exception: only Linux prepare bypasses fresh two-DC gating. Windows prepare requires the gate in Python and role transport conditions; prepare still skips directory/account creation. An apply=True Windows prepare request with empty DC records fails before guest execution.

### Verification evidence

RED evidence from this fix round: seven new UUID/PAM/gate cases failed against the original behavior and seven PowerShell scope/RSoP tests failed before the helper implementation. An immutable FIXBASE validator probe accepted a one-setting ScriptBlockLogging baseline with synthetic declarations, establishing the rejected-subset defect. Template fake-API fixture errors were corrected before final results; they were harness issues, not production findings.

Final fresh command at stable head:
`rtk proxy python3 -m pytest -q tests/test_samba_ad_pilots.py tests/test_samba_ad_pilot_policy.py tests/test_samba_ad_pilot_baseline.py tests/test_samba_ad_guest.py tests/test_samba_ad_ca_substrate.py`
Result: 137 passed in 8.59s, exit 0. Includes the final apply=True Windows prepare gate test. Earlier same-round focused run: 137 passed in 18.64s; subsequent isolated gate run: 1 passed, 54 deselected.

Same-round validation already completed: yamllint for pilot role/guest tasks/playbook exit 0; ansible-lint for pilot/guest roles and playbook 0 failures/warnings under production profile; Python compilation exit 0; all three PowerShell AST parses pass. Final `rtk proxy git diff --check FIXBASE HEAD`: exit 0. No broad full-repository suite rerun.

The Python compiler reproduced the generated catalog from the actual public Microsoft archive; PowerShell offline Prepare-BaselineArchive extracted and validated the same archive and both INF substitutions using local temporary files. No downloaded script or native Windows/AD operation was executed.
Public archive: https://download.microsoft.com/download/e99be2d2-e077-4986-a06b-6078051999dd/Windows%20Server%202025%20Security%20Baseline%20-%202602.zip
Size: 1,384,114 bytes; SHA-256: a66dffbe2622c3c4dd70e44a7f2080f362fb2d6f9208c50678671cbb046a286f.

PR head was confirmed equal to the final stable head, OPEN and draft. At handoff observation, GitHub Validate was IN_PROGRESS: https://github.com/VINIClUS/infra-ansible/actions/runs/42553475299/job/128953949232. This is not a CI pass claim.

### Remaining native boundaries

All six source findings are addressed for scoped independent re-review; no runtime acceptance or qualified receipt is claimed. Real Windows template 9101 is observed only as ostype=win11 and is not qualified Server 2025. Edition/license, template/hardware, Credential Guard/HVCI/reboot, native GPMC/RSAT behavior, actual reviewed RSoP schema corpus, both deployed DCs and native authentication/policy acceptance remain pending. Current candidate placement lacks capacity; S1 gates remain intact.

No SSH, infrastructure, real guest/network/GPO/authentication operation, global package change, Vault/key/ticket access, subagent delegation or shared-ledger edit occurred. Normal authenticated gh was used without inspecting credentials. Backup/DR/external custody/full municipal inventory remain excluded from gates. This report is local, untracked and mode 0600; the parent owns canonical SDD append and independent re-review.


## Source review fix round 2/5 — source handoff, 2026-11-09

FIXBASE: eccc5e1c919ca3d337b6a1164e9f8717633ee5e5
Final immutable head: e1927183e42b8311310e0c0e0cb21d2a3753c68d
SHA-256 of raw `git diff --binary FIXBASE HEAD`: 5585113517ede66798f3f85a45d6349c8963596c5bbae82d6c45e6e858bb1c5d
Branch: codex/samba-ad-s6-pilots
Draft PR: https://github.com/VINIClUS/infra-ansible/pull/47

The existing round-2 WIP was preserved and completed in this checkout only. This appendix records implementation and tests for independent scoped review; it is not a review approval or an S6 runtime receipt. The round-1 independent review accepted F1/F2/F3/F5/F6 and kept F4 open because of its hardware and LocalSystem launch contradictions. No unrelated redesign or baseline weakening was performed.

### Remaining F4 source fixes

1. Windows-only hardware eligibility: the purpose-bound Server 2025 qualification now requires OVMF, pinned versioned Q35 and `cpu=host`, EFI 4m with pre-enrolled keys, exact separately pinned template/clone/destination scsi0 and efidisk0 volumes, an EFI template content hash and reviewed per-node CPU/vendor/model, nested/SLAT, boot-ID and observation pins. Existing platform fingerprint pins remain mandatory. The read-only live probe inspects every CPU and the existing KVM nesting parameter on the exact source/destination nodes. Source drift rejects before clone; clone/migration drift rejects before boot; the destination is rechecked before start and live S1 checks still precede credentials. No host settings, global nesting, modules, passthrough or QGA service identity are modified. Exact owned EFI is the only added device exception; TPM, additional disks/cloud-init drives, shared roots, hooks and foreign volumes are rejected. Linux/DC/CA guards and production stop/absent refusal remain unchanged. Native Secure Boot and VBS properties 1/2/5 are required before GPO mutation; running CG and HVCI remain mandatory for acceptance.
2. LocalSystem worker: replaced Start-Process -Credential with explicit LogonUserW primary token, LoadUserProfileW, CreateEnvironmentBlock and CreateProcessAsUserW. The caller must be LocalSystem. Required privileges are enabled for the operation and restored. The password crosses only an in-memory secure-string/native API boundary with zeroed unmanaged buffer. Public worker script/input are read-only to the domain identity; only its result directory is writable. The process starts suspended without inherited handles, joins a kill-on-close job before resume, waits at most 180 seconds and uses bounded termination/drain cleanup. Every owned handle/profile/environment/token/privilege cleanup is attempted after failures; any failure rejects acceptance. Tests exercise actual orchestration with Win32 boundaries mocked, failure/timeout paths and interop compilation without invoking Windows APIs.

### Explicit user ruling: unactivated/evaluation pilots

The latest user authorization supersedes the original activation-as-gate interpretation. Purchased entitlement and activation are not readiness gates for these pilots. The implementation accepts actual supported Server 2025 Standard/Datacenter, including ServerStandardEval and ServerDatacenterEval, still build 26100 and the same mandatory Server 2025 baseline. Edition must agree between request, qualified template and native DISM observation. Windows 11 and unrelated editions were not added.

SoftwareLicensingProduct is queried only for ID, LicenseStatus and GracePeriodRemaining, filtered to Windows non-add-on products. Native probe/action outputs and preparation/join state retain edition/evaluation flag and raw product rows; empty/unknown values remain empty/unknown, and entitlement is `not_attested`. There is no activation, rearm, conversion, key collection or fabricated licensing assertion. The product lifecycle date is not an evaluation expiry/entitlement claim. Placeholders support source/preparation only and never become real image, hardware, authentication or policy evidence.

### Verification, failures resolved and commands

- Targeted hardware/worker/licensing run: 67 passed in 15.47s. This preceded the final unknown-license-row and bootstrap coverage additions.
- The first full focused run exposed the public bootstrap at 120181 bytes, over the existing 120000-byte ceiling: 1 failed, 202 passed, 1 skipped. This was fixed by compressing the public module and client dictionaries together, preserving the limit and stdin-only private payload. The actual rendered bootstrap then measured 118729 bytes (before the final small license selector edit); both Linux and Windows bootstrap validations pass at the final head. The measured compressed public Windows payload was 20676 bytes before that final edit; the existing native command guard remains 24000. No private value enters this compressed source.
- Intermediate focused run: 204 passed, 1 skipped (public ZIP not staged). The pinned official 1,384,114-byte Microsoft ZIP was downloaded to the designated local temporary directory and its SHA-256 verified as a66dffbe2622c3c4dd70e44a7f2080f362fb2d6f9208c50678671cbb046a286f. The missing artifact case then passed independently. The test now accepts S6_BASELINE_ARCHIVE for designated temporary directories.
- Final fresh command: `rtk proxy env TMPDIR=/home/vinicius/.cache/samba-ad-delivery/tmp S6_BASELINE_ARCHIVE=/home/vinicius/.cache/samba-ad-delivery/tmp/s6-server2025-baseline.zip python3 -m pytest -q tests/test_samba_ad_pilots.py tests/test_samba_ad_pilot_policy.py tests/test_samba_ad_pilot_baseline.py tests/test_samba_ad_pilot_hardware.py tests/test_samba_ad_pilot_worker.py tests/test_samba_ad_pilot_licensing.py tests/test_samba_ad_guest.py tests/test_samba_ad_ca_substrate.py`: **206 passed in 26.40s, exit 0, no skips**. Includes real local disabled/manual role guards, bootstrap dependency loading, exact catalog rebuild and offline PowerShell archive transform; no downloaded script/native backend executes.
- `rtk proxy yamllint roles/samba_ad_pilots roles/samba_ad_guest/tasks/main.yml playbooks/samba-ad-pilots.yml`: exit 0.
- `rtk proxy ansible-lint roles/samba_ad_pilots roles/samba_ad_guest playbooks/samba-ad-pilots.yml`: 0 failures, 0 warnings, production profile, 10 files processed of 11 encountered.
- `rtk proxy python3 -m py_compile tools/samba_ad/guest.py tools/samba_ad/pilot_substrate.py tools/samba_ad/pilots.py`: exit 0.
- `rtk proxy pwsh -NoLogo -NoProfile -NonInteractive -Command ...`: ParseFile-only AST checks for pilot_windows.ps1, pilot_policy.ps1, pilot_baseline_windows.ps1 and pilot_user_worker.ps1: exit 0. Interop Add-Type compilation is also tested without logon/process execution.
- `rtk proxy git diff --cached --check` before commit: exit 0. Explicit paths staged; this report was not staged.
- `rtk proxy git commit -m 'fix(samba-ad): qualify Windows pilot hardware and LocalSystem worker'`: source commit e1927183e42b8311310e0c0e0cb21d2a3753c68d.
- `rtk proxy git push origin codex/samba-ad-s6-pilots`: normal push succeeded. No rebase/force push/merge.
- PR body updated through normal `rtk proxy gh pr edit 47 --body-file /home/vinicius/.cache/samba-ad-delivery/tmp/s6-pr47-r2-body.md`; draft remains subject to independent review. No credential environment was inspected or printed.

### Current documentation and native limitations

Context7 was available again. Resolve/query for Microsoft Windows classic samples returned a generic process-wait example, insufficient to prove the specific API contract; direct official Microsoft CreateProcessAsUserW and LoadUserProfileW pages were therefore read for explicit profile/environment and privilege requirements. Context7's Windows Server documentation confirms `Eval` edition names via DISM, including ServerDatacenterEval. The official SoftwareLicensingProduct class documents the selected raw status/grace fields. References are in docs/samba-ad-s6.md. These are software contracts, not observations of the deployed VM.

Actual approved image/generalization, exact EFI/native UEFI lock capability, PVE allocation behavior, nested CPU/firmware compatibility, CG/HVCI running after reboot, LocalSystem Win32/profile rights, RSAT/GPMC, reviewed native RSoP samples, both deployed DCs and successful real join/authentication/SYSVOL/policy remain pending. Source fixtures are explicitly synthetic; no real Windows pilot is counted. An unactivated/evaluation image still must pass every functional/native gate; no expiry or enforcement bypass exists.

No SSH, infrastructure guest/network/service mutation, Vault secret/key/ticket access, subagent delegation, shared progress.md edit or sibling checkout edit occurred. Public official documentation and the pinned public ZIP were the only external source reads besides normal GitHub source delivery. Backup/DR/external custody/full inventory remain outside gates. The report remains local/untracked mode 0600. The parent owns the independent scoped re-review and any integration/runtime decision.

Final post-push observations: PR47 is OPEN/draft and its head equals e1927183e42b8311310e0c0e0cb21d2a3753c68d. Git diff --check FIXBASE HEAD exited 0; the only untracked path is this mode-0600 report. Final bootstrap size is 118737 bytes; public Windows gzip/Base64 is 20684 bytes. GitHub Validate was IN_PROGRESS at handoff: https://github.com/VINIClUS/infra-ansible/actions/runs/42650221400/job/129274268151 . No CI-pass claim is made.
