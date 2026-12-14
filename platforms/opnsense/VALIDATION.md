# Validation and VM acceptance

First30 for OPNsense 1.2.0 was prepared on December 13, 2026.

## What was verified

The package was checked on a Linux workstation with POSIX `sh`, Python 3, Node.js 24.24.0, and PHP 8.3.36 running through `@php-wasm/node` / `@php-wasm/universal` 3.1.64. **375 checks passed.** No operational firewall was changed. The 114 access checks also passed on PHP 8.4.27 and 8.5.12. The 46 recovery checks passed on PHP 8.3, 8.4 and 8.5. Reruns are excluded from the total.

| Check group | Result | Boundary |
| --- | --- | --- |
| Shell/static and mocked command checks | 127 passed | Shell syntax; original modes/menu/order; platform refusal; notes/protection; block guards; snapshot failure; exact-UID process targeting |
| Menu routing | 30 passed | Three submenus, row arguments, refusal, cancellation, confirmations and failure handling on a pseudo-terminal |
| Access adapter | 114 passed | Upstream XML round trips, native key formatting, lock decisions, GUI-only users, duplicate keys, drift, backups and interrupted changes |
| Embedded PHP adapter checks | 58 passed | Real PHP executes the delivered adapter in a virtual filesystem with simulated native configuration/OS/service APIs |
| Encryption and recovery | 46 passed | Real PHP OpenSSL, independent Node decryption, simulated terminal prompts and native restore, private copies and multi-block archives |
| Pinned upstream rule rendering | Exercised by native checks | Actual OPNsense `Util`, `Rule`, and `FilterRule` code renders created rules and supplies native labels |
| Pinned upstream auth review | Exercised by native checks | Actual index, lookup, group-membership and privilege-review functions handle CSV members/privileges |
| Live OPNsense integration | **Not performed** | No OPNsense/FreeBSD VM or physical appliance was available for this build |

Important regression scenarios include native `write_config()` returning `-1`, silent/explicit filter reload failure, `/tmp/rules.debug.error`, configuration drift under the native lock, an edit immediately after save, preservation of unrelated models/NAT/groups/OS-only users, GUI-only user changes, protected root/current login, exact-instance service selection, and incompatible firewall-snapshot rejection. The captured output is in `TEST-RESULTS.txt`.

The original 58 adapter checks use JSON fixtures. The new access tests use XML and execute pinned OPNsense conversion routines, `write_config` and `local_user_set`. The virtual filesystem simulates the private file mode that FreeBSD applies with a 0077 umask. The configuration lock, disk and backup services, process calls, password database, file ownership and plugin actions are simulated. Native file permissions, SSH and GUI sign-ins, PF behavior, live services, reboots and recovery need a practice VM. A passed preflight alone cannot establish release compatibility.

## Re-run workstation checks

Use a Linux workstation with `sh`, Python 3, `ssh-keygen` and Node.js 24 with npm. Run the suite from the extracted package.

```sh
cd tests
npm ci --ignore-scripts
npm test
PHP_TEST_VERSION=8.4 node check-access.mjs
PHP_TEST_VERSION=8.5 node check-access.mjs
PHP_TEST_VERSION=8.3 node check-recovery.mjs
PHP_TEST_VERSION=8.4 node check-recovery.mjs
```

If a dependency lock file is unavailable, use `npm install --ignore-scripts` instead of `npm ci`. Dependencies are for the workstation tests only; do not install Node.js, npm, Python, or test fixtures on the OPNsense firewall. The native tests use a virtual filesystem and never connect to a firewall.

The shell tests intentionally require a non-OPNsense Linux workstation because they verify that operational commands refuse to execute there. A temporary private directory holds mocked working state. `tests/workflow-reference.json` records the original pfSense command/menu/checklist vocabulary, not a pfSense runtime dependency.

Pinned upstream test fixtures and their SHA-256 values are recorded in `tests/upstream/PROVENANCE.json`. Their original notices are retained. The adapter under test is extracted from the packaged shell script, so it is not a separately maintained replacement.

## Quick acceptance test for menus 30 and 31

Use a disposable OPNsense VM and dedicated lab accounts. Keep its recovery console open. Take a snapshot and a native configuration export. Use a separate administrator session to run the kit.

1. Prepare a GUI-only user and a second named test administrator with an allowed shell and two distinct SSH public keys. Confirm both keys work independently before changing access. Use a fresh SSH connection with only the intended identity and password fallback disabled for each key test.
2. Run `sh first30-opnsense.sh preflight`. Check `users` and `keys` against **System > Access > Users**. Compare fingerprints with `ssh-keygen -lf key.pub -E sha256` on the workstation. Ordinary comments should not add to the key count.
3. Choose **30 → 1**. Cancel at the preview and confirm the users are unchanged. Try a mixed selection containing root. The whole batch should be refused before a save.
4. Choose **31 → 1**. Disable just one disposable key. Keep your original login open. Check the exact new login results for each key and the marked entry in the saved user record. No unrelated keys or cron jobs should change.
5. Open **31 → 2** and restore the marked key. Verify both keys work again, including any original key restrictions. Recheck after a normal native settings save.
6. Use **30 → 1** to disable both test users in one batch. Verify a fresh GUI login and new SSH logins fail for those users. Confirm a separate administrator still works. Use **30 → 2** to restore the test accounts and verify a GUI-only identity still has no OS account.
7. On the disposable clone, preview an account change. Make a harmless, independent GUI edit and then confirm the old preview. It should be refused. The GUI edit must remain present.
8. Check the private XML and matching JSONL log for each apply. Verify the configuration survives a normal reboot of the disposable VM. Restore its snapshot when finished.

If a guard refuses the VM's native layout, record the release and the exact error. Inspect the account and SSH configuration with the console before continuing. Do not share configuration XML, password hashes, OTP seeds, key data or other secrets in a support log.

## Full VM acceptance procedure

Use an isolated lab with an OPNsense VM, a management VM/console, and a client behind the firewall. Use only your own lab addresses. Start with a clean VM snapshot and a separate native configuration export. Keep the recovery console open throughout. Do not attach the lab's deliberately weak accounts to an untrusted network.

Record the installed OPNsense version, interface mapping, PHP version, plugins, root/named admin access, DNS/DHCP source, routing/NAT, and any VPNs. The package was reviewed against a pinned upstream core revision, not every supported release. Test the exact version you intend to use.

| Step | Action | Acceptance condition |
| --- | --- | --- |
| 1 | Copy the script; compare SHA-256; run `sh -n`, `help`, and `preflight` | Syntax and native readiness succeed; version and metadata are recorded |
| 2 | Select a fresh vault; set team networks and protected management/scorer sources | Paths are private; list settings match the lab |
| 3 | Run `all` | A baseline, report, recovery XML, archive, firewall snapshot, and checksum exist; investigate every skipped path or tar error |
| 4 | Run `hunt` twice; make and note one harmless native configuration change between runs | Change appears in the next inventory; original baseline remains unchanged; normal `latest.log` links are not flagged as tampering |
| 5 | Add an allowed disposable test host block | Only the toolkit-tagged source/destination rules are added; new test-host traffic is blocked along the intended path; management and other clients still work |
| 6 | Reapply native firewall settings or reboot the disposable VM | The saved block is still configured/active; verify a new test connection |
| 7 | Run `unblock` on that host | Tagged host rules are removed; client behavior returns; unrelated business rules/NAT remain |
| 8 | Attempt to block protected sources, a local address, DNS/gateway, and a CIDR covering management | Command refuses and policy is unchanged |
| 9 | Use a disposable named admin and a separate GUI-only user with `user NAME` | Disable/enable/deprivilege/key removal survive native regeneration; another administrator remains usable; GUI-only changes create no spurious OS user |
| 10 | Test fresh password and key authentication after account changes | Actual access matches the saved policy; verify external auth, API and existing sessions separately |
| 11 | Delete only a disposable user with a disposable home | Identity is removed, home retained root-only, unrelated OS users/groups survive; per-user cron requires explicit preservation/removal |
| 12 | Use `sos` to restart one noncritical native service instance | Correct instance restarts; its client-facing function works; ambiguous names are refused |
| 13 | Test `trip on`, lab TCP probes, `trip`, and `trip off` | Only intended unscored ports log/block; native labels match log hits; no listener is opened; tagged rules are removed |
| 14 | Make a disposable filter/NAT/MVC firewall edit, then use `fw-restore` | Only the snapshot's firewall sections are restored; users and unrelated models are kept; fresh management/client connections work |
| 15 | On the clone, test ordinary file `evidence` and `restore` | Fingerprints match the collected copy; selected changed files restore; unrelated new files remain |
| 16 | If wanted, test `ssh`, `quiet`, `harden`, and each corresponding undo | Tested alternate access remains; undo works; native regeneration behavior is understood |
| 17 | Export evidence and revert the VM snapshot | You can return to the documented clean lab state |

For step 5, compare both the saved configuration and active rules. Do not infer forwarding success from matching labels alone. For steps 9–11, inspect native logs, saved configuration, OS users/groups, authorized keys, and **new** authentication attempts. A disabled user may retain an existing session through a separate mechanism.

Do not create a deliberately broken configuration or inject a runtime failure into a real competition firewall to test rollback. The regression suite covers simulated failure paths; perform native recovery drills only on a disposable clone with console access and a known snapshot.

## Release-specific cautions to resolve in the lab

- Legacy floating rules are still supported by the reviewed upstream renderer, alongside current firewall models. UI placement/migration varies; confirm how your release displays them.
- Firewall snapshots restore the whole `OPNsense/Firewall` subtree along with legacy sections. Check dependencies in other model subtrees before restoring an older snapshot.
- Native configuration saves/reloads can trigger platform hooks. Keep independent writers idle; fingerprints do not eliminate all race windows.
- Configured HA peer synchronization is guarded for persistent changes. CARP, multi-node behavior, and plugin-specific synchronization need their own plan; they were not integration-tested.
- Selected-account regeneration can fail after saved configuration changes. Inspect and reconcile through native controls before proceeding; do not assume an account operation rolled back.
- SSH restriction is runtime-only. Native management configuration can regenerate its file. Make persistent access policy through supported settings after testing.
- Audit/atime hints and MITRE labels do not establish compromise. Keep original logs and evaluate against known-good configuration and actual service behavior.

## Acceptance test for menu 32

Follow the [full recovery exercise](RECOVERY.md#practice-on-a-disposable-clone) on a disposable clone. Test terminal echo after cancellation. For the other backup types, make a standard backup containing a disposable test file. Encrypt and decrypt its archive and firewall JSON. Check the recovered source selector in menus 19 and 27. Confirm that cancelling leaves the file and policy unchanged. Verify any actual reload from an independent client.
