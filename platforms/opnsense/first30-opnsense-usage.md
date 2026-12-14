# First30 for OPNsense usage guide

Version **1.2.0** adds [backup encryption and recovery](RECOVERY.md) in menu 32. Menus 30 and 31 still handle [local users and SSH keys](#select-local-users-and-ssh-keys).

## What changed from the pfSense version

The original menu numbers, command names, and hunt order are retained. OPNsense-specific operations use its own PHP helpers, with its configuration libraries under `/usr/local/etc/inc` and its configuration object for saved changes. The PHP adapter is embedded in the shell script.

| Area | OPNsense behavior in this port |
| --- | --- |
| Startup | FreeBSD and OPNsense files are required; `preflight` checks native API availability |
| Local working files | Separate default vault: `/root/bk-opnsense` |
| Managed users | OPNsense password field, Boolean disabled policy, effective group privileges, and GUI-only users |
| Account changes | Update the selected saved user; regenerate its OS account and affected groups as appropriate |
| Persistent blocks | Tagged floating rules, UUID attributes, native rule-hash labels, and a synchronous native reload |
| Firewall snapshots | Legacy filter/NAT/aliases plus the current `OPNsense/Firewall` model subtree |
| Services | Native service inventory and exact-instance restart through the SOS menu |
| Logs | Component directories and normal `latest.log` links, with legacy flat-log fallbacks |
| Persistence checks | OPNsense syshook, configd actions/templates/scripts, and model configuration |
| GUI process | `lighttpd` and PHP-FPM |

The native configuration lock and saved-file fingerprints catch several concurrent-edit cases. They do not make a complete menu session, native regeneration, and GUI writers one atomic transaction. Have one operator use the toolkit while teammates pause GUI/configuration edits.

**375 workstation checks passed.** Live OPNsense operations were simulated. Complete the VM procedure in `VALIDATION.md` before using this release on a firewall.

## Install and check the copy

Extract the package on your workstation. Copy only `first30-opnsense.sh` to the firewall through your authorized file-transfer method. Keep the documentation on your workstation; the `tests` folder is not needed on the appliance.

For example, from Windows PowerShell, if root SSH and SCP are already authorized and available:

```powershell
scp -O -P 22 .\first30-opnsense.sh root@192.0.2.1:/root/
ssh -t -p 22 root@192.0.2.1
```

Use your actual management address, port, account, and known host fingerprint. `-O` requests SCP protocol; if you normally use an approved SFTP/WinSCP configuration, use that. Avoid placing passwords in commands. With a named account, transfer to a writable location and use the recovery console or established privilege-elevation procedure to install the script in `/root`.

At the OPNsense console, select the displayed **Shell** option, commonly option 8, and obtain a root shell. Check:

```sh
id -u
/usr/local/sbin/opnsense-version -v
cd /root
chmod 700 first30-opnsense.sh
sha256 -q first30-opnsense.sh
sh -n first30-opnsense.sh
sh first30-opnsense.sh help
sh first30-opnsense.sh preflight
```

`id -u` must print `0`. Compare the SHA-256 with the corresponding entry in the extracted `SHA256SUMS`. `sh -n` checks shell syntax; `preflight` checks OPNsense libraries/APIs and prints a short readiness report. Neither checks that management and scored traffic will survive a later change.

The script uses installed FreeBSD tools and `/usr/local/bin/php`. Do not install Linux replacements or add third-party repositories to make a failed check pass. Preserve the error and check your release against the upstream references.

## Configure the working directory and team addresses

The default working directory for evidence and backups is `/root/bk-opnsense`, called the **vault** below. Use a new vault for each firewall/round or independently reset lab. Keep the same path throughout one run so undo records and block history remain available.

To use another dedicated location:

```sh
env VAULT=/root/bk-opnsense-round2 sh /root/first30-opnsense.sh preflight
env VAULT=/root/bk-opnsense-round2 sh /root/first30-opnsense.sh all
```

If your interactive shell supports it, `export VAULT=/root/bk-opnsense-round2` also works. Do not reuse `/root/bk` from the pfSense version. The vault must be an absolute canonical path without spaces, linked parents, or traversal. The script checks root ownership and private permissions and rejects links inside the vault.

`MAXMB` defaults to `500` and accepts `1` through `10240`. It is a **per-candidate-path backup limit**, not a total archive limit: an oversized candidate is skipped and reported. A separate free-space check refuses an ordinary backup estimated to consume over half the free disk space. Inspect skipped paths and tar errors; a backup is not automatically complete.

Example:

```sh
env MAXMB=750 sh /root/first30-opnsense.sh backup
```

Set the networks and protected sources from your actual competition packet:

```sh
sh /root/first30-opnsense.sh nets 192.0.2.0/24 2001:db8::/64
sh /root/first30-opnsense.sh protect 192.0.2.10 192.0.2.20 192.0.2.30
sh /root/first30-opnsense.sh note "Recorded scorer, support and management sources from the packet"
```

All addresses in this guide are documentation examples. Replace them. `nets` supplies context for connection review; it does not change routes or firewall policy. `protect` maintains the toolkit's refusal list; it does not install a firewall allow rule. Add every scoring/support/jump-host address you must preserve. Blocks also check current local, SSH-client, default-gateway, and resolver addresses.

## Opening sequence

1. Open and keep the VM recovery console. Confirm your event packet's required connectivity and tool rules.
2. Run `preflight`, set team networks and protected sources, and coordinate with the firewall operator.
3. Run `all`. Record the printed baseline seal somewhere off the firewall and inspect backup status/errors.
4. Review `plumbing`, `users` and `keys`. Identify named administrators, authentication dependencies, VPN users, keys, MFA, API access and HA.
5. Change passwords deliberately through **System > Access > Users**, one identity at a time. Verify a new login and required services after each change. Record it without writing passwords into notes.
6. Investigate findings before using a modifying command. Save suspicious files or process executables with `evidence`.
7. Use optional hardening steps individually, with tested recovery access. Verify clients and scoring afterward.
8. Run `hunt` periodically, typically every 30 minutes during practice, and after significant changes. Correlate findings with team notes and native logs.

```sh
sh /root/first30-opnsense.sh all
sh /root/first30-opnsense.sh plumbing
sh /root/first30-opnsense.sh user
sh /root/first30-opnsense.sh hunt
```

`all` does reconnaissance and backup only. It never means “apply all security changes.” Discovery output is a prompt for investigation, not proof of an attacker. Routers legitimately use packet-capture devices, tunnels, PHP command execution, and persistent outbound connections.

## Menu and command reference

Run `sh /root/first30-opnsense.sh` for the menu. Use a real interactive terminal, such as `ssh -t`, for prompts. Menu choices 1–29 match the original script.

| Menu | Command | Behavior |
| --- | --- | --- |
| 1 | `all` | Inventory/baseline, then backup |
| 2 | `hunt` | Compare inventory and run the investigation checklist |
| 3 | `c2` | Inspect firewall-owned connections; sample repeated new tuples for about 30 seconds |
| 4 | `trace IP` | Search available selected logs and current sockets/states |
| 5 | `evidence PATH` or `evidence pid:1234` | Save a copy and fingerprints; leaves the original running/in place |
| 6 / 7 | `note "text"` / `notes` | Write/read team notes |
| 8 / 9 | `block IP` / `unblock IP` | Immediately add/remove toolkit-tagged persistent blocking rules on the command line |
| 10 | `bait PATH` | Create a fake-credential bait file after prompts |
| 11 | `quiet` | Immediately change wall/write and existing terminal permissions; stop wall/write processes |
| 12 | `auditd` | Inspect FreeBSD audit capability/status |
| 13 | `ssh` | Ask before a runtime UID-0 SSH restriction |
| 14 | `harden` | Ask about each supported hardening step |
| 15 / 16 | `bugs` / `domain` | Review version/settings and domain dependencies |
| 17 | `ad` | Interactive optional LDAP helper; can change external directory accounts |
| 18 | `kick TARGET` | Ask before targeting an address, account, or terminal |
| 19 | `restore PATH` | Compare/prompt before restoring an ordinary backup file/folder |
| 20 | `findpass` | Hidden password prompt; report matching filenames |
| 21 | `facts TARGET` | Gather incident context for an IP, account, or file |
| 22 | `trip on`, `trip off`, `trip` | Add prompted logged-block tripwires; remove them immediately; or list hits |
| 23 | `plumbing` | Review shared authentication/network/service dependencies |
| 24 | `decoy PATH [login\|admin]` | Create another prompted fake-credential decoy |
| 25 | `lock-svc NAME` | Assess confinement; does not install a service sandbox |
| 26 | `scrub` | Prompted removal of matching leaked-password history lines |
| 27 | `fw-restore` | Select a recovered firewall snapshot or use the newest original |
| 28 | `report` | Produce an incident/reporting summary |
| 29 | `user [NAME]` | List managed identities or inspect/change one selected account |
| 30 | `users` | List local accounts and select one or more to disable or re-enable |
| 31 | `keys` | Select individual SSH key entries by owner and fingerprint |
| 32 | Interactive only | Encrypt, verify, decrypt or restore a full configuration |

Other commands: `help`, `preflight`, `recon`, `backup`, `kit [again]`, `protect IP...`, `unprotect IP...`, `reminders`, `sos`, `why "error"`, `scout`, `learn MODE`, `undo-quiet`, `undo-ssh`, `undo-harden`, and `undo-lock-svc NAME`.

`help`, `why`, and `scout` can run off OPNsense. Most operational commands require root on OPNsense. Inspection commands still write private reports, snapshots, or working state; they are not filesystem-write-free.

Only the four new user and key change commands use `--apply`. Some other commands take effect immediately. No general timed rollback is available.

## Read the baseline and hunt output

The initial baseline records accounts, password/key fingerprints, configuration-section fingerprints, services, packages, permissions, startup mechanisms, and PF rules. Raw password hashes and private SSH keys are not intentionally printed by the native account/snapshot reports. Broader evidence and native backups can contain secrets.

`recon` keeps an existing baseline rather than silently replacing it. `hunt` compares against the most recent inventory and the original baseline, reviews changed files and new notes, then runs the preserved investigation checklist. A failed required snapshot is reported and cannot become the baseline.

Write the printed seal off-box. A stored checksum on an already compromised machine cannot prove that machine is clean. Initial compromise is part of the baseline too; a matching baseline does not exonerate it. Compare with trusted OPNsense images, known configuration, remote logs, and packet requirements.

## Inspect connections and preserve evidence

```sh
sh /root/first30-opnsense.sh c2
sh /root/first30-opnsense.sh trace 203.0.113.50
sh /root/first30-opnsense.sh facts 203.0.113.50
sh /root/first30-opnsense.sh evidence /tmp/suspicious-file
sh /root/first30-opnsense.sh evidence pid:1234
```

Socket/process attribution describes connections **owned by the firewall**, not every client routed through it. PF states include routed traffic; interface packet captures and application logs are needed to follow those clients. `trace` reports first/last matches per available log, not a globally sorted incident timeline. Rotation, logging policy, compression, and missing logs limit it.

Evidence is copied into the vault with fingerprints and metadata. Copying does not terminate a process, remove persistence, or make a suspicious file safe to run. Preserve the original context and use an isolated analysis VM.

## Block and remove a confirmed target

```sh
sh /root/first30-opnsense.sh block 203.0.113.50
sh /root/first30-opnsense.sh unblock 203.0.113.50
```

The direct commands apply immediately. IPv4/IPv6 hosts and CIDRs are supported; host bits in a CIDR are normalized. Explicit protected sources and recognized management/router dependencies cause refusal when a target covers them. The refusal list cannot know every business dependency.

Blocks create source and destination floating quick/log rules tagged `FIRST30_OPN block ...`, save native configuration, reload the filter, and verify native hash labels in active PF output. Other business rules, NAT, and model configuration are kept. Existing states may still pass traffic; anti-lockout or other earlier automatic rules can affect firewall-local management. Test the intended path with a **new connection**.

These rules use OPNsense's supported legacy `filter/rule` path. On releases moving to the new firewall UI, they may appear through legacy/migration views rather than as new-model rules. Do not migrate/edit them concurrently with the toolkit. Native active-rule labels are hashes; the human description need not appear in `pfctl` output.

Running `block` with no addresses reapplies the saved toolkit block list. `unblock` removes the selected toolkit-tagged rules and updates that list only on success. It does not remove other rules that might also block the target.

For session response:

```sh
sh /root/first30-opnsense.sh kick 203.0.113.50
sh /root/first30-opnsense.sh kick suspicioususer
sh /root/first30-opnsense.sh kick pts/2
```

An IP kick asks before installing its block and removing target PF states. It does not terminate detached local persistence. An account kick asks before killing that account's processes, potentially including its services, and can then offer a persistent managed-account disable. A terminal kick targets the selected logged-in terminal. Current terminal/login, UID-0, and system protections apply; the script never performs a blanket logout.

## Select local users and SSH keys

Choose **30** to change the disabled flag for one or more local accounts. Choose **31** to disable specific authorized key entries without removing the account, its other keys or its cron jobs. Both menus leave existing sessions open. Keep your VM console and a separate, tested administrator login available.

| Submenu choice | Action |
| --- | --- |
| `1` | List entries and select rows to disable |
| `2` | List entries and select rows to re-enable |
| `3` | Refresh the list without making changes |
| `0` | Return to the main menu |

1. Review the list. Check the UID, login type and admin status for users. For keys, match the owner, source line and full SHA256 fingerprint against a trusted copy. Comments can be misleading. To check a public key on your workstation, use `ssh-keygen -lf path/to/key.pub -E sha256`.
2. Enter a single number, `2,4` or `2 4`. The numbers refer to the displayed rows. The script ignores repeats and rejects ranges or missing rows. Press Enter or type `0` to cancel.
3. The preview shows current settings and the intended change. Review warnings about the last key line or other entries with the same public key. A key on a different account can still provide access.
4. Type `yes` only when ready. Disabling requires working recovery access. Any other answer, including `y`, cancels. A changed configuration invalidates the selection. Refresh and select again, even if the same numbers still appear.
5. Open **3** to check the new state. Test a new connection with the intended account or key, then test an unaffected login. Keep the recovery session open until both results match the plan.

**To undo a change**, open the same menu, select **2** and review the current row numbers. For a key, verify the original fingerprint and any options before restoring it. If a key was already disabled when you began, leave it disabled until you establish why. Re-enabling an account can reactivate its stored keys. Re-enabling a key alone leaves a disabled or expired owner disabled or expired.

### How to read the lists

| Field | Meaning |
| --- | --- |
| Type | `OS` means a saved shell or root. `GUI` means no configured shell. GUI-only users can have policy changes without creating OS accounts. |
| Admin | OPNsense effective `page-all` privilege, including group membership. A working administrator login must still be tested. |
| Policy and notes | The saved disabled flag is separate from expiration. System identities and the detected operator are protected. |
| Keys | Count of nonblank, non-comment key lines. An unreadable field shows `?`. Unrecognized lines may be included in the count. |
| Key entry | `enabled` and `disabled` refer to the stored line. The owner, login shell and SSH settings still determine whether a new connection will work. |
| SHA256 | Fingerprint of the public key. Other enabled entries with the same fingerprint are noted across owners, even when the list is filtered. |
| Comment and options | Comments are shortened and sanitized. Key data and the values of options such as forced commands stay out of the table. Inspect the original settings securely before restoring a restricted key. |
| Review | Unrecognized lines and invalid restore markers require manual review. The parser checks key structure and fingerprints. Only a fresh login tests actual acceptance by SSH. |

Menu 31 edits the key field in **System > Access > Users**. Each disabled line becomes a comment starting with `# first30-opnsense-disabled-key-v1:`. Its encoded original line retains the options, comment and spacing for restoration. Base64 is reversible and provides no secrecy. Keep these markers intact. Unrelated comments, blank lines and line endings remain in the saved field. OPNsense may normalize line endings in the live file. A normal comment has no restore action.

### Command-line access

The safest way to start is with the numbered menus. The following commands list and preview changes without applying them. Replace the sample user and key IDs with your own.

```sh
cd /root
sh first30-opnsense.sh users
sh first30-opnsense.sh keys
sh first30-opnsense.sh keys --user ops
sh first30-opnsense.sh users-disable --user ops --user viewer
sh first30-opnsense.sh users-enable --user ops
sh first30-opnsense.sh keys-disable --key KEY_ID
sh first30-opnsense.sh keys-enable --key DISABLED_KEY_ID
```

The **ID** line in the CLI key list selects one exact entry. A key ID changes if its owner, position, content or disabled state changes. Copy the new ID from a fresh list to restore a key. Repeat `--user` or `--key` for multiple targets.

For a deliberate CLI apply, repeat the exact reviewed command with `--expect-config CONFIG_SHA256 --apply`. Replace `CONFIG_SHA256` with the 64-character configuration digest printed by that preview. Disabling also requires `--console-ready`. Use that flag only after verifying console and alternate login access. CLI apply has no additional interactive prompt. The configuration digest and key ID are different values. Neither is the public key fingerprint.

### When the kit stops

- A protected, absent, ambiguous, expired-on-enable or wrong-state selection stops the entire batch before the save. Configuration changes after selection also require a fresh list.
- Account policy changes protect root, installer, system-scoped users, reserved identities, usernames starting with an underscore, UIDs outside 2000–65000 and the detected login. At least one enabled, unexpired local administrator with write privileges and a saved password must remain. This checks policy and cannot prove a working recovery login.
- A configured **root or current-login key** can be selected individually. Disabling the only usable key can prevent your next SSH login. Test another method first. Keys stored for GUI-only users are for review only.
- New access changes stop on detected HA peers, configured state sync or remote GUI authentication. Coordinate multi-node or external identity changes using native controls. OS-only identities, custom key files, directory users, certificates trusted by another authority and other authorization sources require their own review.
- A mismatch in OS identity, description, group, shell, password placeholder, lock or live key contents requires native review. Inspect unexpected links, ownership and permissions before retrying. Do not clear a runtime-only key or copy over a mismatched file just to pass a check.

### Recovery after an interrupted change

The kit validates the full batch, backs up the current XML, saves the user settings once and then regenerates only the selected shell accounts. It also signals OPNsense's user-change hook. Under the default vault, `config_before_access_*.xml` holds the original configuration and the matching `.jsonl` file records the change stages. Both are private. The XML can contain credentials and other secrets.

A `verified` event records that the checked saved settings and runtime files matched. If you see `needs-review`, an interruption, or no final event, keep console access and stop making changes. Inspect the last completed event, compare **System > Access > Users** with the recovery copy and reconcile any unsynchronized accounts through OPNsense. A previous save may have succeeded even when a later step failed. The script does not roll back over concurrent edits. A complete configuration restore can replace later work, so review it with the other operators first. Test new logins and required services before resuming.

For an individual key change, avoid option 29's bulk cleanup. That separate command can remove all configured and live keys plus user cron entries. For existing SSH, GUI or VPN sessions and API tokens, verify and revoke them separately through the appropriate native controls.

## Manage one OPNsense account with option 29

```sh
sh /root/first30-opnsense.sh user
sh /root/first30-opnsense.sh user suspicioususer
```

The account menu can:

1. Disable the selected managed account and stop its matching OS processes.
2. Remove its direct privileges and membership in privileged local groups.
3. Preserve/remove configured and live authorized keys and per-user cron.
4. Remove the selected managed identity and OS account while retaining home evidence.
5. Enable the managed account.

Every choice requires interactive confirmation. The native adapter handles saved configuration before regenerating the selected local identity; it avoids broad account synchronization that could remove unrelated OS-only users. Changed group membership is flattened as required by the native group helper, while unrelated groups are left alone.

Root, installer, UID below 1000, system-scoped identities, and the recognized current login are protected. OS-only accounts, identity/UID conflicts, or an OS login with no saved shell require manual native reconciliation. GUI-only managed users can be inspected and their policy changed without inventing an OS account.

Deleting checks for per-user cron first; use option 3 to preserve/remove it explicitly. The home is not recursively deleted and is retained with root-only top-level permissions. A failed native regeneration after a save can leave saved/runtime state inconsistent: inspect the recovery XML and logs, and repair through the native interface before continuing. Account operations are not fully transactional.

Use **System > Access > Users** for password changes; this script does not rotate passwords. OPNsense can normally use `*` as an OS password placeholder while integrated authentication uses the saved user password. Do not treat that placeholder alone as a broken password. Disabling a user or changing its password does not guarantee revocation of existing GUI/VPN sessions, API tokens, external-directory authentication, or all plugin access. Verify/revoke those through their native controls and test fresh authentication.

`findpass` searches for a secret entered at a hidden prompt and reports filenames. `scrub` removes selected matching history lines after prompts. Preserve incident evidence before editing histories and rotate the leaked credential first; these commands cannot retract already copied credentials.

## Backups and recovery

[Menu 32](RECOVERY.md) encrypts a current XML export or an existing XML, firewall JSON or ordinary tar archive. Option 3 in the submenu checks the selection without installing it. Option 4 decrypts to a private file. Option 5 replaces the saved XML after a preview, typed confirmation and a safety backup. Reboot separately from the console after checking the result. Previous backups remain in plaintext.

After decrypting an archive or firewall JSON, select it by number in menu 19 or 27. Enter keeps the original default source. The same source prompt can appear with `restore` and `fw-restore` when recovered copies are present.

```sh
sh /root/first30-opnsense.sh backup
sh /root/first30-opnsense.sh fw-restore
sh /root/first30-opnsense.sh restore /usr/local/www/example-file
```

The backup mode creates a native configuration recovery copy, an archive of selected existing paths, a firewall JSON snapshot with PF text references, and a separate kit of selected executable/module files. Check the archive's `.err` file, tar status, skipped paths, free disk space, and SHA-256. Live archives are not VM snapshots and can capture files at different moments.

By default `fw-restore` chooses the newest toolkit firewall JSON and asks before restoring legacy filter/NAT/aliases plus `OPNsense/Firewall`. This includes current firewall model settings. It preserves users/system and other model subtrees, but interfaces/VPN/other dependencies may have changed since the snapshot: verify the complete resulting topology. pfSense or unknown snapshot schemas are rejected.

By default `restore PATH` uses the oldest ordinary archive for this host, checks its checksum, previews changed/missing backup files, and preserves the current path as evidence before copying. New files are left in place. It refuses linked paths and protected account/configuration/generated state; use native configuration recovery for those.

Before filter/account changes, protected XML recovery copies are saved in the vault. A failed filter load attempts rollback when the saved configuration is still the toolkit's own write. If another writer changed configuration, rollback is skipped to preserve that edit. A rollback can also fail: console review is then necessary.

If connectivity fails, use the already-open console. Inspect the specific error, native configuration history under **System > Configuration > Backups**, relevant recovery XML, and `sos`. Restore through the native GUI/console process for your release; do not copy account databases or arbitrary partial XML into a running system. The script never schedules an automatic recovery reboot.

## SSH, hardening, services, and tripwires

`ssh` asks for a tested nonzero-UID SSH login with working privilege elevation and console access before setting runtime `PermitRootLogin no`. This applies to all UID-0 aliases; named OPNsense administrators normally have distinct UIDs. A password change alone is not sufficient preparation. Native regeneration/reboot can overwrite this runtime change; use OPNsense's native access settings for a durable policy. `undo-ssh` checks that its changed file still matches before restoring the saved copy.

`quiet` immediately restricts wall/write binaries and current terminal permissions, saving modes for `undo-quiet`. New terminals/reboots can reset device permissions; root retains other ways to write to terminals. `harden` asks about permission changes, quiet mode, and runtime SSH separately. `undo-harden` restores its saved permission changes; quiet and SSH have their own undo commands.

`auditd` is an assessment of FreeBSD BSM audit support. `lock-svc` is an assessment of service confinement. These modes do not install Linux audit rules, immutable audit policies, systemd sandboxes, jails, or new packages. Bait/decoy checks use access-time hints; no per-file BSM read watch is installed, and noatime mounts or caches can hide reads. A created bait file alone is not a reliable read alarm. Use fake credentials only, outside required application paths.

Use `sos`, then **1 — One service is down**, to view native service names and opaque instance keys. Inspect logs first, select one exact entry, and confirm a restart. A repeated service name is refused when ambiguous; use the key from the current inventory. The restart uses the native handler and checks available process status. A running process is not an end-to-end service test; entries without process checks require explicit application verification. There is no restart-all command.

`trip on` asks before creating logged-block TCP rules for unused, unscored firewall-local ports 46291–46293, in both address families. It does not open a listener. `trip` lists matches for the recorded native labels; `trip off` immediately removes only tagged tripwire rules. A scanner hit can be a teammate or scoring activity. Back up and coordinate native rule changes; rule migration/editing can change labels.

The optional `ad` mode is retained for the original workflow. It requires suitable LDAP client tools already present and authorized directory credentials. It can modify **external Active Directory users** and is not an OPNsense local-password command. Keep certificate verification and an encrypted LDAP channel; absence of the tools is not a reason to add packages to a competition router.

## Output, cleanup, and troubleshooting

| Vault content | Meaning |
| --- | --- |
| `baseline_HOST.txt` | Original inventory; keep its seal off-box |
| `snapshot_*`, `recon_*`, `hunt_*`, `info_*` | Inventory and investigation reports/errors |
| `config_*.xml` | Native configuration recovery copies, containing secrets |
| `recovery/` | Encrypted files, explicit plaintext recoveries and a recovery journal |
| `backup_*.tgz`, `.sha256`, `.err` | Ordinary archives, checksums, and errors |
| `firewall_*.json`, `.pf.txt`, `.nat.txt` | Toolkit firewall snapshots/references |
| `quarantine/` | Preserved evidence and collection metadata |
| `notes.txt`, `reminders.txt`, `blocked.txt`, `protect.txt` | Team working records |
| `ssh_*`, `quiet_undo.txt`, `harden_undo.txt` | Records needed for corresponding undo actions |

Export needed files through the team's authorized secure transfer route. The vault contains configuration backups, credentials/tokens from collected files, and evidence; do not publish it or upload it with an inject without reviewing/redacting the submission copy. `report` helps assemble facts but does not submit an inject or notify anyone.

| Symptom | Next step |
| --- | --- |
| Requires OPNsense/FreeBSD | Use the OPNsense root shell, not Windows/Linux or a generic FreeBSD host |
| PHP/API/preflight failure | Keep the full error and installed version; compare native source interfaces before any modifying test |
| Unsafe vault or links | Select a new private canonical vault; inspect old state rather than bypassing the checks |
| Configuration drift | Pause other config writers, inspect what changed, and retry deliberately |
| HA synchronization refusal | Use a topology-specific HA procedure; do not disable synchronization just to bypass the guard |
| Missing baseline | Run `recon`; inspect `.err` output if the snapshot failed |
| Block did not stop traffic | Check fresh connections, existing states, automatic rules, actual ingress/egress, and packet capture |
| Service reports running but fails scoring | Test client DNS/TLS/authentication/routing and application response |
| Undo refuses to overwrite | Another change occurred; compare saved/current files and use native recovery |
| Backup incomplete or disk low | Inspect skip/error reports, export needed evidence, and adjust the backup plan |

To reset practice, revert the disposable VM snapshot, or use a deliberate native recovery procedure. Starting a new vault alone does **not** remove saved blocking/tripwire rules or reverse runtime changes. Keep undo records until you have removed the corresponding changes and verified the result.

Upstream references and the exact source revision reviewed are listed in `UPSTREAM-NOTICES.md`.
