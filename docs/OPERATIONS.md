# Operator guide

[Home](../README.md) · [Install](INSTALL.md) · [Backup and recovery](RECOVERY.md) · [VM checks](VALIDATION.md)

## First run

From a complete, verified folder use `sh first30.sh` on pfSense and OPNsense or `sudo sh ./first30.sh` on VyOS. The initial line names the detected appliance, its recovery option and exit key. The existing platform menu follows. If you used the installer, substitute the [absolute launcher path](INSTALL.md#before-starting).

1. Run `doctor`. On OPNsense and VyOS also run `preflight`. Keep console access and verify that a second administrator can sign in.
2. Record the interfaces, management addresses, trusted sources, critical routes, required services and baseline connectivity. Keep an independent native backup.
3. Choose **1** for the opening inventory. Check for warnings, failed sections and backup errors. On OPNsense this option also creates an ordinary archive and firewall snapshot.
4. Make a private encrypted configuration export and verify it with [the recovery workflow](RECOVERY.md). Keep an approved copy off the router.
5. Review accounts, SSH keys, active sessions, firewall rules, scheduled jobs and service status. Investigate unfamiliar entries before changing access. Work on one reviewed change at a time.
6. Confirm a fresh administrator login and application traffic from a separate client. Record the time, operator, reason, result, backup location and any follow-up needed. Never put a password or raw configuration in notes.

## Menu cross-reference

Use the column for the displayed appliance. A dash indicates there is no matching dedicated menu action.

| Task | pfSense | OPNsense | VyOS |
| --- | --- | --- | --- |
| Opening inventory | 1 | 1 | 1 |
| Save an ordinary backup | 2 | 1 includes a backup | 2 |
| Encrypt, verify or recover | 17 | 32 | 16 |
| Enter or clear the supplied default password | 14 | — | 14 |
| Rotate passwords | 3 | Native user manager | 3 |
| Select users for disable or enable | 15 | 30 | — |
| Select individual SSH keys for disable or enable | 16 | 31 | — |
| Inspect configured SSH keys on VyOS | — | — | 6 |
| List login sessions | 4 | S for diagnostics | 4 |
| End selected terminal sessions | 5 | 18 has additional effects | 5 |
| Revoke GUI sessions | 6 | — | — |
| Inspect or restart selected services | 7 / 8 | S | 7 / 8 |
| Check TCP endpoints | 9 | — | 9 |
| Timed management access trial | 10 | — | 10 |
| Browse stored logs | 11 | 7 for notes and 28 for a report | 11 |
| Show command help | 12 | `native help` | 12 |
| Native compatibility | — | `preflight` | 15 |
| Reboot | 13 | Native console | 13 |
| Restore an ordinary file or firewall snapshot | — | 19 / 27 | — |
| Quit | 0 | Q | 0 |

**OPNsense has a different menu.** Its option 11 changes terminal permissions, 13 adjusts runtime SSH access, and 18 can also block an address. Its option 29 has broader account and process effects than 30 and 31. Consult the [full OPNsense command reference](../platforms/opnsense/first30-opnsense-usage.md) before selecting an unfamiliar action.

## Direct commands

Use `sh first30.sh native help` to see the selected platform's original help. Replace the original script name in examples with `sh first30.sh`, adding `sudo` on VyOS. Leave command flags and arguments intact. For a name reserved by the unified launcher, put `native` immediately before that command.

### pfSense

```sh
sh first30.sh audit
sh first30.sh users
sh first30.sh keys
sh first30.sh sessions
sh first30.sh services
sh first30.sh management-status
sh first30.sh logs --list
```

Most changes preview before `--apply`. The user and key menus accept numbered selections and recheck the saved configuration. Password rotation leaves authorized keys and existing sessions alone. Retain a working administrator path through any changes. See the [pfSense manual](../platforms/pfsense/README.md) for staged restrictions, watchdog behavior and account checks.

### OPNsense

```sh
sh first30.sh preflight
sh first30.sh audit
sh first30.sh users
sh first30.sh keys
sh first30.sh notes
```

The unified `audit` command maps to native `recon` and accepts no flags. Native `all` runs inventory plus backup. Direct `backup` writes files immediately. Some other direct commands, including `block` and `unblock`, also act immediately. Avoid treating `--apply` as a universal safeguard. The original [usage guide](../platforms/opnsense/first30-opnsense-usage.md) documents each command's impact and any undo procedure.

### VyOS

```bash
sudo sh ./first30.sh preflight
sudo sh ./first30.sh audit
sudo sh ./first30.sh accounts
sudo sh ./first30.sh keys
sudo sh ./first30.sh sessions
sudo sh ./first30.sh management-status
sudo sh ./first30.sh logs --list
sudo sh ./first30.sh native version --json
```

Run outside any candidate configuration session. If saved and running configurations differ, investigate them with the native CLI. Save or discard only changes you understand. The [VyOS manual](../platforms/vyos/README.md) explains native confirmed commits, rollback preparation, operator-session checks and the difference between the running and saved configurations.

## Evidence and access checks

- Use menu 11 on pfSense or VyOS to browse reports. With a pager use the arrow keys, Page Up, Page Down and `q`. Direct `logs --list` gives the file identifiers used by `logs --file`.
- OPNsense keeps baseline, inventory, notes, snapshots and reports in its own vault. Follow printed filenames. Use option 7 for notes and 28 for a report.
- A bare launcher with input or output redirected refuses to run. Request `audit` explicitly. Existing audit files generally remove the need to redirect output. Protect any separately captured output and check the command exit status.
- The launcher forwards the original terminal. If a password prompt appears, type the value directly. Avoid putting passwords in shell history, variables, command arguments, screen recordings or tickets.
- If management access is uncertain, keep the original session and console open. Review the platform's pending trial status. Test a new independent login from the permitted network before confirming a restriction.
- A TCP connection only checks basic reachability. Also verify actual DNS answers, the expected page or application response, routing and the intended client access policy.

## What stays independent

Menu numbers, command flags, native permission checks, session identifiers, backups, journals and exit codes retain their platform-specific meanings. The launcher never starts all three toolkits together. It never supplies a password, automatically adds `--apply` or confirms a change.
