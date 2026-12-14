# Testing and VM acceptance

[Home](../README.md) · [Installation](INSTALL.md) · [Implementation](IMPLEMENTATION.md) · [Recovery](RECOVERY.md)

## Release 1.0.0 results

**939 automated checks passed** on a Linux workstation using the unified checkout. The tests exercised shell entry points, pseudo-terminals, simulated operating system calls, PHP WebAssembly and Python. No live firewall was connected or changed.

| Suite | Passed | What was exercised |
| --- | ---: | --- |
| Unified launcher | 39 | Identification, refusal cases, checksums, private install, argument and terminal handling, real menu entry and clean exit on all three simulated platforms |
| [pfSense](../platforms/pfsense/tests/README.md) | 349 | CLI, presentation, passwords, log viewer, shell menu, simulated platform changes, access control and recovery |
| [OPNsense](../platforms/opnsense/VALIDATION.md) | 375 | Shell and menu, embedded adapter, native XML and account routines with mocked host effects, backup and recovery |
| [VyOS](../platforms/vyos/docs/VALIDATION.md) | 176 | API compatibility, session handling, terminal input, transactions, reports, cache behavior and recovery |

These counts exclude syntax checks, package verification and repeat runs. The workstation used Python 3.12.16 and Node.js 24.24.0. Tests replace appliance paths and system responses in disposable copies or use simulated backends. Menu tests open the real bundled menu code with test prerequisites and exit using the platform's quit key. The production launcher has no platform override.

Actual FreeBSD shell behavior, appliance permissions, native account hooks, service reloads, live management access, hardware interfaces, boot persistence and restoration on a particular image require VM testing. A passing `doctor` does not verify any of those operations.

## Reproduce on a development workstation

Use Linux or WSL, a clean Git checkout, POSIX `sh`, Bash, Git, `sha256sum`, Python 3 with `cryptography` and libcrypt, Node.js 20 or newer, and npm. Run as a regular user in the project root. The npm dependency downloads belong on the workstation only. The packaged appliance commands do not use npm.

### Launcher and release checks

```sh
sh -n first30.sh
sh -n platforms/pfsense/pf-start.sh
sh -n platforms/pfsense/lib/menu.sh
sh -n platforms/pfsense/lib/rollback.sh
sh -n platforms/opnsense/first30-opnsense.sh
bash -n platforms/vyos/vy-start.sh
python3 -B -m unittest discover -s tests -v
python3 -B tools/release.py
sh first30.sh verify
```

On ordinary Linux, `sh first30.sh detect` should return a nonzero status with a missing VyOS marker diagnostic. `help`, `version` and `verify` should still work. There is no need to modify host files to simulate an appliance.

### Native suites with simulated host operations

```sh
(cd platforms/pfsense/tests && npm ci --ignore-scripts && npm test)
(cd platforms/opnsense/tests && npm ci --ignore-scripts && npm test)
(cd platforms/opnsense && sha256sum -c SHA256SUMS)
(cd platforms/vyos && sha256sum -c SHA256SUMS)
(cd platforms/vyos && python3 -B tests/check_syntax.py && python3 -B -m unittest discover -s tests -v)
```

Review each command's exit status. The suites include failures deliberately triggered inside test cases. Check their final summaries. The VyOS syntax check avoids writing bytecode to a root-owned checkout.

### Distribution check

1. Use the [release procedure](IMPLEMENTATION.md#build-a-release) to build a tarball into a fresh directory. Build it twice into different directories and compare SHA-256 digests on the same workstation.
2. Extract into a new empty directory. Run `sh first30.sh verify` and `sh first30.sh help`. Check that the three bundled manuals and native entry points are present. No Git directory or dependencies should be necessary.
3. In a throwaway extracted copy only, append a blank line to a guide and rerun `verify`. Expect a hash mismatch naming the changed file. Discard that throwaway copy.
4. Confirm the published commit's root tree matches the tested Git tree. Use the verified archive or checkout for the VM checks below.

## VM acceptance

Test each software image and upgrade separately. Use disposable VMs with spare console access, a separate test client on an isolated LAN and a clean checkpoint. Keep the test router off your home or production LAN. Leave WAN disconnected or use another isolated network. Preserve a known working administrator and a separate native export.

| Check | pfSense | OPNsense | VyOS |
| --- | --- | --- | --- |
| Identification | `pfsense` | `opnsense` | `vyos` |
| Native readiness after `doctor` | Check PHP CLI, inventory and lock errors | `preflight` | `preflight` from operational mode |
| Enter and exit with no menu selection | 0 | Q | 0 |
| Opening inventory | 1 | 1, also creates a backup | 1 |
| Encrypted backup and recovery | 17 | 32 | 16 |
| Native checks | [pfSense](../platforms/pfsense/README.md) | [OPNsense](../platforms/opnsense/VALIDATION.md) | [VyOS](../platforms/vyos/docs/VALIDATION.md) |

1. **Baseline.** Record software build, kit revision, console path, management address, expected routes, clients, DNS answers and service responses. Check two independent administrator logins. Record the original configuration fingerprint privately.
2. **Launch.** Follow [installation](INSTALL.md). Run `verify`, `detect` and `doctor`. Check the exact identifier and native help. Enter the menu and quit without selecting a tool. Confirm no configuration changes or unintended audit occurred.
3. **Install.** Run `install` from a trusted staging folder. Launch the printed absolute path from a different working directory. Verify ownership and permissions. A repeat install to the same version must decline without overwriting the first copy.
4. **Inventory.** Run the opening inventory. Compare users, SSH keys, sessions, service state and rules to the native interface or CLI. Inspect the log viewer or vault. Confirm regular operators cannot read protected backups and report output omits credentials.
5. **Encryption.** Follow [backup and recovery](RECOVERY.md). Verify one encrypted export with the correct passphrase. A wrong passphrase must fail. Verify an off-device round trip. Preview a restore and cancel. Confirm the saved and running configurations remain unchanged.
6. **Recovery rehearsal.** On a separate disposable checkpoint, change one harmless test setting and restore the known-good configuration. Confirm the safety backup was made. Follow the activation instructions for that platform. Recheck a fresh administrator login, routing, DNS and client application responses after activation and again after reboot.
7. **Access tests.** Follow the linked native VM checks with disposable accounts and keys. Confirm a second login and recovery path before any test that could restrict access. Keep the original session open. Check cancellation, operator protection and rollback wherever supported.
8. **Upgrade.** Keep the old version and its state, install a new version separately and verify it can see the same compatible backups. Rehearse returning to the previous launcher after active trials finish. Do not switch versions during a pending change.

### Acceptance record

Record one row per image and keep it with the team's private test evidence. Never attach configuration files, private keys, tokens or passwords to public issue reports.

| Image and build | Unified commit | Native version | Date and operator | Passed checks | Failed checks and rollback | Decision |
| --- | --- | --- | --- | --- | --- | --- |
| pfSense | | | | | | Pending VM validation |
| OPNsense | | | | | | Pending VM validation |
| VyOS | | | | | | Pending VM validation |

Stop on an incorrect platform, missing prerequisite, unexpected write, unrecoverable backup or lost access. Preserve diagnostics privately and return the clone to its checkpoint before investigating.
