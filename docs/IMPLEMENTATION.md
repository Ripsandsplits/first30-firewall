# Implementation and release maintenance

[Home](../README.md) · [Installation](INSTALL.md) · [Operator guide](OPERATIONS.md) · [Tests](VALIDATION.md)

## How a launch works

[First30 Firewall](../first30.sh) is a POSIX shell entry point. It finds its own physical directory and uses absolute paths to run one bundled entry point. The caller can be in any working directory. Keep the launcher and its sibling directories together. Calling the launcher through an isolated symlink is unsupported.

The three toolkits are ordinary files inside this repository. Each platform owns its commands, menu, privilege checks, data formats, locks, confirmations, rollback processes and recovery logic. No submodule, Python environment, PHP runtime from another platform or network fetch is required to choose a toolkit.

| File or folder | Responsibility |
| --- | --- |
| [first30.sh](../first30.sh) | Offline commands, platform selection, checks, optional install and handoff |
| [platforms.lock.json](../platforms.lock.json) | Repository URL, version, exact commit and Git tree for each snapshot |
| [platforms/pfsense](../platforms/pfsense/) | Shell menu, PHP modules, lock and management watchdog |
| [platforms/opnsense](../platforms/opnsense/) | Shell menu, embedded native PHP adapter and vault workflow |
| [platforms/vyos](../platforms/vyos/) | Bash entry point, isolated system Python and VyOS configuration adapter |
| [SHA256SUMS](../SHA256SUMS) | SHA-256 of each distributed file except the index itself |
| [tests/test_launcher.py](../tests/test_launcher.py) | Synthetic appliance detection, handoff, terminal and install tests |
| [tools/release.py](../tools/release.py) | Workstation-only verification and archive builder |

## Platform selection

`detect` checks `uname -s` and the following local markers. It outputs one lower-case identifier. It never sources operating system metadata or reads configuration contents. A hostname, environment variable or argument cannot force an adapter.

| Identifier | Kernel | Required markers | Selected interpreter and script |
| --- | --- | --- | --- |
| `pfsense` | FreeBSD | Files `/etc/inc/pfsense-utils.inc` and `/etc/inc/config.inc` | `/bin/sh` → `pf-start.sh` |
| `opnsense` | FreeBSD | Files `/usr/local/opnsense/version/core` and `/usr/local/etc/inc/config.inc` | `/bin/sh` → `first30-opnsense.sh` |
| `vyos` | Linux | Executable `/bin/cli-shell-api` and directories `/config` and `/usr/libexec/vyos` | `/bin/bash` → `vy-start.sh` |

FreeBSD with both pfSense markers and the OPNsense core marker stops as ambiguous. An incomplete OPNsense installation, a generic Linux host and other unrecognized systems also stop. Inspect the native installation if a marker is missing. Avoid creating files to bypass these checks.

`doctor` checks the interpreter, the package index and the presence of platform prerequisites. On pfSense these include the PHP CLI, PHP configuration, `lockf` and `/conf/config.xml`. On OPNsense these include the PHP CLI and `/conf/config.xml`. On VyOS these include system Python and `/config/config.boot`. An unprivileged UID produces an informational message. Some paths may require a privileged shell to inspect. Native preflight, API compatibility, cryptographic support and live traffic still require separate testing.

## Command contract

1. `help`, `-h`, `--help`, `version`, `--version` and `verify` run locally without detection. Use `detect`, `doctor` and `install` on the target. These commands accept no additional arguments.
2. An empty invocation becomes `menu`. A menu requires an interactive input and output terminal, UID 0 and no extra arguments. A redirected empty invocation exits before an audit can run. Explicit native commands retain their platform's access checks.
3. On OPNsense, `audit` becomes `recon` with no additional flags. On pfSense and VyOS it forwards `audit` and its arguments. For inventory plus backup on OPNsense, use menu 1 or native `all`.
4. For a reserved name use `native COMMAND [ARGS...]`. For example, `native help` shows the platform help. The menu terminal checks still apply to `native menu`. Other commands pass through by name. Consult the selected platform's guide before using write operations.
5. The launcher sets a known search path, private creation mask and clears shell startup variables and the OPNsense clean-environment flag. It keeps the caller's current directory, SSH context and terminal. The OPNsense wrapper then applies its own environment allowlist. The VyOS wrapper starts `/usr/bin/python3 -I -B`.
6. The launcher uses `exec` and quoted positional arguments. It does not parse flags with `eval`, pipe the menu, collect secrets, add an apply flag or intercept JSON. Native exit status and signals go directly to the caller.

Launcher success returns 0. Usage errors return 2. Platform, terminal, permission and validation refusals normally return 1. An operating system command or the selected toolkit can return its own nonzero status. Inspect the diagnostic before retrying.

## Trust, storage and installation

Run privileged commands only from files and parent directories controlled by trusted administrators. The SHA-256 list detects transfer damage and incomplete packages. Anyone who can replace the launcher and its checksum list can change both. Check the Git origin and commit independently before trusting the package. Run `verify` again after moving files. Normal command dispatch checks the selected entry point and interpreter without hashing the entire package.

`install` requires UID 0, an existing real parent directory and a new version path. It uses `/root` on FreeBSD and `/config/scripts` on VyOS. The installer performs the following steps.

1. Verify a regular `SHA256SUMS`, the expected file count and all four launchers. Reject duplicate paths, absolute paths, traversal, unexpected names, symlink components, unreadable files and digest mismatches.
2. Create `first30-firewall-1.0.0` with mode `0700` and place a temporary `.installing` marker inside. A marked copy refuses normal startup.
3. Copy the index and only verified files, checking source hashes again as they are copied. Directories and the four launchers are private to the installing account with mode `0700`. Other files use `0600`. Unindexed files are ignored.
4. Verify the installed copy, remove the marker and print the launch commands. An interrupted installation may leave an incomplete directory. Keep the old version available until the new one passes validation.

Installation never modifies native router configuration or schedules automatic execution. Backups, journals and locks remain in the [native locations](RECOVERY.md#storage). Existing standalone and unified copies may share these resources. Run one operation at a time. Keep old code available throughout pending management trials. Configuration restore remains platform-specific.

## Update a bundled platform

Each row of [platforms.lock.json](../platforms.lock.json) records the exact upstream Git commit and root tree. Each directory under `platforms/` matches that tree including executable bits. The unified repository never follows upstream automatically. Use a clean development checkout on a workstation.

1. Start a review branch. Fetch the trusted upstream and identify the exact revision. For example, to inspect pfSense, use the commands below.
2. Verify the commit against the intended upstream change. Review the diff, dependencies, notices and release notes. In a disposable clean worktree replace just the selected platform directory with the full tracked snapshot of that revision. Include dotfiles and executable modes. Remove files deleted upstream. Keep local backups, generated dependencies and source Git metadata out of the snapshot.
3. Update the matching lock entry's repository, version, commit and tree. Stage the directory and confirm `git write-tree --prefix=platforms/pfsense/` matches the reviewed tree. A Git commit ID and a Git tree ID are different.
4. Review menu numbers, runtime paths, dependencies, preflight, entry point arguments and recovery compatibility. Update the launcher, tests and all affected manuals. Bump `release` in `first30.sh` and update the versioned paths in the documentation when shipping changed files.
5. Run the [validation suite](VALIDATION.md), refresh the index, inspect staged changes and rehearse on the affected image. Publish only the reviewed tree. Changes to a standalone repository require a separate update here.

```sh
git fetch https://github.com/Ripsandsplits/First30-pfSense.git main
git rev-parse FETCH_HEAD
git rev-parse 'FETCH_HEAD^{tree}'
git diff --stat HEAD:platforms/pfsense 'FETCH_HEAD^{tree}'
```

## Build a release

Use Git and Python 3 on a workstation. Stage only reviewed files. The build tool checks staged Git trees and compares working bytes with staged blobs. It refuses unreviewed changes to distributed inputs. A downloaded source archive can run the launcher and `verify`, while rebuilding the release requires a Git checkout.

```sh
git add first30.sh README.md docs tests tools platforms.lock.json platforms
git diff --cached --stat
python3 -B tools/release.py --write
git add first30.sh SHA256SUMS
python3 -B tools/release.py
sh first30.sh verify
python3 -B tools/release.py --archive ../dist
```

`--write` synchronizes the file count and root checksum index. `--archive` creates a sorted, versioned tarball with fixed timestamps and refuses to overwrite an existing file. Use a fresh output folder for a repeat build. Extract it in a separate directory and run `sh first30.sh verify` inside the extracted folder. GitHub-generated archives may have a different outer folder and compressed digest. Compare their extracted files against the same index.

## Native references

- Netgate · [Console menu](https://docs.netgate.com/pfsense/en/latest/config/console-menu.html) and [XML configuration](https://docs.netgate.com/pfsense/en/latest/config/xml-configuration-file.html)
- OPNsense · [Configuration backups](https://docs.opnsense.org/manual/backups.html) and [bundled source notices](../platforms/opnsense/UPSTREAM-NOTICES.md)
- VyOS · [CLI](https://docs.vyos.io/en/rolling/cli.html), [command scripting](https://docs.vyos.io/en/rolling/automation/command-scripting.html) and [adapter references](../platforms/vyos/docs/SOURCES.md)
