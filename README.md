# First30 Firewall

One launcher for **pfSense, OPNsense and VyOS**. The repository contains all three toolkits, their menus, recovery helpers, manuals and tests. A single clone or archive works offline. No submodules, package installation or connection to GitHub is required on the appliance.

**Unified release 1.0.0** · [Install or update](docs/INSTALL.md) · [Menu reference](docs/OPERATIONS.md) · [Recover a backup](docs/RECOVERY.md) · [Implementation](docs/IMPLEMENTATION.md) · [Validation](docs/VALIDATION.md)

## Start here

Use a disposable VM for the first run. Keep its hypervisor console open. Take a VM checkpoint and export a native backup before making changes.

From a trusted shell with Git available, download the complete folder.

```sh
git clone --depth 1 https://github.com/Ripsandsplits/first30-firewall.git
cd first30-firewall
sh first30.sh verify
sh first30.sh detect
sh first30.sh doctor
```

Use **[Download ZIP](https://github.com/Ripsandsplits/first30-firewall/archive/refs/heads/main.zip)** or **[Download tar.gz](https://github.com/Ripsandsplits/first30-firewall/archive/refs/heads/main.tar.gz)** if the firewall lacks Git, DNS or internet access. The [installation guide](docs/INSTALL.md) includes Windows PowerShell transfer instructions.

Open the menu from a trusted copy. Select the command for your appliance.

| Appliance | Run from the extracted folder | Bundled version | Opening inventory | Backup recovery | Exit |
| --- | --- | --- | --- | --- | --- |
| pfSense | `sh first30.sh` as root | [0.7.0](platforms/pfsense/README.md) | 1 | 17 | 0 |
| OPNsense | `sh first30.sh` as root | [1.2.0](platforms/opnsense/README.md) | 1 | 32 | Q |
| VyOS | `sudo sh ./first30.sh` in operational mode | [0.3.0](platforms/vyos/README.md) | 1 | 16 | 0 |

The launcher selects the native menu automatically. **Read the displayed menu before entering a number.** For example, 13 reboots pfSense or VyOS after confirmation and changes runtime SSH policy on OPNsense. Existing state directories and backup formats stay in use. No migration is required.

For a persistent, private copy, run `sh first30.sh install` as root or `sudo sh ./first30.sh install` on VyOS. The installer prints the resulting launch command. It creates a fresh versioned directory, preserves existing installations and adds no startup job.

## Commands

| Command in the project folder | Purpose |
| --- | --- |
| `sh first30.sh help` | Offline quick reference |
| `sh first30.sh version` | Unified release |
| `sh first30.sh verify` | Check the SHA-256 list for the entire distribution |
| `sh first30.sh detect` | Print the detected platform name |
| `sh first30.sh doctor` | Check local files, executables and package integrity without loading router settings |
| `sh first30.sh menu` | Open the detected menu in an interactive terminal |
| `sh first30.sh audit` | Run the native audit on pfSense or VyOS, or inventory with `recon` on OPNsense |
| `sh first30.sh native help` | Show the detected platform's command reference |
| `sh first30.sh COMMAND [ARGS...]` | Pass through the native command and its flags |

Use `sudo` for administrative operations on VyOS. A redirected invocation without a command stops before running a tool. When logging an audit, request `audit` explicitly. OPNsense menu 1 runs both inventory and backup. Its direct `backup` command writes files immediately.

## Recovery and testing

To create an encrypted copy, open the recovery menu above and choose **1**. Reopen it and choose **3** to verify the file. Encryption is optional. Original files and automatic safety backups remain in plaintext. Restoring a configuration can change credentials, rules and connectivity. Keep a second login and console available.

The combined launcher and the platform suites have been exercised on a workstation. Native firewall actions were simulated. [Run the VM acceptance checks](docs/VALIDATION.md#vm-acceptance) before relying on the toolkit on a live network.

## Documentation

| Need | Guide |
| --- | --- |
| Download, install, update, troubleshoot or retire a copy | [Installation and maintenance](docs/INSTALL.md) |
| Choose tools, compare menu numbers, handle logs and preserve access | [Operations](docs/OPERATIONS.md) |
| Encrypt, export, import, verify or restore a backup | [Recovery](docs/RECOVERY.md) |
| Understand detection, forwarding, packaging and updating a platform | [Implementation and maintenance](docs/IMPLEMENTATION.md) |
| Reproduce the checks and validate a new VM image | [Validation](docs/VALIDATION.md) |
| Original pfSense manual | [Commands and workflows](platforms/pfsense/README.md) · [Recovery](platforms/pfsense/RECOVERY.md) |
| Original OPNsense manual | [Usage and menu](platforms/opnsense/first30-opnsense-usage.md) · [Recovery](platforms/opnsense/RECOVERY.md) · [Notices](platforms/opnsense/UPSTREAM-NOTICES.md) |
| Original VyOS manual | [Commands and workflows](platforms/vyos/README.md) · [Recovery](platforms/vyos/RECOVERY.md) · [Build compatibility](platforms/vyos/docs/COMPATIBILITY.md) |

The original guides also describe standalone installation. For this repository, use the unified steps above and keep the entire folder together. [Pinned source revisions](platforms.lock.json) identify the three included snapshots.
