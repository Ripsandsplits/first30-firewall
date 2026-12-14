# Install and maintain First30 Firewall

[Home](../README.md) · [Operations](OPERATIONS.md) · [Recovery](RECOVERY.md) · [Validation](VALIDATION.md)

## Before starting

1. Use only an appliance you administer. Start on a clone with the same software release, interface names and console access as the target.
2. Take a checkpoint and a native configuration export. Keep a second administrator login available. Check disk space with `df -h`, especially before OPNsense archives.
3. Obtain the files from the [project repository](https://github.com/Ripsandsplits/first30-firewall) or a trusted offline copy. Review privileged code before running it. Keep the source and its parent directory under trusted administrator control.
4. Use an installed system. For pfSense or OPNsense open a root shell from the console menu, normally **8**. On VyOS use an administrator's **operational mode** prompt. Complete or discard any pending configuration work through the native CLI first.

| Platform | Runtime | Installed launcher for this release |
| --- | --- | --- |
| pfSense | FreeBSD `sh`, pfSense PHP CLI, native libraries and `lockf` | `/root/first30-firewall-1.0.0/first30.sh` |
| OPNsense | FreeBSD `sh`, OPNsense PHP CLI and native libraries | `/root/first30-firewall-1.0.0/first30.sh` |
| VyOS | Linux `sh`, Bash, system Python 3, libcrypt and VyOS APIs | `/config/scripts/first30-firewall-1.0.0/first30.sh` |

The launcher selects the interpreter. Use `sh first30.sh` even on VyOS. The inner `vy-start.sh` runs under Bash. Encrypted recovery requires AES-GCM support in PHP OpenSSL on the FreeBSD appliances or the system Python `cryptography` module on VyOS. The free-standing PHP and Python dependencies from other platforms are never required to run your platform's menu.

## Get the files

Choose one download method. None of the steps installs software on the firewall.

### Option A · Git on the appliance

For pfSense or OPNsense, from the root shell, run the following commands.

```sh
cd /root
git clone --depth 1 https://github.com/Ripsandsplits/first30-firewall.git
cd first30-firewall
```

For VyOS, use your normal administrator account for Git.

```sh
cd ~
git clone --depth 1 https://github.com/Ripsandsplits/first30-firewall.git
cd first30-firewall
```

If the directory is already a clone, follow [Updates](#updates) below. If Git is unavailable or GitHub does not resolve, use the offline transfer.

### Option B · Download on Windows and transfer the archive

This route needs no internet access on the appliance. In PowerShell on your workstation, run the following commands.

```powershell
$Repo = 'https://github.com/Ripsandsplits/first30-firewall'
Invoke-WebRequest -Uri "$Repo/archive/refs/heads/main.tar.gz" -OutFile .\first30-firewall.tar.gz
Get-FileHash .\first30-firewall.tar.gz -Algorithm SHA256
tar -tzf .\first30-firewall.tar.gz | Select-Object -First 8
```

Use an existing approved transfer channel. If SSH file transfers are already enabled, replace the example address and account with your actual administrator and management IP. Confirm the host key before transferring. Use **one** of the following commands.

```powershell
scp .\first30-firewall.tar.gz admin@192.0.2.1:first30-firewall.tar.gz
scp .\first30-firewall.tar.gz root@192.0.2.1:first30-firewall.tar.gz
scp .\first30-firewall.tar.gz vyos@192.0.2.1:first30-firewall.tar.gz
```

These examples use the remote account's home directory. Use local console media or a permitted transfer method if the appliance disallows SCP or direct root access. There is no need to expose SSH to the WAN.

On pfSense or OPNsense use `sha256 -q ~/first30-firewall.tar.gz`. On VyOS use `sha256sum ~/first30-firewall.tar.gz`. Compare the digest to the PowerShell result. A matching checksum detects transfer damage. Establish trust in the source separately.

Extract into a fresh folder. The following commands work with the GitHub archive of **main**.

```sh
cd ~
mkdir -m 700 first30-stage
cd first30-stage
tar -xzf ../first30-firewall.tar.gz
cd first30-firewall-main
```

If the staging folder exists, use a new name. For a pinned commit archive, substitute the top-level folder shown by `tar -tzf`. A ZIP from GitHub also works when extracted completely, including dotfiles. Keep LF line endings. Copying only the launcher or moving files with a text-mode transfer breaks verification.

## Check the package

From the directory containing `first30.sh`, run these commands one at a time.

```sh
sh first30.sh version
sh first30.sh verify
sh first30.sh detect
sh first30.sh doctor
```

Expect `First30 Firewall 1.0.0`, successful verification, exactly one of `pfsense`, `opnsense` or `vyos`, and a table of prerequisites. The first two commands also work off the appliance with a POSIX shell and SHA-256 utility. Stop if detection is incorrect or a file fails verification. Doctor checks local prerequisites only. It never logs in, contacts the network, executes a configuration transaction or reads credential contents.

## Run in place or install a private copy

A complete trusted checkout is portable. Run `sh first30.sh` from a root shell on FreeBSD, or `sudo sh ./first30.sh` on VyOS. Avoid running a user-writable checkout as root on a shared device. A private installation is recommended.

### pfSense and OPNsense

```sh
sh first30.sh install
sh /root/first30-firewall-1.0.0/first30.sh doctor
sh /root/first30-firewall-1.0.0/first30.sh
```

On OPNsense also run `sh /root/first30-firewall-1.0.0/first30.sh preflight` before using write operations. Expect native API checks and a private vault. On pfSense use menu 1 to review the first inventory and its protected backup.

### VyOS

```bash
sudo sh ./first30.sh install
sudo sh /config/scripts/first30-firewall-1.0.0/first30.sh doctor
sudo sh /config/scripts/first30-firewall-1.0.0/first30.sh preflight
sudo sh /config/scripts/first30-firewall-1.0.0/first30.sh
```

The version directory is private. With a normal VyOS account, run the absolute path through `sudo` from operational mode. If preflight flags an unsupported API, review the [build guidance](../platforms/vyos/docs/COMPATIBILITY.md). The launcher checks platform markers and the native adapter checks capabilities on the installed image.

### Installation behavior

The installer requires UID 0 and an existing installation parent. It verifies the source and copies only indexed regular files into a fresh private directory. It checks the installed copy before marking it ready. It skips Git metadata, local logs, credentials, package caches and other unlisted files. Existing destination directories are never overwritten. No service, startup job, firewall rule, Python package or PHP package is installed. Preserve a separate copy off the appliance, especially before upgrades or reinstallation.

## Updates

1. Complete any pending management trial first. A rollback watchdog may depend on files in the current version directory. Stop other edits and retain the previous kit until verification succeeds.
2. From the original **source clone** and its owning account, inspect the remote and ensure the checkout is clean. Use the unified repository as origin.
3. Run the commands below. For offline use, transfer the new archive into a separate staging folder instead.
4. Run the new version's install command. A different release creates another version directory. The installer prints the exact new command. If a directory for the same version already exists, verify it or run from a separate protected folder. Never merge two release trees by copying over one another.
5. Run doctor, the appropriate native preflight and the [VM checks](VALIDATION.md#vm-acceptance) before switching operators to the new path.

```sh
git remote -v
git status --short
git pull --ff-only origin main
sh first30.sh version
sh first30.sh verify
sh first30.sh doctor
```

The three original repositories stay independent. Updating one of those clones cannot update this package. Updating the unified source clone does not modify an installed copy.

## Rollback and retirement

To roll back the **toolkit**, use a previous verified version directory after all active operations have finished. To roll back **router configuration**, follow [Recovery](RECOVERY.md). These are independent operations.

To retire the toolkit, confirm the full directory path, check that no management watchdog or session still depends on it, and remove just the selected version directory using your normal administrative file controls. Preserve the [state directories](RECOVERY.md#storage) and any evidence required by your retention policy. No service needs to be uninstalled.

## Troubleshooting

| Symptom | Next check |
| --- | --- |
| Git cannot resolve github.com | Use the Windows download method while reviewing WAN and DNS separately. |
| Verification reports a missing or linked file | Re-extract the complete archive with dotfiles. Keep the same tree structure and line endings. |
| Incorrect or conflicting platform markers | Run `uname -s` and review the [marker table](IMPLEMENTATION.md#platform-selection). Stop and inspect the installation. |
| Linux detected without VyOS markers | Run the launcher on the installed router, outside containers, live media or your workstation. |
| The menu needs an interactive terminal | Open the VM console or an SSH session with a terminal. For redirected output, request a specific command. |
| Permission denied entering the installed VyOS directory | Use `sudo sh /config/scripts/first30-firewall-1.0.0/first30.sh` from your home directory. |
| PHP or a native helper is missing | Check the selected image. Use its supported installation or repair process, and avoid adding unrelated distribution packages. |
| A previous installation did not finish | Inspect free space, the source checksum and the incomplete target. Retain evidence and stage a fresh verified copy. |
| A tool reports a pending management trial | Use menu 10 on pfSense or VyOS to check the trial before taking further action. |
| The menu still looks like an older version | Compare the launch path, unified version and platform version. Replace the complete installed copy through the update procedure. |
