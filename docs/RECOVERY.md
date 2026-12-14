# Backup and recovery quick reference

[Home](../README.md) · [Operations](OPERATIONS.md) · [VM acceptance](VALIDATION.md#vm-acceptance)

The same launcher works on all three appliances. **Use a trusted backup from the same appliance and compatible release.** An encrypted pfSense XML file cannot restore an OPNsense or VyOS router.

## Storage

| Platform and complete guide | Menu | Existing toolkit state | Default encrypted and decrypted exports |
| --- | --- | --- | --- |
| [pfSense](../platforms/pfsense/RECOVERY.md) | 17 | `/conf/pf-start/` | `/conf/pf-start/recovery/` |
| [OPNsense](../platforms/opnsense/RECOVERY.md) | 32 | `/root/bk-opnsense/` | `/root/bk-opnsense/recovery/` |
| [VyOS](../platforms/vyos/RECOVERY.md) | 16 | `/config/first30-vyos/` | `/config/first30-vyos/backups/recovery/` |

A custom OPNsense `VAULT` changes both locations. Use the same vault when switching from a standalone installation. A toolkit upgrade does not relocate or delete the original backups. Keep sensitive files outside your Git checkout.

## Create and verify

1. Open the recovery menu for the detected appliance.
2. Select **1** to encrypt the current saved configuration, or **2** to encrypt a numbered existing backup. On VyOS, `saved.boot` is the saved configuration and `running.boot` can include unsaved changes.
3. Enter and repeat a unique backup passphrase. Use 12–512 bytes on one line and keep it in a separate password manager. There is no passphrase reset.
4. Record the device, release, UTC filename and purpose. Reopen the menu and choose **3** to verify the selected file. An encrypted file uses the `.f30` extension. Confirm the expected configuration summary.
5. Copy the verified encrypted file off the appliance using an approved secure transfer method. Preserve the original filename. After transfer, compare the source and destination file digests.

Encryption uses AES-256-GCM with a per-file salt and authenticated blocks. Encryption is opt-in. **Existing plaintext originals, automatic safety backups and OS credential references stay private on disk.** A verified tag establishes integrity under the passphrase. It cannot establish that the original router was clean or that the backup contains a safe policy.

## Bring back an offline file

Open the recovery submenu and enter 3 once if the recovery directory does not exist yet. Transfer the encrypted file back to that directory. Keep its exact name, root ownership, file mode `0600` and directory mode `0700`. Avoid symbolic links or hard links. Verify with 3 before deciding whether to restore.

Choose **4** and type `DECRYPT` if you need a separate private plaintext file for inspection or native recovery. This does not apply the configuration. Protect and retire the plaintext copy according to your retention policy. On OPNsense the decrypted ordinary archive and firewall JSON can also be selected in **19** and **27** respectively.

## Full configuration restore

Use a console and take a checkpoint. Stop concurrent edits, finish any management trial, check the recovery credentials and review the target on a disposable clone. A restore may reinstate earlier passwords, SSH keys, startup commands and firewall policy.

1. Select **5**, then the intended plaintext or encrypted configuration. Enter the backup passphrase when prompted.
2. Inspect the fingerprint, user and interface counts and changed sections. If anything is unclear, cancel. Use option 4 to review the full file privately.
3. Only when ready, type the exact `RESTORE` phrase displayed. The kit makes a fresh private safety backup before attempting the write. Keep its path available.
4. Follow the platform-specific activation steps below. Check a fresh administrator login, DNS, routing, firewall policy and representative client applications.

| Platform | When the change takes effect |
| --- | --- |
| pfSense | The kit validates and replaces saved XML and clears the configuration cache. Verify the save, then plan a separate console reboot. |
| OPNsense | The native restore writes saved XML. Verify the save, then plan a separate console reboot. |
| VyOS | The kit loads a native candidate, checks it against the preview, commits and saves immediately. SSH and routing can change during commit. No rollback timer starts automatically. |

If the operation fails, preserve the safety copy and the console. Determine what was written before rebooting or attempting another restore. A VyOS commit can succeed even if save fails. On pfSense and OPNsense a later service reload can pick up saved changes before reboot. Use the platform guide linked above for manual recovery. A configuration backup does not replace a full VM snapshot or system image.
