# Sources and notices

## Input artifact

This port was made from the user's saved `first30-pfsense.sh` version 1.0.0, SHA-256:

```text
61e8924871b6d49797ae08430f9958ed1a04562a0033931d1548fb4138ad04ac
```

The original artifact is not replaced. The new OPNsense script has its own filename, vault default, and firewall-snapshot schema.

## Access review for version 1.1.0

The input was `first30-opnsense.sh` 1.0.0, SHA256 `72b243486227af156593e43dbfa19fd19a2b1f2024dbdb35c21b6b49836c970b`. The additions follow OPNsense's [user management documentation](https://docs.opnsense.org/manual/users.html) and [core commit 218c59f0](https://github.com/opnsense/core/commit/218c59f0984fc8adeffa9ed6ba746ea4c5360700), dated December 11, 2026.

| Reference | What the kit uses |
| --- | --- |
| [auth.inc](https://github.com/opnsense/core/blob/218c59f0984fc8adeffa9ed6ba746ea4c5360700/src/etc/inc/auth.inc) | Shell policy, account locking and live key formatting |
| [User.xml](https://github.com/opnsense/core/blob/218c59f0984fc8adeffa9ed6ba746ea4c5360700/src/opnsense/mvc/app/models/OPNsense/Auth/User.xml) and [StoreB64Field.php](https://github.com/opnsense/core/blob/218c59f0984fc8adeffa9ed6ba746ea4c5360700/src/opnsense/mvc/app/models/OPNsense/Auth/FieldTypes/StoreB64Field.php) | Disabled flag, shell settings and authorized key encoding |
| [Local.php](https://github.com/opnsense/core/blob/218c59f0984fc8adeffa9ed6ba746ea4c5360700/src/opnsense/mvc/app/library/OPNsense/Auth/Local.php) | Account expiry and disabled policy |
| [config.inc](https://github.com/opnsense/core/blob/218c59f0984fc8adeffa9ed6ba746ea4c5360700/src/etc/inc/config.inc) and [Config.php](https://github.com/opnsense/core/blob/218c59f0984fc8adeffa9ed6ba746ea4c5360700/src/opnsense/mvc/app/library/OPNsense/Core/Config.php) | XML conversion, native lock, save and reload |
| [sync_user.php](https://github.com/opnsense/core/blob/218c59f0984fc8adeffa9ed6ba746ea4c5360700/src/opnsense/scripts/auth/sync_user.php) | Native identity range, shell handling and the user-change event |
| [Hasync.xml](https://github.com/opnsense/core/blob/218c59f0984fc8adeffa9ed6ba746ea4c5360700/src/opnsense/mvc/app/models/OPNsense/Core/Hasync.xml) and [administration settings](https://github.com/opnsense/core/blob/218c59f0984fc8adeffa9ed6ba746ea4c5360700/src/www/system_advanced_admin.php) | Peer settings and GUI authentication selection |

The additional test fixtures under `tests/upstream` retain the original license headers. `access-auth.php` puts the original `local_user_set` body into a test namespace. `access-config.php` includes the original `listtags`, `parse_config` and `write_config` functions. `access-xml.php` wraps the original XML conversion, validity and formatting methods in a test trait. See `PROVENANCE.json` for checksums. All command execution and account database writes in these fixtures are simulated. The firewall uses its own installed OPNsense libraries.

## Earlier OPNsense references retained from version 1.0.0

Repository: [opnsense/core](https://github.com/opnsense/core)  
Pinned revision: [`906d6da2c70c6dc59660fba52ac00fb5a7036ef5`](https://github.com/opnsense/core/commit/906d6da2c70c6dc59660fba52ac00fb5a7036ef5)  
Upstream commit date: November 21, 2026, 19:38:31 UTC.

These are code/API references, not a promise that every release exposes identical behavior. Native preflight and VM acceptance remain required.

| Source | Relevant implementation detail |
| --- | --- |
| [config.inc](https://github.com/opnsense/core/blob/906d6da2c70c6dc59660fba52ac00fb5a7036ef5/src/etc/inc/config.inc) | `parse_config`, native configuration saves, failure returns, and global configuration handling |
| [Core/Config.php](https://github.com/opnsense/core/blob/906d6da2c70c6dc59660fba52ac00fb5a7036ef5/src/opnsense/mvc/app/library/OPNsense/Core/Config.php) | Native configuration locking, serialization, saving, revisions, and unlock behavior |
| [auth.inc](https://github.com/opnsense/core/blob/906d6da2c70c6dc59660fba52ac00fb5a7036ef5/src/etc/inc/auth.inc) | Saved passwords, per-user regeneration, group handling, privilege review, and integrated OS authentication |
| [Auth/User.xml](https://github.com/opnsense/core/blob/906d6da2c70c6dc59660fba52ac00fb5a7036ef5/src/opnsense/mvc/app/models/OPNsense/Auth/User.xml) | Current saved user model fields |
| [util.inc](https://github.com/opnsense/core/blob/906d6da2c70c6dc59660fba52ac00fb5a7036ef5/src/etc/inc/util.inc) | Native service inventory, exact-instance resolution, restart handlers, and status |
| [filter.inc](https://github.com/opnsense/core/blob/906d6da2c70c6dc59660fba52ac00fb5a7036ef5/src/etc/inc/filter.inc) | `filter_configure_sync($verbose, $load_aliases)` and native ruleset load/error path |
| [filter.lib.inc](https://github.com/opnsense/core/blob/906d6da2c70c6dc59660fba52ac00fb5a7036ef5/src/etc/inc/filter.lib.inc) | Coexistence of legacy rules and current models; assignment of legacy rule-hash labels |
| [Firewall/Util.php](https://github.com/opnsense/core/blob/906d6da2c70c6dc59660fba52ac00fb5a7036ef5/src/opnsense/mvc/app/library/OPNsense/Firewall/Util.php) | Native rule hashing and address/port validation used by rule rendering |
| [Firewall/Rule.php](https://github.com/opnsense/core/blob/906d6da2c70c6dc59660fba52ac00fb5a7036ef5/src/opnsense/mvc/app/library/OPNsense/Firewall/Rule.php) | PF rule address/interface parsing |
| [Firewall/FilterRule.php](https://github.com/opnsense/core/blob/906d6da2c70c6dc59660fba52ac00fb5a7036ef5/src/opnsense/mvc/app/library/OPNsense/Firewall/FilterRule.php) | Native floating/quick/log filter-rule rendering |
| [plugins.inc.d/webgui.inc](https://github.com/opnsense/core/blob/906d6da2c70c6dc59660fba52ac00fb5a7036ef5/src/etc/inc/plugins.inc.d/webgui.inc) | Native lighttpd web GUI service behavior |
| [plugins.inc.d/openssh.inc](https://github.com/opnsense/core/blob/906d6da2c70c6dc59660fba52ac00fb5a7036ef5/src/etc/inc/plugins.inc.d/openssh.inc) | Native OpenSSH service behavior |
| [Backend/configd documentation](https://docs.opnsense.org/development/backend/configd.html) | Backend actions and execution model |

## Redistributed test fixtures

The files below are **test-only**; they are not installed on the firewall or substituted for its native libraries:

- `tests/upstream/Util.php`, `Rule.php`, and `FilterRule.php`: copies from the pinned OPNsense core revision.
- `tests/upstream/auth-review-functions.php`: original copyright/license header and selected unchanged function bodies from the pinned `auth.inc`: indexes, user/group lookup, effective privileges/group membership, and administrator review.
- `tests/upstream/PROVENANCE.json`: upstream revision/date and fixture checksums.

The PHP fixtures retain their original copyright statements, redistribution conditions, and warranty disclaimers. Consult each file's header for the exact applicable notice. Copyright holders include Deciso B.V. and the contributors credited in `auth.inc`; no endorsement by OPNsense or those contributors is implied.

The shell script calls the installed OPNsense libraries. The adapter does not copy the complete native configuration, account mutation, filter application, or service implementations into the operational artifact.

## Workstation dependencies

The private test project declares `@php-wasm/node` and `@php-wasm/universal` 3.1.64. Dependencies are downloaded by npm when running tests and are not bundled in this package. Their own licenses and notices apply. They are not required to run the operational script on OPNsense.
