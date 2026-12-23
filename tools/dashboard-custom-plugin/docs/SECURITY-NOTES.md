# Security notes

The hook runs as root from dnf. What it relies on, and what it does not give you:

* **Integrity, not authenticity.** The `.sha256` files only detect damage. A person who can change the bundle can
  change the zip and its checksum together. Compare the SHA-256 printed by `install-all.sh` with a value you got
  by another way. Signing the builds (for example with minisign or gpg) is not done yet.
* **The store and the settings file must belong to root** and not be writable by group or others; otherwise the hook
  refuses to run. Settings that are wrong (`COMPAT` not warn/strict/off, empty `MARKER`, relative or `/` for
  `STORE`/`DASH_DIR`) stop the hook: nothing is applied.
* **Archives** with symbolic links, absolute paths or `..` are refused before extraction.
* **Rollback**: before any change the standard plugin is copied to `/var/lib/ciscat-dashboard-plugin/backup`
  (root only, the three newest are kept). After the change the service must stay active for 45 seconds
  (`CISCAT_DP_WAIT`), otherwise the standard plugin is put back. The wait checks the service state only, not an
  HTTP answer.
* One run at a time (`flock`).
* Known limits: no signature check; a compat build is not run through the platform's plugin tool (its manifest is
  rewritten); the fingerprint of the standard plugin compares files of the package with a self-built plugin and was
  not checked against every official RPM.
