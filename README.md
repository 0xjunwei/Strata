# <img src="strata/static/strata.svg" alt="" width="34"> STRATA

**Digital Forensics Workbench** · Windows, Linux and macOS

STRATA brings filesystem and browser history, Windows event logs, Registry artifacts, network activity and memory observations into a local timeline. Start with an E01, raw disk, VMDK, supported single-disk ZIP or extracted folder. Add Volatility CSV exports for memory analysis. Keep each source system and volume in a separate case.

[Try the demo](#try-the-demo) · [Browser history](#follow-a-download-through-browser-history) · [Download origin](#check-the-origin-of-a-downloaded-file) · [Compare program evidence](#compare-program-evidence) · [Scheduled tasks](#compare-scheduled-tasks) · [Event coverage](#review-windows-log-coverage) · [Computer names](#review-computer-names) · [Boot activity](#check-boot-activity) · [Logon sessions](#review-logon-sessions) · [Clock changes](#check-clock-changes) · [Follow evidence across cases](#explore-relationships) · [Trace a process](#trace-a-process) · [PID history](#compare-pid-history) · [Compare remote sessions](#compare-remote-sessions) · [Read the Registry](#review-registry-configuration) · [Build from source](#first-time-setup-for-a-new-checkout)

![STRATA file history showing a spreadsheet renamed and later moved with its parent folder in the synthetic case](docs/workbench.png)

This is an early investigative aid. Validate important findings against the original artifacts. Keep your evidence on read-only media, work from a verified copy and use an isolated environment for untrusted files. The parser process has the same permissions as the account running it.

## Review Linux and macOS evidence in the development checkout

| Workflow | Windows | Linux | macOS |
| --- | --- | --- | --- |
| Extracted observations | Event logs, Registry, browser and filesystem artifacts | Authentication, login accounting, services, cron and dpkg history | Safari visits, launch agents, daemons, quarantine and install history |
| Disk volumes | NTFS, optional historical views | Allocated ext4 entries and selected artifacts | Current unencrypted, unsealed APFS trees and selected artifacts |
| Memory | Minidump, x64 complete and bitmap dump maps, selected Volatility 3 CSVs including modules and optional offline runner | Flat RAM, LiME v1, ELF32 and ELF64 core banners, optional Linux pslist and lsmod, sockstat CSVs | Flat RAM and Mach-O core banners, optional Mac pslist and lsmod, netstat CSVs |
| Review and export | Timeline, findings, CSV and JSON | Same for supported records | Same for supported records |

Tests use generated fixtures. The platform columns describe evidence formats. Running the workbench on a given operating system does not establish support for all its artifacts.

Choose **New case → Artifact folder**. Preserve the paths below relative to the selected folder. Inspect **Evidence coverage** for hashes, unreadable records and omitted data. Select a source under **Case timeline** to see all its records. In **Combined timeline → Investigation**, choose Linux or macOS. Leave the value blank for the inventory or type the exact recorded value, including case. Expand **Source and verification** before saving a finding or exporting a lead.

**Folder scan** shows how many file entries STRATA saw before parsing. Primary inputs, possible companions, unrecognized files and skipped entries add up to the total. Excluded directories are separate because their contents are unknown. Journal, FSEvents, Unified Log and unpaired sidecar hints come from names and paths only. They do not verify a format or indicate activity. Inspect these inputs separately. A zero issue count only describes parser results.

**Evidence coverage → Folder scan** offers whole-scan CSV and JSON counts, independent of timeline filters. The full findings report and timeline JSON also carry these totals. No skipped names or contents are added to the scan summary. A companion can be present without being used. Check individual source hashes, parser issues and recovery settings. Older cases and disk or memory imports have no folder scan totals.

| Source | Indexed observations | Limits |
| --- | --- | --- |
| [Static hosts files](#compare-hosts-file-mappings) under `etc/hosts`, `private/etc/hosts` or `Windows/System32/drivers/etc/hosts` | IPv4 or IPv6 address, each recorded name, line and byte offsets | Undated configuration. Comments excluded. No live name resolution. |
| [Unix account listings](#compare-recorded-unix-user-ids) in `etc/passwd` and macOS local directory user plists | Short name, recorded UID and primary GID with source citations | Undated snapshots. Names and IDs can be reused. Verify the host and namespace independently. |
| Linux `auth.log`, `secure` and [log rotations](#review-compressed-linux-logs) | Selected SSH outcomes, [PAM session roles](#review-linux-pam-session-roles) and logind session starts | Traditional syslog has no year or offset. It stays undated. Explicit ISO offsets resolve to UTC through nine fractional digits. An authentication result does not establish a session. |
| Linux `*.journal` or `*.journal~` | [Native journal entries](#review-native-linux-journals), reception and boot clocks, selected metadata | No message contents, carving or seal verification |
| Linux `journal.export` or `*.journal-export` | [Journal reception times](#review-linux-journal-exports), boot IDs, unit names and clock metadata | Uncompressed systemd Journal Export Format only. Message bodies and process arguments are excluded. |
| Linux `audit.log` and numeric rotations, plain or gzip | [Audit authentication, login and session results](#review-linux-audit-authentication) with serial, reported IDs, node and literal address | Selected text records only. Authentication alone cannot establish a session. |
| [Linux Trash metadata](#review-linux-trash-metadata) in `Trash/info`, `.Trash-UID/info` or `.Trash/UID/info` | Recorded original path, local deletion clock, field offsets and same-case ext4 item leads | Metadata only. No payload recovery or UTC inference. |
| Linux `etc/timezone` | [Timezone declaration](#review-timezone-declarations), line and byte offset | One text setting. No automatic conversion. |
| Linux `etc/hostname` | Static name or literal question-mark template, line number and byte offset | One supported line in a regular file of up to 64 KiB. No expansion, live lookup or inference of the active name. |
| Linux `wtmp`, `btmp` | Boot, login, end or failure records with byte offsets. Compare [login addresses](#compare-linux-login-addresses) and check [wtmp clock readings](#linux-wtmp-clock-readings) separately. | Little-endian 384-byte Linux utmp layout only. Check the layout independently. Terminal names and PIDs can be reused. |
| `var/log/lastlog` | Most recent recorded login per numeric UID slot, terminal, remote host and byte offset | Linux glibc 292-byte little-endian layout with unsigned 32-bit Unix seconds only. Verify layout and UID reuse separately. No account mapping or login history. |
| `var/lib/lastlog/lastlog2.db` | [lastlog2 account entries](#review-linux-lastlog2-entries), Unix seconds, terminal, remote host and PAM service | Validated WAL commits by default. Account names can be reused. Check sessions separately. |
| `systemd/system/*.timer` and `systemd/user/*.timer` | [Timer settings and resets](#compare-linux-systemd-timers), target units and service leads | Undated assignments from one file at a time. No trigger calculation or execution inference. |
| [Linux crontabs](#compare-linux-cron-schedules) under `etc` or `var/spool/cron` | Recorded schedules and either the user field or spool filename | Configuration only. No commands, arguments, environment values or trigger calculation. |
| `systemd/system/*.service` and `systemd/user/*.service` | Service settings and account names | Selected single-line entries. No command values, environment, effective drop-in resolution or execution inference. |
| `unifiedlog.ndjson` or `*.unifiedlog.ndjson` | [macOS Unified Log exports](#review-macos-unified-log-exports) with per-entry clocks and boot context | UTF-8 NDJSON metadata only. Up to 1 GiB per file, 250,000 lines and 1 MiB per line. |
| `*.ips` at the collection root or under `DiagnosticReports` | [macOS crash reports](#review-macos-crash-reports) with launch and crash clocks | Type 309 for macOS and Mac Catalyst. Up to 4 MiB each. No stack or executable path extraction. |
| `LaunchAgents/*.plist` and `LaunchDaemons/*.plist` | Binary and XML job labels, settings and [launchd schedules](#review-macos-launchd-schedules) | Up to 1 MiB each. Arguments, executable values and environment are omitted. Verify enabled state separately. |
| `Library/Preferences/SystemConfiguration/NetworkInterfaces.plist` | [macOS network interfaces](#compare-macos-network-interfaces), BSD names and six-byte MAC addresses | Undated configuration. Check addresses against independent sources. |
| macOS `Library/Preferences/SystemConfiguration/preferences.plist` | [Configured names](#compare-configured-names) and their individual plist keys | Binary or XML plist up to 2 MiB. Network service settings are excluded. |
| `com.apple.LaunchServices.QuarantineEventsV2` | Agent, type, rowid, timestamp and separate origin and data hosts from LSQuarantineEvent | Main file, committed WAL or optional rollback candidate. No full URLs or inferred execution. |
| `Library/Application Support/com.apple.TCC/TCC.db` | [Privacy settings](#review-macos-privacy-settings), service, bundle ID where available, stored decision and row modification time |
| `.fseventsd/<16 hexadecimal digits>` | [macOS filesystem changes](#review-macos-fsevents), flags, volume-relative paths and IDs | Undated. A move flag does not identify a destination or user. |
| `Safari/Downloads.plist` | [Safari download entries](#review-safari-downloads), reported added and finished dates, host, filename and progress | A list entry can produce two observations. Full URLs, containing directories and bookmarks are excluded. |
| `Safari/History.db` or `Safari/Profiles/<UUID>/History.db` | [Safari visits](#review-safari-visits), web hosts, visit and item IDs, optional load and synthesis flags | Validated WAL commits by default. Missing items and unsupported URLs keep the visit without a host. |

The text and database readers stop at 250,000 lines or rows per file. The accounting readers stop at 250,000 records or slots, including empty lastlog slots. Empty slots are skipped. Nonempty slots with an unset clock stay undated. Partial lastlog layouts are rejected. Search for an exact label such as `UID 42`. Text lines over 64 KiB and unsupported record types can be omitted. UTC ranges exclude undated rows. Search the exact account spelling for these sources. AI preview hides login names and configuration filenames by default. Explicit parser details can disclose accounts, hosts, identifiers and addresses.

```sh
python -m strata ingest ./linux-collection ./linux.sqlite
python -m strata ingest ./mac-collection ./mac.sqlite
python -m strata trace ./linux.sqlite ./mac.sqlite --mode linux --value River
python -m strata trace ./mac.sqlite --mode macos --format csv
```

### Review macOS Unified Log exports

Import a previously prepared [`log show --style ndjson`](https://keith.github.io/xcode-man-pages/log.1.html) export from a folder or a supported allocated APFS file. Use the export names above on the working copy. STRATA never invokes `log` or reads native `.tracev3` stores inside `.logarchive` bundles. Document the export filters and original collection separately. The SHA-256, physical line number, zero-based byte offset and line length (including any terminator) cite the export.

In **Case timeline → Activity → macOS Unified Log**, expand a row to compare the recorded timestamp and explicit offset with UTC. A missing, invalid or unknown offset leaves the observation undated. Check **Evidence coverage** for clock counts, loss events and skipped lines. A supported event type and a boot UUID or unsigned Mach timestamp are required. Messages, format strings, arguments, backtraces and full process image paths are excluded. Process names, subsystem labels and identifiers can still be sensitive.

Use **Combined timeline → Investigation → macOS · Unified Log** to compare entries. Match an exact process name, subsystem, category, event or message type, a decimal PID prefixed by `PID `, or a boot or image UUID. UUID comparisons ignore case. Expand a row to compare its boot UUID and Mach tick or open the cited case record.

```sh
python -m strata trace ./mac.sqlite ./peer.sqlite --mode macos-unified --value "PID 42"
python -m strata trace ./mac.sqlite --mode macos-unified --value "12345678-90ab-4def-8456-123456789abc@123" --format csv
```

Counts cover the filtered rows sharing both boot UUID and tick. Check distinct export citations (hash and locator) and distinct UTC readings before drawing conclusions. Repeated exports can overlap, multiple events can share a tick and PIDs can recur. These matches alone cannot establish event, process or host identity. STRATA never converts ticks into wall time.

### Review macOS crash reports

Import a folder or supported APFS volume. In **Case timeline → Activity → macOS crash reports**, expand an observation to compare its original timestamp and UTC conversion. Check the report SHA-256, zero-based report object byte offset and JSON field. When `captureTime` is absent the undated crash cites `/procName`. The metadata timestamp tracks report generation only.

Open **Combined timeline → Investigation → macOS · crash reports**. Leave the field blank to compare all observations or enter a case-sensitive process name, exception, signal, incident UUID (case-insensitive) or a decimal PID such as `PID 7251`. This last syntax searches the numeric field exclusively. Expand a row for the full citation. CSV and JSON include every match. Check for sensitive process names, incident IDs and source filenames before sharing.

```sh
python -m strata trace ./mac.sqlite --mode macos-crashes --value 'PID 7251' --format csv
python -m strata trace ./mac.sqlite ./peer.sqlite --mode macos-crashes --value SIGABRT --format json
```

- Each report contributes a crash observation and, when present, a separate `procLaunch` observation. Exception and signal belong to the crash. A PID may be reused. Compare the incident and source before linking observations. Verify host, cause and process identity independently.
- STRATA converts explicit numeric offsets or `Z` and keeps up to nine fractional digits. Unsupported or missing clocks and unknown offsets (including negative zero) stay undated and generate warnings. UTC bounds exclude them. Reversed clocks are flagged without changing either instant.
- The reader accepts [Apple’s two-object JSON format](https://developer.apple.com/documentation/xcode/interpreting-the-json-format-of-a-crash-report) with first-line type `309`, explicit platform 1 or 6 and a process name. It rejects duplicate keys, conflicting incident IDs, headers over 64 KiB, nesting over 64 levels or more than 100,000 commas and opening brackets or braces combined, including those inside strings. Legacy `.crash` text and other IPS report types are unsupported. Reimport into a new case for this coverage.

### Compare macOS process starts

Select the cases containing the IPS reports and Volatility `mac.pslist` CSVs in **Combined timeline → Investigation**. Expand a crash report and choose **Compare starts for PID** or select **macOS · process starts** and enter a decimal PID.

```sh
python -m strata trace ./mac.sqlite ./peer.sqlite --mode macos-process-starts --value 7251 --format json
```

Each IPS report appears once alongside all matching memory rows. Expand a row for its recorded clock, hash, locator and references to the other source type by case letter and record number. CSV and JSON include the comparisons. Open an original record to bookmark it. Verify the host, boot, capture and clock separately. PIDs can recur, labels can change and repeated exports can duplicate observations.

- **Same UTC** requires identical start readings and recorded fractional precision. **Shared digits** means agreement through the shorter precision only. **Different UTC** means the clocks differ at a shared digit or earlier. **Mixed readings** groups several outcomes. Compare indexed labels separately.
- Only IPS `procLaunch` and pslist `Start Time` supply starts. A crash without a launch remains available for citation. Missing or invalid starts, unknown offsets including negative zero, and launches after a recorded crash stay unresolved. Record UTC preserves the existing index even when this comparison withholds a start.
- Use a positive decimal PID without leading zeroes (up to 2147483647). The review includes undated observations, rejects time bounds and stops above 256 matches. Select fewer cases if needed.

### Review macOS launchd schedules

Import a folder or supported APFS volume containing regular plist files under `LaunchAgents` or `LaunchDaemons`. Open **Case timeline → Activity → macOS launchd schedules** and select a row to inspect its fields or save a finding. The original job summary stays available under the **macOS launchd** source. Older imports only recorded the presence of trigger keys. Import the original source into a **new case** to index their values.

Under **Combined timeline → Investigation → macOS · launchd schedules**, compare all settings or enter an exact case-sensitive job label, filename, source path, directory name or trigger key. Expand a row for the plist SHA-256, key, array index and available APFS identifiers. The index is zero-based and always refers to the original array, even when another entry is malformed.

```sh
python -m strata trace ./mac.sqlite --mode launchd-schedules --value LaunchAgents --format csv
python -m strata trace ./mac.sqlite ./peer.sqlite --mode launchd-schedules --value StartCalendarInterval --format json
```

| Recorded key | What to check |
| --- | --- |
| `StartInterval` | A duration in seconds. STRATA accepts integers from 1 through 2,147,483,647. It cannot determine a starting time. |
| `StartCalendarInterval` | A dictionary or array of up to 64 dictionaries. Month 1–12, day 1–31, weekday 0–7, hour 0–23 and minute 0–59 are preserved independently. Missing fields are wildcards. Both 0 and 7 mean Sunday. |
| `Disabled` | A recorded Boolean flag. Check job state and any overrides separately. |

Both triggers can appear in one file. Consult [launchd.plist(5)](https://www.manpagez.com/man/5/launchd.plist/) for trigger semantics. STRATA keeps these rows undated. It does not evaluate calendar combinations, calculate UTC times or infer that the job ran. Matching labels can belong to different jobs on different hosts.

Check **Evidence coverage** for issues. Invalid fields or unknown calendar keys cause the whole affected entry to be withheld and flagged. Empty and oversized arrays receive a single warning row. Malformed XML structures, unknown elements, duplicate keys and XML nesting beyond 64 levels prevent indexing the plist. Commands, arguments and environment contents are excluded. Treat job labels and schedules in exports as sensitive.

### Compare Linux cron schedules

Import an artifact folder with the original relative directories, or an allocated ext4 tree. Check **Evidence coverage → Linux cron** for hashes and skipped lines. In **Combined timeline → Investigation → Linux · cron schedules**, leave the value empty for all entries or enter an exact, case-sensitive filter such as `Per-user`, `System`, `@reboot`, a recorded schedule, filename, source or user. Expand a row for the source SHA-256, one-based line, zero-based byte offset and any ext4 inode citation. CSV and JSON cover all matching pages.

| Location | Name source |
| --- | --- |
| `etc/crontab`, `etc/cron.d/<name>` | Explicit user field after the schedule. The timeline principal filter uses this field. |
| `var/spool/cron/<name>`, `var/spool/cron/crontabs/<name>` | Spool filename only. The command follows the schedule directly. Verify ownership and account identity independently. |

The reader supports common macros and five fields with selected numbers, three-letter English month and weekday names, lists, ascending ranges and steps. It normalizes spacing between schedule fields. Empty lines, comments and environment assignments are skipped. Hidden spool files and common backup suffixes are excluded. Unsupported syntax can be omitted. Check the target cron implementation and timezone separately. Settings remain undated and cannot establish that a job was enabled or ran. No commands, arguments or environment values are indexed. AI preview omits cron paths and fields. Review analyst notes before sharing.

Older cases retain their original observations. Import into a new case to include spool files.

### Compare Linux systemd timers

Import an artifact folder or supported ext4 volume. Keep the parent directories of each timer, for example `etc/systemd/system/watch.timer`. Open **Case timeline → Activity → Linux systemd timers** to cite a setting or save a finding. For a side-by-side review, choose **Combined timeline → Investigation → Linux · systemd timers** and clear the search or enter an exact, case-sensitive timer filename, target unit or directive. Expand a row for the source SHA-256, one-based line and zero-based byte offset at the start of the line. The settings remain undated, even when a calendar expression contains UTC.

```sh
python -m strata trace ./linux.sqlite --mode systemd-timers --value OnCalendar --format csv
python -m strata trace ./linux.sqlite ./peer.sqlite --mode systemd-timers --value watch.service --format json
```

- **Cleared at** points to an empty schedule assignment. Under [systemd.timer](https://man7.org/linux/man-pages/man5/systemd.timer.5.html), an empty `OnCalendar=` or monotonic trigger such as `OnBootSec=` clears both lists. STRATA keeps the earlier rows and the reset, including across repeated `[Timer]` sections in the same file. Later assignments start a new list.
- **Target unit** cites an explicit `Unit=`. Without that directive, the filename supplies the default (`watch.timer` → `watch.service`). Repeated or unsupported targets stay unresolved. A service lead points to a single separately indexed service with the exact name in the same case and directory. Verify its record, locator and hash independently. Duplicates, import issues on the service or more than 4,096 service records in a case can prevent a lead. Check other unit directories too.
- **Scope** covers selected single-line calendar expressions, monotonic durations, clock-change flags and options such as `Persistent`, `AccuracySec` and `RandomizedDelaySec`. STRATA records the text without evaluating it or checking whether a particular systemd version accepts it. Inspect [unit file syntax](https://man7.org/linux/man-pages/man7/systemd.syntax.7.html), overrides, drop-ins, enablement and independent execution evidence separately. Verify the source host before comparing names. Exports can reveal sensitive names and schedules.

The reader accepts simple ASCII unit names including named instances. It skips templates, specifier expansion, escaped names, descriptions, environment variables and commands. Check **Evidence coverage** for omitted settings, including unsupported values or values over 255 bytes. Files with continued lines, malformed section headers, NUL bytes or exceeded limits yield no settings. Limits are 1 MiB, 16,384 lines, 8,192 bytes per line and 256 supported assignments per file.

### Review Linux PAM session roles

In **Case timeline** or **Combined timeline**, choose **Linux PAM sessions** under **Activity**. In advanced filters, use **Account or SID** and **Unix UID** for the session target. Use **PAM “by”** for the separate field on a session open. Enter `Vale` for an exact case-sensitive name, `42` for a literal account name or `UID 42` for a decimal UID. Combine filters to require both roles on the same record.

In **Combined timeline → Investigation**, select **Linux · PAM sessions**. Leave the search blank for all openings and closings or enter `user root`, `user UID 0`, `by Vale` or `by UID 42`. Expand a row to inspect the original clock, host, service, log PID, source hash and line locator. **Filter to this “by” UID** compares the recorded number across selected cases. Clear UTC bounds to include undated rows.

```sh
python -m strata trace first.sqlite second.sqlite --mode linux-pam --value "by UID 42" --format csv
```

STRATA reads selected `pam_unix` messages from sshd, login, sudo and su. Only a complete opening suffix such as `by Vale(uid=00042)` or `by (uid=0)` supplies “by” fields. Names use the same limited ASCII syntax as the session target. An unexpected suffix is omitted with a warning. The session target remains visible. Older cases show **Not indexed** in this review. Import into a new case to index these fields.

The logged name and UID can have different origins. Verify the host, user namespace and time before drawing conclusions. These reports alone cannot establish operator identity, successful authentication, command execution or which open corresponds to a close.

### Compare Linux login addresses

Import `wtmp` or `btmp` and their supported rotations from a folder or ext4 volume. In **Case timeline** or **Combined timeline**, select **Activity → Linux login IP discrepancies** to find login records whose literal remote IP text differs from all binary candidates. Under **Time & advanced filters**, an account and IP can narrow the same record. Clear the activity filter to include matching addresses, hostnames and records with just one usable field. Clear UTC bounds to include unresolved clocks.

Expand a record to check its source SHA-256 and the [Linux utmp fields](https://man7.org/linux/man-pages/man5/utmp.5.html). For the supported 384-byte layout, `ut_host` starts at byte 76 and `ut_addr_v6` at byte 348 within each record. STRATA reports zero-based offsets from the start of the log. For gzip, offsets refer to the decoded stream. Check both hashes.

- The reader keeps all 16 address bytes in network order for wtmp type 7 and btmp types 6 and 7. An all-zero slot supplies no candidate. Twelve trailing zero bytes allow both the conventional four-byte IPv4 reading and a full IPv6 reading. Check both against independent sources.
- IPv4-mapped IPv6 compares equal to the corresponding IPv4 literal. Hostnames stay separate and are never resolved. Account names and terminal labels cannot supply an address. A mismatch alone proves neither tampering nor a connection.
- In **Combined timeline → Investigation → IP address**, inspect the matching field and source citation. Indicators count a matching record once even when both fields agree. Login terms and addresses can be sensitive. Older cases remain unchanged. Import into a new case to examine the binary fields.

```sh
python -m strata trace ./linux.sqlite ./peer.sqlite --mode ip --value 2001:db8::46 --format csv
```

### Review compressed Linux logs

Use **New case → Folder** or import a supported ext4 volume. Leave gzip files intact. STRATA recognizes `auth.log`, `secure`, `wtmp`, `btmp` and their numeric or date rotations, plus `audit.log`, `dpkg.log` and their numeric rotations, with an optional lowercase `.gz` suffix. Examples include `auth.log.2.gz`, `secure-20250131.gz`, `wtmp.1.gz` and `dpkg.log.4.gz`.

Check **Evidence coverage** for warnings. Source size and SHA-256 describe the original compressed file. Each decoded observation includes the decoded length and SHA-256 in its details. A **Gzip · decoded log** locator counts lines or records from one and byte offsets from zero in the decompressed bytes. On ext4, check the inode fields separately. The gzip filename, modification time and rotation suffix never supply a host, event date or timezone. Only adjacent markers within one decoded wtmp file can form a clock comparison.

STRATA validates one [gzip member](https://www.rfc-editor.org/rfc/rfc1952) in memory before indexing records. It checks CRC32 and decoded length. Truncation, multiple members, trailing bytes and failed validation leave a warning and no records for that source. Limits are 64 MiB compressed and 96 MiB decoded per log, with 512 MiB of decoded bytes across the import, including work on rejected streams. The existing record and line limits still apply. STRATA writes no decompressed log to disk.

### Review Linux Trash metadata

Import an artifact folder containing the trash directory or select a supported ext4 volume. Keep the relative layout, for example `.local/share/Trash/info/item.trashinfo`, `.Trash-42/info/item.trashinfo` or `.Trash/42/info/item.trashinfo`. Select **Linux Trash metadata** in **Case timeline** and include undated rows. Under **Combined timeline → Investigation → Linux · Trash metadata**, leave the filter empty or enter the exact original path, basename, source, layout or raw `DeletionDate`. Matches are case-sensitive.

```sh
python -m strata trace folder.sqlite disk.sqlite --mode linux-trash
python -m strata trace folder.sqlite disk.sqlite --mode linux-trash --value "docs/example.txt" --format csv
```

In **Linux · Trash metadata**, expand a **File lead** or **Directory lead**. Use **Open item inode** to inspect the allocated item and **Open info inode** for the metadata file. Both open the saved modification field in the indicated case. Bookmark either record separately. The CSV and JSON review exports include both record IDs, locators and the volume SHA-256. The info-file hash and volume hash do not authenticate the item contents.

- STRATA compares the literal filename after removing one final `.trashinfo` with a name under the sibling `files` directory. Matching is case-sensitive, without percent decoding or Unicode normalization. It checks directory parents and the info file's inode, generation, byte offset, size and volume UUID in one saved ext4 index. It never opens the item or uses the recorded original path to locate it.
- Folder imports, missing or conflicting citations, symlinks and uncertain names give no item link. A missing link does not prove removal. Modification times remain separate from the local deletion clock.
- The [Freedesktop Trash specification](https://specifications.freedesktop.org/trash/latest/) defines a local clock. STRATA preserves the recorded seconds, including dates in the specification's compact example format. It never applies the examiner's timezone. UTC filters exclude these observations.
- Only the first `Path` and `DeletionDate` under a leading `[Trash Info]` header are used. Check warnings for duplicates or missing fields. Locations cite the line and zero-based byte offset of each first key. The source hash covers the whole info file. Unrelated field contents stay out of the record.
- STRATA decodes percent escapes once and keeps literal plus signs. Relative paths stay relative. The reader never follows the path or uses the trash filename to infer the original. Invalid escapes, parent traversal, nonprintable or non-UTF-8 names and unsupported lengths leave the original path unresolved. Review the recorded value or its hex bytes in the details.
- Limits are 64 KiB per info file, 12,288 bytes per recorded path, 4,096 decoded path bytes and 64 bytes per recorded clock. Oversized values are omitted with a warning. A trash entry alone cannot identify an actor or establish that file contents survive. The local AI preview masks these fields. Protect findings and exports containing paths and timestamps.

### Review Linux lastlog2 entries

Choose **New case → Artifact folder** with the relative path above, or select a supported ext4 volume. In **Case timeline**, select **Artifact → Linux lastlog2**. Use **Account or SID** with the exact account spelling. An **IP address** filter checks the recorded remote host. Open a record to verify the main database SHA-256, table rowid and raw Unix seconds. Clear UTC bounds to include missing, non-integer, nonpositive or out-of-range times.

Under **SQLite recovery**, keep **Committed WAL** to include the most recent validated commit in the adjacent `lastlog2.db-wal`. Use **Main file only** to skip sidecars or **WAL or rollback journal** to also consider an earlier candidate from `lastlog2.db-journal`. The shared CLI option `--history-mode wal|main|both` also applies to Chromium, Safari and macOS quarantine. Reimport into a new case to change the view. Verify pairing and the separate main, sidecar and reconstructed hashes in **Evidence coverage → Linux lastlog2**. A matching format cannot prove the files belong together.

Choose **Account timeline** to compare exact, case-sensitive names within one database. SQLite can assign a new rowid on replacement and reuse the previous rowid for another name. Check both locators. **Changed from main** compares raw seconds, terminal, remote host and PAM service. A rowid change alone leaves these fields unchanged. Differences cannot establish an account creation, deletion, login or edit time. Incomplete reads, ambiguous names or more than 8,388,608 account-name characters across both views disable comparison.

**Combined timeline → Investigation → Linux** searches exact account and remote host text. **Host or domain** and **IP address** look for host mentions. A remote host does not identify the computer that recorded the row. Check authentication logs, login accounting and account reuse independently. Treat these names and addresses as sensitive in exports and explicit AI details.

The reader supports the [util-linux lastlog2](https://man7.org/linux/man-pages/man3/lastlog2.3.html) five-column table with a text account key. Entries can be replaced or [updated](https://man7.org/linux/man-pages/man3/ll2_update_login_time.3.html). A single entry cannot establish login history, session duration or who used the account. STRATA reads up to 250,000 rows and 1 GiB per database. Recovery is limited to 512 MiB per input and ext4 reads to 64 MiB per file. Check **Evidence coverage** for rejected schemas, omitted accounts and invalid fields.

### Review macOS FSEvents

Keep the .fseventsd directory when extracting a volume, select that directory directly, or import a supported APFS volume. In **Case timeline**, choose **macOS FSEvents** as the source and include undated records. Search the recorded relative path with forward slashes. In **Combined timeline → Investigation → macOS**, search an exact path, FSEvent ID or node ID. Verify source and volume history before treating matches as leads. File IDs can recur, paths can change, and flags can combine several changes. No event timestamp, actor, execution or rename pair is inferred from IDs, gzip metadata, filenames or APFS clocks.

STRATA reads gzip logs with [1SLD, 2SLD and 3SLD pages](https://www.fseventsparser.com/en/blog/fsevents-file-format-1sld-2sld-3sld). It preserves the [on-disk flag word](https://www.fseventsparser.com/en/blog/fsevents-flags-explained), unknown bits and the uninterpreted 3SLD extra word. On-disk flags differ from the live API. These layouts are based on third-party documentation and synthetic tests. Each entry carries the original compressed source hash, decoded SHA-256 and zero-based offset from the start of the concatenated decoded log. An invalid gzip member rejects the whole log. An invalid page header stops the scan. A malformed entry skips the remaining page. Inspect **Evidence coverage** for limits and warnings.

Each input is limited to 64 MiB compressed, 96 MiB decoded, 1,024 gzip members, 65,536 pages of up to 8 MiB each and 250,000 records. Paths are limited to 4,096 bytes. The 512 MiB total decoded budget is shared with supported compressed Linux logs. Uncompressed pages and carved fragments are outside this reader.

### Compare FSEvents with APFS directory entries

In **Combined timeline → Investigation**, choose **macOS · FSEvents and APFS**. Enter a positive decimal node ID to see other recorded names, or enter an exact volume path beginning with `/` to check for different IDs. Expand a row and use **Compare this path** or **Compare this ID** to switch searches. The comparison accepts no UTC bounds.

```sh
python -m strata trace mac.sqlite --mode macos-nodes --value 12345
python -m strata trace mac.sqlite extracted.sqlite --mode macos-nodes --value /Applications/Example.app --format csv
```

- The **Node ID** is the reported target. **FSEvent ID** identifies a log event. **Log inode** refers to the compressed log itself. For a path search, STRATA adds one leading slash to volume-relative names while keeping the recorded spelling. Case, Unicode and suffixes remain significant. It never follows recorded paths.
- Only a log under the selected volume’s root `.fseventsd` directory with a matching indexed APFS name, inode and byte offset can supply a comparison. The case, container hash and UUID, volume UUID and both transaction IDs must agree. Logs from folders remain visible as **Volume unverified**. Selecting two cases never pairs their records.
- Counts cover the opposite source in the current selection. **Mixed results** means some rows agree on ID and path and others differ. Type conflicts count same-ID rows where unambiguous file, folder or symbolic link flags disagree with the inode mode. Reuse, hard links and combined flags can complicate these leads. They cannot establish a rename, deletion, actor or execution.
- A 1SLD event has no node ID. Path searches retain these events, zero IDs and unresolved directory references separately. An unavailable inode is never treated as resolved. Review exclusions under **Matches by case** and original warnings in **Evidence coverage**.
- An APFS `date_added` value describes the name. FSEvents stay undated. CSV and JSON include available raw clocks, offsets, compressed and decoded hashes, and the log’s directory citation when corroborated. Exports can contain sensitive paths. The review reads saved case indexes only.

### Compare hosts file mappings

In **New case → Artifact folder**, preserve the path ending in `etc/hosts` (including macOS `private/etc/hosts`) or `Windows/System32/drivers/etc/hosts` (case-insensitive). Select a directory above these components. A loose file named `hosts` is insufficient. STRATA also reads supported regular files from ext4 and APFS trees and the Windows path from allocated NTFS file records with a resolved snapshot path.

1. Open **Case timeline → Activity → Hosts file mappings**. Select a row to see the source SHA-256, line and zero-based byte offsets for the line, IP and name. Name position starts at one. File clocks do not date individual settings.
2. In **Combined timeline → Cases and filters → Investigation**, select **Hosts file mappings**. Leave the field empty for the inventory or enter a complete name or IP. Compare the addresses for the same name across the selected cases. Expand a row for its source and locator.
3. **IPs for name** counts distinct addresses in the current results. **Name in cases** lists the case letters containing that name in those results. An IP filter can hide alternatives. Search by name to see them. Copies can repeat across cases. CSV and JSON include all matching rows.

Matching ignores ASCII name case and one final dot. IPv4-mapped IPv6 addresses match the corresponding IPv4 address. Original spelling is retained. IP and domain searches include these static declarations as leads. A matching name cannot identify a computer or establish which entry took effect, a DNS query, a connection or a change time.

Each line accepts an IP without a port or zone and up to 64 ASCII hostnames separated by spaces or tabs. Use DNS labels containing letters, digits and internal hyphens. An optional UTF-8 BOM is recognized at the start. Text after `#` is excluded. STRATA skips malformed or oversized lines in full and reports exclusions in **Evidence coverage**. Limits are 4 MiB per file, 8,192 bytes per line including terminators, 250,000 lines and 50,000 mappings. Names and internal addresses may be sensitive. They stay masked in AI record previews.

### Compare macOS network interfaces

Import a folder containing `Library/Preferences/SystemConfiguration/NetworkInterfaces.plist` or a supported APFS volume. In **Case timeline → Activity → macOS network interfaces**, clear UTC bounds. Inspect the case record to save a finding. Each row cites the source SHA-256 and a zero-based `Interfaces[index]` locator. APFS imports retain volume and inode context.

In **Combined timeline → Investigation → macOS · network interfaces**, add the cases to compare. Leave the field empty or enter an exact BSD name such as `en0` or a MAC address in colon, hyphen or compact hexadecimal notation. Select **Compare interfaces**. Expand a row to inspect the source, then export all matching rows as CSV or JSON. The same inventory is available offline from the CLI.

```sh
python -m strata trace ./first.sqlite ./second.sqlite --mode network-interfaces
python -m strata trace ./first.sqlite --mode network-interfaces --value en0 --format csv
```

**Also in case** lists other selected cases with that unicast address in the filtered results. All-zero, broadcast and group addresses never generate leads. Case letters refer to the current case order. Copies, cloned systems and reused adapters can share values. The local bit alone cannot establish randomization. [Apple documents the controller address](https://developer.apple.com/documentation/kernel/kiomacaddress) and how [private Wi-Fi addresses can vary by network and rotate](https://support.apple.com/en-us/102509). The inventory cannot establish identity, network use or connection time.

XML and binary plists are limited to 2 MiB and 1,024 interfaces. Only supported BSD names and six-byte `IOMACAddress` data are selected. A usable name or address can survive a missing or invalid counterpart with a warning. Ambiguous dictionaries are skipped. Display names, device paths and other settings are excluded. Treat exported addresses as sensitive. Interface names and addresses stay out of AI record previews, even when paths and details are enabled.

### Review macOS privacy settings

Import an extracted folder containing the Library tree above or a supported APFS image. In **Case timeline → Activity → macOS privacy settings**, open a record to check the source SHA-256, access table rowid, raw decision code and clock. Clear UTC bounds to see undated rows. In **Combined timeline → Investigation → macOS**, enter an exact bundle ID, service or stored decision. For example, run `python -m strata trace ./mac.sqlite --mode macos --value kTCCServiceCamera`.

* Compare [TCC databases](https://www.macforensics.app/en/artifacts/tcc-db) separately. Check system versus per-user scope and target restrictions independently. A stored setting alone cannot establish effective permission, actual access, execution or who made a change.
* The [access schema](https://www.tccparser.com/en/blog/tcc-access-table-schema-versions) matters. Code 1 means Unknown in `auth_value` and Allowed in legacy `allowed`. STRATA rejects tables with both decision fields. Only positive, in-range integer `last_modified` Unix seconds date a row modification. Missing, zero or unusable times remain undated.
* Only the main database is read. Check WAL coverage separately. Review warnings for unsupported services and the 100,000-row scan limit. Client paths, signing data and indirect identifiers are omitted. Bundle IDs can still be sensitive in exports and opt-in details.

### Review Linux Audit authentication

Import a folder with `var/log/audit/audit.log`, a file named `audit.log.1` or similar, or a supported ext4 image. In **Case timeline → Artifact**, choose **Linux Audit authentication**. Use **Account or SID** for the exact case-sensitive account and **IP address** for a literal IPv4 or IPv6 address. For example, with synthetic data, use `python -m strata trace ./linux.sqlite --mode linux --value Brook`.

* STRATA reads [Linux Audit](https://github.com/linux-audit/audit-userspace) text records with a numeric `msg=audit(seconds.milliseconds:serial)` header, a single quoted message and a `success` or `failed` result. It keeps `USER_AUTH`, `USER_LOGIN`, `USER_START` and `USER_END` separate, including records sharing a serial. A successful authentication alone cannot establish a completed login or command execution.
* **Record clock** preserves the recorded Unix time and precision. Unsupported numeric precision and out-of-range times remain undated. Check **Evidence coverage** for malformed, duplicate or unsupported fields. The source digest, line number and zero-based byte offset identify the record. A serial can recur across hosts and boots.
* Compare the reported account (`acct`, a simple quoted name or ASCII name encoded in hexadecimal) and account ID (`id`) separately from the emitting process UID (`uid`), login UID (`auid`) and audit session (`ses`). Unset identifiers remain labelled. STRATA performs no account or hostname lookup. It excludes command text, arguments, executable paths, enrichment data and unrelated records such as `EXECVE`.
* In **Combined timeline → Investigation**, use **Linux** for exact account, node or address text. Use **IP address** for normalized address matches. A reported node is a label. Verify the host independently. Matching addresses are leads and cannot identify a person. PID searches do not treat an Audit writer PID as a process identity.

In **Combined timeline → Investigation**, select **Linux · Audit sessions** to review those four report types across the selected cases. Leave the ID blank to include missing and unset IDs. Expand a row and choose **Review this session ID** for numeric equality on `ses` alone. Zero is valid and leading zeros remain visible. Check the node and boot independently. IDs can recur, so STRATA does not pair rows or calculate a duration.

* Counts reflect filtered reports, including copies. Successful starts and ends exclude conflicts between the record type and a recognized operation (`PAM:session_open`, `PAM:session_close`, `PAM:authentication` or `login`). Failures include all four record types. UTC filters exclude undated reports.
* For [gzip rotations](#review-compressed-linux-logs) such as `audit.log.1.gz`, use the original digest to identify the file and the decoded digest and byte offset to verify the record. Older cases stay unchanged. Reimport the original logs into a new case to include previously skipped reports.

```sh
python -m strata trace ./first.sqlite ./second.sqlite --mode audit-sessions --format json
python -m strata trace ./first.sqlite ./second.sqlite --mode audit-sessions --value 0 --format csv
```

### Review Safari downloads

Import an artifact folder containing `Library/Safari/Downloads.plist` or select a supported APFS volume. Choose **Case timeline → Activity → Browser downloads**. Use **Artifact → macOS Safari downloads** to isolate these observations. Search by HTTP(S) host or destination filename. For exact spelling across cases, choose **Combined timeline → Investigation → macOS** or run `python -m strata trace ./mac.sqlite --mode macos --value Review.zip`.

* Check the source SHA-256, zero-based `DownloadHistory` index and clock key. The [Plaso Safari downloads parser](https://github.com/log2timeline/plaso/blob/main/plaso/parsers/plist_plugins/safari_downloads.py) documents the added and finished fields. Each present key produces a row. Two clock observations can refer to one entry, including in counts and indicator results. STRATA warns when the finish precedes addition. It preserves each clock as recorded.
* The binary reader preserves the CFDate bits and the shortest round-trip decimal seconds since 2001-01-01 UTC. XML dates must specify UTC and can have up to nine fractional digits. Unsupported or invalid clocks remain undated. Entries without date keys appear once in undated coverage. A UTC window excludes undated rows.
* The [mac_apt Safari reader](https://github.com/ydkhatri/mac_apt/blob/master/plugins/safari.py) identifies the entry URL and destination path. STRATA stores the validated HTTP(S) scheme and literal host plus a supported POSIX destination basename. It excludes credentials, ports, URL paths, queries, fragments, local directories and bookmark blobs. It never resolves a bookmark or opens the target. Hosts and filenames may still be sensitive in exports and opt-in AI details.
* **IP address** and **Host or domain** use the host field only. Verify a transfer against other artifacts. The list cannot establish request origin, successful transfer, file contents, execution or user intent. Progress and expected byte counts are separate recorded values. A value of `-1` is shown as unknown.
* Limits are 8 MiB per plist, 20,000 entries, 64 fields per dictionary and 250,000 plist objects or XML elements. Binary reference traversal has a 16 MiB budget. Review source warnings for partial coverage.

### Compare recorded Unix user IDs

In **Case timeline**, expand **Time & advanced filters** and enter a decimal **Unix UID**. In **Combined timeline**, use **More filters** to compare cases or saved findings. Enter 0 through 4294967294. Leading zeros match numerically. The reserved all-ones value is excluded. Rows with unreadable or duplicate metadata fields or more than 256 KiB of parser details are skipped by this filter.

- Local account listings match the listed UID. A primary GID with the same digits is a separate field. Each declaration retains its own source hash and locator.
- Linux PAM session messages match the UID recorded beside the session user. The UID after `by` and numeric account names are separate.
- Linux lastlog matches the numeric slot. An unset clock stays undated. A slot can be overwritten or reused.
- Linux and macOS memory process observations match the recorded UID. A Linux effective UID (EUID) can differ and is displayed separately. PIDs, group IDs and other ID roles do not match.

A shared number is a lead. Confirm the host, user namespace, account history and clock independently. Combining **Account or SID** with **Unix UID** requires both fields on the same observation. STRATA performs no account lookup or automatic join. Timeline exports retain original field values and source citations. JSON also records the normalized filter. Existing cases remain unchanged. To add account listings, import the collection into a new case with its directory structure intact.

In **Combined timeline → Investigation**, choose **Unix UID · accounts, logins and memory**, enter a decimal UID and select **Trace evidence**. Compare counts by role within each case. A warning highlights multiple listed names for the same UID within a case. Clear UTC bounds to include undated entries. Use **Source and verification** to compare record locations and hashes. For inode ownership use the separate disk ownership review.

```sh
python -m strata trace first.sqlite second.sqlite --mode unix-uid --value 42 --format json
```

The account readers work on folders and supported filesystem images. They cover a subset of local account formats.

- The [passwd(5) reader](https://man7.org/linux/man-pages/man5/passwd.5.html) looks for `etc/passwd` and requires seven fields. It records line number, byte offset and byte length including any line ending. Limits are 8 MiB per file, 250,000 lines and 64 KiB per line. The Linux review includes this format wherever found. Its presence alone cannot identify the operating system.
- The [macOS local directory reader](https://github.com/ydkhatri/mac_apt/blob/master/plugins/helpers/macinfo.py) looks for `var/db/dslocal/nodes/Default/users/*.plist`, including under `private/`. Binary and XML plists up to 1 MiB must have a single string in each of the `uid` and `gid` arrays. Only `name[0]` and the name count are kept from up to 64 names. Filenames never supply missing fields.
- Both readers select ASCII short names up to 255 characters and unsigned decimal IDs of up to ten digits in the range above. Unsupported records, including negative system IDs, generate import warnings. A missing match cannot establish that an account was absent. Password fields, shadow data, account policies, full names, home directories and shells are excluded from account details. Short names, source paths and exported citations may still be sensitive.

### Review Safari visits

Import a folder that contains the Safari directory, or a supported APFS image. In **Case timeline**, select **Activity → Browser visits** to review Safari, Chromium and Firefox visits together. Firefox download transitions remain separate. Select **Artifact → macOS Safari history** to isolate Safari. Open a record to check its source SHA-256, visit ID and matching history item ID. Clear UTC bounds to include unresolved clocks.

Use **Combined timeline → Investigation → Host or domain** or **IP address** for exact host matches across cases. The CLI equivalent is `python -m strata trace ./mac.sqlite --mode domain --value review.example`. Compare the load and synthesis flags before saving a finding. Redirects, sync and imports can leave history rows. Verify the device of origin, user action and any network connection independently.

* Under **SQLite recovery**, keep **Committed WAL** to include the last verified commit in an adjacent `History.db-wal`. Choose **Main file only** to skip sidecars, or **WAL or rollback journal** to also consider a pre-transaction candidate from `History.db-journal`. The CLI equivalents are `--history-mode wal`, `main` and `both`. Reimport into a new case to change views. Existing cases keep their original readings.
* In **Evidence coverage → macOS Safari history**, check the main file, sidecar and reconstructed view hashes separately. Verify that files belong together. A valid log alone cannot prove this. Recovery uses private copies, with a 512 MiB limit per input and additional APFS reader limits. Ambiguous names, conflicting active files or an invalid candidate leave the main view in place with a warning.
* Open **Profile timeline** to compare indexed fields by visit ID within this source. A change of history item preserves both locators. **View only** and **Main only** describe differences between the reads. They cannot date an edit or prove deletion. Omitted URL components and titles are outside the comparison.
* STRATA reads [Safari history tables](https://github.com/ydkhatri/mac_apt/blob/master/plugins/safari.py) with integer primary keys. It joins `history_visits.history_item` to `history_items.id`. The limit is 250,000 visits per view and 1 GiB for a main database.
* The reader interprets `visit_time` as [seconds since 2001-01-01 UTC](https://developer.apple.com/documentation/CoreFoundation/CFAbsoluteTime). Check **Recorded timestamp** for the numeric value and **Date bits** for a floating-point value in big-endian hexadecimal. Missing, invalid, out-of-range or sub-nanosecond times stay undated.
* Safari indexes only the scheme and host from supported HTTP and HTTPS URLs up to 64 KiB. It omits titles, user information, ports, paths, queries and fragments. Hosts can still be sensitive. AI previews mask them unless parser details are included. Other browser readers can retain full URLs and titles.

### Review macOS quarantine events

Import an artifact folder or supported APFS image. Select **Case timeline → Artifact → macOS quarantine** and open a record. Compare **Origin URL host** and **Data URL host** with Safari visits using **Combined timeline → Investigation → Host or domain** or **IP address**. A shared host is a lead. Verify file receipt, network activity, opening and execution independently.

* The reader treats `LSQuarantineOriginURLString` and `LSQuarantineDataURLString` separately. Both roles remain visible when one event matches the same indicator twice. It counts once. Only the scheme and host of supported HTTP and HTTPS values up to 64 KiB are indexed from those columns. STRATA makes no network lookups. Check each status for missing columns, empty fields, unsupported schemes or invalid values.
* The rowid identifies a row in the selected database view. It can be reused. Check **Recorded timestamp** for seconds since 2001-01-01 UTC and **Date bits** for the SQLite floating-point value in big-endian hexadecimal. Missing, invalid, out-of-range or finer-than-nanosecond clocks stay undated. Clear UTC bounds to see these rows.
* Treat hosts in findings and exports as sensitive. AI previews omit the two quarantine host fields. Existing cases stay unchanged. Import the source into a new case to index these fields.

#### Review Launch Services transaction logs

Keep `com.apple.LaunchServices.QuarantineEventsV2` and any matching `-wal` or `-journal` files from the same acquisition together. In **New case → SQLite recovery**, **Committed WAL** uses the latest verified commit in the continuous log prefix. **Main file only** skips the companions. **WAL or rollback journal** can also show a possible earlier state from a validated rollback journal. These options apply to new imports of artifact folders and supported APFS volumes.

```sh
python -m strata ingest ./artifacts ./selected.sqlite --history-mode wal
python -m strata ingest ./artifacts ./baseline.sqlite --history-mode main
python -m strata trace ./selected.sqlite --mode macos-quarantine --format csv
```

1. In **Evidence coverage → macOS quarantine**, inspect **Source files and SHA-256**. Check the main file, companion and reconstructed view separately. For APFS, verify the sidecar inode and directory record offset. A valid log cannot establish that the files belong together.
2. Open **Quarantine timeline**. **View only**, **Changed from main** and **Same as main** compare indexed fields at the same rowid. Omitted URL components do not participate. Confirm the event UUID and clock independently. Main-only locators remain in coverage. Use a separate main-only import to inspect those rows.
3. Review warnings before relying on the comparison. Ambiguous names, conflicting nonempty logs or a failed reconstruction keep the main file. A damaged tail can leave an earlier valid commit. An incomplete read suppresses comparison labels. The WAL frame identifies a database commit and cannot date an individual event.

#### Compare file attributes with Launch Services

Import a supported APFS volume into a new case. In **Case timeline** or **Combined timeline**, choose **Activity → APFS quarantine attributes**. Expand a path to see the raw flags and clock, inode, attribute hash, container offsets and checkpoint. **Attribute SHA-256** covers the entire embedded payload including the omitted agent field. The source hash covers the container partition. Neither digest identifies the file contents.

In **Combined timeline → Investigation → macOS · quarantine UUIDs**, add the cases containing the APFS volume and the Launch Services database. Leave the field empty to list observations with complete nonzero UUIDs. Expand one and choose **Compare this event UUID**, or enter a full UUID. Matching ignores letter case and keeps every matching row. Clear UTC bounds to include undated records.

```sh
python -m strata trace ./volume.sqlite ./database.sqlite --mode macos-quarantine --value A9BBD301-1000-4100-AA00-000000000001
```

- The two clocks have different origins. STRATA interprets the second field of `com.apple.quarantine` as hexadecimal Unix seconds. Missing, zero, malformed and out-of-range values remain undated. Launch Services uses seconds since 2001. Inspect each clock separately.
- The [APFS reader](#inspect-an-apfs-container) accepts only embedded quarantine attributes up to 1,024 bytes with four hexadecimal flag digits, a clock and an agent field, optionally followed by an event UUID. It omits the agent text and leaves flags uninterpreted. Missing or invalid UUIDs stay out of UUID comparisons. Duplicate attributes, external streams and malformed layouts produce warnings. Folder imports do not inspect host filesystem attributes.
- A shared UUID is a lead. Hard links share the inode and can repeat a single attribute under several paths. Copied or edited metadata can also repeat. Verify host, file identity, network activity, receipt and execution independently. Findings and CSV/JSON exports can contain sensitive identifiers and paths. AI previews omit quarantine event IDs.

#### Review APFS WhereFroms hosts

Import a supported APFS volume into a **new case**. In **Case timeline** or **Combined timeline**, choose **Activity → APFS WhereFroms attributes** and clear any UTC bounds. Open an undated record to inspect the file path, hosts in recorded order, inode, volume, partition and attribute hashes, and container byte offsets for the array and its string objects.

Use **Indicators** or a domain or IP trace to find an exact host. Equal hosts in both positions count once per record in Indicators. Hard links can repeat that record under different paths.

```sh
python -m strata trace ./volume.sqlite --mode domain --value files.example --format csv
```

**Combined timeline → macOS · quarantine UUIDs** also shows a WhereFroms row when a separate quarantine record matches in the same case, source, volume, checkpoint, inode and path, with the cited attribute locator and hash. **From quarantine R…** identifies the record supplying the UUID. Open the original record to verify its source. WhereFroms never inherits that UUID or clock. A missing match leaves the attribute available in the timeline.

- STRATA reads embedded `com.apple.metadata:kMDItemWhereFroms` binary plists up to 4,096 bytes with one or two strings. Duplicate attributes, unsupported storage and malformed layouts produce warnings. Existing cases stay unchanged.
- For HTTP and HTTPS, STRATA retains only scheme and host from each valid address. Other entries retain their position and a status. The reader performs no network lookups. Hosts and file paths in findings and exports may be sensitive.
- Array order alone cannot identify a referrer or download source. Metadata can be copied or edited. Verify file receipt, network contact and execution independently.

### Compare declared operating system versions

In a fresh demo, open **Case timeline → Activity → OS versions** and apply the filter. Open the undated Windows record to see each value and the source key. For a comparison across cases, open **Combined timeline → Investigation**, choose **OS versions · Windows, Linux and macOS** and clear UTC bounds. Leave the value blank to list files across cases, or enter an exact, case-sensitive name, ID, version, codename or build. Open **Source and verification** for the original file, SHA-256 and field locations.

| Collection-relative file | Retained fields and limits |
| --- | --- |
| Windows `SOFTWARE` | Reads `Microsoft\Windows NT\CurrentVersion` in the selected hive view. Keeps literal `ProductName`, `EditionID`, `InstallationType`, `DisplayVersion`, `CurrentBuild` and `CurrentBuildNumber` strings and the unsigned DWORD update build revision (`UBR`). Excludes registered owner, organization, product ID and installation times. |
| Linux `etc/os-release` or `usr/lib/os-release` | Records the name, distribution ID, version ID, build ID, variant ID and version codename when present. Each retained assignment has a line and byte offset. Duplicate selected keys raise a warning and the last assignment takes precedence. Supports single-line UTF-8 assignments, including quoted values. No shell evaluation. |
| macOS `System/Library/CoreServices/SystemVersion.plist` | Reads the product version and optional product name, build, version extra and user-visible version by [root dictionary key](https://github.com/apple-oss-distributions/CF/blob/main/CFUtilities.c). Accepts binary and UTF-8 XML plists. Check volume coverage for sealed or encrypted systems. |

Windows product labels can be stale. Compare each build field with the [Microsoft release information](https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information) and verify the booted volume independently. STRATA preserves conflicting build numbers, flags a disagreement and never infers an edition, patch status or installation date. Look up `26100` and `1234` separately in the demo. The key last write applies to the whole key. Keep matching logs with the [original SOFTWARE hive](#compare-the-main-hive-and-transaction-logs) to compare replayed values. The source hash identifies the main hive.

The Windows reader requires a product name or build number. It accepts printable REG_SZ text up to 128 characters, numeric builds of 1–10 ASCII digits and a four-byte UBR. Duplicate selected names, unreadable lists or lists exceeding 65,536 subkeys or 4,096 values stop the version read. Unsupported individual values are omitted with warnings. Existing cases stay unchanged. Import into a new case to add Windows version records.

The Linux and macOS version files are limited to 128 KiB. Import regular files in an extracted collection or on a supported volume. STRATA leaves links alone. The [Linux specification](https://www.freedesktop.org/software/systemd/man/latest/os-release.html) gives the `/etc` copy precedence. STRATA preserves both files separately when collected. Declarations stay undated. Check for containers, alternate volumes and copied files before drawing conclusions about the running system. Default AI previews mask version fields.

```sh
python -m strata trace ./windows.sqlite ./linux.sqlite ./mac.sqlite --mode releases
```

### Compare software history on Linux and macOS

Choose **New case → Artifact folder** for a collection or **Disk image** for a supported ext4 or APFS volume. Use one case per host. In **Combined timeline → Investigation**, choose **Packages · Linux and macOS**. Leave the value blank for all package records or enter an exact, case-sensitive name, package identifier or version. For example, `example-tool` matches all architectures and `example-tool:amd64` selects one. macOS identifier searches match individual entries in the package list. Expand **Source and verification** to check the hash, locator and recorded clock.

| Input | Observations | Time and scope |
| --- | --- | --- |
| [Debian dpkg log](https://manpages.debian.org/bookworm/dpkg/dpkg.1.en.html) · `dpkg.log` or numbered rotations such as `dpkg.log.1` and `dpkg.log.2.gz` | Install, upgrade, configure, trigger processing, disappear, remove, purge and package status records. The line and byte offset identify the record. Startup commands and configuration file decisions are excluded. | Local wall time to seconds. The log supplies no UTC offset. Clear UTC bounds to see these rows. Review the reported state separately from each action. An available version may never have been installed. |
| macOS `Library/Receipts/InstallHistory.plist` | One observation per supported entry, with display name, version, installer label and package identifiers when present. The locator is the zero-based index in the root array. | UTF-8 XML dates ending in Z retain up to nine fractional digits. [Binary plist](https://github.com/apple-oss-distributions/CF/blob/main/CFBinaryPList.c) dates retain the original eight bytes in hex. Conversion uses the shortest round-trip decimal value in seconds since 2001-01-01 UTC. Missing, invalid, out-of-range and finer-than-nanosecond dates stay undated. |
| macOS `var/db/receipts/*.plist` | One root dictionary per receipt, up to 1 MiB and 64 keys. Search the stored `PackageIdentifier` or `PackageVersion`. Identifiers support up to 255 ASCII letters, digits and `_.+-`. | `InstallDate` follows the same date rules as install history. Check the root keys and, for binary plists, the object numbers and zero-based marker offsets. Missing or unsupported dates keep the receipt undated. |

In **Case timeline** or **Combined timeline**, select **Activity → macOS package receipts**. Preserve the `var/db/receipts` directory structure under the selected root, including `private/var/db/receipts` when present. The [receipt store](https://www.mothersruin.com/software/SuspiciousPackage/faq.html) is separate from install history. STRATA reads only the identifier, optional version and date. It skips installation paths, installer process names, package filenames, BOM contents and unrelated fields. A filename mismatch triggers a warning. A missing or unsupported identifier prevents attribution.

In **Packages**, select **Open history** to inspect one matching history row. Counts include only the current results with the exact identifier in the same case. Clearing filters can reveal other matches. A case can contain multiple volumes. Compare both source citations, volume information and clocks independently. A display version can differ from a receipt version. Receipt fields stay masked in AI preview. Review notes and other sources separately.

Verify the collection path independently. An extracted install history file can be identified by basename alone. Package history cannot establish who initiated an installation, whether software is still present or whether it ran. Similar names across hosts are leads. The default AI preview masks software labels. Explicit details may disclose names, versions, identifiers and clocks.

The dpkg reader checks up to 250,000 lines of at most 64 KiB each. The install history reader accepts up to 8 MiB, 250,000 objects, 20,000 entries, 64 fields per entry, 128 identifiers per entry and 255 characters per selected string. XML depth is limited to 32 and entity declarations are rejected. Binary reference expansion is bounded. Check **Evidence coverage** for omissions and unresolved dates.

```sh
python -m strata trace ./linux.sqlite ./mac.sqlite --mode packages
python -m strata trace ./linux.sqlite --mode packages --value example-tool --format csv
python -m strata trace ./mac.sqlite --mode packages --value org.example.helper
python -m unittest tests.test_package_history tests.test_mac_receipts
```

### Inspect Linux journal boot coverage

Open **Boot activity → Linux journal** after importing native journals or binary-safe journal exports. Each row groups one recorded boot ID within one case source. An exact 32-digit hexadecimal boot ID matches either letter case in Boot activity, Clock changes and Investigation. Each entry keeps its original spelling. Unit names still match exactly. Identical IDs and even identical file hashes in other sources stay separate. **Without a usable ID** collects unassigned entries by source. It cannot tell you how many boots they represent.

* Expand a source to check its path and SHA-256. The UTC bounds are the earliest and latest observed **reception** times. They cannot establish boot time, shutdown, continuous coverage, uptime or host identity. Click a bound to open its cited record. For ties STRATA links the first matching entry in source order.
* Choose **View entries** for every reviewed entry in native index or export order, including ties and undated observations. Review the exact locator, length, native sequence where available and raw microsecond readings. Open a case record to save a finding. Use **Clock changes → Linux journal** for adjacent clock comparisons within a file.
* **Export CSV** and **Export JSON** include all matching pages of the current view. Group exports cite the bounds and one undated example where available. Entry exports preserve each recorded boot ID and individual citation. Import counter and ID columns as text in spreadsheet software.

Review scans up to 50,000 journal rows or 32 MiB of selected text, whichever comes first, **before** filtering. A partial scan can leave a group incomplete or omit entire sources. Check warnings and **Evidence coverage**. Older cases without the source index cannot supply this review. Opening a case never rebuilds the index or changes recorded times.

### Review native Linux journals

Import a folder of lowercase .journal or .journal~ files or a supported ext4 volume. Open **Evidence coverage → Linux native journal**, check the source hash and warnings, and review the file in **Case timeline**. **Combined timeline → Investigation → Linux** matches exact system units, boot IDs, file IDs and sequence IDs. IDs describe recorded context. They cannot establish host identity or execution.

The reader follows the global index in regular and compact [systemd Journal File Format](https://systemd.io/JOURNAL_FILE_FORMAT/) files. Cite the SHA-256, one-based entry number, zero-based index slot byte offset, ENTRY byte offset and length. The slot points to the ENTRY object. Sequence numbers and microsecond counters remain exact decimal strings. Reception time orders the UTC timeline. A zero or unrepresentable reception time remains undated. Use **Clock changes → Linux journal** for adjacent monotonic comparisons and **Journal source time** for source-to-reception differences.

The reader selects plain system unit, transport, source clock and [core dump report](#review-linux-core-dump-reports) fields. Compressed DATA could conceal a duplicate, so an entry referencing it retains only ENTRY metadata and a warning. Messages, arguments, credentials and arbitrary fields are excluded from stored results. Online state, extra unindexed ENTRY objects and malformed entries are reported. An invalid global index rejects the file. A bad entry is omitted and breaks clock pairing. No recovery of orphaned records, hash table verification or seal verification is attempted.

Limits per file are 128 MiB, two million objects, 250,000 entries, 1,024 references per entry and four million references total. Exceeding the total reference limit stops the scan with a warning. The file size limit on the image reader also applies.

### Review Linux journal exports

Use **New case → Artifact folder** with an existing binary-safe [Journal Export Format](https://systemd.io/JOURNAL_EXPORT_FORMATS/) file named `journal.export` or ending in `.journal-export`. Preserve its original bytes, including LF separators and binary lengths. Supported ext4 images can contain these exports too. JSON output and console text require a separate export. STRATA never invokes journalctl or consults the running system.

Open **Evidence coverage → Linux journal export** to compare dated and undated counts and inspect warnings. Cite the export SHA-256, entry number, zero-based byte offset and entry length. These identify a location in the export. Keep the original journal and export procedure separately. In the combined timeline, use the Linux investigation search for an exact system unit, boot ID or sequence ID. Verify the source and boot independently before comparing entries.

| [Journal field](https://www.freedesktop.org/software/systemd/man/latest/systemd.journal-fields.html) | Interpretation |
| --- | --- |
| `__REALTIME_TIMESTAMP` | Journal reception in Unix microseconds. Only a single valid text value enters UTC order. Missing, repeated, invalid and out-of-range values stay undated. For duplicates, the record gives the count and valid decimal samples from the first two fields. |
| `_SOURCE_REALTIME_TIMESTAMP` | Source Unix microseconds, retained separately even when reception time is missing. New imports record the field count and status. For repeated fields, the record keeps valid decimal samples from the first two fields without choosing a time. |
| `__MONOTONIC_TIMESTAMP` and `_BOOT_ID` | Boot-relative microseconds and a boot identifier. Compare monotonic readings only within an independently verified boot. |
| `__SEQNUM_ID` and `__SEQNUM` | Sequence ID and unsigned 64-bit number. STRATA preserves valid text spelling, field counts and zero-based offsets of the field names. Missing, binary, repeated, zero and invalid values cannot form a comparison pair. |
| `_SYSTEMD_UNIT` and `_TRANSPORT` | Selected plain unit names and transport labels. A unit label alone cannot prove execution, process identity or host identity. |

The reader skips binary values by declared length. It excludes messages, command lines, cursor strings, host names, machine IDs and sender PIDs. [Core dump reports](#review-linux-core-dump-reports) can identify the reported subject PID. Explicit AI detail sharing can expose boot IDs and unit names. Unsupported or repeated unit, transport, boot and monotonic fields are omitted with a warning. An entry needs at least one selected field and a terminating blank line. Broken framing stops parsing before the damaged entry. Earlier complete entries remain available. Limits per export are 250,000 entries and 256 MiB of parsing, with 1,024 fields, 8 MiB per entry and 64 KiB per text line. The full export is hashed. The ext4 reader additionally limits individual files to 64 MiB.

```sh
python -m strata trace ./linux.sqlite --mode linux --value example.service
python -m unittest tests.test_journal_export
```

### Compare native and exported journal entries

Open **Combined timeline → Investigation → Linux · journal sequences**. Enter a 32-digit hexadecimal sequence ID, optionally followed by a colon and decimal number. Clear the field to include unassigned entries. Expand a result to compare that ID and number or return to the full sequence. Use a reception UTC range for larger journals. The range excludes undated entries. Counts describe the filtered rows only.

```sh
python -m strata trace ./native.sqlite ./export.sqlite --mode journal-sequences --value 0123456789abcdef0123456789abcdef:42 --format json
```

* STRATA compares both parts of the [journal address](https://www.freedesktop.org/software/systemd/man/latest/systemd.journal-fields.html) across selected sources. Hexadecimal case and decimal padding do not affect equality. Original spelling remains visible. Groups appear in ID and numeric sequence order, with unassigned entries last.
* Check conflicting boot IDs, reception times and monotonic readings against the source bytes. Matching readings cannot establish identical message content or a shared host. Copies remain visible. The distinct citation count uses source SHA-256 and entry locator. Native offsets point to the binary ID in the file header and the number in the ENTRY object. Export offsets point to the field names.
* **Boot activity → Linux journal → View entries** shows sequence details within one source. Older cases remain unchanged. Reimport into a new case to recover previously skipped fields if the export includes them. AI previews omit sequence IDs and numbers even with parser details enabled.

### Review Linux core dump reports

Import a native journal or binary-safe journal export from a folder or supported ext4 volume into a **new case**. In **Case timeline → Activity → Linux core dump reports**, open a report to compare its journal reception timestamp with the kernel-reported crash clock. The PID filter uses `COREDUMP_PID`. The service unit and sender belong to the reporting context. Existing cases remain unchanged.

Under **Combined timeline → Investigation → Linux · core dump reports**, compare the two clocks side by side. Leave the filter blank or enter an exact recorded process name, boot ID, `PID 42`, `Signal 11` or `SIGSEGV`. Signal names and numbers are independent fields. Check the architecture before interpreting a number. Expand a row and choose **Compare this boot ID** to replace the search while retaining UTC bounds. A repeated ID can come from another copy of the journal. Check the host, PID namespace, source and boot before relating records.

- One journal entry remains one observation. **Reception** controls UTC order, bounds, findings and coverage. `COREDUMP_TIMESTAMP` is a separate decimal count of Unix microseconds. A missing, zero, repeated, invalid or out-of-range crash timestamp stays unresolved. A valid crash clock cannot date an entry with unknown reception. A crash after reception triggers a warning.
- STRATA requires one plain [systemd-coredump message ID](https://man7.org/linux/man-pages/man8/systemd-coredump.8.html) (`fc2e22bc6ee647b6b90729ab34a250b1`). This field is a claim in the journal. Duplicate or unsupported subject and signal fields are omitted. The reader accepts a restricted ASCII `COREDUMP_COMM` up to 15 bytes, a positive PID, numeric signal and code, signal name and explicit truncation flag. Native entries referencing compressed fields retain only ENTRY metadata.
- Cite the source hash, entry locator and zero-based field offsets. Native offsets point to DATA objects. Export offsets point to field names. No dump content, file paths from the report, arguments, environment or stack traces are retained. Independently [check the signal note in a candidate ELF core](#review-a-linux-elf-signal-note). The journal cannot establish that the dump was saved, is complete or matches a particular file.

```sh
python -m strata trace ./linux.sqlite --mode linux-coredumps --value 'PID 42' --format csv
python -m strata trace ./linux.sqlite ./peer.sqlite --mode linux-coredumps --value SIGABRT --format json
```

### Inspect an ext4 volume

In **New case → Disk image**, inspect the image and choose the partition by number, offset, size and UUID. Import a new case for each volume. In **Investigation** choose ext4 for inode clocks or Linux for parsed logs and service settings. The volume source records a SHA-256 for the selected byte range. Parsed files also have their own hashes. Check the image parts, inode number, generation, volume-relative inode offset and parent directory entry offset before citing a path. Hard links can share the same inode and clocks.

```sh
python -m strata inspect ./disk.raw
python -m strata ingest ./disk.raw ./volume.sqlite --volume 2
python -m strata trace ./volume.sqlite --mode ext4 --value /var/log/auth.log
```

The reader handles allocated names and extent-backed data on supported unencrypted 1, 2 and 4 KiB block layouts. It reads modification, inode change, access and available creation times as Unix UTC. Valid inode clocks retain the available precision through nanoseconds in the UTC sequence. Check coverage for invalid names, unclean volumes and omissions. There is no journal replay, checksum validation, deleted-file recovery, symlink traversal, inline or encrypted content extraction. Review important results independently.

If a name contains non-UTF-8 bytes or nonprinting characters, STRATA marks the whole path **Escaped path**. For example, `bytes /%FF.log` starts with the byte `FF` after the slash. The printable name `/%FF.log` contains a literal percent sign. Within an escaped path, `%25` represents a literal percent sign. STRATA retains inode metadata for these entries and their descendants without parsing their file contents.

In either timeline, enter `Percent-escaped bytes` in **Details contain**. Open **Directory name** to check the final component in hex. The byte offsets start at zero in the parent directory’s logical data. The name starts eight bytes into its [directory entry](https://docs.kernel.org/filesystems/ext4/directory.html). For an exact ext4 lookup in **Investigation**, use the full label including `bytes `, or run `python -m strata trace ./volume.sqlite --mode ext4 --value 'bytes /%FF.log'`.

Search **Details contain** for `Duplicate name` if the same name bytes appear more than once in a directory. Compare the parent inode, entry offsets and child inodes under **Directory name** and in the record fields. The count includes observed entries even if a referenced inode cannot be read. Different names for the same inode are ordinary hard links.

STRATA keeps the readable inode clocks for each duplicate without selecting a file to parse or descending through that path. If a damaged subdirectory ends early, its other readable entries receive **Incomplete directory** and the same limits. These paths cannot supply account listings for UID comparisons. Root directory read errors still stop import. These checks compare exact bytes only and do not emulate filesystem case folding.

In **Case timeline**, select **Linux ext4 metadata**. Open an observation and check **Inode clock** and **On-disk clock words**. The [ext4 inode layout](https://docs.kernel.org/filesystems/ext4/inodes.html) bounds extended fields by `i_extra_isize`. With 20 extra bytes, creation seconds at inode +144 fit but the word at +148 does not. STRATA uses signed whole seconds in that case. With at least 24 extra bytes it adds the low two epoch bits times 2³² seconds and reads the high 30 bits as nanoseconds. Hex words show little-endian values decoded as unsigned integers. Add field offsets to the volume-relative inode offset, then add the volume start for an offset in the logical disk image.

Choose **Undated only** to check invalid nanoseconds and all-zero creation fields. A missing creation field produces no row. The all-zero value cannot distinguish an unset field from the Unix epoch. Invalid nanoseconds and partial trailing words trigger coverage warnings. Hard links can repeat a reading. Reimport into a new case to obtain the new fields.

Limits per volume are 100,000 entries, 64 directory levels and 1 GiB of directory and selected file data. Each directory is limited to 16 MiB and each selected file to 64 MiB. Synthetic tests cover raw volumes, MBR, GPT and a single raw ZIP member. The 0.24.0 candidate packages do not include these development readers.

### Review ext4 symbolic links

Import a supported ext4 image into a new case. Choose **Activity → ext4 symbolic links (Linux)** in either timeline. Each directory entry pointing to a symbolic link adds one undated observation. Its inode clocks remain separate. Open **Symbolic link** and **Target bytes** to check the original target, encoding, byte count, SHA-256 and zero-based byte offset within the selected volume.

In **Combined timeline → Investigation → Linux · ext4 symbolic links**, leave the field empty or enter the exact link path. Expand a row and choose **Filter by target SHA-256** to compare the stored bytes across cases. Identical relative targets can refer to different files in different directories. STRATA never follows the links. A link in a systemd dependency directory cannot establish activation or execution.

```sh
python -m strata trace ./volume.sqlite --mode ext4-links --format json
python -m strata trace ./volume.sqlite --mode ext4-links --value /etc/systemd/system/default.target.wants/example.service --format csv
```

- The target hash covers exactly the recorded bytes, excluding slack. The source hash covers the volume. Check **Target display** before comparing spellings. In **Percent-escaped bytes**, each `%HH` is one byte. In **Literal UTF-8**, a percent sign is literal. Use the hex field to distinguish them.
- The reader accepts Linux [fast symbolic links](https://docs.kernel.org/filesystems/ext4/ifork.html) of 1–59 bytes in `i_block` and longer targets shorter than one filesystem block in a single initialized extent. It checks the block bitmap for extent data. Allocation alone cannot establish exclusive block ownership.
- Unsupported layouts including external attribute blocks, encrypted or inline data, ambiguous directory entries, escaped paths and invalid targets retain a reason for omission. The target read budget is 8 MiB per volume. Review coverage for warnings. Local reports and exports can include sensitive targets. Target text, hex and hashes stay out of AI previews.

### Compare ext4 and APFS ownership

For an overview, open **Combined timeline → Investigation → Disk · UID inventory by volume**. Leave the decimal UID blank for all stored owners or enter a number such as `42`. The inventory counts distinct allocated inodes within each case and disk source. Repeated clocks and hard links increase the clock count, while each inode counts once. APFS directory entry clocks are excluded. The inventory is undated. UTC bounds only apply to the separate clock reviews below.

Expand an owner row to inspect its example and each linked listing. Pages keep all the declarations for a UID with that summary. **Coverage** shows the checked and excluded counts by case.

Each UID summary cites one example clock, including the case row, path, raw time fields, source hash and locator. Use the timeline ownership filter for all clocks. Linked account declarations have their own source citations. Check the source path and namespace before drawing conclusions. Duplicate names or UIDs, mounted filesystems, containers and account reuse can all complicate interpretation. A stored UID cannot prove who accessed a file or when ownership changed.

- An account file must be a regular file at `etc/passwd` or `var/db/dslocal/nodes/Default/users/*.plist` relative to the selected volume root, optionally under `private/`. The file path, filesystem UUID, inode and byte offset must agree. ext4 also requires the inode generation. APFS requires the container UUID, checkpoint and volume transaction IDs. The file's own owner can differ from the accounts it lists.
- Only listed UIDs present among eligible inode owners are shown. Use **Unix UID · accounts, logins and memory** to review other declarations, including folder imports and nested copies. Older cases or volumes without the relevant account database can lack context. Missing names cannot establish an unknown or deleted account.
- Check the per-case counts for excluded clock rows and unverified listings. Coverage counts include eligible clocks checked for all UIDs even when selecting one UID. The summary covers indexed rows only. Contradictory ownership citations stop the inventory. Limits per case are 750,000 input rows, 100,001 distinct inodes and 10,000 account file citations. The report is bounded to 2,000 summary and listing rows and 12 MiB, with a separate budget for retained input metadata. Exceeding a limit stops the review.
- CSV and JSON contain the summary and account rows. JSON also includes the case coverage counts.

```sh
python -m strata trace ./linux.sqlite ./mac.sqlite --mode disk-uids
python -m strata trace ./linux.sqlite --mode disk-uids --value 42 --format csv
```

Open **Case timeline → Time & advanced filters** and enter `UID 501` or `GID 20` under **Inode ownership**. Use **Combined timeline → More filters** to compare cases or saved findings. Limit the artifact type to one filesystem if needed.

For counts by case, choose **Investigation → Disk · ext4 and APFS ownership**. Each case shows the number of matching inode clocks, distinct inodes and paths within the selected rows. To review one filesystem, choose **Linux · ext4 ownership** or **macOS · APFS ownership**. JSON includes the per-case counts. CSV retains each matching clock row.

```sh
python -m strata trace ./linux.sqlite ./mac.sqlite --mode inode-owner --value "UID 501"
python -m strata trace ./mac.sqlite --mode apfs-owner --value "GID 20" --format csv
python -m strata trace ./linux.sqlite --mode ext4-owner --value "UID 42"
```

Each match is a clock row for an allocated directory entry. A single inode can have several clocks and names. Compare the volume hash, filesystem UUID, inode number, generation, directory offsets and locator before counting files. Date bounds select inode clocks. They cannot date ownership, identify who changed a file or prove a login. Treat a matching account number in another source as a lead and check host, user namespace and reuse. An embedded log's session user is separate from its inode owner.

On Linux-created ext4 volumes, STRATA combines the two little-endian 16-bit words for each ID. Check the [superblock](https://docs.kernel.org/filesystems/ext4/super.html) creator code at volume byte 1096 and the [inode](https://docs.kernel.org/filesystems/ext4/inodes.html) words at offsets +2 and +120 for UID and +24 and +122 for GID. Add these offsets to the **Inode byte offset** within the volume. A partition's image offset is separate.

On APFS, STRATA reads the unsigned little-endian owner and group at +72 and +76 of the inode value. See `j_inode_val_t` in Apple's [File System Reference](https://developer.apple.com/support/downloads/Apple-File-System-Reference.pdf). The four original bytes for each role appear in hex in storage order. Add each offset to **Inode byte offset** within the container. Check the volume UUID and checkpoint and volume transaction IDs. Two APFS volumes can share a container hash. Directory-entry dates and observations parsed from file contents are outside this search.

Search accepts decimal IDs from 0 through 4294967294. The all-ones value retains raw words with a warning. Other ext4 creator codes retain clocks and a coverage warning. Missing, inconsistent or duplicate fields and parser details over 256 KiB are excluded from ownership searches. Older cases remain unchanged. To recover missing fields, import the source into a separate new case.

### Inspect an APFS container

Run `inspect` again before reusing an APFS volume number on a mixed disk. STRATA reserves partition numbers even when it cannot identify a supported volume. If a previous APFS selector collided with an omitted partition, use the new number shown for the same partition, slot and UUID. Other selectors stay unchanged. For example, an APFS container on partition 1 with two readable volumes and an unsupported partition 2 can offer volumes 1 and 3.

Inspection and **Source and verification** show the partition table’s reported offset and size for up to four omitted partitions, then a count of further omissions. These warnings do not identify the filesystem or explain why a partition was unreadable. Existing cases keep their original selection metadata.

Use **New case → Disk image**. Identify the container by partition and byte offset, then select a volume by its APFS slot and UUID. Use the volume number shown by `inspect` for the CLI. A container with several readable volumes has a separate selector for each one. The source size and SHA-256 cover the shared container partition. They can be identical across sibling cases. Verify the volume UUID, container UUID, checkpoint and volume transaction IDs (XIDs), inode and container-relative offsets under **Source and verification**. Launchd and quarantine files read from the tree have separate file hashes.

```sh
python -m strata inspect ./container.raw
python -m strata ingest ./container.raw ./selected.sqlite --volume 1
python -m strata trace ./selected.sqlite --mode apfs --value /LaunchAgents/review.plist
python -m strata trace ./selected.sqlite --mode macos
```

This experimental reader checks metadata block checksums and reads current directory entries from the highest supported checkpoint on a 4 KiB layout with a contiguous descriptor area. The four inode clocks retain Unix nanoseconds. Each readable, reachable non-root directory entry has its own name-specific clock, even when the target inode is unavailable. Reimport into a new case to index these readings. Exact investigation matches use recorded spelling, even on a case-insensitive volume.

**Review when a name was added.** In **Case timeline** or **Combined timeline**, choose **Activity → APFS directory entries**. Open a row and compare the path, parent inode and target inode. Two hard links can have different directory clocks. The entry alone cannot establish file creation, a rename, a move or execution.

To find unresolved targets, enter `Inode unavailable` in **Details contain**. Open **Directory record** to see the parent inode and **Referenced file ID**. STRATA reads this ID from the first eight bytes of the directory value. It keeps each such record separate, even when IDs match. A readable directory clock can still appear in UTC. The record alone cannot establish whether the target was present or deleted. STRATA attributes no ownership, inode times, contents or descendants through that reference.

- The [Apple File System Reference](https://developer.apple.com/support/downloads/Apple-File-System-Reference.pdf) defines `j_drec_val_t.date_added` at byte +8 of the directory record value. **Directory time (raw)** preserves all 64 bits as decimal text in nanoseconds since the Unix epoch. **Clock byte offset** is relative to the APFS container. Add the partition start for the location in the logical disk image.
- STRATA sequences positive readings through 2⁶³−1 nanoseconds. Zero may be unset or the epoch. A high bit can give conflicting signed and unsigned readings. STRATA retains both categories under **Undated only** with coverage warnings. Check the raw value before drawing conclusions.
- CSV and JSON retain the source hash, volume and container UUIDs, transaction IDs and locator. The same fields appear in **Investigation → macOS · APFS inode, directory and attribute times** and the CLI trace above.

**Compare symbolic links across APFS and ext4.** For new imports, choose **Activity → Symbolic links (APFS and ext4)** in either timeline. In **Combined timeline → Investigation → Disk · symbolic links**, select the cases to compare. Enter an exact link path or open a row and choose **Filter by target SHA-256**. The CLI accepts the same optional filter with `--value`.

```sh
python -m strata trace ./selected.sqlite ./volume.sqlite --mode disk-links --format json
```

- Each row describes one name, undated. The counts include hard links in the filtered results. Identical target bytes can resolve differently under different parents or mounts. STRATA never follows the link. A match does not establish a common destination, access or execution.
- On APFS, check the volume UUID, checkpoint, inode and directory entry. The source hash covers the container partition. STRATA reads only an embedded, filesystem-owned `com.apple.fs.symlink` attribute with matching inode and directory types. The [Apple File System Reference](https://developer.apple.com/support/downloads/Apple-File-System-Reference.pdf) describes the four-byte `j_xattr_val_t` header. **Attribute SHA-256** covers the payload after that header, including any final NUL. **Target SHA-256** and **Target bytes (hex)** exclude one final NUL. No other bytes are normalized.
- Check coverage for missing, duplicate, malformed or unsupported attributes and directory type conflicts. The link inode stays visible without a target. STRATA budgets 8 MiB each for collecting embedded payloads and copying them across names. Exported paths and bytes can be sensitive. Import separately to review links from older cases.

The reader omits encrypted and sealed volumes, snapshots, Fusion devices, firmlink merging, external symlink streams, compressed and sparse file contents, and deleted files. It does not validate the complete container or replay transactions. Check import warnings for skipped volumes and files. Large or unsupported trees can stop import. Limits include 100,000 names and inodes each, 64 directory levels, 500,000 records per tree, 65,536 metadata block reads per pass, 64 MiB per selected file and 1 GiB of selected file contents. Tests use synthetic structures, including sibling volumes and GPT and MBR partitions. Independent validation on a populated production macOS filesystem is still needed.

### Precise UTC timelines

New imports preserve up to nine fractional digits for ext4, APFS, Linux ISO authentication logs, macOS quarantine and explicitly zoned Linux and Mac task exports. Precision does not establish clock accuracy. SQLite floating-point quarantine values may already have lost precision. Inspect the recorded clock and time basis. Seven digits remain the normal representation for 100 ns ticks. Two more digits appear when needed, without rounding. UTC bounds in the workbench include the whole second. Clear them to see undated records. Existing cases stay unchanged. Reimport into a separate case to apply new interpretations.

### Compare memory tasks, sockets and kernel modules in the development checkout

Use a separate **Artifact folder** per host and capture. Alternatively, inspect an image, select the correct volume and check **Add Volatility CSVs from the same host**. Select each CSV explicitly. A disk and an export in one case still need independent host and acquisition verification. For a raw file, use **Memory capture** and choose the captured system as described below.

| Volatility 3 export | Required layout and clock | Scope |
| --- | --- | --- |
| [linux.pslist.PsList](https://github.com/volatilityfoundation/volatility3/blob/stable/volatility3/framework/plugins/linux/pslist.py) | `linux.pslist.csv` or `linux.pslist.PsList.csv` with OFFSET (V), PID, TID, PPID, COMM, UID, GID, EUID, EGID and CREATION TIME | A task can be a thread. PID filters do not match TID or PPID. Check namespaces and capture context. |
| [mac.pslist.PsList](https://github.com/volatilityfoundation/volatility3/blob/stable/volatility3/framework/plugins/mac/pslist.py) | `mac.pslist.csv` or `mac.pslist.PsList.csv` with OFFSET, NAME, PID, UID, GID, Start Time and PPID | A zone-free Start Time remains undated. Verify the exporting tool's time handling independently. |

#### Compare Linux task IDs

In **Combined timeline → Investigation**, choose **Linux · Task IDs** and select **Compare IDs**. Each row compares UID with EUID and GID with EGID in a single Linux pslist observation. The review keeps threads and repeated PIDs separate. Expand a row to check its source hash, CSV lines and byte span, virtual offset when available, original creation clock and offline runner provenance when recorded.

Use the same search in **Case timeline → Time & advanced filters** or **Combined timeline → More filters** under **Linux task IDs**. You can narrow it with **Process ID** or the ordinary **Unix UID** filter.

| Search | Includes |
| --- | --- |
| `different` | At least one complete pair differs |
| `incomplete` | Either pair has a missing or reserved value (4294967295) |
| `same` | Both pairs are complete and equal within each pair |
| `EUID 0` | The reported effective UID is zero. UID, GID and EGID searches also match only the named role. |

```sh
python -m strata trace first.sqlite second.sqlite --mode linux-task-ids --value different
python -m strata trace first.sqlite --mode linux-task-ids --value "EUID 0" --format csv
```

An observation may match both `different` and `incomplete`. Counts in the review refer to the selected rows. Clear time bounds to include undated tasks. Missing or inconsistent source coordinates, ID types and clocks can exclude older or damaged records from this review. Original cases remain unchanged.

The clock dates task creation. It cannot date a change of IDs. Verify the capture, symbols, user namespace and host before interpreting differences. Even an effective UID of zero alone cannot establish escalation or operator identity.

#### Review memory sockets

To review sockets, import original Volatility 3 CSVs in an **Artifact folder**. These two plugins are CSV-only in STRATA. Keep the listed columns, with optional TreeDepth. A host prefix separated by a dot, space, underscore or hyphen is allowed. Limits are 128 MiB per file, 250,000 data rows and 64 KiB per logical row.

| Export | Required columns | Interpretation |
| --- | --- | --- |
| [linux.sockstat.Sockstat](https://github.com/volatilityfoundation/volatility3/blob/stable/volatility3/framework/plugins/linux/sockstat.py) · `linux.sockstat.csv` or `linux.sockstat.Sockstat.csv` | NetNS, Process Name, PID, TID, FD, Sock Offset, Family, Type, Proto, Source Addr, Source Port, Destination Addr, Destination Port, State, Filter | Source is the local socket end. Destination is the foreign end. Compare the network namespace and task context. Shared descriptors may recur. Filter contents are omitted. |
| [mac.netstat.Netstat](https://github.com/volatilityfoundation/volatility3/blob/stable/volatility3/framework/plugins/mac/netstat.py) · `mac.netstat.csv` or `mac.netstat.Netstat.csv` | Offset, Proto, Local IP, Local Port, Remote IP, Remote Port, State, Process | Remote is the foreign end. The last slash in Process separates the reported label from the PID. Unix socket paths are excluded. |

Open **Combined timeline → Investigation → Network · connections and DNS**. Clear both UTC bounds and leave the search empty or enter an IP address. **TCP endpoint** matches an address and port, for example `[2001:db8::2]:443`. Use **Memory · all observations** for a PID. Check **Source and verification** for the CSV row, hash and socket offset. These TCP and UDP rows stay undated. Check Evidence coverage for skipped rows. A socket and a task label alone cannot establish traffic, initiation, ownership or process identity. The default AI preview masks endpoint labels. Enabling details may expose addresses, names and numeric IDs.

#### Compare sockets with captured packets

Select the packet and memory cases under **Combined timeline → Investigation → Network · connections and DNS**. Leave the UTC bounds clear to include undated sockets. Filter by IP if needed. The **IP address** and **TCP endpoint** reviews use the same comparison when both kinds of record remain after filtering.

```sh
python -m strata trace memory.sqlite traffic.sqlite --mode network --value 192.0.2.2 --format json
```

- **Endpoint match** requires the same TCP or UDP protocol, IP family, addresses and nonzero ports. IPv6 spellings compare numerically. STRATA retains the recorded labels. **Local matches source** means the socket's local address and port equal the packet's source. The reverse orientation is **Local matches destination**.
- Use **Open packet** and **Open socket** to inspect one example for each orientation. Check all alternatives in the results or CSV/JSON exports. Repeated rows and copies count separately. Flow numbers belong to one capture source in one case. An undated packet has its own flow.
- **Different NetNS values** flags competing Linux `sockstat` rows with the same local and foreign endpoints in one CSV in one case. Use **Open socket** to inspect two contrasting examples from one group. The packet row identifies which end matched the local socket. Each socket row with a comparable value links to one alternative. Review the remaining rows and export the comparison before changing filters.
- STRATA counts distinct positive 32-bit namespace numbers separately by case, export and local end. Missing, zero or inconsistent values remain unresolved. Overlapping byte spans or conflicting line numbers leave the affected group unresolved. The underlying endpoint observations remain visible. A packet cannot identify a namespace. Repeated numbers across captures cannot identify a host, process or session.
- Incomplete or ambiguous pairs, including wildcard, multicast and identical endpoints, stay visible outside the comparison. A missing source digest, invalid packet span or missing CSV citation can also exclude a row. Compare the capture interface, namespace, hashes, raw clocks and byte offsets under **Source and verification**.
- Verify acquisition times, hosts, network address translation and endpoint reuse independently. The comparison applies only to selected rows and imposes no time proximity. Windows endpoint creation and packet capture clocks have different meanings. A shared pair cannot establish which process sent a packet, who initiated a connection or whether data arrived.

#### Compare Sysmon network clocks with captured packets

Select cases containing Sysmon Event 3 and packet captures in **Combined timeline → Investigation → Network · connections and DNS**. You can also use **IP address** or **TCP endpoint**. The comparison uses the selected rows with the same protocol and both address and port pairs in either order.

```sh
python -m strata trace events.sqlite traffic.sqlite --mode network --value 192.0.2.2 --format json
```

- **Logged** is the event creation time used for sorting and UTC bounds. Packet bounds use capture time. Clear the bounds to include undated rows. Only the event's **UtcTime** field supplies the Sysmon reading for comparison.
- **Earlier**, **Equal** and **Later** identify the nearest readings on the other side. The difference always uses **packet minus Sysmon UtcTime** in seconds. A positive value means the packet clock reads later, even when you open the comparison from a packet. Nine decimal places retain the arithmetic. The clocks may have much coarser precision or be unsynchronized.
- Use **Open packet** or **Open Sysmon** to inspect an example. Ties show a count and one example in case and record order. Check all rows in the review or its CSV/JSON export. Unresolved clocks can still have matching endpoints but supply no difference.
- Check the original timestamps, host, interface, flow, endpoint order and source citations. There is no time cutoff. A distant reading, reused address, translated endpoint or duplicate capture can match. These leads cannot establish a common session, process identity or network latency.

### Review descriptors and Windows File handles

Import CSVs in a separate **Artifact folder** for each host and capture. For Linux and macOS, use these Volatility 3 exports with the listed columns. TreeDepth and the class suffix `.Lsof` before `.csv` are optional. A host prefix is allowed. Each lsof export is limited to 128 MiB and 250,000 rows. See **Evidence coverage → Memory observations** for skipped rows and import limits.

| Export | Columns |
| --- | --- |
| [linux.lsof.csv](https://github.com/volatilityfoundation/volatility3/blob/stable/volatility3/framework/plugins/linux/lsof.py) | PID, TID, Process, FD, Path, Device, Inode, Type, Mode, Changed, Modified, Accessed, Size |
| [mac.lsof.csv](https://github.com/volatilityfoundation/volatility3/blob/stable/volatility3/framework/plugins/mac/lsof.py) | PID, File Descriptor, File Path |

Open **Combined timeline → Investigation → Memory · descriptors and File handles**. Clear both UTC bounds. Leave the search blank to review all descriptors and Windows File handles, or enter a decimal PID. Other text matches the complete recorded name exactly, including case, spaces, renderer escapes and any deleted suffix. Select **Exact name only** for a numeric name. Use **Find this name** and **Review this PID** to switch between searches across the selected cases.

For Windows, supply a Volatility 3 `windows.handles.csv` export with PID, Process, Offset, HandleValue, Type, GrantedAccess and Name columns. The review includes only File objects from this export. New imports preserve the literal printable Name field up to 4,096 characters and flag leading and trailing spaces. Missing values and renderer placeholders remain unnamed. Older indexes can have trimmed names. PID and blank searches show those rows with a warning. Exact searches exclude them. Reimport into a new case to verify spelling. Check the CSV byte span separately from the exported object offset. A File handle can refer to a device or pipe. Granted rights alone cannot establish a read or write. Windows `handles.csv` rows appear here only for object type `File`. Other handles remain available in **Memory · all observations**. The CLI supports the same filter.

```sh
python -m strata trace capture.sqlite --mode memory-file --value 73 --format json
python -m strata trace capture.sqlite --mode memory-file-name --value 73 --format csv
```

Check **Source and verification** for the CSV locator and hash. A descriptor can refer to a socket, pipe or device. A shared number or name across snapshots cannot establish identity. Compare the host, capture and filesystem independently. Linux changed, modified and accessed clocks describe the inode. Only explicit clock offsets permit UTC conversion. The descriptor stays undated, even when all inode times resolve. Neither those times nor granted rights can prove an open, read, write or deletion by that process. CSV and JSON exports can include sensitive names. AI previews omit descriptor paths, task names and handle labels.

### Inspect NTFS symbolic links and junctions

Import a raw `$MFT` or supported NTFS disk into a new case. Choose **Activity → NTFS reparse points** on either timeline. In **Combined timeline → Investigation → NTFS · reparse points**, enter a full FILE reference such as `6:3`, or expand a row and choose **Filter by target SHA-256**. Leave the value empty to include unresolved rows. The snapshots are undated. Existing cases stay unchanged.

```sh
python -m strata trace disk.sqlite --mode ntfs-links --value 6:3 --format json
python -m strata trace first.sqlite second.sqlite --mode ntfs-links --format csv
```

- Compare the **Substitute name** with the **Print name**. The latter is display text and can be absent or different. STRATA reads both ranges independently using Microsoft's [REPARSE_DATA_BUFFER](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_reparse_data_buffer) layout. Relative and absolute labels come from the stored symbolic link flags. The mount point tag alone cannot distinguish a junction from a volume mount.
- The source SHA-256 covers the MFT stream. **Reparse SHA-256** covers the resident value after FILE sector fixups. Name and reparse attribute offsets are relative to the FILE record. Value and path buffer offsets are relative to the MFT stream. Substitute and print offsets are bytes from the path buffer. **Target SHA-256** covers just the declared substitute name bytes in UTF-16LE. Unsafe display text appears as hex.
- The review counts matching names, including hard links, within the filtered rows. Compare parents, volumes and sequence numbers separately. Matching bytes cannot establish the same destination, access or execution. STRATA never follows a link. CSV, JSON and findings can contain sensitive paths and bytes. AI previews withhold reparse metadata.
- Only allocated base records with a single supported resident attribute and the reparse flag qualify. Attribute lists, unsupported tags, conflicting layouts and invalid names yield no target. Check coverage for unreadable FILE records. The reader limits copied reparse values to 8 MiB per MFT across all names.

### Compare Windows File handles with NTFS names

Add a case containing a Volatility 3 `windows.handles.csv` and a case containing the relevant `$MFT` in **Combined timeline**. A single case containing both sources works too. In **Investigation → Windows · File handles and MFT**, enter a decimal PID or a volume-relative path such as `\Reports\Review.txt`. Choose **Compare paths**. Expand a result to compare that path across PIDs or return to the selected PID.

```sh
python -m strata trace memory.sqlite disk.sqlite --mode windows-handles --value 73 --format json
python -m strata trace memory.sqlite disk.sqlite --mode windows-handles --value '\Reports\Review.txt' --format csv
```

* PID searches include File handles from each selected export. Check the **Object name**, **Prefix removed** and **Volume-relative path**. STRATA accepts a single leading backslash or removes one drive prefix (`C:`, `\??\C:`) or numbered local device prefix (`\Device\HarddiskVolume7`). It makes no drive-to-volume assignment. Verify the host, boot, volume and acquisition independently.
* Comparison preserves case, spaces and Unicode spelling. It requires a complete allocated MFT snapshot path. No basename matching, alias expansion, stream matching or filesystem lookups occur. UNC names, named pipes, unsupported namespaces, renderer escapes with doubled separators, dot components, unnamed handles and older names with unverified spacing stay outside comparison. PID searches retain those rows. Reimport older exports into a new case to verify spelling.
* **Exact reparse name** means a handle label matches the full path of a reparse point. **Directory prefix only** means a reparse directory such as `\Mount` matches a complete prefix of a longer handle path such as `\Mount\work\Report.txt`. This comparison is by spelling across selected cases. A prefix alone contributes no exact MFT candidate. One directory can match both ways and still occupy a single row.
* Expand the handle and choose **Open name** or **Open prefix** to inspect an example [reparse record](#inspect-ntfs-symbolic-links-and-junctions). The case letter and row number identify the citation. Check all candidates if several match. The review retains offsets and hashes on the MFT rows. It never matches against or follows the substitute or print name. A missing link label can reflect an older import or unsupported data.
* **Path only** is a lead. Multiple MFT candidates count distinct combinations of source SHA-256 and NTFS reference. Copies remain visible. Different handle prefixes may indicate unrelated volumes. A missing candidate cannot establish deletion. Expand the rows to compare CSV byte spans, object offsets, MFT record locations and parent references. Both snapshots stay undated. File clocks and granted rights cannot establish when a process accessed a file.

### Compare macOS memory descriptors with APFS names

Open **Combined timeline → Investigation → macOS · lsof and APFS** with a Volatility 3 `mac.lsof.csv` case and the relevant APFS volume cases. Enter a decimal PID to see descriptor labels from each export alongside APFS directory entries with the same literal path. Expand a row and choose **Compare this path** to see other matching descriptors, including other PIDs. **Review this PID** searches that number across the selected exports.

```sh
python -m strata trace memory.sqlite volume.sqlite --mode macos-descriptors --value 73 --format json
python -m strata trace memory.sqlite volume.sqlite --mode macos-descriptors --value /LaunchAgents/review.plist --format csv
```

- **Path only** means the spellings agree. The CSV supplies no file ID or volume. Verify the host, volume, mount point, links and collection times independently. The review preserves case, Unicode spelling, spaces and suffixes. It never opens the recorded paths. Non-path labels and paths with empty or dot components remain visible under a PID, outside the comparison.
- **Exact symlink name** means a descriptor label matches an APFS symbolic link by spelling. **Symlink prefix only** means a link such as `/Tools/current` forms a complete prefix of a longer label such as `/Tools/current/tool`. A prefix adds no exact APFS candidate. One directory entry can serve both roles in a PID search and is shown once.
- Expand a descriptor and choose **Open link name** or **Open link prefix** to inspect an example. The longest matching prefix supplies the example. **Open descriptor** returns to a cited label below the prefix. All matching rows, including copies, remain in the review and its CSV and JSON exports. A path search needs a matching descriptor to show prefixes.
- STRATA uses the APFS inode mode at byte +80 for the link type. Check the source hash, inode, directory record and mode offset. No link target is followed or included in this comparison. Use **Disk · symbolic links** to review stored targets and directory type conflicts separately. A prefix alone cannot establish how the path resolved.
- **Multiple APFS entries** flags competing citations. Check the container hashes, volume UUIDs, checkpoints and directory offsets. Copies of one citation remain separate rows. An unavailable inode stays unresolved. Missing matches can reflect case coverage or different mount paths.
- Repeated PID and descriptor numbers with different labels are flagged within each CSV during PID searches. A PID can be reused. A descriptor cannot establish who opened a file or when. The view groups by path and takes no UTC bounds. The APFS clock records when the directory entry was added. Descriptor rows retain their CSV line and byte span and stay undated.

### Compare Linux memory descriptors with ext4 names

Select the relevant cases under **Combined timeline → Investigation → Linux · lsof and ext4**. Use an exact absolute path to check for conflicting inode numbers. Expand a row and choose **Compare this inode** to look for other names, including hard links. **Compare this path** returns to a literal name. General file and timeline searches also recognize forward slashes in memory cases, but those searches are case-insensitive.

```sh
python -m strata trace memory.sqlite disk.sqlite --mode linux-inodes --value /var/log/auth.log
python -m strata trace memory.sqlite disk.sqlite --mode linux-inodes --value 12345 --format csv
```

- The review compares each regular Linux lsof descriptor with the selected regular ext4 names and vice versa. For the same literal path and decimal inode number, check **Bytes** and **Modified (UTC)** independently. Repeated observations remain separate. In `linux-inodes` exports the `Comparison` value and count key formerly called `Fields agree` and `Fields agree (rows)` are now `Size agrees` and `Size agrees (rows)`.
- **Same UTC** requires equal readings at equal recorded precision. **Shared digits** means the readings agree through the last digit available in both. STRATA does not round the longer reading. **Different UTC** means they disagree at that precision. Missing, invalid or unzoned clocks remain **Unresolved**. No examiner timezone is used.
- Expand **Mixed readings** to see counts and open an example record for each outcome. **Modification peers** counts only opposite-source rows with the same path and inode. With exactly one such row and equal clock precision, **lsof minus ext4 (seconds)** gives the signed difference down to the recorded precision. A positive value means the lsof modification time is later. Neither agreement nor a difference establishes what happened between captures.
- Verify the host, capture, mount namespace and filesystem before drawing conclusions. The descriptor's device number has no automatic mapping to the filesystem UUID. The review flags multiple device numbers for an inode within the selected rows of a single CSV. A reused PID or inode, an identical file size or a shared pathname cannot identify the file or establish access.
- The comparison retains literal spelling, including a trailing ` (deleted)` label. An escaped disk name can appear in an inode search but cannot equal a CSV path. Ambiguous directory entries and rows missing required citations are excluded. Check **Matches by case** and **Evidence coverage**. A missing result cannot establish absence.
- The ext4 modification field supplies one citation per name. Use **Linux · ext4 inode times** for all clocks. Inode clocks on a descriptor never date the open. The comparison takes no UTC bounds. Both CSV and JSON retain available raw clocks, identifiers, source hashes and locators. Treat paths and task names as sensitive.

### Review memory kernel modules

For **Memory · kernel modules**, import one of the following Volatility 3 CSV layouts. The renderer's TreeDepth column is optional. Use the listed filename or include the class suffix before `.csv` (for example `windows.modules.Modules.csv`). An optional host prefix with a separator is allowed. Keep the original header. Extra columns or a platform mismatch reject the layout.

| Plugin and filename | Required columns | Retained fields |
| --- | --- | --- |
| [windows.modules](https://github.com/volatilityfoundation/volatility3/blob/stable/volatility3/framework/plugins/windows/modules.py) · `windows.modules.csv` | Offset, Base, Size, Name, Path, File output | Offset, base, size in hex and module name |
| [windows.modscan](https://github.com/volatilityfoundation/volatility3/blob/stable/volatility3/framework/plugins/windows/modscan.py) · `windows.modscan.csv` | Offset, Base, Size, Name, Path, File output | Pool scan result, module name, hex offset, base and size. [Compare with the list](#compare-windows-module-exports). |
| [linux.lsmod](https://github.com/volatilityfoundation/volatility3/blob/stable/volatility3/framework/symbols/linux/utilities/modules.py) · `linux.lsmod.csv` | Offset, Module Name, Code Size, Taints, Load Arguments, File Output | Offset, code size in hex and module name |
| [mac.lsmod](https://github.com/volatilityfoundation/volatility3/blob/stable/volatility3/framework/plugins/mac/lsmod.py) · `mac.lsmod.csv` | Offset, Name, Size | Offset, name and decimal size in bytes |

Open **Combined timeline → Investigation → Memory · kernel modules**, clear UTC bounds and leave the name blank or enter an exact case-sensitive name. Check platform, source digest, row and offset before comparing cases. These lists have no load time, PID or host identity. They remain undated. Identical addresses or names across captures do not establish a link. Lists can be incomplete and cannot establish execution, integrity or the absence of hidden modules. Path, arguments, taints and dump output are excluded. The AI preview masks module names by default. Opting into details exposes names and addresses.

Generate the CSV offline on a trusted analysis system with Volatility 3 and matching local symbol tables. Linux requires symbols matching the captured kernel build and banner. macOS requires matching kernel symbols for a supported build and architecture. Check the plugin requirements, capture format and symbol selection there. STRATA reads the export and cannot confirm the symbols, completeness, host or capture hash from a CSV. Keep those records with the acquisition. Use UTF-8 CSV with one header and no tool banner. Each Linux, macOS or Windows kernel module export and each Linux or macOS task export is limited to 128 MiB, 250,000 nonempty data rows, 64 columns and 64 KiB per logical row. Inspect **Evidence coverage** for omissions.

### Compare Windows module exports

In **New case → Artifact folder**, import one `windows.modules.csv` and one `windows.modscan.csv` together. The class suffixes `.Modules` and `.ModScan` before `.csv` are optional. Keep the original columns. The filename supplies the method. Verify independently that both exports used the same capture, filters and symbols. Use one case per capture.

1. In **Case timeline → Activity → Kernel modules**, check the source and recorded fields. All platforms remain undated. Check **Evidence coverage** for missing, rejected or skipped rows.
2. In **Combined timeline → Investigation → Windows · module list vs scan**, choose **Compare exports**. The review compares only within a case. A pair needs two distinct, nonempty CSVs with matching folder and exact prefix, complete row coverage and valid bases, names and sizes. Older cases remain unchanged. To check original name spacing, import into a new case.
3. Select **Differences and gaps** to hide agreements. Expand a row for CSV hashes, physical lines, byte span and any unique peer citation. **Review this image base** shows all rows at that numeric base in each selected case. An exact name filter is applied after comparison, preserving competing names.

**Fields agree** means the reported image base, case-sensitive module name including spaces, and numeric size agree. The object offsets can use different address spaces. **List only** and **Scan only** describe the two exports. A pool scan can return stale records. Repeated bases have no unique pairing, and identical CSV hashes supply no independent comparison. Check the capture before inferring presence, integrity, activity or concealment. Paths and output fields are excluded.

```sh
python -m strata trace ./capture.sqlite --mode windows-modules --value :review
python -m strata trace ./capture.sqlite --mode windows-modules --value base:0xffffabcd12345678 --format csv
```

The review checks up to 128 Windows module exports and 20,000 rows per case. Narrow the result to at most 2,000 records and 12 MiB. These limits apply to this comparison.

### Compare Windows process lists and pool scans

Import one Volatility 3 `windows.pslist.PsList.csv` and one `windows.psscan.PsScan.csv` in the same artifact folder per capture. Short forms such as `windows.pslist.csv` and `windows.psscan.csv` also work. Use the same folder and exact prefix for both files. In **Combined timeline → Investigation**, select **Windows · process list vs scan** and **Compare processes**. A single case works. Each additional case gets its own comparison.

- Choose **Differences and gaps** to omit rows where the indexed fields agree. Expand a row to inspect source hashes, CSV byte spans, recorded clocks, virtual or physical offsets and the other export's citation. Choose **Review PID** to see that number across the selected cases.
- Open **Matches by case** to check how the exports were paired. **CSV labels only** means STRATA could check the names and folder but could not confirm a shared capture. **Shared capture hash** requires matching capture digests from the offline runner. Verify the acquisition, symbols and plugin filters independently.
- **List only** and **Scan only** describe a PID in the compared exports. A pool scan may include stale or exited processes. These results cannot prove concealment or current activity. STRATA flags repeated PIDs, PID zero and unresolved lifetimes separately. A PID can be reused even on the same machine.
- For one row per method at a PID, compare indexed process basenames, creation and exit UTC, parent PID and session ID. Offsets can refer to different address spaces. The comparison never uses offset equality. Confirm the original fields and precision before inferring a common lifetime.

The review checks all process rows before applying a PID filter. Incomplete, duplicated or conflicting sources and older cases without the required coverage prevent one-sided conclusions. The review accepts up to 128 process exports and 20,000 rows per case, with 2,000 results or 12 MiB overall. Use **Memory processes (Windows)** under **Activity** in either timeline to filter individual observations by UTC, including separate process-tree rows. The full comparison excludes process trees and rejects UTC bounds. Existing cases stay read-only.

```sh
python -m strata trace ./capture.sqlite --mode windows-processes --value :review
python -m strata trace ./capture.sqlite --mode windows-processes --value 1044 --format csv
```

Windows process names remain masked in AI previews unless you explicitly include details. Check the preview and any tool's retention settings before sharing. Argument columns and dump output stay excluded.

### Compare Windows event and memory clocks

In **Combined timeline → Investigation**, select **Windows · event and memory clocks**. Add cases containing Security or Sysmon EVTX logs and Windows Volatility 3 process CSVs. Enter a positive decimal or hexadecimal PID. You can also expand **Windows · process list vs scan** and choose **Compare event clocks for PID**.

```sh
python -m strata trace ./logs.sqlite ./memory.sqlite --mode windows-process-clocks --value 0x2a --format json
```

Each event is compared with every matching `pslist`, `psscan` and `pstree` row across the selection. **Event − creation (s)** subtracts memory `CreateTime` from the event clock. A positive value means the event clock is later. The seven decimal places show the arithmetic in 100 ns ticks. Check the raw fields for source precision and clock accuracy.

- Security 4688 uses the child `NewProcessId` and the logged `SystemTime`. Logging can lag creation. Sysmon 1 uses `ProcessId` and its own `UtcTime`. The logged time and its difference from `UtcTime` appear separately. A missing or unusable `UtcTime` stays unresolved.
- Expand **Mixed readings** for each signed difference and its case and record reference. Memory starts with unknown offsets (including negative zero), missing clocks or reversed lifetimes stay outside the calculation. The indexed record times remain unchanged. Open a record to inspect or bookmark the original observation.
- Different event computer labels trigger a warning. Compare capture hashes, hosts, boot intervals and process GUIDs independently. A shared PID or clock cannot identify a process. Pool scans can include stale entries. Repeated exports can reflect one capture. Check **Matches by case** for incomplete inputs.
- CSV and JSON comparisons include citations, names and clock fields. They exclude command lines even when indexed. The review rejects UTC bounds and stops above 256 matching observations overall. Each case is limited to 500,000 candidate events, 512 MiB of event metadata and the process export limits above. Narrow the case selection when necessary.

### Review memory processes

Open **Combined timeline → Investigation → Memory · processes**. Search by PID or leave it blank. Verify the CSV digest, row, offset, clock basis and identifiers in **Source and verification**. Only explicit offsets or UTC markers enter the UTC sequence at representable precision. Kernel names are mutable labels. Do not infer a user, an executable path, a unique lifetime or a link between captures from a label or numeric ID. The parser excludes argument columns and dump output. Explicit AI details can include sensitive task names and numeric IDs.

```sh
python -m strata ingest ./linux-memory ./linux-memory.sqlite
python -m strata ingest ./mac-memory ./mac-memory.sqlite
python -m strata trace ./linux-memory.sqlite ./mac-memory.sqlite --mode memory-process --value 73
python -m strata trace ./linux-memory.sqlite ./mac-memory.sqlite --mode memory-kernel
```

### Reproduce the three-system review

Run `python -m unittest tests.test_workbench_platforms tests.test_scoped_triage` from the configured checkout. The first test creates separate synthetic NTFS, ext4 and APFS disk cases, each with an explicit memory export. It verifies hashes, combines the timeline, saves six source observations, checks CSV and JSON citations and compares the case bytes after review. The second test checks that a local MCP client cannot search fields outside the approved preview or reuse a revoked or expired link. No external model or original media is needed.

Use these public references to plan independent checks. The development readers cover the specific subsets above.

| Comparison | What to verify independently |
| --- | --- |
| [MFTECmd](https://github.com/EricZimmerman/MFTECmd) and [RECmd](https://github.com/EricZimmerman/RECmd) | Compare NTFS record and sequence, timestamp field, Registry key, value and hive recovery state. STRATA's targeted views cover selected records and settings. They do not implement every batch rule or recovery method. |
| [Sleuth Kit](https://github.com/sleuthkit/sleuthkit), [Dissect extfs](https://github.com/fox-it/dissect.extfs) and [Dissect APFS](https://github.com/fox-it/dissect.apfs) | Compare partition boundaries, inode allocation, hard links and raw clock fields. Recheck unsupported layouts separately. Filesystem checksums and forensic acquisition integrity are distinct checks. |
| [mac_apt](https://github.com/ydkhatri/mac_apt) | Check volume role, launchd configuration, quarantine history and associated WALs. Native Unified Log archives, snapshots and a merged macOS namespace remain outside this reader. |
| [Volatility 3](https://github.com/volatilityfoundation/volatility3) | Verify capture layer, symbols, plugin version and renderer. Linux and macOS task lists alone do not cover memory mappings, open files or sockets. |

## What's new in 0.24.0

- Use **Combined timeline → Investigation** to follow a file, account, network endpoint or process across up to eight cases. Open **Source and verification** to check the timestamp, locator and hash before exporting a lead.
- Import PowerShell transcript clocks using an explicit IANA zone. Repeated local times keep both possible UTC instants. Skipped and unresolved times remain outside the UTC sequence.
- Review packet metadata, directory changes, additional Windows artifacts and Recycle Bin companion hashes. Historical NTFS imports and offline Volatility 3 processing require separate optional installations. Neither engine is included in the standalone downloads.

Windows, Linux and macOS are supported **examiner systems**. The 0.24.0 release reads NTFS disk volumes and selected extracted artifacts. For the additional ext4 and APFS readers, see [the development checkout](#review-linux-and-macos-evidence-in-the-development-checkout). Existing cases require no conversion. To index additional artifacts or reinterpret a transcript clock, import the source into a new case.

## Run the standalone app

STRATA 0.24.0 includes Python, SQLite and the artifact readers in its standalone packages. Extract the entire archive for your processor. No Python installation, terminal or internet connection is needed to investigate a case. A GitHub source download requires the [checkout setup](#first-time-setup-for-a-new-checkout).

Existing Filetrail case indexes open directly. If the default STRATA library does not exist, the standalone app reuses a local `Filetrail Cases` directory in your home folder. No database migration is required.

| System | Package in `dist/` | Launch |
| --- | --- | --- |
| Windows x64 | `STRATA-Windows-x64.zip` | Extract all, then open `STRATA.exe` inside the STRATA folder. |
| Linux x86-64 | `STRATA-Linux-x86_64.tar.gz` | Extract with permissions preserved and run the `STRATA` executable. |
| Linux ARM64 | `STRATA-Linux-aarch64.tar.gz` | Extract with permissions preserved and run the `STRATA` executable. |
| macOS 11.3+ on Apple Silicon | `STRATA-macOS-arm64.zip` | Extract with Archive Utility and open the enclosed `STRATA.app`. The same app is in `dist/macos/` after a local build. |

Windows and Linux use your default browser for the local interface. Keep the runtime folder beside the launcher. Linux requires glibc 2.28+ and a desktop browser. The native chooser requires X11 or XWayland. **Enter path** works without it. Use **Cases** and **Quit STRATA** to stop the server before closing the browser tab. On macOS, quit the app normally. All three use a temporary loopback address. Keep that address private.

These are test builds. The Windows executable is unsigned. The Mac app has an ad hoc signature and has not been notarized. The OS may block downloaded copies. Compare the archive with a trusted copy of `SHA256SUMS.txt` before use. Each case is stored locally, separately from the app. Back up the database before changing machines or upgrading.

## Use the case manager

1. Click **Choose a disk image**. Choose the first E01 segment, a raw file, a supported ZIP or a VMDK descriptor or monolithic image. Leave the remaining segments and extents beside it. Alternatively, select **Artifact folder** for an extracted collection. **Enter path** accepts a full local path.
2. Review the detected format, size and NTFS volumes. A single volume is preselected. Select one explicitly if several are listed. To correlate memory, choose **Add memory CSVs for this image**, select the export folder and check only the files for that host and capture.
3. Edit the suggested case name and choose **Save case in**. The standalone app proposes `STRATA Cases` inside your home folder. Running from a checkout defaults to the project's `cases` directory. Select **Create case** to start indexing. Existing cases are never overwritten. **Cancel import** stops processing once the current disk operation returns.
4. Select **View case**. Open **Evidence coverage** to check source warnings and path completeness. Use **Cases** to go back. **Open existing case** accepts a STRATA SQLite database, even if the original image is no longer connected.

If STRATA cannot start a background task, it keeps the form available for another attempt. Close unused applications and retry. A rejected start creates no case or partial report. A running import still requires **Cancel import** before starting another.

In **Case library**, select a case name to review artifact counts and recorded date ranges, then select **Open case**. The date ranges show the earliest and latest observations. Span charts use the full recorded UTC precision. If either timestamp lacks a verified UTC interpretation, the library keeps the recorded text and omits the span. Gaps in collection can occur anywhere in between. Cases outside the library directory must be opened before inspection.

A **Preview limit** label means STRATA stopped before checking all cached totals. The library withholds partial counts. Select **Refresh cases** to retry, or **Open case** to review the inventory. Each preview has a 400 ms SQLite progress deadline and a one-million-instruction budget. Older indexes can also reach the limit of 65,536 rows per source table. These checks never scan the event timeline or update the case. **Unavailable** is reserved for files that cannot be safely read or validated.

The library compares seven-digit and nine-digit UTC fractions at nanosecond precision before scaling the span chart. Two readings may share a pixel. Use the original timestamp text to check short intervals.

The Workbench layout keeps case navigation beside the records. On narrow screens, use **Toggle sidebar** to open the case tools.

On the timeline, select a bar in **Activity · UTC** to filter to that time interval. Both endpoints are inclusive. Use the arrow keys, Home or End to move between populated intervals. Press Enter to zoom. Select **Previous range** to return to the bar you chose. Undated records are counted separately and are excluded while a time range is applied.

AI review starts disconnected. See [Connecting an AI client](#connecting-an-ai-client) before enabling access to case data.

By default, the recent list stores up to 12 case names and paths in `.recent.json` inside the default library. Removing a recent entry leaves the database in place. The sample investigation uses temporary synthetic data and stays out of recents.

For a session that leaves STRATA’s recent list untouched, start the GUI with `python -m strata gui --recent-limit 0`. This skips reading and writing that list for the session. Case creation still writes the selected database. For larger libraries, choose a limit up to 50. Opening or creating a case with a smaller nonzero limit can shorten the saved list.

## First-time setup for a new checkout

Use Python 3.11 or later with SQLite 3.38 or later and JSON support. Run from the project directory. On macOS or Linux, create the environment once with the following commands.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m strata gui
```

On Windows with PowerShell, use these commands.

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m strata gui
```

The `gui` command opens the same case manager in a browser. Stop its server with Ctrl+C. Browser-mode pickers use Tk where installed, or the Mac launcher on macOS. Manual path entry works without a picker. The Mac launcher can be rebuilt with `macos/build.sh` using Xcode Command Line Tools. It is locally signed and uses the project's Python environment.

## Try the demo

Select **Explore demo case** in the case manager. A fresh demo contains 86 synthetic timeline records, including 26 Windows events and one Windows network profile. The command-line demo also remains available through `python -m strata demo` in the activated environment.

1. Search for `Planning\Budget`. The result shows the more recent name, `Budget Q1.xlsx`. Follow both sides of the file rename under reference `8:3`. The same file later appears under `\Finance` because its parent directory changed names. Search for `Planning` and select `Finance` to examine the directory's rename records.
2. Click a row to inspect it. In **Find a field or value**, type `sha-256` to locate the source digest or `time` to compare timestamps. Clear the search to restore every field. The Mac app has zoom controls under **View**. On Windows and Linux use browser zoom.
3. Open **Possible matches** to review three separate references from a shortcut, Jump List and RecentDocs. STRATA checks current and former names after the broad text search. For example, it keeps `ß` distinct from `ss`. These comparisons are leads. The original volume’s case mapping may differ.
4. Under **Evidence coverage**, enter 12 March 2026 from 08:00 to 10:00 UTC. Both boundaries exceed the observed journal range. Expand a source to see hashes, warnings and counts. Click **View in timeline** to review dated records in that window.
5. In **Case timeline**, choose **Renamed or moved** and apply the filter. The four records show both sides of two renames. Expand **Time & advanced filters**, enter `8:3` in **NTFS reference** and apply again to isolate the two spreadsheet records.

File history, Case timeline and Combined timeline show the full fractional second stored in the index. The digits after the decimal point may wrap below the whole seconds. Compare the source clock and time basis in the record details. Trailing zeroes in a normalized UTC timestamp do not establish the precision of the original clock.

### Check the case timeline before exporting

In **Case timeline** or **Combined timeline**, open **Activity** and type a few words such as `macos package`, `linux pam` or `ntfs junction`. Use the arrow keys and Enter to choose a category, then **Apply filters** or **Build timeline**. Escape or Tab cancels the menu search and keeps your reviewed results and exports.

The search runs locally over category names, groups and related terms. For example, `Prefetch` finds **Program activity**, which also includes other program records. Use **Artifact** to narrow the source. Only the selected category becomes an activity filter. The words you typed stay out of case searches and exports.

Use **Time & advanced filters** for UTC bounds, dated or undated records, file references, account and host fields, and Windows event IDs. Both bounds include the whole second. Setting either bound excludes undated records. **Apply filters and close** returns to the results.

**Applied filters** shows the conditions behind the displayed rows. Select one condition to remove it and refresh the timeline. Removing the last Zone.Identifier selector also clears its Zone ID. Source and file restrictions have their own controls. **Reset** clears those restrictions too. Editing a field hides the prior results and download links until you apply the new filters. CSV and JSON include matches across all pages. Check the source scope and UTC bounds before sharing either export.

### Follow a Windows USN v3 file ID

Import a raw, page-aligned `$J` as an extracted artifact. Open a change in **Case timeline**. Copy **File ID bytes** from the record, expand **Time & advanced filters** and paste the 32 hexadecimal digits into **USN v3 file ID**. Keep the UTC range empty to include undated changes. **Open file history** follows that ID through different recorded names in the same journal. A filename investigation also checks these references within each case.

STRATA reads [Microsoft’s USN_RECORD_V3](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ns-winioctl-usn_record_v3) using the stored filename offset and length. The two 16-byte identifiers are shown in stored byte order. The filter matches the file ID only. A parent ID, an NTFS record and sequence, or the first eight bytes alone cannot establish a match. All-zero and all-ones file IDs remain separate observations with warnings. The recorded name stays visible with unresolved path status. An opaque record interrupts reconstruction of older v2 parent chains.

**Combined timeline → More filters** compares the same bytes across cases and findings. Check the source hash, journal offset and volume independently. Matching IDs across cases are leads. A security ID does not identify the actor. This reader supports v2 and v3 entries in 4 KiB journal pages. It does not parse v4 extents or mount ReFS volumes. Reimport into a new case to examine previously skipped records.

## Build a timeline across cases

In the case manager, open the first case. Choose **Combined timeline → Case to add → Add case**. Select two to eight cases in total, including the open one. Review each title and case letter. Expand a row and search its fields for a clock, identifier or warning. This search affects only that row. **Source and verification** identifies what was hashed, including the main browser database or a Zone.Identifier stream. **Finding** keeps analyst notes separate from the recorded fields. **Open record in case** returns you to the original case for a bookmark or note.

![Two synthetic cases showing client upload completion records with independent source citations](docs/combined.png)

1. Choose **All records** to look for a common time window or indicator. Try a narrow UTC range, then add an IP address or a literal field fragment. All selected filters must match. Use **Cases and filters** to change the selection.
2. Choose **Saved findings** to assemble reviewed observations across hosts, including your notes. Save individual findings from the original case first. Keep observed facts and hypotheses separate in your notes.
3. **Build timeline** orders timestamps at their stored precision. Ties follow the case selection order and then each local record ID. Undated records appear last and are excluded by either date bound. No time correction or deduplication is applied. Overlapping inputs can repeat the same event.
4. Export CSV or JSON for all matching rows. Preserve the case labels with local record IDs. Review sensitive fields and notes before sharing. Changes to the case or selected notes require a fresh review. Full-case searches and reading case hashes from large external disks can take time.

When investigating remote access, start with a process and its network record on the client. Compare the destination address with server-side authentication, reconnect and disconnect events. A process start on its own cannot prove a successful logon. Keep identifiers scoped to their host, source and boot interval. Connections and process leads require usable event computer names for links. The timeline retains direct observations when a computer name is missing, malformed or recorded as unknown. Competing PID starts or exits tied at creation prevent attribution of later Sysmon traffic to that start.

**Count matches by case.** After building the timeline, choose **Count by case**. The scan uses every matching page, including the active source hash or transcript clock comparison and the **Saved findings** scope if selected. Large searches can take time. Each case has a separate dated and undated count, including cases with zero matches. Repeated observations count separately. Zero matches cannot establish inactivity.

- Choose a **Position** under the first or last UTC time or first undated observation to open that row, even on another page. Use **Back to counts** to return. Positions start at one in the filtered merge. R numbers and source IDs belong to the case identified by its letter.
- **Counts CSV** and **Counts JSON** recheck the reviewed selection. They include one entry per case with totals, endpoint positions, exact UTC timestamps, row and source IDs and available source hashes. They retain the scope, time bounds, comparison mode and filter names. Keep a separate record of case order and search values. These summaries omit case titles, paths, search text, notes and event details. The timeline’s main exports still contain individual records.

**Compare source hashes across cases.** Under **Combined timeline → More filters → Source SHA-256**, choose **Mark shared hashes** to annotate every result or **Shared hashes only** to show observations whose recorded source hash also occurs in another selected case. Build the timeline again. Expand a marked row to check the full hash and locator. Comparison is off by default.

- STRATA compares valid 64-digit hexadecimal SHA-256 values across all matching pages after applying the other filters. With **Saved findings**, only saved matching rows count. Repeated rows in one case cannot establish a match. Undated rows participate unless excluded by time filters. If more than 250,000 records qualify before restricting to shared hashes, narrow the selection. No partial comparison is shown.
- The hash is read from the case index. STRATA does not reopen the original or deduplicate records. Two imports can share a main database or hive but differ in WAL contents, replay, time basis or parser settings. Common files can occur on unrelated hosts. A match alone cannot prove a common event, host or independent corroboration.
- Compared CSV and JSON rows include `source_hash_status` and `source_hash_peer_indexes`. The list gives other case indexes in selection order (A = 0, B = 1), encoded as JSON in CSV. JSON also includes totals for the filtered selection. Masked MCP source groups remain limited to the reviewed page.

**Compare native memory captures, including cases with no events.** Under **Combined timeline → Investigation**, select **Memory · capture comparison** and choose **Compare captures**. You can review one to eight selected cases. Use **Shared only** for repeated inputs or enter a full capture SHA-256. Timeline filters, dates and saved findings do not restrict this undated inventory.

```sh
python -m strata trace ./intake.sqlite ./working.sqlite --mode memory-captures
python -m strata trace ./intake.sqlite ./working.sqlite --mode memory-captures --value shared --format csv
```

- The reader uses the saved native input for each Windows, Linux or macOS case. It never reopens the original capture or runs a plugin. **Case coverage** lists exclusions, including missing or invalid indexes. A memory CSV or plugin report alone is not a capture. A single eligible case has no comparison.
- The summary shows a 12-digit hash prefix for orientation. A match requires the full recorded SHA-256 and byte count in another case. If one hash has conflicting sizes, the entire group is withheld from shared results. Expand a row for the full digest, case-local source ID, reader, import warnings and peer case letters.
- Segmented captures also show map checksums and byte coverage. A saved map checksum includes case-specific information such as the source path. STRATA compares address roles and sorted segment boundaries, mapped starts, file offsets and lengths separately. This comparison excludes permissions and embedded metadata. Flat inputs supply no map. **Structure only** indicates an older index without a map checksum.
- CSV and JSON include all matching captures in selection order. Peer lists use zero-based case indexes (A = 0, B = 1) and are JSON arrays in CSV. Reports contain case titles and hashes and omit capture paths. A shared input cannot establish host identity, timing or independent corroboration. Use **Evidence coverage → Verify capture…** in the original case to check the bytes.

**Compare transcript clock interpretations.** If the same PowerShell transcript was imported into two or more cases, select **Combined timeline → More filters → Source SHA-256 → Transcript clock differences**. Clear UTC bounds and include undated rows to see skipped or repeated local times alongside fixed-offset readings. Expand each record to check its clock, both candidates where available, and the source locator.

- STRATA compares up to 25,000 filtered transcript rows across all pages. Each side must pass the filters, including **Saved findings** when selected. It requires the same source SHA-256, marker type, encoding, session offset, line, byte offset and recorded wall second. The filename, PID and computer name do not participate.
- A match shows differences in UTC, resolution, or the saved basis such as different zones or timezone database versions even when UTC agrees. STRATA checks the arithmetic of recorded offsets without loading timezone rules. Missing hashes and incomplete or inconsistent marker metadata are counted separately. Conflicting readings within one case exclude that marker from comparison. No stored times change.
- Each displayed row cites the other cases with differing interpretations. For repeated copies in one case, the citation gives the lowest matching record ID and count. All matching copies remain in the timeline. CSV and JSON include `clock_peers` with zero-based case indexes and case-local record IDs. Masked MCP previews omit these citations. Check the original transcript and independent clock evidence before deciding which interpretation to use.

For **SRUM network usage**, filter **Account or SID** by the complete recorded user SID. The application and account identify an accounting interval. SRUM does not supply a remote address or establish which files were transferred. If the case index contains invalid or duplicate metadata fields, STRATA shows a warning and preserves the original indexed text for review. Check the source row before using those fields. Account searches and staging comparisons exclude ambiguous metadata.

New imports use the same conservative Unicode comparison when grouping paths for **File history**. This keeps distinct paths out of each other’s filtered timelines and exports. Older cases keep their original grouping. For a fresh comparison, import the sources into a separate case.

For **Recycle Bin** metadata, check **Paired $R in folder**. STRATA compares the suffixes after `$I` and `$R` within one folder. A unique name match gives a candidate for review. Multiple matching entries leave the pair unresolved and add a source warning. Verify contents independently.

### Compare two recorded times

In **Combined timeline**, build a timeline of **All records** or **Saved findings**. Expand a row and choose **Compare time**. Expand another row and choose **Compare with first time**. You can turn pages or compare different cases. Changing filters or the case selection clears the pair.

STRATA subtracts the first indexed UTC reading from the second. **Swap order** reverses the sign. Nine decimal places preserve differences down to a nanosecond. The original clock may have much coarser precision. Expand **Clock and source** to check available raw readings, time basis, host labels, source hash and locator. If either row is undated, the difference stays unavailable. A repeated transcript time keeps both candidates. A Sysmon payload time stays separate from event creation.

Check for repeated evidence, clock changes and differences in timestamp meaning. Equal times cannot establish order. The difference alone cannot establish elapsed time, clock skew or causation. No case or timestamp is changed.

**Export these readings** saves a local CSV or JSON with just the two citations, clock fields, warnings and signed difference. Treat case titles, source names, locators and computer names as sensitive. The pair omits finding notes and target fields. JSON keeps Unix nanoseconds and the difference as decimal strings. Import CSV columns as text to avoid spreadsheet rounding. The timeline's main export still covers all matching rows.

## Review an investigation

In **Combined timeline → Investigation**, open **Review** to browse by task or type a few words such as `apfs gid`, `safari downloads` or `memory capture`. Use the arrows and Enter to choose a review. Escape or Tab keeps your existing review and results. This search only filters the built-in list. Enter evidence values in the field beside it or below it.

Open **Combined timeline → Investigation** in the desktop case manager. Run a trace on the current case alone, or use **Add case** for up to seven other closed cases. Each letter identifies a case throughout that selection. **Hosts and inputs** shows computer names on matching rows and input families indexed in that case. Unrecorded hosts stay unassigned. Keep separate disk, memory and capture cases for each computer. Verify which computers they cover before drawing a connection.

- **File history** searches a filename, a full recorded path or a file SHA-256. A full path preserves its volume context. A file hash is distinct from the artifact hash. Matching MFT and USN references can add other names from the same case, with the segment and sequence intact. Check the record locator, parent and reference for rename pairs and hard links. STRATA leaves unsupported stages at zero. A process start must name the child image. A parent, a file writer or a configured task does not count as a launch. The source record distinguishes a client transfer from a confirmed completion.
- **Memory** compares process list, scan and tree observations. Review recorded exits, method, tree depth, offsets and any clock warnings. Parent hints use the hierarchy in a complete, unfiltered, warning-free tree export with consistent PID and lifetime evidence. Method comparisons require the same engine capture digest, PID, creation instant and image within one case. No exit field means the exit was unobserved. A scan-only observation can be stale. Flagged regions require independent review.
- **Directory** compares Windows Security events by exact recorded host, account, SID, group, IP or distinguished name. Review changes to objects, accounts and computer accounts, password change or reset attempts, local, global and universal security groups, privileges, ticket requests and validation. Compare the audited subject, member and target separately. A group target never supplies a member account. The parser excludes directory attribute values, ticket bodies and passwords. A recorded host is insufficient to classify a domain controller. Verify audit outcomes and host roles independently. **Connections** provides separate cross-host session leads.
- **Network** compares supported packets, Sysmon network and DNS events, share access audits, socket observations, firewall rows and transfer context. An IP or process name narrows results. **Transfers** focuses on the client, BITS records and SRUM totals. **Leads → Collection and execution** checks archive timing against process and network records. SMB requests, firewall allows, open sockets and byte counts cannot prove file delivery.
- **Windows · artifact inventory** includes the additional database and Registry readers, NTFS log and snapshot metadata, Recycle Bin observations, WMI, PowerShell and BITS events. Use **Case timeline** for the full indexed details.

All traces are local. Bounds are inclusive UTC seconds and hide undated records. Results include all matching records within 2,000 rows, 256 NTFS references and 12 MiB of projected row JSON. A limit stops the review. Narrow the value, UTC interval or case selection to continue. Export CSV or JSON before changing selection. JSON includes case coverage, stage counts and packet flow summaries. CSV contains the individual evidence rows. Both can include sensitive identifiers. Review locally before sharing.

```sh
python -m strata trace ./workstation.sqlite ./server.sqlite --mode filename --value example.exe
python -m strata trace ./server.sqlite --mode directory-changes --format csv
python -m strata trace ./network.sqlite --mode network --start 2026-03-12T08:00:00 --end 2026-03-12T08:01:00
```

CLI modes include `filename`, `path`, `sha256`, `ip`, `tcp`, `domain`, `account`, `task`, `service`, `registry`, `memory-process`, `memory-region`, `memory`, `directory`, `directory-changes`, `directory-auth`, `artifacts`, `network` and `transfers`. Use explicit values for the first ten. Command arguments can appear in shell history.

## Flat memory analysis in the development checkout

1. Choose **New case → Memory capture** and inspect a local, uncompressed flat RAM file. Select the **Capture platform** explicitly. Windows remains the default for older workflows and firewall text. Changing platform clears the firewall offset and disables the optional run until selected again.
2. For Linux or macOS, create a case without enabling Volatility to scan for kernel banners. No external tools, symbols or CSVs are needed. Look in **Evidence coverage** for the selected platform, capture hash, skipped candidates and multiple builds.
3. Open **Combined timeline → Investigation → Memory · kernel banners**. Clear UTC bounds, leave the release blank or enter an exact release such as `6.8.0-42-generic`. Expand **Source and verification** to compare the original byte position, length and SHA-256 against the capture. The length includes any final newline and excludes the terminating NUL.

```sh
python -m strata ingest ./linux.raw ./linux.sqlite --format memory --memory-os linux
python -m strata ingest ./mac.raw ./mac.sqlite --format memory --memory-os macos
python -m strata trace ./linux.sqlite ./mac.sqlite --mode memory-banner
```

The native reader searches for selected NUL-terminated ASCII Linux version strings and Darwin Kernel Version strings through 512 bytes. It retains the release, and for Darwin the XNU build and target. It omits the surrounding bytes, build user, host and compiler text. A file offset is a position in the original stream. No address translation is implied. The scan stops after 4,096 matches or 4,096 rejections and warns if it skips further candidates. Every copy stays separate and undated. Cached binaries and log strings can match. Verify the running kernel independently. An empty result cannot rule out a platform. AI previews hide banner identifiers by default. Explicit details disclose build identifiers, offsets and hashes.

The flat reader expects contiguous RAM. The development checkout also recognizes the segmented layouts below. During inspection and again at import, STRATA checks the first eight bytes before any flat scan or optional Volatility run. Unsupported or malformed Windows crash dumps (`PAGEDUMP` and `PAGEDU64`), common archive and compression signatures, and selected disk image signatures stop the import on every platform. This prevents text inside an unsupported container from becoming a firewall or kernel observation. A signature alone cannot validate a file or identify all wrappers. Exclude compressed files, unsupported dump formats and encrypted captures. STRATA does not acquire live RAM. Host architecture, capture architecture and installed plugin support are separate questions.

### Segmented memory in the development checkout

Select **New case → Memory capture** and inspect the file. Choose Windows for a minidump, x64 complete dump or x64 bitmap dump, Linux for LiME v1, ELF32 or ELF64 cores, or macOS for a Mach-O core. Open **Evidence coverage → Memory observations → Review segments** to see ranges in header order, 25 per page. A case with only a map opens in Evidence coverage. Compare the whole capture SHA-256 and decimal file offset against the original bytes. Hex address ends are inclusive. The count of gaps excludes space before and after the declared ranges.

| Input | Address meaning and coverage |
| --- | --- |
| Windows [minidump](https://learn.microsoft.com/en-us/windows/win32/api/minidumpapiset/ns-minidumpapiset-minidump_header) | Little-endian MDMP, format version 42899. Maps virtual ranges from exactly one [MemoryListStream](https://learn.microsoft.com/en-us/windows/win32/api/minidumpapiset/ns-minidumpapiset-minidump_memory_list) or [Memory64ListStream](https://learn.microsoft.com/en-us/windows/win32/api/minidumpapiset/ns-minidumpapiset-minidump_memory64_list). Optional numeric system, exception and process fields. No payload scan. |
| Windows [complete memory dump](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/complete-memory-dump) | Conventional x64 type 1 layout. Maps physical page runs to file offsets. No page content scan. |
| Windows x64 bitmap dump | Type 5 or 6 with a supported summary header. Maps set and clear page runs and preserves the starting bitmap byte and bit. |
| [Linux LiME v1](https://github.com/504ensicsLabs/LiME/blob/master/src/lime.h) | Little-endian, 32-byte headers with zero reserved bytes. The recorded range includes the final physical byte. Ranges must be ordered and disjoint. Gaps are left unknown. |
| [ELF32 and ELF64 ET_CORE](https://gabi.xinuos.com/elf/07-pheader.html) | Little-endian i386 or ARM (ELF32), x86_64 or AArch64 (ELF64) with System V or Linux OS ABI, standard headers and no section table or extended numbering. Accepts up to 4,096 PT_LOAD, PT_NOTE or PT_NULL headers. Load ranges must be ordered by virtual address and disjoint. Only the first p_filesz bytes of each range are backed. Remaining bytes up to p_memsz are unknown. |
| [Mach-O MH_CORE](https://github.com/apple-oss-distributions/xnu/blob/main/EXTERNAL_HEADERS/mach-o/loader.h) | Little-endian x86_64 or arm64, with sectionless LC_SEGMENT_64 commands. Addresses are declared virtual addresses in this core. SG_HIGHVM places stored bytes at the high end of the range. Unbacked bytes have no file offset. A process core need not include kernel memory. |

### Account for the bytes in a Windows minidump

Open **Evidence coverage → Memory observations → Review segments → Review minidump file coverage**. New imports retain the [directory](https://learn.microsoft.com/en-us/windows/win32/api/minidumpapiset/ns-minidumpapiset-minidump_directory) and its SHA-256. Review the file in offset order even when the original is offline. Older cases remain unchanged. Import the original into a new case to add this index.

- **Directory** shows each 12-byte entry, including entries with zero stored bytes. Entry indexes start at zero. Offsets are decimal and ends are inclusive.
- **Stream spans** shows the declared nonempty top-level streams. Names label [Microsoft stream types](https://learn.microsoft.com/en-us/windows/win32/api/minidumpapiset/ne-minidumpapiset-minidump_stream_type) 0–26. Other types retain the recorded code. A label does not establish that the contents are valid.
- **Memory data** links each stored virtual range to its descriptor and directory entry. **Outside memory** includes the header, directory, stream spans and unclassified bytes. A memory list describes ranges and has no virtual mapping of its own.
- **Unclassified** covers remaining bytes, which may include nested data. STRATA does not assume these bytes are padding or unused.

Use **File offset** to look up a byte or select a range. Range results split at file region boundaries. Capture verification hashes only mapped parts of a selection. CSV and JSON exports of file coverage include all matching pages.

```sh
python -m strata memory-map ./windows.sqlite --minidump-file all
python -m strata memory-map ./windows.sqlite --minidump-file streams --format csv
python -m strata memory-map ./windows.sqlite --file-offset 32 --length 12
```

**Windows minidumps.** Check the directory entry, list and descriptor offsets. MemoryListStream supplies each file offset directly. Memory64ListStream starts at BaseRva and advances by each stored byte count in descriptor order. STRATA accepts up to 4,096 directory entries and 4,096 nonempty ranges. It rejects conflicting lists, overlapping ranges, overlap with the directory or top-level streams, malformed counts and truncation. The list may omit memory.

If exactly one [SystemInfoStream](https://learn.microsoft.com/en-us/windows/win32/api/minidumpapiset/ns-minidumpapiset-minidump_system_info) spans at least 56 bytes, STRATA reads its first 24 bytes for the reported [processor architecture](https://learn.microsoft.com/en-us/windows/win32/api/sysinfoapi/ns-sysinfoapi-system_info), processor count, product type, OS version, build and platform ID. Check **Evidence coverage → Memory observations** for the architecture code and decimal offsets of the directory entry and stream. Unknown architectures retain the numeric code. A matching build alone cannot identify a host, Windows edition or process architecture.

An absent, short or duplicate system stream leaves the reported system unresolved. A structurally valid memory map remains usable. Older indexes show that system information was not indexed. Import the original into a new case to inspect it. The JSON coverage and full CSV map’s `coverage_json` preserve the stream status and available fields. Selected range CSVs include `system_info_json` for new minidump indexes. The reader skips CPU details, service pack strings and nested references.

The reader hashes the entire file and indexes the map without scanning memory payloads for firewall rows, strings or process data. The header field shared by TimeDateStamp and Reserved stays raw. The map contributes no timeline records or findings. Verify the originating system, capture clock and process independently.

### Compare a Windows minidump with process CSVs

A Windows minidump may record a process start even when the executable name is unavailable. In a **new Windows memory case**, open **Evidence coverage → Memory observations → Minidump process**. Expand **Process clock and source** to verify the directory entry, stream and field offsets. The map creates no timeline event. Older cases retain their original coverage.

1. Choose **Prepare process comparison**. STRATA fills in the PID under **Combined timeline → Investigation → Windows · minidump process starts**. Add cases containing Windows Volatility 3 `pslist`, `pstree` or `psscan` CSVs. You can also use CSVs already attached to the case.
2. Choose **Compare starts**. The review compares each indexed minidump with Windows CSV rows for its nonzero PID. Clear the PID to review all selected minidumps. The review includes unresolved times and has no UTC range filter.
3. Expand a row to see the source hash, locator and opposite citations. **A S1** means source 1 in case A. **B R2** means record 2 in case B. Use **Open record** on a CSV row to inspect or save a finding. CSV and JSON exports preserve both sources and their clock precision.

**Same second** means the UTC second agrees, including when the CSV has a fractional time. **Different second** can indicate PID reuse, clock disagreement or unrelated hosts. **Mixed readings** means the comparisons differ across the listed citations. Missing clocks and inconsistent lifetimes stay **Unresolved**. Verify host, boot and capture origin separately. PIDs can recur, scans can return stale records and even matching starts cannot establish identity.

```sh
python -m strata trace ./dump.sqlite ./processes.sqlite --mode windows-dump-process --value 1044 --format csv
```

STRATA reads the 24-byte prefix of a single [MINIDUMP_MISC_INFO](https://learn.microsoft.com/en-us/windows/win32/api/minidumpapiset/ns-minidumpapiset-minidump_misc_info) stream when its declared size agrees with the directory. The `Flags1` bits independently govern PID and process times. Creation is an unsigned count of Unix seconds. A zero clock stays unresolved. User and kernel CPU counters are durations. Extension data is skipped. Duplicate, short or inconsistent streams leave the process unresolved. Review the JSON coverage or full map CSV’s `coverage_json` for the stored fields. Range and stream CSVs include `misc_info_json` when indexed.

### Locate a Windows minidump exception

Open **Evidence coverage → Memory observations**. Under **Recorded exception**, compare the hexadecimal code, recorded virtual address and thread ID. Expand **Exception source and fields** for the directory entry, stream, field offsets, flags and parameter count. Choose **Locate exception byte** to check one byte at the address, adjust the range if needed and export its coverage. This works with the original capture offline.

- **File-backed** gives the segment number, descriptor offset and decimal file offset. **Outside declared ranges** means the memory list does not cover that address. It says nothing about whether memory existed there when the exception occurred.
- The [exception address](https://learn.microsoft.com/en-us/windows/win32/api/minidumpapiset/ns-minidumpapiset-minidump_exception) is the reported location of the exception. A memory address referenced by an instruction can differ. STRATA never follows nested pointers or reads exception arguments or thread context for this review.
- A small set of [Windows status names](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/596a1078-e883-4972-9bbc-49e60bebca55) accompanies exact numeric codes. A code can be supplied by software. Verify the cause separately. Thread IDs do not identify a process or establish a relationship with a CSV row.

STRATA requires one [ExceptionStream](https://learn.microsoft.com/en-us/windows/win32/api/minidumpapiset/ns-minidumpapiset-minidump_exception_stream) of at least 168 bytes with at most 15 parameters. Absent, short, duplicate and invalid records have separate statuses. The remaining map must still pass all structural checks. A saved case without exception indexing remains unchanged. To extract the fields, import the original into a new case.

The JSON map and the full CSV map’s `coverage_json` preserve the exception summary. File coverage and selected range CSVs include the same capture-level citation in `exception_json`. A selection can cover unrelated bytes. Example for a synthetic address

```sh
python -m strata memory-map ./windows.sqlite --address 0xffff80000000200c --length 1 --format csv
```

### Compare a Windows memory region with captured bytes

Open **Evidence coverage → Memory observations → Verify capture…** and choose a local copy of the indexed minidump. Select **Look up a minidump region and module**. Enter one virtual address or select **Use recorded exception location** when available. The exception location can differ from the address of an attempted memory access. STRATA never follows exception parameters or reads target memory for this lookup.

```sh
python -m strata verify-memory ./win.sqlite ./sample.dmp --minidump-region 0x4001
python -m strata verify-memory ./win.sqlite ./sample.dmp --minidump-region exception --format csv
```

**Capture offset** comes from the memory list. **Region state** comes independently from [MemoryInfoListStream](https://learn.microsoft.com/en-us/windows/win32/api/minidumpapiset/ns-minidumpapiset-minidump_memory_info_list). A committed region can be missing from the dump. **Full region** shows the number of stored and omitted bytes across all intersecting descriptors. Stored bytes overlapping a free or reserved region warrant review. They cannot establish execution, ownership or the cause of an exception.

Expand **Region sources** for zero-based offsets, the original entry index, raw state and applicable [memory information fields](https://learn.microsoft.com/en-us/windows/win32/api/minidumpapiset/ns-minidumpapiset-minidump_memory_info). Free pages omit allocation, protection and type fields. Reserved pages omit current protection. Unknown states retain their code. Missing, duplicate, overlapping or malformed lists leave region attribution unresolved while an independent capture offset can still be available.

The lookup requires an indexed directory and successful size, SHA-256 and map checks. It accepts one 16-byte header followed by up to 65,536 complete 48-byte entries. Other sizes remain unsupported. JSON uses `minidump_region`. CSV repeats `minidump_region_` fields on any thread and range rows without linking them to the selected region. Keep addresses and hashes private. The review leaves the case and its timeline unchanged.

The same lookup checks the [module list](https://learn.microsoft.com/en-us/windows/win32/api/minidumpapiset/ns-minidumpapiset-minidump_module_list) independently of the region state. **Module range** shows inclusive virtual bounds and how many bytes of the declared image the memory list covers. **Offset from image base** measures virtual distance. Use **Capture offset** above to locate a stored byte in the dump. A disagreement with the region type, state or allocation base is a lead for review. Range agreement alone cannot identify a binary, establish execution or attribute a fault.

**Module sources** cites the directory and record offsets. After verification, STRATA accepts one list with a four-byte count and up to 4,096 complete [108-byte records](https://learn.microsoft.com/en-us/windows/win32/api/minidumpapiset/ns-minidumpapiset-minidump_module). It decodes only the first 20 bytes per record. The checksum and TimeDateStamp stay raw. No names, paths or debug records are decoded, and no timeline events are created. Missing, duplicate, oversized, malformed or overlapping lists leave the independent region result available. JSON uses `minidump_module`. CSV repeats `minidump_module_` fields as lookup context on thread and range rows. Keep these numeric image details private.

### Compare Windows minidump threads and stack locations

In **Evidence coverage → Memory observations → Verify capture…**, choose a local copy, select **Review minidump threads** and start verification. The review requires a saved minidump directory. For older cases without one, import into a separate case. The same read-only handle supplies the thread fields after a successful size, SHA-256 and segment check.

```sh
python -m strata verify-memory ./windows.sqlite ./process.dmp --minidump-threads
python -m strata verify-memory ./windows.sqlite ./process.dmp --minidump-threads --format csv
```

STRATA requires a single [thread list](https://learn.microsoft.com/en-us/windows/win32/api/minidumpapiset/ns-minidumpapiset-minidump_thread_list) with a four-byte count and up to 4,096 [48-byte records](https://learn.microsoft.com/en-us/windows/win32/api/minidumpapiset/ns-minidumpapiset-minidump_thread) or [64-byte extended records](https://learn.microsoft.com/en-us/windows/win32/api/minidumpapiset/ns-minidumpapiset-minidump_thread_ex). Absent, competing, empty, truncated or padded lists yield a separate review status. The report reads each ID and [stack descriptor](https://learn.microsoft.com/en-us/windows/win32/api/minidumpapiset/ns-minidumpapiset-minidump_memory_descriptor) without following pointers to stacks, contexts, backing stores or thread environments.

- Use **Exact TID** to compare every occurrence of an exception thread ID. Repeated and zero IDs are flagged. A dash means there is no usable exception ID to compare. Numerical agreement within this capture cannot establish fault, execution or identity across captures.
- **Aligned** means every declared stack byte has the same virtual-to-file mapping in the memory list. **Different RVA** shows two file locations for the start. **Split file** indicates adjacent addresses with discontinuous storage. **Partial** and **Outside map** distinguish some address coverage from none. Other flags identify empty, overflowing, out-of-file or metadata-overlapping claims. These checks compare coordinates only. A writer may have stored another copy of a stack.
- Expand a row for the thread ID, stack descriptor and applicable memory descriptor offsets. **Thread list coverage** cites the directory hash, entry, stream and exception ID field. File offsets are decimal and zero-based. Verify suspect locations with **Review segments**.
- **Flagged only** filters the view. Both exports retain every reviewed row. JSON uses `minidump_threads.records`. CSV distinguishes `Minidump thread` and `Range part` rows. Protect reports containing IDs and addresses. The review leaves the case, timeline, findings and AI preview unchanged.

### Windows physical memory dumps

**Windows complete dumps.** STRATA supports a limited subset of kernel-mode dump files. The reader checks the [x64 header layout](https://github.com/qemu/qemu/blob/master/include/qemu/win_dump_defs.h) and follows the [type 1 run order](https://volatility3.readthedocs.io/en/latest/_modules/volatility3/framework/layers/crash.html). It requires an 8192-byte `PAGEDU64` header, machine 0x8664, dump type 1, zero writer status and 1–43 ordered, disjoint, nonempty runs. The reported page count, RequiredDumpSpace, total run lengths and actual file size must agree. The reader rejects x86 dumps, extra data, truncation and unsupported variants before any flat scan.

Each 16-byte descriptor starting at file offset 152 stores the base page and page count. Multiply the base page by 4096 to obtain the first physical address. The first run begins at file offset 8192. Each subsequent run starts immediately after the preceding run’s bytes. Gaps in physical space consume no file bytes. For example, consecutive file offsets 12287 and 12288 can map to addresses 0x1fff and 0x4000, leaving 8192 addresses unmapped. A physical range spanning this gap has no whole-range hash.

Use **Review segments** to check the physical ranges and descriptor offsets. Choose **Review address gaps** to examine omitted intervals. CSV and JSON segment and range exports include the base page and page count of each contributing run. STRATA hashes the entire file but skips interpretation of registers, pointers, comments and page contents. The map cannot establish that every installed RAM page was acquired or that any process ran. It contributes no timeline records.

**Windows bitmap dumps.** Use **New case → Memory capture → Windows**. The [bitmap format definitions](https://github.com/rizinorg/rizin/blob/dev/librz/bin/format/dmp/dmp_specs.h) distinguish type 5 and type 6. STRATA accepts the conventional x64 signatures FDMPDUMP for type 5 and SDMPDUMP for type 6 at byte 8192. It reads the offset of the first stored page, the number of stored pages and the number of bitmap bits from the summary. The type 1 run table is ignored.

Open **Review segments**. A bit at page number *p* covers 4096 bytes starting at physical address *p* × 4096. Its byte offset is 8248 + floor(*p* / 8), with bit *p* modulo 8 counted from the least significant bit. Each segment groups consecutive equal bits. The base page, page count, bitmap byte offset and start bit cite that whole run, even for a selected subrange. Stored pages follow each other in increasing physical address order in the file.

Choose **Review address gaps → Unbacked** to see clear bits, including leading and trailing omissions. An unset bit gives no file offset or hash and cannot tell you whether RAM was installed. The **Between segments** count is zero because the map accounts for every bit. A selection beyond the bitmap is outside the declared ranges. Only the map contributes to coverage. This reader creates no timeline observations and never interprets page contents.

The bitmap is limited to 16 MiB and 4096 runs including omitted runs. At least one page must be stored. STRATA requires zero writer status, zero unused bits in the final bitmap byte, and a payload starting at the next 4096-byte boundary at or after the bitmap end. RequiredDumpSpace and the exact file size must agree with the payload offset and population count. Unsupported variants and inconsistent or excessive maps stop the import. Use **Verify capture** to compare the original bytes with the saved map.

#### Account for Windows dump file bytes

In **Evidence coverage → Review segments → Review dump file coverage**, switch between **All bytes**, **Outside pages**, the **Run descriptors** or **Page bitmap** index, and **Page data**. File offsets are decimal and inclusive. CSV and JSON include all matching regions, the source SHA-256 and the saved map checksum. This works with a validated case while the original dump is offline. Verify the capture separately.

For type 1, each active descriptor is a separate 16-byte region inside the 8192-byte header. For types 5 and 6, STRATA separates the dump header, bitmap header, page bitmap and any alignment area. A bitmap byte can describe several runs. Choose **File offset**, enter a bitmap byte offset such as `8248`, leave the byte count blank and select **Locate**. The lookup shows each declared bit, physical page start and corresponding file offset or **Omitted**. An omitted page has no stored bytes. The last bitmap byte may describe fewer than eight pages.

A file range splits at region boundaries. Only **Page data** maps to physical addresses. STRATA derives these locations from the saved map without interpreting alignment contents or creating timeline events.

```sh
python -m strata memory-map example.sqlite --dump-file outside --format csv
python -m strata memory-map example.sqlite --dump-file index
python -m strata memory-map example.sqlite --file-offset 8248
```

#### Compare Windows stop codes with Event 41

Import a supported Windows x64 complete or bitmap dump as a memory capture. In **Evidence coverage**, check the numeric header fields, the file SHA-256 and the map checksum. Add a separate case with a System event log under **Combined timeline → Investigation**. Choose **Windows · dump and Event 41 stop codes** and select **Compare codes**. Leave the filter empty to review all fields or enter a decimal or hexadecimal code. Expand a result to see its citations, filter by that code or open the original Event 41 record and save a finding.

```sh
python -m strata trace ./dump.sqlite ./logs.sqlite --mode windows-stop-codes
python -m strata trace ./dump.sqlite ./logs.sqlite --mode windows-stop-codes --value 0x9F --format csv
```

* The [x64 header layout](https://github.com/volatilityfoundation/volatility3/blob/develop/volatility3/framework/symbols/windows/crash64.json) stores BugCheckCode at byte 56 (4 bytes) and SystemTime at byte 4008 (8 bytes), little-endian. STRATA preserves the unsigned values and interprets a nonzero in-range SystemTime as [Windows FILETIME](https://learn.microsoft.com/en-us/windows/win32/api/minwinbase/ns-minwinbase-filetime) with 100 ns precision. The dump writer may set or omit this field. No timeline event, crash time, uptime or host is inferred. Bug check parameters, pointers, registers, comments and page contents stay excluded.
* [Kernel-Power Event 41](https://learn.microsoft.com/en-us/troubleshoot/windows-client/performance/event-id-41-restart) reports a decimal code on a subsequent startup. Compare the logged time separately. Matching codes across source types are leads. Verify the computer, acquisition history and clocks independently. A stop code alone cannot diagnose a failure. The comparison groups by code and does not apply UTC bounds.
* Zero, missing codes, possible padding (all ones or literal PAGE), incomplete citations and conflicting codes at one citation cannot create links. Filtering cannot hide a conflict. A repeated source hash and locator may represent duplicate evidence. Map checks protect the saved summary against accidental changes. Use **Verify capture** to check the original file separately. Older maps remain readable and require a new import for these fields.
* JSON and CSV include the filtered records, clock details and source citations. Case indexes start at zero (A). Review up to eight cases and 2,000 matching records within the investigation size limit. The case coverage panel reports indexed counts before filtering and any invalid maps or skipped boot records.

### Linux and macOS memory captures

Only file-backed bytes are scanned. Header bytes, notes, padding outside segments and thread state are excluded. The scan never joins a banner across segments or fills gaps. Segment metadata describes declared coverage, even if the banner scan hits its limit. Unsupported flags, overlapping mappings, malformed tables and short data reject the import. Mach-O support allows ordinary, SG_HIGHVM and SG_NORELOC segments plus bounded thread and note commands. Thread-state payloads and note contents remain opaque. Limits are 4,096 LiME ranges or Mach-O commands and a 16 MiB command table. Validate architecture, address role and acquisition scope separately.

For ELF32, virtual addresses run from 0x0 through 0xffffffff. A range may end at the last byte. Crossing the limit is rejected, including in a lookup. The reader supports program tables and stored segments within the first 4 GiB of the file. File offset queries remain independent of address width. Segment numbers count loads only. Use **Header offset** to find the original program header, including when a note comes first.

For an ELF core, compare the **segment** number with the **program header index**. Segments count only PT_LOAD entries starting at 1. The index starts at 0 and counts every entry, including PT_NOTE and PT_NULL. To check the cited header in the original capture, add the ELF table offset to the index multiplied by the entry size. STRATA preserves the recorded p_offset and p_align as decimal strings. Alignment values of 0 or 1 impose no alignment requirement. A larger alignment must be a power of two and the virtual address and p_offset must have the same remainder.

An omitted load can share its p_offset with a stored segment. Use **File offset** for translated bytes. It stays empty for unbacked addresses, even when the header lists a p_offset. New imports include these citations in the segment map, range exports and banner details. Existing cases keep their original fields. Reimport separately if you need the additional header values.

For ELF, verify Linux provenance separately. STRATA uses p_vaddr for virtual addresses and preserves p_paddr as recorded. The [Linux process core writer](https://github.com/torvalds/linux/blob/master/fs/binfmt_elf.c) sets p_paddr to zero. Permission flags alone cannot establish execution. Normal imports skip note contents, including registers and process arguments. [Signal review](#review-a-linux-elf-signal-note) requires a separate, explicit capture check. A user process core may have no matching Linux kernel banner. Support for these layouts does not establish support for arbitrary kernel crash dumps.

**Mach-O segment protections.** For new macOS core imports, **Review segments** shows the initial (`initprot`) and maximum (`maxprot`) protections declared in each [LC_SEGMENT_64 header](https://github.com/apple-oss-distributions/xnu/blob/main/EXTERNAL_HEADERS/mach-o/loader.h). Compare the raw hexadecimal words with the [XNU read, write and execute flags](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/vm_prot.h). For example, `rw-` initially and `rwx` at maximum do not establish that code ran or that any page was accessed.

STRATA marks a word with additional bits as unresolved and warns when basic initial permissions exceed the declared maximum. Coverage counts affected segments. Segment and range exports retain both words, including for unbacked addresses within a segment. Gaps have no protection values. For a matching banner, check the cited segment, header offset, file offset and capture hash. Older indexes remain readable and unchanged. To recover protections missing from an older index, import the original capture into a new case.

### Account for the bytes in a Mach-O core

To trace a virtual address, open **Review segments**, select **Virtual address**, and enter the address and optional byte count. Match the zero-based **Command index** and decimal header offset to the file coverage table. Segment numbering starts at one and skips notes and thread commands. A segment's declared file offset and size describe the whole stored extent. With `SG_HIGHVM`, the stored bytes occupy the high end of the virtual range. A zero-length extent can declare an offset without storing any bytes.

Segment, range, gap and verified range-hash exports carry these references and the raw segment flags when the case has a validated command index. Unbacked addresses have no translated file offset or hash. A gap between segments cites its two neighbors without assigning ownership. Older cases without a command index retain their original scope. To replay a version 1 map checksum, use the original segment rows. The export adds `command_index`, `segment_flags`, `declared_file_offset` and `declared_file_bytes` from the separately checked command table.

For a new macOS arm64 or x86_64 core import, open **Evidence coverage → Memory observations → Review segments → Review Mach-O file coverage**. To trace a single byte, select **File offset** and leave the count blank. The lookup stays in the browser. The case index supplies the table even if the capture is offline.

```sh
python -m strata memory-map ./mac.sqlite --mach-file all
python -m strata memory-map ./mac.sqlite --mach-file commands --format csv
python -m strata memory-map ./mac.sqlite --mach-file notes
```

- **All bytes** shows every byte once, in file order. **Outside segments** (`outside`) includes the header, load commands, external note data and unclassified gaps. Unclassified bytes have no established purpose.
- **Commands** lists zero-based command indexes and decimal offsets. Follow an `LC_NOTE` reference to **Note data** for its file range. An empty note has a command row only. STRATA excludes note contents, owner strings, segment names and thread states from the index.
- **Segment data** (`loads`) alone has virtual addresses. With `SG_HIGHVM`, stored bytes occupy the high end of the segment. All ends are inclusive. A thread command or an executable permission alone cannot establish execution.
- CSV and JSON cover every matching page. Use the capture, map and command index hashes to compare results. The command digest covers structural fields only. **Verify capture** checks the original file and compares its structure with the saved index. Older cases stay unchanged. Import into a new case to add missing command coverage.

### Check Mach-O thread commands

With an indexed arm64 or x86_64 core, open **Evidence coverage → Memory observations → Verify capture…**. Select a local copy, choose **Review Mach-O thread commands** and start verification. Use a new case for an older import without the command index.

```sh
python -m strata verify-memory ./mac.sqlite ./process.core --mach-threads
python -m strata verify-memory ./mac.sqlite ./process.core --mach-threads --format csv
```

- After file size, SHA-256 and map verification, STRATA reads the [state headers](https://github.com/apple-oss-distributions/xnu/blob/main/EXTERNAL_HEADERS/mach-o/loader.h) in `LC_THREAD` and `LC_UNIXTHREAD`. A command may contain several state blocks. **Command index** filters by the zero-based position in the full load-command table. It cannot identify a thread or establish execution.
- Compare recorded and expected counts in 32-bit words. STRATA checks [arm64](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/arm/thread_status.h) general and exception blocks and [x86_64](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/i386/thread_status.h) general, floating-point and exception blocks, including x86 wrappers. A size match says nothing about the validity of the register values. STRATA skips the payloads.
- **Flagged only** shows where a check stopped. Unknown types, zero or inconsistent counts, overlong blocks and trailing bytes stop that command. Review continues at the next command. Expand the row for decimal file offsets. Exceeding 4,096 blocks withholds all rows and reports the stopping point.
- At import, the reader normally requires command sizes divisible by eight. For the [XNU x86_64 core writer](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_core.c), it also accepts a packed 764-byte `LC_THREAD` only after checking the three outer wrapper headers in order, with counts of 44, 133 and 6 words. It stores no state values.

**Thread command coverage** shows the structural index hash. The full capture hash covers the actual bytes. JSON uses `mach_threads.records`. CSV separates `Mach-O block` rows from range hashes. Both exports include every reviewed row regardless of filtering. The review adds nothing to the saved case, timeline, findings or AI preview.

### Account for the bytes in a Linux LiME v1 capture

Open **Evidence coverage → Memory observations → Review segments → Review LiME file coverage**. Select **Headers** or **Range data** to reconcile the bytes outside and inside the physical segments. Exports include every matching page, the capture SHA-256 and the map check. The review reads a validated segment index, even with the capture offline. Older indexes without a checksum show **Structure only**. Use **Verify capture** with the original to check its bytes separately.

```sh
python -m strata memory-map ./ram.sqlite --lime-file all
python -m strata memory-map ./ram.sqlite --lime-file headers --format csv
python -m strata memory-map ./ram.sqlite --file-offset 8
python -m strata memory-map ./ram.sqlite --file-offset 30 --length 8
```

Choose **File offset** and leave the count blank to identify a header field. The [32-byte LiME v1 header](https://github.com/504ensicsLabs/LiME/blob/master/src/lime.h) contains magic (bytes 0–3), version (4–7), first and last physical addresses (8–15 and 16–23) and reserved bytes (24–31). These positions are relative to each header. STRATA reports inclusive offsets from the start of the file. Lookup values stay in the browser.

Each header describes the following segment. Header bytes have no physical address. A file range crossing a header keeps its file offsets and segment references, with separate mapped payloads. **Verify capture** only hashes mapped parts of that selection and withholds the whole-range digest when any selected bytes are unmapped. Adjacent ranges in a file may also have gaps in physical memory. Use **Review address gaps** to inspect them.

### Account for the bytes in an ELF core

Open **Evidence coverage → Memory observations → Review segments → Review ELF file coverage** after a Linux ELF32 or ELF64 import. The table follows file order, including regions that have no virtual address. Enter a single **File offset** with the byte count blank to identify the containing region. Offset queries stay in the browser.

```sh
python -m strata memory-map ./core.sqlite --elf-file all
python -m strata memory-map ./core.sqlite --elf-file outside --format csv
python -m strata memory-map ./core.sqlite --elf-file notes
```

- **All bytes** partitions the file into the ELF header, program table, PT_LOAD data, PT_NOTE regions and unclassified bytes. The first and last offsets are inclusive. **Outside loads** reconciles with the outside-segment byte total. The `loads` and `unclassified` filters are also available.
- **Notes** cites the zero-based program header index, header offset and file extent of each nonempty PT_NOTE segment. A segment may contain multiple notes. Empty headers count separately and contribute no bytes. The reader indexes header coordinates only. The original file hash still covers the full capture. No registers, process arguments or note contents are exported.
- Only PT_LOAD file bytes receive virtual mappings. Avoid treating an unclassified region as zeroes or padding without independent verification. File coverage describes layout and cannot establish how much data was searched or why a virtual range is missing.
- CSV and JSON cover every page of the active filter and retain the source hash and map checksum. Older cases still support their original segment views. Import into a new case for note locations. STRATA checks the saved coordinate inventory before displaying any page, even when the filter hides notes.

### Compare address coverage across memory captures

Open **Combined timeline → Investigation → Memory · address range coverage**. Choose **Virtual** for process cores and minidumps or **Physical** for LiME and supported Windows physical dumps. Enter a start address and positive byte count in decimal or `0x` hexadecimal. **Check range** uses only validated case indexes. It never opens a capture, reads payload bytes or runs a plugin. The comparison works with one to eight cases, even without timeline events.

```sh
python -m strata trace ./one.sqlite ./two.sqlite --mode memory-ranges --value "virtual 0x4000 4096"
python -m strata trace ./dump.sqlite ./lime.sqlite --mode memory-ranges --value "physical 0x1000 0x2000" --format csv
python -m strata trace ./dump.sqlite ./lime.sqlite --mode memory-ranges --value "physical 0x1000 0x2000" --format spans-csv
```

- **File-backed** means the saved map identifies bytes in the file. **Unbacked** denotes declared memory without file bytes. **Outside declared ranges** denotes a gap. Neither gap implies zeros. **Split** means the full request is backed but file offsets jump between intervals.
- With two or more included maps, the common count covers addresses backed in every included case. **Only here** counts addresses backed solely in that case. Repeated imports count separately. A warning identifies other cases with the same capture hash and byte count. Exported peer indexes follow selection order (A = 0). Shared addresses cannot establish equal contents or a common process, host or time. Verify address spaces independently.
- With at least two compatible maps, open **Compare by address**. Each span covers consecutive addresses backed by the same set of cases. Filter for **Every map**, **Several maps** (two or more, short of all), **One map** or **No map**. The last category includes both unbacked memory and gaps. Select a case reference to jump to its first contributing interval. Check all cited intervals for jumps in file offsets, even within one span.
- **Export all spans (CSV)** and CLI `--format spans-csv` include all spans regardless of the display filter. The span CSV records inclusive bounds, byte counts, zero-based backing case indexes, coverage, source IDs, hashes and first and last contributing interval numbers (starting at 1). Match these to **Export CSV** using the same case order and query. **Export JSON** contains both `spans` and per-case intervals. With fewer than two included maps, JSON has an empty span list and only the per-case CSV is available.
- Expand each case for inclusive address bounds, decimal file offsets, segment numbers, header offsets and hashes. Small intervals can be invisible at screen scale. Diagrams are omitted above 256 intervals. The paged listings and exports retain every interval. CSV repeats case totals for each interval and includes a row for each excluded case.
- Use the segment number (starting at 1) to find the declaration in **Review segments**. For Windows physical dumps, the base page and page count describe the entire run. The bitmap byte and start bit locate its first page. Minidumps retain the directory entry and memory list offsets.
- ELF program header and Mach-O command indexes start at 0. ELF `p_paddr` is recorded only. A declared file offset can appear even on an unbacked interval. Only the translated **File** range identifies stored bytes. Initial and maximum Mach-O protections and ELF flags cannot establish execution.
- CSV appends citation columns for the included formats. Empty cells indicate unavailable or inapplicable values. STRATA leaves missing indexes in older cases unknown and does not rewrite them.
- Flat inputs, invalid or missing indexes, mismatched address roles, out-of-width ELF32 queries and conflicting sizes or maps for a shared capture are excluded. Older structurally valid maps without a saved checksum are labeled. Save the report separately from event findings and protect the exported addresses and case titles.

### Check a saved memory map

Open **Evidence coverage → Memory observations → Review segments**. STRATA checks every indexed segment before showing a page, translating an address or exporting the map. It checks file and address bounds, overlaps and coverage totals. It also checks LiME header order, ELF load header positions, Mach-O segment command bounds and Windows dump descriptor positions and page run lengths. Memory64ListStream bytes must follow one another in descriptor order. MemoryListStream offsets can be disjoint.

- **Map checksum matched** means the saved map agrees with the checksum recorded at import. The separate map SHA-256 covers the source reference, recorded capture hash and size, import report and ordered segment fields. Inspect the coverage metadata in full exports or the map check and checksum in range exports.
- **Structure only** means the case predates map checksums. STRATA checks the available fields without adding any to the saved case. Older maps can lack coordinates for skipped headers and auxiliary streams.
- **Check map** means the index or its report failed validation. Lookup and map exports are unavailable. Verify the original capture and the case, then reimport separately if necessary. Other observations remain available. Independently check any saved addresses in them.

These checks detect internal inconsistencies. The checksum is stored in the same case and cannot authenticate it or detect coordinated changes to both the data and checksum. Reviewing the saved map never reopens the capture.

### Compare a memory capture with the saved map

In the desktop workbench, open **Evidence coverage → Memory observations → Verify capture…**. Use **Browse…** or enter the full path to a local file, then choose **Start verification**. Select the original or a relocated copy on trusted local storage without symbolic links. STRATA never selects a path from case metadata. The standalone viewer and AI tools cannot start this check.

STRATA checks the size first. If it matches, STRATA reads the entire file in chunks to compare SHA-256. This can take time on large captures. After a hash match, it decodes the headers again and compares the saved segment fields, including offsets. A hash match with **Map differs** warrants independent review of the saved coordinates and decoder version. A match cannot establish acquisition completeness or case authenticity.

**Cancel** discards an unfinished check. Export a completed check as CSV or JSON before clearing it, choosing another file or leaving the page. The report includes the check time in UTC, STRATA version, case-recorded hashes, size and comparison results. It omits paths, payload bytes and the hash of any mismatched file. Keep the report private.

The CLI prints JSON by default and exits successfully only for a match.

```sh
python -m strata verify-memory ./dump.sqlite ./dump.dmp
python -m strata verify-memory ./dump.sqlite ./dump.dmp --format csv
```

Use a closed case. Older maps are compared using the fields they recorded. The case and capture are read only.

#### Review a Linux ELF signal note

With a supported little-endian i386, ARM, x86-64 or AArch64 process core, open **Evidence coverage → Memory observations → Verify capture…**. Choose the local capture, select **Review Linux signal note** and start verification. This option requires a case with a saved PT_NOTE index. For an older map without the index, import the original into a separate case.

```sh
python -m strata verify-memory ./core.sqlite ./process.core --elf-signal
python -m strata verify-memory ./core.sqlite ./process.core --elf-signal --format csv
```

STRATA checks the complete SHA-256 and segment map before examining individual [ELF notes](https://man7.org/linux/man-pages/man5/elf.5.html) through the same read-only handle. **Matched** describes the capture check. The signal review has a separate status. Inspect **Signal note coverage** for zero-based program header indexes, decimal offsets and the number of records examined.

- The reader looks for exactly one [CORE / NT_SIGINFO](https://codebrowser.dev/linux/linux/include/uapi/linux/elf.h.html) entry. It supports four-byte note boundaries, PT_NOTE alignment values of 0, 1 or 4, a 128-byte descriptor and up to 4,096 notes across all segments. Malformed framing, incomplete scans and multiple matches leave the signal unresolved.
- Check the recorded [signal number](https://man7.org/linux/man-pages/man7/signal.7.html), `si_errno` and signed [signal code](https://man7.org/linux/man-pages/man2/sigaction.2.html). The [Linux signal structure](https://codebrowser.dev/linux/linux/include/uapi/asm-generic/siginfo.h.html) reuses the same bytes for different purposes. STRATA reads `si_addr` only for SIGSEGV codes 1–2 and SIGBUS codes 1–3. For example, a user-sent SIGSEGV supplies no fault address here.
- A fault address can differ from the instruction address. **File-backed** supplies a file offset. **Unbacked** falls within a declared load without stored bytes. **Outside declared ranges** has no matching load. Check **Review segments** before drawing conclusions. The report cannot establish the cause or a UTC time.

Export the check before clearing it. JSON uses `elf_signal` and CSV uses `elf_signal_` columns. With a range selection, the same capture-level signal fields accompany each part. Keep fault addresses and hashes private. The review excludes register sets, arguments, sender identifiers and unrelated note contents. It adds no timeline entries or findings and leaves the case unchanged.

#### Locate a mapped file in a Linux core

Under **Evidence coverage → Memory observations → Verify capture…**, select **Look up a Linux file mapping**. Choose the **Address source** with the arrow keys.

- **Enter address** accepts a decimal or hexadecimal virtual address.
- **Program entry (AT_ENTRY)** checks the entry address in the Linux [auxiliary vector](https://man7.org/linux/man-pages/man3/getauxval.3.html). An entry address alone cannot establish execution or identify the current instruction. Review any load that lacks execute permission at capture time.
- **Fault address from signal note** becomes available with **Review Linux signal note**. If the signal has no supported fault address, the lookup stays unresolved.

```sh
python -m strata verify-memory ./core.sqlite ./process.core --elf-mapping 0x400123
python -m strata verify-memory ./core.sqlite ./process.core --elf-mapping entry
python -m strata verify-memory ./core.sqlite ./process.core --elf-signal --elf-mapping fault --format csv
```

For a program entry lookup, expand **Program entry source** for the CORE / NT_AUXV note, word width, pair index, exact field offsets and PT_NOTE index hash. STRATA requires one vector of up to 128 complete pairs including a final AT_NULL and exactly one AT_ENTRY. It reads the tags and only the entry value, skipping unrelated IDs and pointers. The address is used as recorded, including any architecture-specific bits. Missing or ambiguous entries leave the lookup unresolved. A missing NT_FILE note still allows an independent capture offset. JSON uses `elf_entry` and CSV repeats `elf_entry_` fields as capture context on thread and range rows.

**Mapped file offset** is the byte position implied by [Linux CORE / NT_FILE](https://github.com/torvalds/linux/blob/v6.12/fs/binfmt_elf.c). STRATA multiplies the recorded page offset by the recorded page unit and adds the distance from the mapping start. The end address is exclusive. **Capture offset** comes independently from PT_LOAD and appears only for a stored byte. Either coordinate can exist without the other. Neither proves that a particular file was executed, that the byte matches a disk copy, or that the recorded file still exists.

**Address coverage** describes the selected byte. **Full mapping** counts bytes across the entire recorded interval, including portions in other load segments. Stored bytes have capture offsets, unbacked bytes are inside a load but absent from the core, and bytes outside PT_LOAD have no declared load. These counts describe the core's layout only. A malformed note can prevent file attribution while the independently verified capture offset remains available.

Expand **File mapping coverage** for the zero-based entry index, descriptor, table and pathname byte offsets, and the SHA-256 of the exact pathname bytes without their terminating NUL. This sensitive digest can reveal repeated names. It is not a file content hash. STRATA never follows, decodes or exports these paths. JSON uses `elf_mapping` and CSV repeats `elf_mapping_` fields on any thread or range rows. The lookup writes nothing to the case or timeline.

The lookup requires the same verified capture, indexed ELF map and complete note framing as signal review. It accepts a single NT_FILE descriptor of up to 4 MiB with at most 65,536 mappings, a power-of-two page unit from 1 through 65,536 bytes and exactly one nonempty terminated name per entry. Overlapping ranges, invalid extents, incomplete names and duplicate notes withhold the file mapping. A missing entry does not rule out a mapping at capture time.

#### Compare a Linux process core with journal reports

For a known Linux process core, open **Evidence coverage → Memory observations → Verify capture…**. Select the local capture, enable **Review Linux process note** and start verification. After the file hash and indexed map match, STRATA checks one [CORE / NT_PRPSINFO](https://github.com/torvalds/linux/blob/v6.12/include/linux/elfcore.h) descriptor. The option is off by default. No case records or timestamps are added.

- Review the PID, parent PID, process group, session, UID and GID. **Process note coverage** gives the program header, note, descriptor and individual field offsets in the capture. Save CSV or JSON for the capture and note index hashes. The `elf_process` section excludes the name and argument fields. Protect exported IDs.
- Also select **Review Linux thread notes** to count usable thread notes whose TID equals the process PID. Repeated TIDs count separately. A match cannot identify the faulting thread.
- **Prepare journal search** replaces the Investigation filters and clears their UTC bounds. Add a journal case above the form and choose **Review reports**. This searches the reported subject PID in [Linux core dump reports](#review-linux-core-dump-reports). Verify the host, boot, namespaces, signal and timing independently. IDs can be reused, and the journal may record a different PID for the same process. The capture check and journal results have separate exports.

```sh
python -m strata verify-memory ./core.sqlite ./process.core --elf-process --elf-threads
python -m strata trace ./linux.sqlite --mode linux-coredumps --value 'PID 417' --format csv
```

Use the PID from the first command in place of the example. STRATA accepts little-endian i386 and ARM descriptors of 124 bytes with 16-bit account IDs, and x86-64 and AArch64 descriptors of 136 bytes with 32-bit account IDs. The [Linux core writer](https://github.com/torvalds/linux/blob/v6.12/fs/binfmt_elf.c) can map IDs or record overflow values. A zero parent PID can reflect namespace visibility. Missing, repeated, malformed or unsupported notes and invalid process IDs withhold the ID group. The same 4,096-note framing limit applies as for signal review.

#### Review Linux thread notes

For a known Linux process core, use **Evidence coverage → Memory observations → Verify capture…** and select **Review Linux thread notes**. This independent option uses the same saved index, capture checks and 4,096-note limit as signal review. Confirm the OS and capture type separately. An ELF header alone cannot establish either.

```sh
python -m strata verify-memory ./core.sqlite ./process.core --elf-threads
python -m strata verify-memory ./core.sqlite ./process.core --elf-threads --elf-signal --format csv
```

- **Exact TID** matches a decimal thread ID. **Flagged only** shows repeated IDs, invalid fields, inconsistent signals and unsupported sizes. Expand a row for zero-based decimal byte offsets. **Thread note coverage** shows the index hash and scan counts. Incomplete framing withholds all rows.
- Each CORE / NT_PRSTATUS row cites [Linux thread status](https://codebrowser.dev/linux/linux/include/linux/elfcore.h.html) fields `pr_pid` (TID), `pr_cursig` and `pr_info.si_signo`. Expected sizes are 144 bytes for i386, 148 for ARM, 336 for x86-64 and 392 for AArch64. Other sizes retain their locations only. Zero records no signal. A dash means unavailable. With both reviews selected, STRATA also checks agreeing signal fields against a resolved NT_SIGINFO.
- The [Linux core writer](https://codebrowser.dev/linux/linux/fs/binfmt_elf.c.html) can record the same signal for many threads. A TID can be reused and may belong to a PID namespace. These fields cannot establish the crashing thread, process identity, execution or timing.
- Both exports include all reviewed rows regardless of page or filter. JSON stores them in `elf_threads.records`. In CSV, `record_type` distinguishes thread notes from range parts. These lists are independent. Protect exported IDs and hashes. The review excludes registers, stacks, paths and arguments. It adds nothing to the case, timeline, findings or AI review.

#### Verify a flat memory input

In **Evidence coverage**, expand **Memory observations** for Linux or macOS, or **Firewall records** for the Windows reader. Choose **Verify capture…** on the original input, select a local copy and start verification. You can also run `python -m strata verify-memory ./flat.sqlite ./copy.raw --format json`. Each reader supports CSV and JSON reports.

The check compares the saved byte count and SHA-256 of the entire input. It never reads a path from the case, runs a plugin or checks a memory address. A different size skips hashing. A mismatch report omits the other file’s hash. Both exports identify the source ID, input mode and parser platform. The fields `case_bytes` and `case_sha256` describe the original input as indexed, separate from the case database itself. Segment checks are inapplicable and the segment count is unknown. Range options require an indexed segment map.

This works with the existing Linux and macOS flat RAM scan reports and newly indexed Windows memory inputs. The Windows reader also accepts standalone firewall logs. Its selection cannot establish that the input contains RAM, identify an operating system or authenticate the case. Earlier Windows indexes lack an explicit input declaration. Import the original separately to use this check. Plugin CSV hashes and damaged segment maps cannot substitute for a flat input.

### Hash selected memory intervals

In **Verify capture…**, choose a local capture and enable **Hash a memory range**. Select the declared address type or **File offset**, enter **Range start** and **Byte count**, then start verification. Both values accept decimal or hexadecimal with a `0x` prefix. Limit each request to 64 MiB and 256 parts, including gaps.

```sh
python -m strata verify-memory ./dump.sqlite ./dump.dmp --address 0x4000 --length 4096
python -m strata verify-memory ./dump.sqlite ./dump.dmp --file-offset 256 --length 32 --format csv
```

STRATA hashes the entire capture even for a short range. During the same pass it computes a separate SHA-256 for each file-backed part in the selection. It releases these hashes only after the whole-file hash and segment checks match. Check the segment, header or descriptor offset, inclusive address bounds and file offsets before comparing hashes. Adjacent segments remain separate. Gaps, omitted pages and offsets outside mapped bytes have no part hash. No missing bytes are filled.

**Complete** means all requested bytes have file backing. **Partial** means only some do. **No mapped bytes** means none do. The CLI returns 0 for a match with complete coverage, 1 for a mismatch and 2 for an incomplete range after a match. Check the report before interpreting an exit code. Invalid command arguments can also produce an error exit.

JSON keeps the parts in request order under `range.parts`. CSV repeats the verification context on each part row. The `header_offset` field identifies a minidump descriptor or a segment header as indicated by `offset_kind`. Reports exclude paths and raw bytes. Protect addresses and hashes as sensitive information. A hash of a short or predictable interval can reveal its contents by comparison.

#### Compare a range across different segment layouts

Enable **Also hash the whole range** or add `--whole-range` to compare the selected bytes even if two captures split them into different segments. Keep the address type, starting position and byte count consistent.

```sh
python -m strata verify-memory ./dump.sqlite ./dump.dmp --address 0x4000 --length 4096 --whole-range
```

The digest covers the original selected bytes in increasing virtual address, physical address or file offset order. Adjacent file offsets may represent unrelated virtual addresses. For an address query, STRATA skips intervening file headers. If file storage order differs from address order, STRATA rereads only the selected parts on the same handle after matching the capture and map. It checks each reread against the part digest from the first pass. A short or changed reread stops verification.

The optional fields `range_order`, `range_read` and `range_sha256` appear under `range` in JSON and repeat on each CSV row. With incomplete coverage, the whole digest stays null in JSON and blank in CSV. A matching digest supports byte equality in the specified order. Check the acquisition context separately before linking hosts, processes or time periods.

### Review address gaps

Open **Evidence coverage → Memory observations → Review segments → Review address gaps** for a segmented capture. This review reads the saved map with the original capture offline. It leaves existing cases unchanged. The list follows increasing address order. Segment numbers still follow the original headers or descriptors.

- **Between segments** shows the addresses after one declared segment and before the next. Check both cited headers. This space can be unused, particularly in a process core. Its size cannot establish how much memory was lost.
- **Unbacked** shows addresses inside a declared segment with no stored bytes there. This includes clear Windows bitmap runs, wholly omitted segments, ELF load tails and the low end of Mach-O high-VM segments. Check the owning header. The contents remain unknown.
- **All gaps** combines these categories within the first and last declared addresses. It excludes any space outside those limits. A zero count cannot establish a complete capture.

Addresses are hexadecimal and include the last byte. Header, descriptor and bitmap offsets are decimal byte positions in the capture. They locate the metadata describing the interval. There is no matching payload offset. Use the address and byte count in **Locate a byte or range** to check the result.

**Export matching gaps** includes all pages under the selected filter, with source SHA-256, address role and numeric citations. Treat filenames and coordinates as sensitive. JSON preserves exact addresses and byte counts as strings. Import CSV as text to avoid spreadsheet rounding. With no matches, JSON records the empty result and CSV contains only the column names.

```sh
python -m strata memory-map ./dump.sqlite --gaps all
python -m strata memory-map ./dump.sqlite --gaps between --format csv
python -m strata memory-map ./elf.sqlite --gaps unbacked
```

### Check a memory range

Open **Evidence coverage → Memory observations → Review segments**. Under **Locate a byte or range**, choose the recorded address type or **File offset**. Enter a start and, optionally, a byte count in decimal or hexadecimal with a `0x` prefix. Leave the count blank for the original single-byte lookup. Both inputs must fit unsigned 64-bit integers. Range counts must be positive and the final byte cannot exceed `0xffffffffffffffff`.

STRATA checks the indexed segment map without reopening the capture. In the GUI, the lookup values stay in the browser. The result shows how many requested bytes have file backing. Each part lists inclusive ends, with addresses in hexadecimal and file offsets in decimal. Check the segment and header or descriptor offset before relying on a translation. Adjacent file bytes can belong to distant addresses. Adjacent addresses can map to separate file regions.

| Result | Interpretation |
| --- | --- |
| File-backed | The declared segment maps these addresses to file offsets. Verify the original acquisition independently. |
| Unbacked | The segment declares addresses without stored bytes. Their contents are unknown. |
| Outside declared ranges | The requested addresses are absent from this map. |
| Outside file-backed segments | File offsets lie inside the capture but outside the mapped bytes, for example in a header, note or padding. |
| Outside capture | The requested offsets reach or exceed the file size. |

**Trace a selection across core file boundaries.** For ELF and Mach-O cases with indexed file coverage, choose **File offset** and enter a byte count. STRATA splits the selection at every region boundary. For example, a range starting in a note and ending in captured memory can include intervening unclassified bytes. Only the mapped part has a virtual address. A load command that points to stored data has no mapping of its own.

- File offsets and byte counts describe the selected portion. **Full region** gives the inclusive source bounds when the selection clips a region. The command or program header index is zero-based.
- CSV and JSON carry `region_kind`, `region_offset`, `region_end`, `region_header_offset` and the applicable `region_command_index` or `region_program_header_index`. Beyond the file these fields are empty. A note reference never supplies segment permissions.
- **Verify capture** uses the same boundaries. Only mapped parts receive hashes. If a selection crosses more than 256 parts, narrow it before verification. Address queries and older cases without file coverage keep the existing segment boundaries.

**Check continuity before using a file offset.** A full count of file-backed bytes can still span separate file locations. In **Evidence coverage → Memory observations → Review segments**, enter a start and byte count. The result summarizes the complete selection. Use the jump buttons to focus a numbered part, including parts on another page.

| Mapping | Meaning |
| --- | --- |
| Contiguous | Every byte is mapped. Both the address and file offset advance together, even across segment boundaries. |
| Split | Every byte is mapped, but the translated address or file offset jumps. Use each part's own coordinates. |
| Partial | Some bytes have no translation. Review the byte totals for each reason. |
| Unmapped | No selected byte maps to both an address and a file offset. |

A mapped run ends at any unmapped byte or jump on either axis. For example, two adjacent physical addresses in separate LiME regions can have a header between their file bytes. A minidump can place disjoint virtual regions consecutively in the file. The longest run is measured in bytes, with ties going to the earliest run in query order. Continuity describes the indexed layout only. It cannot establish capture integrity, memory contents or process ownership.

Range JSON adds `continuity`. CSV repeats the summary and includes `part_number`. Positions start at 1 in query order. `first_jump_part` identifies the second of two neighboring mapped parts whose translation jumps. `first_unmapped_part` marks the first missing translation. Missing positions are null in JSON and blank in CSV. The four omitted byte counts distinguish unbacked addresses, addresses outside declared ranges, file bytes outside mapped segments and offsets beyond the capture.

**Export selected range** saves all parts of the current query, including gaps, across pages. **Export all segments** always saves the full inventory. CSV and JSON include the source name, SHA-256, address role and segment references. JSON also retains the complete coverage summary. The exports contain no capture payload. Treat names and addresses as sensitive. Prefer JSON or import CSV columns as text to preserve long numbers.

In the CLI, use `--length` with `--address` or `--file-offset` for CSV or JSON range results. Without a length, a lookup returns the original single-byte JSON format. For a synthetic minidump with six stored bytes at `0x4000`, starting at `0x3fff` with a count of eight shows one unmapped byte on either side. Substitute the coordinates from your map.

Direct offline Volatility runs are disabled for these containers. Use independently verified exports if available. These tests use generated structures. They do not establish compatibility with all acquisition tools or kernel layers.

```sh
python -m strata ingest ./example.dmp ./dump.sqlite --format memory --memory-os windows
python -m strata memory-map ./dump.sqlite --format csv
python -m strata memory-map ./dump.sqlite --address 0x4001
python -m strata memory-map ./dump.sqlite --address 0x3fff --length 8
python -m strata ingest ./linux.lime ./linux-segments.sqlite --format memory --memory-os linux
python -m strata ingest ./mac.core ./mac-segments.sqlite --format memory --memory-os macos
python -m strata memory-map ./linux-segments.sqlite
python -m strata ingest ./linux.core ./elf.sqlite --format memory --memory-os linux
python -m strata memory-map ./elf.sqlite --address 0xffff800000001003
python -m strata memory-map ./elf.sqlite --file-offset 4099 --length 0x100 --format csv
python -m strata trace ./linux-segments.sqlite ./mac-segments.sqlite --mode memory-banner
python -m unittest tests.test_memory_layout tests.test_minidump tests.test_complete_dump tests.test_bitmap_dump
```

## Optional offline memory analysis

Prepare a trusted separate Python installation with Volatility 3 and the necessary local symbols for the captured system. Set `STRATA_VOL_PYTHON` to its absolute interpreter path before launching STRATA. No additional engine or symbols are bundled. The integration uses the Volatility 3 CLI and the plugin names in [volatility.py](strata/volatility.py). The development smoke check used framework 2.28.2. Keep the analysis environment offline.

1. Choose **New case → Memory capture** and inspect a flat RAM file. Choose the capture platform and select **Run Volatility 3 offline** or attach previously exported CSVs. Leave the engine disabled for firewall logs.
2. Check **Evidence coverage** for the capture SHA-256, per-plugin CSV digest, versions, failures and skipped rows. The fixed plugin list runs sequentially with offline mode, isolated Python, private temporary files, a 30-minute limit and a 128 MiB CSV limit per plugin. The engine uses its installed symbol directories. An unset or invalid interpreter path stops the requested run. If no plugin succeeds, Windows import stops. Linux and macOS keep their independent banner scan and per-plugin failure warnings. Partial successes keep failed inputs visible. Generated CSVs are temporary. The case retains selected fields and derived source hashes.
3. Open **Combined timeline → Investigation → Memory**. Handle values and service records are observations. A PID can recur between processes. Service binary commands, memory bytes, disassembly and tree command columns are excluded. Treat case databases and exports as sensitive.

```sh
python -m strata ingest ./capture.vmem ./ram.sqlite --format memory --volatility
python -m strata trace ./ram.sqlite --mode memory-process
```

For Linux and macOS the development checkout requests only the platform's pslist and lsmod plugins. Install matching symbols in the trusted Volatility package's symbol directories before analysis. Keep the exact symbol files, versions and digests with acquisition records. STRATA cannot verify which symbol table was appropriate. No symbols are fetched. The worker requests UTC and checks winter and summer conversions before macOS pslist because some plugin versions use local time. Zone-free output remains undated. Plugin metadata can include task names, numeric identifiers, addresses, capture hashes and derived CSV hashes. Check the original capture independently before attributing a process or module.

```sh
python -m strata ingest ./linux.raw ./linux-tasks.sqlite --format memory --memory-os linux --volatility
python -m strata ingest ./mac.raw ./mac-tasks.sqlite --format memory --memory-os macos --volatility
python -m strata trace ./linux-tasks.sqlite ./mac-tasks.sqlite --mode memory-kernel
python -m unittest tests.test_raw_memory tests.test_offline_memory
```

The optional engine needs a supported translation layer and matching kernel build. Tests use synthetic bytes and generated task and module rows. They cover missing requirements and the renderer contract. They do not validate extraction from production captures or Apple silicon kernel layers. A Darwin ARM64 banner can be visible even when the plugin cannot construct the memory layer.

## Packet captures and transfer review

Use **New case → Folder** with a dedicated folder containing `.pcap`, `.pcapng` or `.cap` files, or ingest that folder from the CLI. STRATA reads classic pcap 2.4 and pcapng 1.0 enhanced and simple packet blocks. It supports Ethernet with up to two VLAN tags, raw IP and Linux cooked headers, unfragmented IPv4 or IPv6 TCP and UDP without extension chains. Records over 4 MiB, legacy packet blocks, invalid lengths and unsupported fragments have limited coverage. Other protocols are outside this view.

Open **Evidence coverage → Packet capture** to check dated and undated counts and clock issues per input. In **Case timeline**, select **Packet capture** and **Time coverage → Undated only** to inspect packets without a usable clock. Clear both UTC bounds first. An older case retains its original timestamps and omissions. Import into a new case to review newly supported clocks and blocks.

- Compare the source and packet SHA-256, packet offset, section and interface. Classic pcap stores seconds and a fraction in the units selected by the file magic. For [pcapng enhanced packets](https://www.ietf.org/archive/id/draft-ietf-opsawg-pcapng-05.html#section-4.3), inspect the interface block offset, raw ticks, ticks per second and signed offset. The defaults are microseconds and zero seconds. The parser uses integer arithmetic for binary and decimal resolutions. It preserves exact nanoseconds without rounding. Resolution does not establish accuracy.
- A fraction outside the recorded second, ambiguous clock options, an out-of-range date or a value between nanoseconds leaves the packet undated. [Simple packet blocks](https://www.ietf.org/archive/id/draft-ietf-opsawg-pcapng-05.html#section-4.4) have no clock. STRATA uses the first interface of their section and excludes alignment padding from the packet hash. These packets remain separate observations. Adjacent packets supply no time.
- If a pcapng block has consistent outer lengths, an invalid inner packet length can be skipped with a warning. A broken block boundary stops parsing. Check warnings and source coverage before drawing conclusions.

The parser keeps selected single-question DNS headers, direct compressed A or AAAA answers and individual SMB2 headers including supported tree-connect share requests. It discards packet bodies. There is no TCP reassembly, checksum validation, encrypted traffic decoding or inferred process ownership.

#### Review DNS answer coverage

After importing a capture, open **Evidence coverage → Packet capture**. Each source counts recognized DNS responses independently of the sampled warnings. Open **Review source** to inspect the packets. In **Combined timeline → Investigation → Network · connections and DNS**, filter by an answer IP and expand **Source and verification**.

- **Direct addresses** means every declared answer was a supported IN A or AAAA record matching the question type or an ANY question. **No answers** means a zero answer count with no truncation flag or header error. Check the recorded flags and four-bit response code. A truncated or error response supplies no addresses for search.
- **Limited** marks an incomplete or unsupported answer, a type difference or the 32-answer limit. The inspected count includes complete records skipped for type or class. The parser only accepts an owner pointer to the start of the question name. It stops at other owner encodings, broken boundaries or invalid address lengths. Complete direct addresses remain searchable, including duplicates and unexpected types. Check the question and answer types before drawing conclusions.
- Each retained address cites its one-based answer number, type, raw TTL and zero-based byte offset to the owner pointer from the first DNS ID byte. This excludes the TCP length prefix. Use the packet offset, interface and hashes to verify the source. A TTL cannot establish a cache expiry or a connection. STRATA performs no lookups and follows no aliases.
- Older cases show unavailable answer coverage. Import the capture into a new case for these details. Existing case files stay unchanged.

**Packet flows** groups matching packets within a capture interface, VLAN and endpoint pair. An initial TCP SYN, an unresolved or reversed clock, over 60 seconds of inactivity or eviction from the 65,536-entry working set starts a new group. The first observed side is A. Compare transport payload totals in both directions. Retransmissions and duplicate evidence count again. Compare Sysmon direction and process GUID separately before associating a flow with an application.

## Review a historical NTFS volume

Inspect the original disk in **New case** and choose the NTFS volume. **Volume view** appears when a shadow catalog has selectable entries. Keep **Current volume** for the acquired view. Choose a store by its recorded creation time and UUID to create a separate historical case. Check **Evidence coverage** for the UUID, raw creation FILETIME, reader version and backing image hashes. Compare the two cases in **Combined timeline**.

The optional reader requires `libvshadow-python` in the source checkout’s Python environment. It is absent from standard offline packages. Install a trusted wheel appropriate for the platform before working offline. STRATA uses the selected store as a read-only seekable stream without mounting it. It checks store identity, backing data, volume size and NTFS serial. Missing support, ambiguous stores or unreadable backing data stop the historical import. A shadow cannot be combined with attached RAM CSVs at import. Older volumes may differ in size or have externally stored data that cannot be opened here.

```sh
python -m strata ingest ./disk.raw ./current.sqlite
python -m strata trace ./current.sqlite --mode artifacts
python -m strata ingest ./disk.raw ./earlier.sqlite --shadow STORE-UUID
```

Replace `STORE-UUID` with the full catalog identifier. Treat catalog and snapshot availability separately. A snapshot describes a historical view. Its creation time does not date every file it contains.

## Recycle Bin content verification

In **Case timeline** or **Combined timeline**, select **Activity → Recycle Bin · unresolved path**. Open a row to check the header, original path field and companion separately. A complete 24-byte version 1 or 2 `$I` header can preserve the original size and UTC FILETIME at byte 16 even if the path is damaged. Zero or out-of-range clocks remain undated. This metadata alone cannot establish permanent deletion or identify who moved the item.

Offsets are zero-based within the `$I` stream. Version 1 has a 520-byte UTF-16LE field at byte 24. Version 2 records a count at byte 24 including the terminating NUL, with text at byte 28. STRATA checks up to 32,768 UTF-16 units within the 32 MiB parser limit. A truncated, empty, undecodable or nonprintable field, inconsistent terminator or nonzero suffix leaves the path blank. See the [format notes](https://github.com/libyal/dtformats/blob/main/documentation/Windows%20Recycle.Bin%20file%20formats.asciidoc).

Check **Evidence coverage** for warnings. Unresolved paths stay separate in file history and cannot match a filename or path query. Timeline exports keep the status, available lengths, offsets and source hash without the damaged text. Existing cases stay unchanged. Import into a new case for the additional checks.

For a unique same-folder pair, STRATA hashes the available regular `$R` stream up to 256 MiB. Compare the paired size with the original size. The CLI can export a verified copy to a new `.bin` file in a separate output directory. Select the case row for the `$I` observation and supply the indexed disk image or the exact extracted companion. The command verifies the paired content digest before publication. Disk recovery also checks image provenance and the allocated NTFS reference. It never uses the recorded original path as an output destination. Treat recovered bytes as untrusted and never execute them.

```sh
python -m strata recover-bin ./disk.sqlite 42 ./disk.raw ./review/item.bin
```

## Check shortcuts and Jump Lists

Open **Case timeline → Shortcuts & Jump Lists**. In the demo choose the shortcut to `Budget Q1.xlsx`, then **Find related links**. Two rows share the tracker pair. Three name the same machine. Compare the volume and file IDs together. Machine names, drive serials and share names alone cannot establish file identity, movement or a responsible person.

![Synthetic shortcut with tracker pair, machine and volume comparisons](docs/links.png)

- Review recorded paths, target timestamps, volume information, arguments and icon location. Inspect the UNC host even if the main target is local. A remote icon reference alone cannot establish network access. Paths are inert and environment variables remain literal.
- The [Shell Link header](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-shllink/c3376b21-0931-45e4-b2fc-a48ac0e60d15) describes the target. Compare the low 32 bits of size carefully. The [tracker block](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-shllink/df8e3748-fba5-4524-968a-f72be06d71fc) stores machine and object references. A file-table reference in a shell item requires independent volume validation.
- For automatic Jump Lists, compare the hexadecimal OLE stream name and the decimal DestList entry number. The parser accepts versions 1, 3, 4 and 6. See [entry framing](https://github.com/EricZimmerman/JumpList/blob/master/JumpList/Automatic/DestList.cs) and [entry fields](https://github.com/EricZimmerman/JumpList/blob/master/JumpList/Automatic/DestListEntry.cs). An entry modification dates the list update. It cannot prove a user opened the file. Conflicting paths stay separate, and the timestamp stays with the index path. This includes distinct Unicode spellings that a simple lowercase conversion could merge. Inspect missing links, duplicates and warnings in **Evidence coverage**.
- In **Record details**, search for `FILETIME` to see the unsigned decimal ticks, conversion status and field offsets on new imports. Each tick is 100 ns from 1601-01-01 UTC. The DestList field starts 100 bytes into its entry. Its displayed offset is relative to the DestList stream. Target creation, access and modification start at bytes 28, 36 and 44 from the Shell Link header, including inside a custom list. Use the record locator to identify the stream or embedded signature.
- Zero, all-ones and out-of-range clocks retain their raw values without supplying a date. A valid target clock cannot fill a missing entry time. **Combined timeline → Compare time → Clock and source** and its CSV and JSON downloads keep these roles separate. A one-tick difference describes the stored readings and does not establish clock accuracy. Previously built cases retain their original fields.
- Validate independently with LECmd and JLECmd on working copies. Compare exact source hashes, stream names, entry numbers, times, path fields and the reported interaction count. Tool versions can differ in how they interpret incomplete entries.

## Check client transfer logs

Supply a `MEGAsync.log` file in an evidence folder or select an NTFS image. Choose **Cloud transfers** to compare starts, finishes and explicit file completions. **Completed uploads** selects explicit file completion messages only. In the demo, open the completion for `Minutes.docx`. Its details retain the later client callback without counting a second upload.

The client clock omits the year and zone. STRATA places a transfer on the UTC timeline only if two SDK replies support one year for the same month and day in that log segment. Each must supply a different node timestamp within 120 seconds of its response clock. A repeated clock with the same matching timestamps counts once, even if node order differs. Any competing year leaves the date unresolved.

Open **Client clock and year evidence** to check the original clock, inferred year, reply locations and node timestamps. The year and UTC basis are inferences. Unresolved clocks stay undated. For new imports, **Evidence coverage** and the case summary in timeline JSON show the clock policy and the number of transfer records with each time status. The counts cover the entire source even when only the first warnings are shown or the timeline is filtered. A single missing reference can affect several records. Clear UTC bounds to include undated records in timelines and exports.

Use **Filename** in **Relationships** or the `filename` indicator type to compare a client name with other observations. Only complete, unambiguous Windows names up to 255 characters qualify. Matches include starts, failures and cancellations. Check the direction, state, clock and references under **Source and verification**. A name match alone cannot identify a local path or prove a completed transfer.

A client completion does not establish the destination account, remote retention or exact file contents. Compare local staging, hashes and independent server records.

## Check firewall fragments in memory

Choose **New case → Memory capture** for a flat capture or a Windows firewall log. The direct reader scans for complete, delimited ASCII TCP and UDP allow/drop records in the supported 17- and 18-field layouts. It preserves raw offsets, record hashes and duplicate occurrences. Other protocols, compressed regions, partial records and arbitrary memory structures are outside its scope. A recovered line alone cannot identify the originating file. Review [Windows firewall logging settings](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/configure-logging) and the source computer's clock.

![Creating a memory case with an optional UTC offset and same-host Volatility exports](docs/firewall.png)

Leave **Firewall log UTC offset** empty to preserve wall times as undated. On new imports, **Evidence coverage** and case JSON show the offset policy and counts by clock status. Records outside the supported UTC range remain undated. Older cases retain their original metadata. Set one fixed offset only after establishing it applies to the interval. Compare both addresses, both ports and the protocol with an independent socket observation. Then check the PID, process lifetime and load time from the same capture. Use **Combined timeline** to compare these records to the disk case. Avoid importing the same memory exports twice. For new firewall and transcript imports, a conversion before 1601-01-01 UTC or beyond year 9999 leaves the row undated with a warning. The supported range applies after the offset is applied.

```sh
python -m strata ingest ./capture.vmem ./fragments.sqlite --format memory
python -m strata ingest ./pfirewall.log ./utc-case.sqlite --format memory --firewall-offset=+02:00
```

## Preserve process commands when needed

**Include process command lines from event logs** or `--command-lines` is opt-in. STRATA retains the child and parent commands for supported Sysmon 1 records and the child command for Security 4688. Fields over 8,192 characters are marked as truncated. Reimport originals into a separate case to add these fields. Avoid entering sensitive text in a query string. The database and detailed exports can contain secrets. AI previews omit the new command fields and shortcut arguments. Other paths, URLs and field values may still be sensitive.

## Follow a download through browser history

In a fresh demo, open **Case timeline** and choose **Activity → Browser downloads**. Apply the filter and select `Travel.pdf`.

1. Under **Visits matching this download**, the tab URL matches visit 211. Its recorded time precedes the download start by 18 seconds. The result names the matching field. The same URL can appear repeatedly or even after a download.
2. Select the visit. **Visit trail** starts at 211, follows the stored `from_visit` link to 205, then to 201. Inspect each row for its exact UTC time, source, transition, URL and original locator. Use **Back to download** to return. [Chromium can rewrite a link when a visit is deleted](https://github.com/chromium/chromium/blob/main/components/history/core/browser/visit_database.cc). The surviving links cannot establish every intervening page or click.
3. **Profile timeline** limits results to downloads and visits from the same acquired History file. The demo contains four such records. Use **Export JSON** for full details. Like other timeline exports, JSON includes a case-wide source inventory. **Visits to this URL** groups identical URL strings from this source, including path case and query strings.
4. To search across profiles, reset the filters and choose **Activity → Browser visits**. Search by hostname or the beginning of a page title. Use **Details contain** for a full URL, path segment or source field. **Indicators** and **Relationships** can also compare supported URL hostnames and IP addresses.

![Synthetic browser visit trail for the travel policy download](docs/visits.png)

**Interpretation.** URL comparisons use literal equality for the tab, referrers, download URL and recorded redirect chain within one acquisition. Results show up to 24 candidates nearest the start time, or the most recent dated visits first when the start is unknown. Visit trails stop at missing or ambiguous references, cycles or 24 records. A time difference and a shared URL support further investigation. Check file creation and process evidence before concluding that a download completed or a program ran.

Distinguish [visit sources](https://github.com/chromium/chromium/blob/main/components/history/core/browser/history_types.h) such as sync and import from the recorded [navigation transition](https://github.com/chromium/chromium/blob/main/ui/base/page_transition_types.h). A typed transition alone cannot identify who supplied the address. A URL table title reflects the selected database view. Duration may include inactive time. The two readers share one acquisition and can flag the same issue. Preserve prior indexes and notes. Build a new case to add visits to pre-0.18 cases or to use reconstruction on pre-0.19 cases.

## Compare browser history with its transaction logs

When a browser updates its History database, committed changes can still be in a separate write-ahead log (WAL). A rollback journal serves a different purpose. It can hold page contents from before an in-progress change. Preserve the full directory, including sidecars. Only use files acquired together.

In **New case**, inspect an artifact folder or disk image. Choose the **SQLite recovery** setting for this import.

| Setting | CLI equivalent | What reaches the timeline |
| --- | --- | --- |
| **Committed WAL** (default) | `--history-mode wal` | The last verified commit in the continuous WAL sequence when available. Otherwise the main database. |
| **WAL or rollback journal** | `--history-mode both` | Also allows a possible earlier view from a validated rollback journal. Two nonempty log types together cause a fallback to the main database. |
| **Main file only** | `--history-mode main` | The original main database. Adjacent names are reported without opening the sidecar files. |

**Try it in the demo.** Open **Evidence coverage → Browser visits**. Check **Source files and SHA-256**, then open **Profile timeline**.

1. **View only** returns visit 211. **Same as main** returns 201 and 205.
2. **Changed from main** returns the download of `Travel.pdf`. Open it to inspect the changed field names, state, recorded end time and byte count.
3. **All records** shows the four observations together. Export CSV or JSON to preserve the selected rows and reconstruction metadata. The source SHA-256 identifies the physical main file. Cite the sidecar, derived SHA-256, locator and commit frame as applicable.
4. If the comparison finds **Main only** rows, coverage lists the count and up to 12 example locators. Use **Main file only** in a separate case to review those records. They do not appear twice on a reconstructed timeline.

![Demo profile timeline with a recorded visit present only in the WAL view](docs/history-recovery.png)

**How to interpret the differences.** STRATA compares the parsed fields at the same visit or download ID within one acquisition. A changed page title can affect multiple visit rows. A shared ID alone cannot establish continuity, the time of a change or its cause. Read warnings before drawing conclusions. If either reader reports incomplete data, STRATA withholds comparisons for that reader. Rows without a completed comparison are visible under **All records**.

**Validation and limits.** STRATA checks same-folder names or allocated NTFS parent references, works on isolated copies and uses one view for both readers. It checks [WAL headers, salts and cumulative checksums](https://sqlite.org/fileformat2.html#walformat), stops at a broken chain and reports excluded tails. Commit frame numbers start at one. They do not establish a time. The end offset is exclusive. [Rollback journal recovery](https://sqlite.org/fileformat2.html#the_rollback_journal) requires complete, checksummed segments, a compatible first page and a supported generation. An offline copy cannot establish [the original lock state](https://www.sqlite.org/lockingv3.html#the_rollback_journal). Treat rollback output as a candidate and verify that the files belong together. Checksums alone cannot prove that association.

The candidate must pass [SQLite quick_check](https://sqlite.org/pragma.html#pragma_quick_check) and Chromium table checks. Recovery is limited to 512 MiB each for the main database, sidecar and rebuilt view. STRATA keeps the original database as the fallback, reports skipped files, and never applies a journal to the evidence. It does not replay shared memory, carve free space or interpret trailing bytes as deleted records.

**Privacy.** URLs are displayed as text. History, timeline exports and reports can contain access tokens, search terms and private page titles. The default AI projection hides visit sites, titles and URLs even with file paths enabled. Including raw details discloses them. Inspect the exact selection before sharing.

## Compare Chromium download bytes with NTFS snapshots

In **Combined timeline**, add the cases to compare. Open **Investigation**, choose **Chromium downloads · NTFS hashes** and run **Compare hashes**. Expand a row to see the complete digest and source citation. Choose **Compare only this SHA-256** to isolate every selected record with that digest. The shortened text in the table is for display only.

```sh
python -m strata trace ./history.sqlite ./disk.sqlite --mode download-hashes --format json
```

- Leave the hash blank or pass a full 64-digit hexadecimal digest with `--value`. **Matches by case** shows usable download hashes and indexed NTFS hashes before filtering. Older cases may lack these fields. The review reads saved indexes only and never opens a recorded path or URL.
- UTC bounds select browser start times. Clear them to include undated downloads. Matching NTFS snapshots stay undated, including when a UTC range is selected. Repeated rows can represent copies or multiple names for one file.
- Check the reported state, received bytes, and expected total separately. A negative count or nonpositive total leaves that comparison unknown. A browser hash may cover partial data. The review compares the received count with the size of the matching allocated NTFS unnamed stream. Conflicting stream sizes are flagged together. Only selected streams are hashed during indexing, so an absent match cannot establish absence on disk.
- Use the original case record, History row ID or MFT byte offset to verify each observation. The database, recovery sidecar, reconstructed view and MFT source hashes describe different inputs from the content hashes. Equal hashes and sizes alone cannot establish completion, a transfer between machines, file identity or execution.
- The review exports CSV and JSON with full digests, available raw download clocks, recorded paths and citations. URL columns are excluded. Paths and identifiers may still be sensitive.

## Check the origin of a downloaded file

In a fresh demo choose **Evidence coverage → Zone.Identifier → Review in timeline**. Open `Travel.pdf` and select **Compare browser downloads**. The stream's `HostUrl` agrees with the recorded URL, and its `ReferrerUrl` agrees with the browser tab. The MFT snapshot places the file at `\Travel.pdf` while the browser recorded `C:\Documents\Travel.pdf`. Check the NTFS reference, other names and journal activity before explaining that difference. Open the candidate and choose **Compare zone streams** to check the reverse direction.

![Synthetic stream and download with matching URLs and different paths](docs/origins.png)

- **Read the zone.** In **Case timeline** select **Zone identifier**, choose a Zone ID and clear the date filters. These snapshots have no download time. The [Windows stream](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/6e3f7352-d11c-4d76-8c39-2516a9df36e8) records an assigned [security zone](https://learn.microsoft.com/en-us/previous-versions/windows/internet-explorer/ie-developer/platform-apis/ms537175(v=vs.85)). A file can lose or acquire this metadata. A zone alone establishes neither origin nor execution.
- **Compare the fields.** STRATA compares literal HTTP(S) HostUrl values with the recorded download URL and redirect chain. A matching tab or referrer URL alone cannot identify a download. A matching filename alone is a weak lead. Snapshot and browser paths are compared case-insensitively below the drive letter. An exact local drive path in ReferrerUrl can also point to a different downloaded file such as an archive. This separate local path reference does not establish extraction. The review checks up to 50,000 counterpart rows or 32 MiB of selected fields within the case, shows up to 24 candidates and flags limits or unusable rows.
- **Check download state and timing.** The timeline uses the recorded start. A recorded end, matching path or redirect cannot establish completion or execution. Compare the browser state and end time, including warnings when the end precedes the start. For new imports STRATA omits all URLs at a duplicated redirect position, keeps unambiguous positions and flags an incomplete chain. Reimport into a new case to apply this check to older data.
- **Verify the bytes.** The source SHA-256 identifies just the named stream. For MFT-derived rows, compare the separate MFT hash, entry and sequence, attribute offset and instance. A filename from an exported stream supplies no NTFS identity. Inspect a download's original browser record for its completion state, profile and database view.
- **Protect the evidence.** URLs and local paths remain inert. Review detailed exports and AI selections before sharing them. They may contain sensitive paths, query strings and credentials. IP filtering can match a literal address in a browser or stream URL. Check the field role before drawing a conclusion about network activity.

**Acquisition.** Reimport into a new case for these observations. STRATA reads resident named data directly from a supplied `$MFT`. A disk image can also provide nonresident bytes. The reader checks allocated base records, stream bounds, complete initialized data runs and record identity. It checks [attribute lists](#check-the-ntfs-owner) and skips unsupported cases including reparse points, ambiguous attributes and sparse, compressed or encrypted streams. In **Evidence coverage**, choose **Issues only** to isolate unavailable streams or records with warnings. Missing streams cannot exclude a download.

For a folder import, export the stream separately as `Report.pdf.Zone.Identifier`. Where the filesystem permits literal colons, `Report.pdf:Zone.Identifier` and `Report.pdf:Zone.Identifier:$DATA` are also accepted as separate files. A normal target file in the folder does not trigger a search for live alternate streams. The reader accepts up to 64 KiB per stream in UTF-8 or BOM-marked UTF-16. It requires one unambiguous numeric ZoneId in a single ZoneTransfer section. A malformed export remains visible in coverage. If you supply a separate export alongside the MFT, review both sources for duplication.

### Find related streams

To investigate a collection without browser history, open any **Zone.Identifier** record and choose **Find related streams**. In the demo, select **Travel.pdf → ReferrerUrl → 2 streams**. Compare the two files. Both name the same referring page. Their HostUrl values and stream digests differ.

![A synthetic pair of files with a shared referrer](docs/related-streams.png)

Each count includes the source record. Counts refer to stream observations. A separate export and the same stream inside an MFT can both appear. The comparison uses the exact same field, including case and query strings, for supported HTTP(S) URLs or literal absolute drive paths. It can also compare the SHA-256 of the named stream. Two documents can carry identical zone metadata while their contents differ.

The case server receives a row ID and field choice. **Source record** returns to the original observation. **Clear match** retains your other filters. Timeline exports include every row in the filtered group. An AI preview includes at most the current page. Check detailed records for sensitive paths and URLs before sharing.

### Check the NTFS owner

Select the demo’s **Receipts.zip** record from the referrer group. The **NTFS attribute list** section identifies the base file as `6:3` and the stream location as `10:2`. File history follows the base reference. To verify the stream, use its physical FILE, attribute instance and locator. The attribute list, the named stream and the entire MFT each have a separate SHA-256.

STRATA reconciles [list entries](https://learn.microsoft.com/en-us/windows/win32/devnotes/attribute-list-entry) with the physical attributes and checks [FILE references and back pointers](https://learn.microsoft.com/en-us/windows/win32/devnotes/file-record-segment-header). The stream can be a single complete resident or nonresident attribute on the base or an extension. The reader supports a single complete list of up to 256 KiB, 4,096 entries and 128 FILE records including the base. It reads logical bytes, excluding allocation slack. A missing extension, mismatched sequence, conflicting ownership, unsupported flags or split zone stream leaves the candidate unverified. Multiple non-DOS names prevent assignment of a unique snapshot path.

Case indexes created before 0.21 can use stream grouping if they already contain the required fields. Reimport the original evidence into a new case to verify previously unresolved attribute lists.

## Compare program evidence

**Did this file run, and under which account?** Open **Programs** in a new demo. A program name groups observations for review. The same name can refer to different binaries, users or hosts. Several records can describe one launch.

![Synthetic program observations with UTC times, recorded paths, identities and interpretation](docs/programs.png)

1. Open **EXAMPLE.EXE**. Nine sources describe this name. Choose **Evidence class → Process creation**. Open the single Security record and check the child image, host, UTC time and account role. [Security 4688](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4688) can distinguish the creator from the target account. For [Sysmon event 1](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon), follow the process GUID in **Processes**.
2. **Clear filters** and compare the recorded locations. The drive path, lowercase spelling and NT device path stay separate. Verify volume mappings independently. Prefetch supplies a filename and retained run slots. Its candidate path remains in the original record. Memory can supply a PID or session context. Check process start times before joining on a PID.
3. Select **BAM** under **Source**. Check the SID and the original SYSTEM value. [BAM can update at process creation or termination](https://dfir.ru/2020/04/08/bam-internals/). Use a nearby process record to establish a start time. Check which profile supplied a UserAssist entry and corroborate it separately.
4. Return to **Program names** and compare `archive.exe`. Its only observation is inventory. [Amcache records file presence and may hash only a prefix](https://cdn-dynmedia-1.microsoft.com/is/content/microsoftcorp/microsoft/final/en-us/microsoft-brand/documents/IR-Guidebook-Final.pdf#page=3). Configuration describes startup and service targets. A host executable and its service DLL can point to the same case row. Neither inventory nor configuration establishes execution.
5. Open **Source and verification** below an observation to see its case row, exact target, locator and source SHA-256. For process events, compare the recorded event clock with Sysmon UtcTime when present. The timeline uses the logged time. CSV and JSON include all filtered observations across pages.
6. Open **Coverage** before interpreting missing results. Check artifact warnings, partial replay and omitted records. An explicit channel conflict for a process event excludes it from Programs. Review the original record in Case timeline. A UTC range includes both boundary seconds and hides undated observations.

**Prefetch clock review.** Choose **Programs → Source → Prefetch** and open a program name. **Evidence class → Launch trace** shows dated slots for this source. **Metadata** shows out-of-range slots or a single count record when all slots are empty. Clear UTC bounds to include metadata. Compare **Source and verification** with **Case timeline → Artifact → Prefetch** and check **Evidence coverage** for warnings. The **Program activity** timeline filter excludes undated Prefetch records.

New imports keep each nonzero FILETIME as an exact decimal string, including values outside the supported UTC range. Offsets refer to the decoded [SCCA structure](https://github.com/libyal/libscca/tree/main/documentation). For MAM files, SHA-256 identifies the original compressed source. The recorded count is repeated for context. Do not add counts across slots or infer a launch time from an undated value. Zero slots carry no timestamp. Older cases retain their original observations and require a separate new import to recover previously omitted slots.

**Prefetch path review.** In the demo, open **Programs → Source → Prefetch → EXAMPLE.EXE → Source and verification**. The path reference points to the first matching filename string in the decoded SCCA data. Start at **Decoded path offset** (zero-based bytes) and read **Path bytes (UTF-16LE)** bytes, excluding the terminating null. Open the case record for the recorded spelling. **Matching entries** counts references to that path within the file. Several run slots can share one reference.

STRATA compares each accessed basename with the executable header. It keeps the first spelling when paths differ only by accepted case mappings. Different matching paths, Unicode lookalikes without a valid match and malformed filename sections leave the path unresolved. Check the timeline labels and source warnings. Programs keeps the observation under **Name only**. Confirm location and execution with independent evidence, such as a process creation event. Older cases retain their original candidate text. Indicator searches recheck its basename, but recovering missing references or deciding between paths omitted during import requires a new case.

Programs compares names without expanding one Unicode character into several. The comparison cannot establish file identity or reproduce a particular volume’s case mapping. Older case files stay unchanged. STRATA rebuilds an incompatible program index in memory for each review or export, which can take longer on large cases.

For an independent check on Windows, work from copies with [Eric Zimmerman's tools](https://ericzimmerman.github.io/). Compare event record IDs in EvtxECmd, Prefetch slots in PECmd, file inventory in AmcacheParser and SID-specific values in Registry Explorer. Match the hive replay setting and UTC display before comparing outputs in Timeline Explorer.

Cases created before 0.10 can review existing records using a temporary in-memory index rebuilt for each query. Import the originals into a fresh case for the persistent index and new BAM, DAM and Amcache readers. Opening a case leaves its existing index unchanged.

## Follow a process across sources

Expand **Time & advanced filters** in **Case timeline** or **More filters** in **Combined timeline**. Enter a **Process ID**. In the demo, try `3280` or `0xcd0`. Open a record to inspect the source field. On supported records, **Find PID** returns to the case timeline. Compare the computer, boot, time window and process start before linking records. A PID can be reused even during one boot.

- The filter checks specific fields including the child in Security 4688, the process in supported Sysmon events, the event writer in PowerShell 4103/4104, a recorded Defender resource PID and the transcript host. For Sysmon events 8 and 10, either the source or target PID can match. A row matching both roles appears once. Open the record to search for either number in the case. The filter also checks supported memory observations and firewall lines. It does not search arbitrary numbers in text. Windows-only filters can hide the other sources.
- Choose **PowerShell transcript markers** to inspect framed session headers and recorded command and end times. The transcript reader omits arguments, command text and output even when process command lines are enabled for event logs. An unframed English start or end title followed by the matching time label breaks the current session association. STRATA warns and ignores later markers until a valid header appears. Printed output could imitate a marker or interrupt a session. Confirm details in the original file and compare the log records.
- For Defender, compare the detection and action with the resource, threat ID, user and result. The timeline uses the logged event time. A supplied but unusable **Detection Time** prevents an automatic association in Leads. Check the recorded clock and warning in the source details. A missing detection time alone cannot resolve a link. Account filters include the recorded detection and remediation users. For quarantine operations, distinguish the payload user, domain and SID from the event header SID. Event 1009 records a successful restore and 1010 a failed restore. Inspect both sides of 5007 for a change to an exclusion or setting. Check for removal later. A nearby setting change alone cannot establish who made it. See the [Defender event reference](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus).

Import the original evidence into a fresh case for the new fields. Reopening an older case preserves its original records. Selecting both imports in a combined timeline can count the same evidence twice.

### Interpret PowerShell transcript times

In **New case**, inspect an artifact folder or choose an NTFS volume from a disk image. Under **PowerShell transcript times**, choose one interpretation for that source. Changing the source or volume clears the time choice, turns off event-log command-line collection and clears any memory CSV selection. Confirm the source host before adding memory observations again.

- **Keep undated** is the default. STRATA preserves wall times without placing them in UTC order.
- **Fixed UTC offset** applies one signed offset to every marker, for example `--transcript-offset=-03:00`. Use this only when it applies throughout the collection.
- **IANA time zone** uses the source zone you specify, for example `America/New_York`. Type an exact, case-sensitive name or choose a suggestion from the packaged list where supported. The form checks the name offline before enabling **Create case**. STRATA checks the selected rules again at import. STRATA applies the historical rules independently to each start, command marker and end, even within one session. Separate sources with different zones into different cases.

```sh
python -m strata ingest ./collection ./seasonal.sqlite --transcript-zone America/New_York
```

To review unresolved clocks without paging through dated rows, choose **PowerShell transcript markers** in **Activity**. Expand **Time & advanced filters** on the case timeline or **More filters** on the combined timeline. Choose **Undated only** and clear both UTC bounds. This also works with saved findings on the combined timeline. **Dated only** keeps rows with an indexed UTC instant, including conversions. Both exports follow the selection. A possible UTC candidate never satisfies a time bound on its own.

Each row keeps the recorded second, session and frame offsets, line, source SHA-256 and time basis. Zeros after the second in UTC timestamps are storage padding. Open **Local clock and frame** for the selected zone, rule version and applied offset. A repeated local time has two possible UTC instants, each with its offset. A skipped time has none. Both stay as single undated observations with warnings in **Evidence coverage**. New imports show the clock basis and totals by status for each source with markers, even when only the first few warnings are shown. These source totals in coverage and case JSON describe the whole import. Clear UTC bounds to include undated records in timelines and exports. Check linked records independently before drawing conclusions about a host or process.

**Relationships** and **Indicators** show the local clock beside transcript matches. Expand **Source and verification** to compare the recorded machine, header PID, encoding and full time interpretation. The header cannot identify the writer of an individual command. Their HTML and JSON citations retain the recorded precision, conversion basis, session and frame offsets, and both candidate instants when the clock repeats. They use the interpretation saved at import. Firewall citations also keep the recorded clock, supplied offset when present, direction, byte position and separate line and source hashes. Verify a linked endpoint independently before drawing conclusions about a session.

STRATA omits the host executable with a warning if an unquoted path could include arguments. For paths with spaces, it accepts quoted paths and recognizes the conventional drive-root Program Files and Program Files (x86) directories.

A recognizable damaged session boundary stops attribution to the previous header. STRATA warns when two frames share a border. Verify any recovered session against the original bytes. The recorded PID describes the transcript host and cannot identify the writer of each command.

New builds read the pinned [tzdata](https://pypi.org/project/tzdata/) package offline on Windows, Linux and macOS. They never use the examiner’s timezone or system zone database. An unknown name or missing rule data stops a named-zone import before case creation. Correct the name, restore the complete package or import undated. Fixed offsets and undated imports work without the rule data. Installing updated rules does not reinterpret an existing case.

## Compare scheduled tasks

New imports compare the declared task URI with the task file location using the same conservative Unicode rules as task grouping. Check **File path and URI differ** before linking configuration to events. A trailing space stays in the recorded name and the task view shows a warning. Indicators and Relationships skip names that would require trimming for comparison.

**Scheduled tasks** groups evidence by the full task name in lowercase. Search accepts broader spelling variants. A single letter and a multi-letter spelling stay distinct when checking task names, Registry pairs and instances. One computer can reuse a task name. Several computers in a collection can use the same name. Use the group to find records worth reading together, then verify the computer and instance. **Follow instance** matches the full recorded computer name, ignoring only ASCII letter case. Events with a missing, placeholder or malformed computer name stay in the group and exports with a warning. They cannot support an instance or process comparison. A queue record can cite both a waiting instance and a running one. Check full artifact paths for copies or alternate installations such as `Windows.old` before associating definitions with logs.

![A synthetic Daily report definition, two TaskCache keys and its logged activity](docs/tasks.png)

1. In a fresh demo, search **Scheduled tasks** for `report.exe`. Open `\Northwind\Daily report`. The XML file shows the configured program, principal, trigger type and explicit settings. **Compare program evidence** opens its entry in **Programs**. The current file cannot tell you which version was present during an earlier run.
2. Compare **TaskCache · Tree** with **TaskCache · Tasks**. STRATA pairs the [Registry mappings](https://winreg-kb.readthedocs.io/en/latest/sources/system-keys/Task-scheduler.html) only when the path and GUID agree in the same SOFTWARE source. The last-write time belongs to the key. A stored TaskCache hash is separate from the digest of the source hive.
3. In the event list, choose **Follow instance** on a task start or completion. The demo narrows to three records sharing the task name, host and instance GUID. The instance GUID is distinct from the registered task ID. A task start counts Scheduler event 100. Event 322 records an ignored request and references the instance already running. Event 324 distinguishes queued and running instances. The instance panel counts task starts and completions (100 and 102), action starts and completions (200 and 201), schedule triggers (107), queued requests (324 and 325), already running references (324) and ignored requests (322) across all matching pages. Each count uses the selected computer, task name and instance ID. An event 324 listing the same ID in both roles contributes to both counts and remains one observation. STRATA flags that conflict and action records logged before a single task start or after a single task completion. Review the recorded clocks and possible ID reuse. Check the result code before inferring success. Repeated starts, conflicting times and possible restarts remain visible for review. The filtered CSV and JSON retain the selected ID, counts and warnings. **Clear instance** restores the previous source filter and row. On new imports, duplicate fields are flagged in coverage. A disputed task name leaves the event in the timeline outside named task groups. Check action events, result codes and process creation records before describing the outcome.
4. Return to **Task names** and select **Task file only**. The demo has a disabled entry with no matching logs or Registry keys. **Event logs only** reverses the question. **Unpaired Registry keys** shows missing counterparts, including incomplete IDs. **Conflicting names or IDs** includes conflicting URI and file paths, multiple names for one GUID, or different IDs for one path in the same hive. No mismatch alone establishes tampering.
5. **Coverage** shows the whole case and flags parser or replay limits. Search selects groups and preserves all their supporting records. Once inside a group, filter by source or instance to narrow the export. CSV and JSON include all pages, with original locators, case IDs, source SHA-256 and selected artifact fields. In **Case timeline**, choose **Scheduled tasks** to apply a UTC window. Time filters exclude configuration snapshots.

For Scheduler and Security events, the task view orders logged UTC to 100 ns when that precision is available. Shorter fractions get zero padding for comparison. An explicit zero offset and `Z` refer to the same clock. **Indexed time** preserves a differing source spelling, including unusable timestamps that remain undated. CSV and JSON include both `time` and `indexed_time`. Older task indexes with incompatible names or times are rebuilt in memory. Existing case files stay unchanged.

Under **Configured triggers**, read each trigger separately. The demo repeats every hour for eight hours after logon. Random delay is a window for postponement. It does not set a repeat interval. Boundaries without an explicit zone remain local. Compare the configuration with Scheduler 107 (schedule request), 110 (user request), 129 (process) and 200 (action start). A user request alone cannot establish manual interaction. No events are generated from predicted times.

For [monthly calendar triggers](https://learn.microsoft.com/en-us/windows/win32/taskschd/task-scheduler-schema), **Months** lists the named months in XML order. **Days of month** records dates 1–31 or `Last`. **Week positions** records 1–4 or `Last` alongside the selected weekdays. A last weekday can be the fourth or fifth occurrence. STRATA preserves the selections independently, including a date such as 31 alongside a month with fewer days. It does not project a run or infer defaults for missing lists. Check parser notes for missing, repeated or malformed selections.

Search **Scheduled tasks** for `Month September`, `Day Last` or `Week Last`. Search matches text within a group, so check each numbered trigger, boundary, enabled flag and source hash before comparing with logs. Older indexes that report only the pattern stay unchanged. Import the XML into a new case to inspect the selections.

**Independent check on Windows.** Inspect a verified copy of the [task XML](https://learn.microsoft.com/en-us/windows/win32/taskschd/task-scheduler-schema) as plain text. In Registry Explorer, follow the matching Tree ID to its Tasks key under `Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache`. Compare the same hive view and replay status. Use EvtxECmd and Timeline Explorer to check TaskScheduler Operational and [Security audit records](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4698) against STRATA's record IDs, computer and UTC times. A Security subject and the configured task principal can differ.

**Scope.** Reimport evidence in 0.11 or later for task definitions and TaskCache. Older cases can still review their retained Windows events through a temporary index. Preserve the `Windows/System32/Tasks` directory structure for extracted files. Standalone XML exports from other directories, legacy binary jobs, binary Registry action or trigger blobs, and deleted task files are outside this reader. The XML reader limits each file to 1 MiB, omits arguments and free-text descriptions, and rejects document types and external entities. Trigger types describe the configured mechanism. STRATA does not calculate the next run time.

### Compare a scheduled process

1. In **Scheduled tasks**, choose **Process creation recorded** and open the daily report. Open **Compare process records** on event 129. In the demo, the Scheduler records PID 3280 and Security records the same child PID as `0xcd0` 21 milliseconds earlier. Check each record's source, timestamp and executable.
2. Review the signed time difference. A negative value means the process record precedes the Scheduler event. The comparison looks for the same computer name and child PID within three seconds on either side, using [Sysmon 1](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#event-id-1-process-creation) or the new process ID in [Security 4688](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4688). A matching absolute path adds support. Reused PIDs, clock differences and duplicate logs can mislead. Open the candidate to inspect it independently.
3. In **Programs**, compare the Task XML, Scheduler 129 and Security entries for `report.exe`. The first describes configuration. The other two can describe a single process start. None establishes the outcome of a later action.
4. Return to **Scheduled tasks** and select **Start or action failure**. The demo also includes a later launch failure with a different instance GUID. Failure counts include events 101, 103, 202 and 203. One attempted run may produce multiple failure events.

Open **Source and verification** for the recorded PID field, computer, channel, path, locator and source hash. The panel shows up to 50 creations nearest by logged time among the rows checked. It flags scan limits. Check **Conflicts and unresolved order** for startup boundaries, intervening exits and different Sysmon process GUIDs using the same PID. Within the same three-second search window, a Sysmon exit for the same host, PID and process GUID can contradict the creation itself. STRATA checks logged UTC and Sysmon UtcTime separately and cites the conflicting clock and exit record. An exit or a distinct GUID tied with either endpoint leaves the order unresolved. Case row numbers cannot establish that order. A PID alone cannot identify a process.

Task-change leads compare full task names on the same computer. A later action can carry an instance ID already observed before an update, even if the task start record is missing. The detector checks the instance fields on triggers, queued and ignored requests, actions and outcomes, including both the running and queued IDs on event 324. Only events 100 and 200 count as task and action starts in this lead. The lead flags excluded actions when the first observation falls outside the current interval. Review the recorded instance fields in the citations and check the complete history in **Scheduled tasks**.

Explicitly conflicting Scheduler or Security channels stay in the timeline and are excluded from task groups and task-change leads. Older case rows without a channel can still appear in groups. The process comparison requires the expected channels.

The [Task Scheduler event templates](https://github.com/repnz/etw-providers-docs/blob/master/Manifests-Win10-18990/Microsoft-Windows-TaskScheduler.xml#L377-L546) distinguish the child PID from the event writer and engine PIDs. Event 129 has no task instance GUID. **Follow instance** therefore excludes it. For queued requests, the queued and running GUIDs can be followed separately. If the full task path is unusable, inspect the timeline directly.

In **Conflicting records**, inspect the process creation and the record that contradicts the link. STRATA withholds a candidate if a startup (Kernel-General 12 or Security 4608) falls at or between the two recorded times on that computer. A same-PID exit (Sysmon 5 or Security 4689) strictly between them also blocks the link. For Sysmon creations, a different process GUID using that PID in between is evidence of reuse. These checks use logged UTC. Compare any separate Sysmon `UtcTime` with the logged clock before interpreting a difference. Missing logs and timestamp ties can hide reuse. The original events remain in the timeline.

The comparison scans up to 50,000 nearby timeline rows and 16 MiB of process metadata, returning up to 50 nearby process creations, including conflicts. Check any limit or skipped-record notices. Missing process evidence cannot rule out a run. Reimport in 0.12 or later for expanded task events, including triggers, queueing, process creation, interruption and failure observations.

## Review Registry configuration

Open **Registry** in the demo. For a real investigation, import a disk or an extracted collection with the original hive filenames. Cases indexed before 0.8 still open. Import the original evidence into a new case to populate this view. Reopening an older index cannot recover missing fields.

![Compare a synthetic service configuration with its main hive](docs/registry.png)

1. **Startup** lists [Run and RunOnce](https://learn.microsoft.com/en-us/windows/win32/setupapi/run-and-runonce-registry-keys) entries. Choose **User** and check the path of the source hive. Reset, then search for "ExampleMonitor" in the demo. Open the row, choose **Explore links** and compare the configured image path with other artifacts. A configured value alone cannot establish a launch.
2. **Services & drivers** shows [service parameters](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/hklm-system-currentcontrolset-services-registry-tree) under the control set selected by SYSTEM. Filter by **Automatic** or search for "ExampleService". A service name can match a Windows event in the same case even if the hive lacks a computer name. Verify the host, image path and timestamps independently. An installation event and a service start answer different questions.

   In **Indicators**, search for `service,ExampleService` and expand **Source and verification**. The Registry sample and its **Relationships** path report distinguish the main hive hash from the reconstructed view and applied log hashes when available. The key timestamp covers the whole key. Configuration stays undated even if the key has a valid last-write time.
3. **Profiles** maps recorded profile paths to SIDs. Open a mapping and follow the SID to a target SID in a Security event if available. Check the field role and logon outcome. A folder name cannot identify the person at a keyboard.
4. **Order by → Latest key change** uses the [Registry key last-write time](https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regqueryinfokeyw). Multiple values can share the same timestamp. The case timeline and exports keep these observations undated and preserve the key time in the record details. Time filters exclude undated records. CSV and JSON export the entire filtered selection, including each source locator and hive SHA-256.

A zero key timestamp means the clock is unavailable. If the key FILETIME falls outside the supported UTC range, STRATA preserves its unsigned decimal value in record details and exports, warns in coverage and withholds comparison for that reader. Check any separate activity time on its own merits.

### Compare Windows error reports

Import a folder containing `Report.wer` files or a supported NTFS volume. Look in the Windows Error Reporting `ReportQueue` and `ReportArchive` directories. Use **Case timeline → Activity → Windows error reports** to open a report. Verify the recorded application name, event type, source SHA-256 and field locations (one-based line and zero-based byte offset including the encoding marker). Disk imports retain the report file’s NTFS reference.

**Combined timeline → Investigation → Windows · error reports** compares the selected cases. Leave the search blank, or enter an exact application filename, fault module, exception code, event type or report ID. Matching ignores case. A UUID searches report IDs only. Expand a row and choose **Compare this report ID** to replace the search while retaining UTC bounds.

- **Same hash** counts matching report bytes across the filtered rows. **Same ID** flags multiple distinct hashes for an ID. Expanded rows and exports give example case letters and record numbers. A report can be copied or updated. Verify the source and host before counting incidents.
- Only `EventTime` determines UTC order. STRATA retains decimal FILETIME ticks with 100 ns precision. Missing, malformed, zero and out-of-range times stay undated with warnings. Clear UTC bounds to see them. Upload time, folder clocks and executable timestamps cannot substitute for the event clock.
- The reader accepts version 1 `APPCRASH` and `AppHangB1` with `NsAppName` in UTF-16LE with a BOM or UTF-8 with or without a BOM. Reports must be at most 1 MiB, fewer than 8,192 newlines and at most 32,768 characters per line. Duplicate selected keys cause rejection. Only explicitly labeled English `Fault Module Name` and `Exception Code` pairs at signature indices 0–9 are interpreted for crashes. Other labels, module lists, application paths, arguments and user fields are excluded. Source names and report IDs can be sensitive.

```sh
python -m strata trace ./case.sqlite --mode wer --value APPCRASH --format csv
python -m strata trace ./case.sqlite ./peer.sqlite --mode wer --value c0000005 --format json
```

See [Microsoft’s WER overview](https://learn.microsoft.com/en-us/windows/win32/wer/about-wer) and [Report.wer field notes](https://venemalabs.com/artifacts/wer/). Reimport into a new case for this coverage. Existing cases are unchanged.

### Compare Windows DHCP settings

Open a **fresh demo** or import an extracted `SYSTEM` hive with its matching logs, or a supported NTFS image. In **Case timeline → Activity → Windows DHCP settings**, open a row to inspect the interface GUID, selected control set, recorded DWORDs, key clock and hive citations. Existing cases stay unchanged. Import into a new case to index the settings.

In **Combined timeline → Cases and filters → Investigation**, choose **Windows · DHCP settings**. Leave the field empty for all snapshots or enter an exact client or server IPv4 address or full interface GUID. Expand a row for its source. Use **Export CSV** or **Export JSON** for the entire selection. Addresses and interface IDs can be sensitive.

```sh
python -m strata trace ./host-a.sqlite ./host-b.sqlite --mode dhcp
python -m strata trace ./host-a.sqlite --mode dhcp --value 192.0.2.14 --format csv
```

- Each row describes one interface key under `Services\Tcpip\Parameters\Interfaces` in the control set selected by `Select\Current`. The reader accepts only `DhcpIPAddress` and `DhcpServer` as literal IPv4 strings, plus `EnableDHCP`, `Lease` (seconds), `LeaseObtainedTime` and `LeaseTerminatesTime` as DWORDs. An interface GUID and a NetworkList profile GUID identify different objects.
- Following [Microsoft's TCP/IP value definitions](https://learn.microsoft.com/en-us/troubleshoot/windows-client/networking/tcpip-and-nbt-configuration-parameters), the two clocks use unsigned seconds since 1970-01-01 UTC. Only the obtained time dates the observation. STRATA keeps zero and all-ones clocks unresolved as a precaution, retains their raw values and flags reversed clocks or discrepancies with the duration. Clear UTC bounds for undated rows. The whole-key write time and scheduled expiry remain separate.
- Verify actual use against other evidence. Stored settings may be disabled, stale or overridden. Addresses can be reused. Exact IP matches distinguish the client and server roles and exclude 0/8, multicast and reserved high addresses. A shared address or GUID cannot establish identity, traffic or a disconnect.
- Each inventory checks up to 4,096 interface subkeys, 4,096 values per interface and 65,536 values in total. Review coverage for omissions or malformed data. This is a settings snapshot, with no IPv6 lease history or static IP inventory.

### Review Windows network profiles

Open a fresh demo or import a supported NTFS image or an extracted `SOFTWARE` hive. Keep its matching transaction logs together. Under **Case timeline → Activity → Windows network profiles**, clear UTC bounds. Open a row to inspect the key, profile GUID, recorded label, category code and both clock fields. **Combined timeline → Investigation → Windows · network profiles** compares exact, case-sensitive names or dashed GUIDs with or without braces. Leave the search blank for all profiles. Use a new case for older imports.

```sh
python -m strata trace ./host-a.sqlite ./host-b.sqlite --mode network-profiles --value "Example / Guest"
```

- Import the NetworkProfile Operational EVTX log alongside the hive. Select **Activity → Profile connection events** to see [10000 connected](https://wetnav.patelhari.com/events/network-profile/10000) and [10001 disconnected](https://wetnav.patelhari.com/events/network-profile/10001). Event times use the logged SystemTime. Missing or unusable clocks stay undated. Open an event to check the computer, provider, channel, record ID, source hash, profile GUID, name and reported codes. Descriptions, commands and arbitrary payload fields stay excluded.
- In the investigation view, a logged event cites a Registry row only for a unique, usable GUID match in the **same case and selection**. Clear UTC bounds to include undated snapshots. Search by GUID to compare changed labels. A case may contain multiple computers. Verify source provenance independently before connecting the observations. A GUID match cannot prove Internet access, a user identity or the duration of a session.
- Each Registry row is one [NetworkList profile key](https://learn.microsoft.com/en-us/troubleshoot/windows-client/networking/domain-joined-machines-cannot-detect-domain-profile) under `Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles`. A label can change or repeat. It cannot establish the same network, host, Wi-Fi access point or user. These settings do not describe a live connection or its duration.
- `DateCreated` and `DateLastConnected` are interpreted as local [SYSTEMTIME](https://learn.microsoft.com/en-us/windows/win32/api/minwinbase/ns-minwinbase-systemtime) values through milliseconds. Neither carries a UTC offset. Both stay outside the UTC sequence. Key last write is separate and can reflect changes to other values. Check original logs and host clock rules independently.
- STRATA retains the 16 bytes of each supported binary clock as hex. It flags missing, all-zero, malformed and inconsistent readings. A weekday mismatch leaves the calendar fields visible. Review the main hive hash, replayed view and log hashes before comparing cases. The reader checks up to 4,096 profiles and 65,536 values in total, with up to 4,096 values per profile. Corruption, duplicates or limits can leave coverage incomplete.
- Profile names can expose sensitive locations in findings and exports. AI previews mask the profile label even when paths are selected. Explicit citations may include a GUID in the Registry locator.

### Review RecentDocs order

Import a folder or NTFS volume containing `NTUSER.DAT`. In **Case timeline**, clear UTC bounds and choose **Artifact → RecentDocs**. **Activity → References** also includes shortcuts and Jump Lists. Open a reference to compare its value name with its **MRU position**. For example, if a list contains 7 then 2, value 2 is second, at byte offset 4 inside the order value. Position 1 is most recent within that key. Treat the root list and each subkey as independent, even for the same filename. Never compare ranks across hives or infer a file open, execution, user identity or event time from a reference.

* Verify the source SHA-256, key and value locator, and any transaction replay. The shared key FILETIME stays separate from the undated observation. Findings and CSV/JSON retain the order fields. Existing cases stay unchanged. Import into a new case to recover order.
* STRATA reads [MRUListEx](https://github.com/log2timeline/plaso/blob/main/plaso/parsers/winreg_plugins/mrulistex.py) as little-endian 32-bit value numbers followed by a single final `0xffffffff`. Positions are one-based and offsets are zero-based within that value's data. A missing number leaves a gap. Other readable values stay visible even when unlisted or when the order is absent, ambiguous or malformed. Check **Evidence coverage** for warnings. An order lookup stops at 1,024 slots, 2,048 values or 65,536 value-name characters per key.
* AI previews hide RecentDocs filenames unless paths are enabled. Parser details can include numeric order fields, the locator and source hash. Inspect the preview before sharing it. A provider or connected client can retain the data.

### Compare the main hive and transaction logs

Try **Registry → Services & drivers → ExampleService** in a fresh demo. Open the record and find **Main hive and replay**. The main hive shows Manual, while the copy rebuilt from the adjacent log shows Automatic. Both observations describe configuration. Look for separate evidence to establish whether the service started.

1. Keep each SYSTEM, SOFTWARE, NTUSER.DAT or Amcache.hve with its matching transaction logs in the same directory. Keep each user profile separate. For disk images, STRATA uses allocated NTFS entries under the same parent reference. Choose **New case** and leave **Recover pending Registry changes** checked. To preserve a second main-only index, clear the option when creating another case, or add `--no-registry-replay` to `strata ingest`.
2. Open **Registry → Recovery details** or expand the artifact family in **Evidence coverage**. Check source paths, sequence ranges, warnings and SHA-256 digests. The source digest identifies the main hive. STRATA builds a separate in-memory copy when replay succeeds. Replayed records and their exports cite the derived digest and the applied logs. One physical hive may supply several artifact families. Count its transactions once.
3. Compare records by their exact locator within each source and artifact family. STRATA separates field differences, differences confined to a shared key timestamp, and records seen in just one view. The first 20 main-only locators are listed. Use a main-only import for all original rows. A locator appearing in one view alone cannot date creation or deletion. Changes to unparsed values or omitted arguments are outside the comparison.
4. **Partial replay** means the earliest retained transaction starts ahead of the main hive's secondary counter. The two available runs agree at their boundary, but earlier updates may be missing or already present in the main hive. Replay can replace newer data. Review both views before relying on a result. A continuous replay also cannot establish completeness of history.
5. **Independent check.** In Eric Zimmerman's Registry Explorer, first open a verified working copy of the main hive without replay. Compare the exact key, value and key last-write time. On a separate working copy, load the matching logs for recovery, record the tool version and compare the same fields again. Preserve disagreements and the input hashes. Avoid comparing digests of derived files across tools without checking how each rebuilds the header.

**Limits.** Recovery is for dirty REGF hives with a valid base block and matching modern type 6 [HvLE transaction logs](https://github.com/msuhanov/regf/blob/master/Windows%20registry%20file%20format%20specification.md#log-entries). STRATA checks names, header identifiers, lengths, page ranges, checksums and sequence order. It ignores old tails and retains the main hive on failed validation. Older log formats, deleted key carving and reconstruction of every historical value are outside scope. See [partial reconciliation and missing entries](https://github.com/msuhanov/regf-samples/blob/master/10-missing_log_entries/Missing%20log%20entries.md).

Hive bins are limited to 512 MiB, logs to 64 MiB each and entries to 32 MiB. Differences are withheld if either reader reports a parsing problem, locators repeat, or the comparison exceeds 25,000 records per view or a 16 MiB field budget per reader. Startup arguments are omitted and environment variables are left unresolved. Reimport original evidence to use recovery with a case created before 0.9.

## Explore relationships

In the demo, open **Relationships** and select **Explore** beside the browser download of `Travel.pdf`. Choose **Filename** to find matching filesystem and Recycle Bin records. Inspect the file creation row, click **Follow**, then choose **NTFS reference**. The second comparison requires the same file entry and sequence on this volume. Compare those results with the broader filename matches.

![A filename comparison across three artifact types in the synthetic case](docs/relationships.png)

1. For your own data, choose **Explore links** in a record or enter a case row ID under **Relationships**. The row ID belongs to this index and differs from an EVTX EventRecordID.
2. Choose a value. Counts exclude the current record. Use the artifact and matching field filters to distinguish a process from its parent or target, and a local address from a remote address. Inspect the source row for full timestamp precision.
3. Use **Compare another case** to attach a second index. Choose a case tab to search it. File hashes, account names, SIDs, hostnames, IP addresses, TCP endpoints, names and paths can span cases. Process GUIDs, logon IDs and activity IDs require the same case and recorded computer. NTFS references, task names and service names stay in one case. Linking two Windows events by task or service name requires matching computer names. A name-only comparison with offline configuration remains available. Use Indicators to review individual observations across computers. A PID alone never links processes.
4. Click an earlier step to branch from it. **Path report** and **Export JSON** preserve the selected records, field roles and source citations in review order. Verify the timestamps separately. Export before leaving the case or starting a new path. The current path lives in memory and holds up to 24 records.

Filename, path, task name, service name and account comparisons in Indicators and Relationships skip recorded values that would require trimming leading or trailing whitespace. Check the original spelling in record details and timeline JSON. Internal spaces remain significant.

A **Process GUID** search checks for indexed startup markers on the same computer at or between the two logged UTC times. A marker blocks the link in either direction, including for parent and target fields. The source records remain available in the timeline. **Processes** checks for additional conflicts such as PID reuse and termination. Matching a field alone cannot establish a shared lifetime.

An undated startup cannot split an interval. **Processes**, **PID history** and **Relationships** flag that uncertainty for the affected computer. Relationship path reports and JSON keep the warning. Cross-host comparisons identify which side has an undated startup in the match explanation. **Logon sessions** marks multi-record groups on the affected computer for review and retains the individual observations. STRATA rechecks older session indexes in memory when needed, leaving the case unchanged.

A **Logon ID** search stops at a recorded startup or a Security 4634 session end for that computer and ID. The end record remains comparable with preceding rows. If several Security 4624 target logons share that ID within the checked interval, search results and exported paths cite example case rows, even when a role filter hides them. Duplicate logs and ID reuse remain possible. An undated logon is flagged separately. A 4647 logoff request or a 4779 disconnect alone cannot establish that the logon ended. Equal timestamps do not establish order. Missing times or logs can hide reuse. Follow an account name separately to compare activity across sessions.

Matching values are leads. An address can be shared, a name reused, or a browser hash computed on partial data. A match cannot establish transfer direction or prove that two machines shared one session. STRATA checks only supported indexed fields. Searches above 200,000 matching rows stop and ask for a more specific field. Review coverage and source warnings before interpreting an empty result.

## Count records in an investigation window

In **Evidence coverage → Investigation window**, set **From (UTC)** and **To (UTC)**, then choose **Count records**. Both endpoint seconds are included, down to the last indexed nanosecond. Using the same second for both bounds checks one second. Counting is explicit because a broad window can touch millions of rows.

- Each source has a separate count, even when paths and hashes repeat. Open a count to review that source in **Case timeline** with both UTC bounds set. Check the original row, locator and source hash. **Back to source** returns to the same count. **View in timeline** opens the interval across all sources.
- **Source bounds** show the first and last indexed UTC times for the entire input. **Gap between observations** means the input has records before and after the window and none inside. **Outside range** means the entire interval is earlier or later than its indexed times. Neither finding proves inactivity or continuous collection.
- Undated observations stay outside the count. Undated totals cover the full input. Missing cached bounds or totals in older cases stay unavailable. Check source warnings and unverified bounds before drawing conclusions.
- **Export CSV** and **Export JSON** include every source across pages, with case-local source IDs, available SHA-256 values, bounds, counts and warning flags. They omit paths, event details and notes. Changing either bound clears the review. The export checks the reviewed counts again. Use the timeline exports for individual records.

The window supports up to 16,384 sources per case. It counts indexed rows only. Decoded Windows events omitted from the timeline remain in the separate log breakdown below.

## Review Windows log coverage

**What did STRATA leave out of the timeline?** Open **Evidence coverage → Windows log coverage** and choose a log. The source number distinguishes copies even when their filenames and record numbers match.

![Event ID breakdown of a synthetic Task Scheduler Operational log](docs/log-coverage.png)

1. In a fresh demo, select the TaskScheduler Operational log. Seven records were decoded and six were indexed. Choose **Outside timeline** to find event 411. The row gives the provider, record number and observed time. STRATA retains a count and locator for this event type without importing the event payload.
2. Reset and open event **129**. The timeline is scoped to the selected source, provider and event ID. Additional time, account and other filters narrow this selection. **Back to coverage** returns to the same breakdown. **All logs** removes the source and provider restrictions while keeping the other filters. **Reset** clears everything.
3. Compare the original EVTX record number, provider, computer and UTC time in a separate reader. Use **Source and verification** to check the path, SHA-256, parser version and warnings. CSV and JSON export matching provider and ID groups across all pages. The issue count covers the whole source. STRATA retains the first six warning messages, up to 300 characters each. The CSV `warnings` column stores them as a JSON array. If no groups match, use **Export JSON** to keep the source details, warnings and filters. Timeline exports contain the actual indexed records.

The breakdown covers the entire source. The Windows log window check compares decoded time boundaries. Use **Count records** above it for the indexed rows inside the interval. First and last observations cannot establish continuous coverage. Counts exclude unreadable records and logs that were never collected. The reader groups up to 4,096 distinct provider and event ID pairs per source. It counts invalid and excess pairs separately. For an older index, STRATA shows the retained rows by ID and leaves unknown per-ID counts blank. Reimport the evidence into a new case to measure omissions.

## Review computer names

A case can contain several computer names. Open **Computer names → Recorded names** to see which Windows logs recorded each spelling. Open **Name changes** to review [System EventLog 6011](https://github.com/microsoft/win32metadata/blob/main/generation/WinSDK/RecompiledIdlHeaders/shared/netevent.h#L1773-L1779). STRATA keeps both reported labels separate from the event header. Use **Configured names** for Windows, Linux and macOS settings.

![Recorded computer names and log coverage in a synthetic case](docs/hosts.png)

1. In a fresh demo, review the three logs for `demo.invalid`. Compare decoded and indexed counts. Expand a source to inspect its path and SHA-256. The first and last times and the lowest and highest record numbers are independent bounds. They cannot establish continuous collection.
2. Choose **Name changes**. Search for `DEMO-OLD` and open record 209. The event reports a change to `DEMO`. Its Computer field reads `demo.invalid`. Check all three fields in the original log. [EvtxECmd’s 6011 map](https://github.com/EricZimmerman/evtx/blob/master/evtx/Maps/System_EventLog_6011.map) is useful for a separate comparison.
3. **View timeline** selects indexed Windows events across logs for the full recorded Computer value. The filter ignores ASCII letter case and preserves DNS suffixes. The search on **Computer names** instead finds substrings. CSV and JSON cover the selected view and search across pages.

Verify a proposed identity link with acquisition records and independent host artifacts. A computer name can be reused or abbreviated. STRATA never joins two names by prefix. It retains both payload labels only when a two-position array contains valid single labels. Inspect the original event if either is unavailable.

Import the original sources into a new case for these views. Each Windows log retains up to 1,024 distinct computer names, with missing and excess names counted separately from the displayed rows. Each view scans up to 50,000 rows or 32 MiB before filtering. Check any warnings before interpreting empty or partial results.

### Compare one recorded host label across sources

In **Case timeline**, expand the filters for host labels and enter `demo.invalid` in **Host label**. In **Combined timeline**, open **Cases and filters → More filters** to apply the same selection to records or findings. Leave the UTC bounds clear to include undated observations. The **Computer** filter still applies only to Windows event logs.

For a list of matching field roles and source citations, choose **Combined timeline → Investigation → Recorded host label**. The equivalent offline command accepts one to eight cases. Add `--format csv` for CSV instead of JSON.

```sh
python -m strata trace ./windows.sqlite ./linux.sqlite ./mac.sqlite --mode host-label --value demo.invalid
```

The comparison uses Windows event `Computer`, PowerShell transcript header `Machine`, supported Linux authentication log host fields and verified name settings from Windows SYSTEM, Linux hostname and macOS HostName or LocalHostName. It skips display names, templates, remote clients, web domains, duplicate metadata keys and records with more than 256 KiB of metadata. It reads existing cases without changing them. Only fields retained during import are available.

Use a complete ASCII name containing a letter. The comparison ignores case and one final DNS dot, preserves the recorded spelling and performs no lookups. `DEMO` and `demo.invalid` remain separate. Addresses and placeholders such as `localhost` are excluded. Masked MCP host groups still require identical spelling in eligible log fields from different cases.

Names can be reused, relayed or spoofed. Check the source hash, locator, clock and independent host evidence before connecting records. A configured name can differ from the running system.

### Review timezone declarations

Import a Windows `SYSTEM` hive with its matching logs or a Linux folder containing `etc/timezone`. In **Case timeline → Activity → Timezone declarations**, leave UTC bounds empty. Open a row to inspect the original setting, locator, SHA-256 and caveats. The demo includes a replayed Windows example. In **Combined timeline**, use the same activity for findings and exports or choose **Investigation → Timezone declarations** for a comparison with explicit source fields.

```sh
python -m strata trace ./windows.sqlite ./linux.sqlite --mode timezones
python -m strata trace ./windows.sqlite --mode timezones --value "Eastern Standard Time" --format csv
```

The optional value matches the complete, case-sensitive name. Every declaration stays undated. Check the system, user, acquisition and relevant date independently before selecting a transcript zone. These settings never supply conversion rules, choose a transcript offset or modify a case. Import a new case to index them.

- **Windows.** STRATA follows a unique `Select\Current` to `ControlSetNNN\Control\TimeZoneInformation`. It reads a literal `TimeZoneKeyName` REG_SZ up to 256 bytes, including trailing NUL padding, with a printable ASCII key of up to 127 characters. Missing, malformed or ambiguous selections have no fallback. The shared key last write and raw FILETIME cannot date a timezone change. Verify the main hive, replayed view and transaction logs separately.
- **Bias values.** Optional `Bias`, `StandardBias`, `DaylightBias` and `ActiveTimeBias` DWORDs are shown as signed minutes. Windows adds the applicable bias to local time to obtain UTC. The base bias can require seasonal adjustments. A stored active bias or `DynamicDaylightTimeDisabled` flag cannot establish the rules for an earlier event. STRATA does not map Windows keys to IANA zones. See [Microsoft’s dynamic timezone information](https://learn.microsoft.com/en-us/windows/win32/api/timezoneapi/ns-timezoneapi-dynamic_time_zone_information).
- **Linux.** The regular text file is limited to 64 KiB. The parser accepts one ASCII name of up to 128 characters in slash-separated components made of letters, digits, underscores, plus signs or hyphens. Blank lines and full-line comments are ignored. The line and byte offset point to the name. STRATA checks syntax only, performs no lookup and never follows a localtime symlink. The file may be stale, overridden or absent. Compare the active system configuration separately.

### Compare configured names

1. Open a fresh demo or import a folder or a supported NTFS, ext4 or APFS volume. Select **Computer names → Configured names**. Search for part of a name, expand **Source** to verify the file and SHA-256, then open **Case record** to inspect the setting or add a note. CSV and JSON include every matching row across pages.
2. In **Case timeline**, choose **Activity → Configured computer names**. Keep UTC bounds clear. The settings are undated. A file modification time or a Registry key last write cannot establish when a name took effect.
3. For separate cases, open **Combined timeline → Investigation → Configured names · Windows, Linux and macOS**. Leave the search blank to compare all settings or enter an exact, case-sensitive name. For example, run `python -m strata trace ./windows.sqlite ./linux.sqlite ./mac.sqlite --mode hostnames --value DEMO`.

Use **Source layout** to narrow the Configured names list and its exports. Counts in the menu reflect the name search. Reset clears both filters. The same layout appears in host-label comparisons, case records, findings and timeline exports. STRATA derives it from the saved source label at review time, including for older cases.

- **Volume root** marks the standard path from a volume root. **Collection root** marks that path relative to the selected import folder, which may start anywhere. The expected paths are `etc/hostname`, `Library/Preferences/SystemConfiguration/preferences.plist` and `Windows/System32/config/SYSTEM`.
- **Nested path** includes additional directories, such as a backup or an extracted filesystem. **Trash layout** flags recognizable Trash or Recycle Bin directories. The path alone cannot prove deletion.
- **RegBack path** marks a SYSTEM hive directly under a RegBack folder. **Hive filename only** means a collected SYSTEM hive has no parent path. **Other path** covers unsupported or ambiguous labels. Inspect the original source path and hash before attributing any name. A standard path does not establish the active operating system or identify a device.

In the demo, expand the source for `DEMO`. Check the main SYSTEM hash, control set, shared key last write (UTC and raw FILETIME), recovered hive hash and applied log sequence and hash. Open **Case record** for any differences between the main and replayed settings. Configured-name exports keep the main hash in `sha256` and Windows verification fields in `system_hive` (a JSON object in the CSV cell). Keep the original hive with its matching logs. [Review recovery](#compare-the-main-hive-and-transaction-logs) before interpreting a difference.

The Windows reader follows only a unique `Select\Current` DWORD from 1 to 999 in the selected hive view. Under that control set it reads these literal REG_SZ settings separately, including when their values agree.

| Registry key | Value | Supported labels |
| --- | --- | --- |
| `Control\ComputerName\ComputerName` | `ComputerName` | 1–15 ASCII letters, digits, underscores or hyphens, without a leading hyphen |
| `Control\ComputerName\ActiveComputerName` | `ComputerName` | Same limits, only when present in the offline hive |
| `Services\Tcpip\Parameters` | `Hostname` and `NV Hostname` | One DNS-style ASCII label of up to 63 characters each |

[Windows can store different names in these keys](https://learn.microsoft.com/en-us/troubleshoot/windows-client/networking/lanmanworkstation-service-doesnt-start-error-2250). A difference alone cannot establish a pending rename, a reboot or the name in use. Missing optional settings produce no row. Check **Evidence coverage** for invalid values or incomplete or ambiguous lists. The reader checks at most 65,536 subkeys or 4,096 values per list. Older cases stay unchanged. Import the original evidence into a new case to include the new reader.

The [Linux hostname reader](https://man7.org/linux/man-pages/man5/hostname.5.html) accepts one ASCII name of up to 64 characters with DNS-style labels or question marks. Blank lines and lines starting with `#` are ignored. STRATA keeps `?` characters literal and never reads a machine ID to expand them. Other template syntax and multiple name lines are unsupported.

For [macOS SystemConfiguration](https://github.com/apple-oss-distributions/configd/blob/main/SystemConfiguration.fproj/SCDHostName.c), compare `System/System/ComputerName` (display), `System/System/HostName` (host) and `System/Network/HostNames/LocalHostName` (local host) separately. STRATA keeps each supported value as recorded without appending a domain or deriving missing names.

Treat a matching name as a lead. Names can be reused, overridden or specific to containers and alternate volumes. These settings never assign a computer to other records. AI previews mask the values by default. Parser details and exports can disclose names.

## Review the Windows shutdown clock

Import a SYSTEM hive from a folder or supported Windows volume. Under **Boot activity**, choose **Review in case timeline** beside **Registry ShutdownTime**. This opens **Windows shutdown clock** across the case and clears prior timeline filters. Boot event counts, computer filters and boot exports remain specific to Windows event logs. Use the case or combined timeline to filter and export the Registry values.

STRATA follows only a unique `Select\Current` DWORD to `ControlSetNNN\Control\Windows\ShutdownTime`. It reads one eight-byte REG_BINARY as a little-endian [FILETIME](https://learn.microsoft.com/en-us/windows/win32/api/minwinbase/ns-minwinbase-filetime). Record details retain the ticks, raw hex bytes, value name, control set and byte offset of the data in the parsed hive view. Check the main hash and any replayed hive and transaction log hashes before locating the bytes. An offset in a replayed view may reference different bytes in the main hive.

Zero and out-of-range values remain undated with a warning. Missing values yield no observation. Invalid selections, ambiguous entries and unsupported types or lengths produce warnings. An older case stays unchanged. For this additional reader, import the original into a separate case.

In the demo, compare the Registry value at 11:30:02.2345678 UTC with the key last write at 11:30:03 UTC. Choose **View ±5 minutes** and inspect System event 213 independently. The key timestamp covers other changes too. Proximity alone cannot identify the computer, establish a clean shutdown or assign a boot session.

## Check boot activity

**Could the same logon ID belong to two sessions?** In **Case timeline**, open a Windows logon and choose **Check boot activity**. Compare the nearest earlier and later startup or shutdown observations for its exact recorded computer name. A missing or tied timestamp can leave either side unknown. Placeholder or malformed computer names still support literal searches, but cannot link an event to a startup or shutdown. Open **Source** to compare the original clock fields, locator, case row and SHA-256. CSV includes the selected event and neighboring case row IDs on each result. JSON includes their full citations even when a filter hides the markers.

![Synthetic shutdown record between two Windows startup observations](docs/boots.png)

1. In a fresh demo, open **Boot activity → Shutdowns**. Select System record 213, then **Check boot activity**. The earlier and later links lead to records 212 and 214. Compare the time each event was logged with the time Windows reported inside its payload. STRATA retains seven fractional digits for both.
2. Select **Unexpected**. Record 216 reports an earlier interruption. Its timestamp indicates when Windows wrote the report. It cannot establish the precise time or cause of the interruption. Use the source disclosure and SHA-256 to check the original record.
3. Open Security record 40 from **Case timeline** by filtering for event 4624. **Check boot activity** leaves the earlier side unknown. Use [Logon sessions](#review-logon-sessions) to check for a recorded end.
4. The event tabs filter the list and both exports. The comparison above the list still uses all direct startup and shutdown observations for the selected computer. JSON includes the surrounding records. **Clear selection** returns to the full list.

| Evidence | Interpretation |
|---|---|
| System Kernel-General 12 and 13 | Operating system startup and shutdown initiation. A shutdown can begin without completing. |
| Security 4608 | [Audit initialization](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4608) can describe the same startup as System 12. [Security 4609](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-security-state-change) is defined but generally absent. STRATA flags it for verification and excludes it from the comparison. |
| EventLog 6005 and 6006, User32 1074 | Event Log service changes and [restart or shutdown requests](https://learn.microsoft.com/en-us/troubleshoot/windows-server/performance/troubleshoot-unexpected-reboots-system-event-logs) provide supporting context. |
| Kernel-Power 41 and EventLog 6008 | Reports of an earlier unclean shutdown. Check [event 41 and its bugcheck code](https://learn.microsoft.com/en-us/troubleshoot/windows-client/performance/event-id-41-restart) alongside other evidence. |

Windows can reuse a [logon ID after startup](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4634). STRATA excludes same-computer logon-ID links that cross or coincide with a logged Kernel-General 12 or Security 4608. This applies to relationship searches and their saved paths, network-logon and elevation leads, and local WinRM session matching in Connections. The check uses logged UTC and can split one startup into several observations. Verify excluded matches against the timeline when clocks disagree. Missing logs, changed computer names or time corrections can hide a boundary. A surviving match still needs corroboration.

WMI and WinRM leads require a complete image name. STRATA leaves padded and ambiguous image fields in the timeline without repairing them for a provider match. Verify the original path, account and process lifetime before attributing remote activity.

For network retries, STRATA checks the computer, qualified account and source address against failed type 3 logons in the preceding five minutes. A success with an unavailable logon ID still closes the retry sequence. Tied successes are flagged and sampled together. This comparison cannot link a process to a logon.

For single-case WinRM leads, STRATA tracks concurrent provider processes separately. Once a provider start is observed for the logon, a child needs the same parent PID and process GUID within a continuous recorded lifetime. A competing creation at the same time can invalidate the link. Without a provider start, a recorded parent image can support a qualified lead only within 30 seconds of the network logon.

Use a new import for cases indexed before 0.15. Existing cases stay readable. Check **Evidence coverage** for omissions. The review reads up to 50,000 boot observations or 32 MiB before filtering. If the limit is exceeded, review a smaller set of logs.

## Compare Windows logon GUIDs

In **Combined timeline → Investigation**, select **Windows · logon GUIDs**. Leave the GUID blank to review the selected cases or enter a complete nonzero GUID. Expand a row to check the recorded spelling, target, source SHA-256, computer, clock and EVTX record number. **Compare only this GUID** narrows the current selection. Clear UTC bounds to include undated records.

| Security event | Compared field | What the record reports |
| --- | --- | --- |
| [4648](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4648) | `TargetLogonGuid` | Explicit-credential attempt. The subject GUID has a different role. |
| [4769](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4769) | `LogonGuid` | Service ticket request. Check the recorded status before drawing conclusions. |
| [4624](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624) | `LogonGuid` | Successful logon on the reporting computer. |

```sh
python -m strata trace ./client.sqlite ./server.sqlite --mode logon-guids --format json
python -m strata trace ./client.sqlite ./server.sqlite --mode logon-guids --value 01234567-89ab-cdef-0123-456789abcdef --format csv
```

Comparison ignores paired braces, case and standard GUID dashes. Counts cover the filtered rows. A computer label can recur on different hosts and multiple cases can contain copies of one log. Use the distinct source hashes and event IDs to check repetition. A match alone cannot establish a common user, ticket use or a network connection. Check the account, service, status and relative clocks independently.

Case coverage identifies missing or zero values and prior imports without a verified GUID field. Unusable rows include ambiguous fields and invalid citations. Reimport the original log into a **new** case to check older records. Existing indexes stay unchanged. This review excludes process IDs, local logon IDs, commands and ticket bodies.

## Review logon sessions

**Did the session end?** Open **Logon sessions** in a fresh demo. STRATA groups observations by recorded computer, logon ID and available startup markers. Inspect each field’s role before attributing activity to an account. A missing, placeholder or malformed computer name keeps the observation separate for review, even when a logon ID repeats. STRATA rechecks affected older indexes in memory. Verify references by case row ID because session group numbers can change.

![Logon session evidence from the synthetic case](docs/sessions.png)

1. Choose **Start and end** and open Casey’s group. Security record 40 shows a [network logon (4624, type 3)](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624). Record 43 marks the [end of that session (4634)](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4634).
2. Inspect record 42. In this [process creation event (4688)](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4688), SYSTEM is the creator and Casey is the target. The same record can appear in two groups. Count the process creation once.
3. Close the record, choose **Back to results → No end record** and open Morgan’s group. Records 54 and 55 show a [disconnect](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4779) and [reconnection](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4778). Record 56 shows [logoff initiation (4647)](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4647). Without a matching 4634, the end time remains unknown.

For Security 4778 and 4779, compare **AccountName** and **AccountDomain** under **Source**. A conflicting domain or an unusable station account puts the group in **Needs review** and leaves its account unresolved. Check for leading or trailing spaces in the recorded fields. The source details and exports retain bounded names and domains with their original spacing. New imports omit competing account values and flag the affected field names. STRATA rechecks older session indexes containing station changes in memory without updating the case. If an older import discarded an ambiguous field without retaining that warning, reimport into a new case to check it.

On new imports, the timeline uses the target account for Security 4624, 4625 and 4634. A 4625 failure establishes no target session. Its nonzero SubjectLogonId describes the requesting session. Check Status and SubStatus in the record and look for independent evidence of a successful logon. For 4647 it follows the recorded logon ID role. If the corresponding name is missing or ambiguous, the timeline shows the event number. A supported EVTX record with competing system fields, such as two computer names, is skipped with a source warning at the record offset. Check these warnings before drawing conclusions from gaps in a session.

CSV and JSON export all matching groups across pages. Open a group before exporting to include its individual observations and source citations. Expand **Source** on an observation to compare the original logon ID spelling, record locator, hash and available event clocks. Sysmon UtcTime is separate from the logged time. New imports flag ambiguous identity fields for review. An older case retains its original group summaries. Missing startup records can hide logon ID reuse. Check account SIDs, source logs and clock changes. These records alone cannot identify the person using an account.

If your case predates 0.16, reimport the original logs into a new case. If the import exceeds 500,000 candidate events or 512 MiB of combined event details, STRATA shows a notice and leaves session review unavailable. Try a smaller set of logs.

## Check clock changes

When two records appear out of order, open **Clock changes** before drawing conclusions about their sequence. Choose **Windows events**, **Linux wtmp** or **Linux journal**. All three views leave timeline timestamps unchanged.

### Linux journal clock comparisons

After importing a [native journal](#review-native-linux-journals) or [journal export](#review-linux-journal-exports), select **Linux journal**. STRATA compares neighboring entries in native index or export order, even when reception timestamps run backward. Each pair must have consecutive entry numbers in one source and the same recorded boot ID. Native entries must have increasing sequence numbers and nonoverlapping ranges. Export entries must be contiguous. When either export entry carries sequence metadata, both must have complete addresses with the same sequence ID and increasing numbers. Exports with no sequence metadata retain the original adjacency rule. A skipped entry breaks the sequence. A middle entry can contribute to both neighboring pairs.

The signed difference is the time elapsed on the [journal reception clock](https://www.freedesktop.org/software/systemd/man/latest/systemd.journal-fields.html) minus the elapsed monotonic time. If reception advances four seconds while the monotonic clock advances one second, the difference is +3 seconds. Linux [CLOCK_MONOTONIC](https://man7.org/linux/man-pages/man3/clock_gettime.3.html) excludes time spent suspended. Verify suspend history, clock adjustments, host, boot and export completeness separately. A nonzero difference alone cannot establish a clock change or its cause.

Select **Unresolved** to see single entries, missing clocks and pairs whose monotonic readings did not increase. Leave **Minimum size** blank to include these rows. You can filter by part of a source path and by exact boot ID. Expand **Raw clocks and locations** to verify the source hash, both entry offsets and original microseconds. Open either row to save a finding, or review the interval in the case timeline.

The review scans up to 50,000 journal records or 32 MiB of indexed fields before filtering. Warnings flag partial results and inconsistent citations. CSV and JSON cover every matching row within the scan. The CLI uses the same clock review and filters.

```sh
python -m strata clocks ./linux.sqlite --scope journal --minimum 1 --format csv
python -m strata clocks ./linux.sqlite --scope journal --direction negative --order time
python -m strata clocks ./linux.sqlite --scope wtmp --source wtmp.1
python -m strata clocks ./windows.sqlite --scope windows --direction backward
```

### Compare journal source and reception times

Open **Clock changes → Journal source time**. Each row compares two [systemd journal fields](https://www.freedesktop.org/software/systemd/man/latest/systemd.journal-fields.html) in the same exported entry. STRATA subtracts `_SOURCE_REALTIME_TIMESTAMP` from `__REALTIME_TIMESTAMP` using integer microseconds. A negative value means the recorded reception precedes the source reading. Buffering, forwarding and clock differences can affect these readings. A difference alone cannot establish a network delay, clock change or process execution.

Choose **Unresolved** to check missing, invalid, repeated and out-of-range values. Older indexes may have no source field count. **Not indexed** means that the older record has no usable source reading and its omission reason is unknown. A usable source time never replaces a missing reception time in a timeline or finding. Comparisons work without a boot ID or monotonic reading.

Filter by path, exact boot ID, sign or absolute difference. **Reception UTC** sorts undated entries last. Expand **Raw clocks and locations** for both counters, field counts, entry locator, length and source SHA-256. **View interval in timeline** includes both whole seconds when both clocks resolve. The same pre-filter scan bounds and export rules apply as for adjacent journal entries.

```sh
python -m strata clocks ./linux.sqlite --scope journal-source --direction negative --minimum 0.000001
python -m strata clocks ./linux.sqlite --scope journal-source --direction unknown --format csv
```

### Linux wtmp clock readings

Import an extracted `wtmp` or [rotation](#review-compressed-linux-logs), or a supported ext4 volume. Select **Linux wtmp**. Expand **Raw clocks and locations** to verify the original file hash, record numbers, byte offsets and signed seconds and microseconds in `ut_tv`. Open either case row to check its source or save a finding. In **Combined timeline → Investigation → Linux**, search for `OLD_TIME` or `NEW_TIME` to compare individual readings across cases.

STRATA uses the [Linux utmp record types](https://man7.org/linux/man-pages/man5/utmp.5.html) for the supported little-endian 384-byte layout. It compares type 4 (`OLD_TIME`) immediately followed by type 3 (`NEW_TIME`) in physical file order. An intervening record, even an ignored one, breaks the pair. It never pairs across sources or uses `btmp` for clock changes. A negative difference means the new reading is earlier. Verify the layout and source independently. Adjacent records alone cannot establish the correct time, intent or drift between hosts.

Each marker has its own timeline record. Nonpositive seconds and microseconds outside 0–999999 remain unresolved and undated. **Unknown** includes unpaired markers and pairs with unresolved times. Leave **Minimum size** blank to include them. **First reading UTC** orders by the old reading, falling back to the new reading when needed. **View interval in timeline** includes both whole seconds in either direction.

CSV and JSON include the filtered comparisons across pages, with both case row IDs when available. The review scans up to 50,000 markers or 32 MiB before filtering. A warning indicates partial results, including possible pairs cut off at the limit. Older cases require importing the original collection into a new case.

### Windows clock events

Each row separates the time Windows logged the event from the clock values before and after the change.

![A synthetic clock adjustment recorded in two logs](docs/clock.png)

1. Open a fresh demo. Set **Direction** to **Backward** and **Minimum size (s)** to `1`. Select Security record 52. Check the computer, event provider, original record ID and source hash.
2. Open the linked Kernel-General record 210. Both report the same five-minute change on the same computer. The two event creation times differ by one millisecond. Keep both citations when describing this possible single adjustment.
3. Select **View interval in timeline**. The timeline includes all case activity from the earlier reading through the later reading, including both whole seconds. Review the source and host on each record. A backward step can make a local clock reading occur twice. A forward step can leave a gap. The timeline preserves the original timestamps.
4. Return to **Clock changes**, reset the filters and select **Forward**. The System log also shows a 125 ms change with no matching Security record in this demo. Check log coverage before interpreting a missing counterpart.

STRATA compares [Security 4616](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4616) from the Security Auditing provider and [Kernel-General 1](https://github.com/repnz/etw-providers-docs/blob/master/Manifests-Win10-18990/Microsoft-Windows-Kernel-General.xml) from the System channel. It subtracts the old UTC reading from the new one using integer 100 ns ticks. The threshold applies to absolute size. Missing or invalid readings produce **Unknown**. An event can report identical readings.

Expand **Clocks and source** to check the source path, record locator, hash and stored provider readings against the logged event time. CSV and JSON include these details. New imports retain the original fractional digits of valid UTC readings. Earlier indexes may contain only normalized timestamps. STRATA cannot recover omitted digits from an index.

A link requires a usable recorded computer name that matches in full except for ASCII case, identical old and new UTC readings, and a different provider. Records with missing, placeholder or malformed names stay in the review with a warning and no cross-log links. Matching rows remain separate. Each row links up to three counterparts and reports the total. Copies, reused computer names and repeated readings can be misleading. Establishing an offset between hosts requires independent evidence, such as a timestamp from a separately synchronized system. A clock change alone cannot establish tampering.

CSV and JSON exports cover the filtered rows across pages. JSON retains full decimal strings for record IDs and signed differences. Check warnings before reporting. The review scans up to 50,000 candidate records or 32 MiB of selected fields before filtering and flags partial results. Older cases need a fresh import to index clock fields. The original case remains usable.


## Follow an incident in one case

1. Check **Evidence coverage** before searching. Decoded includes all readable Windows log records. Indexed means STRATA recognized the provider and event ID. Warnings and gaps can restrict conclusions even within a log’s observed dates.
2. In **Case timeline**, expand **Windows events, account, IP address and record details**. Try event ID 4624, account Casey and address 192.0.2.18 in the demo. Read the outcome and the [Windows logon type](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624) together. The demo shows a successful network logon (type 3). That alone cannot establish a remote desktop session. Open the record and search for `LogonType` to see the original code. Verify the host, provider and channel as record IDs are specific to a log.
3. Reset and search for example.exe. Compare the Prefetch, UserAssist, PCA and memory records. On a real case, search **Details contain** for a process GUID across process creation and network events or a SHA-256 across Sysmon and MFT snapshots. Clear restrictive filters between searches. Process commands require opt-in during import. Scripts are omitted.
4. Open **Processes** to check the process ancestry and network activity on this host. If you also have evidence from the other endpoint, index it in a separate case and use **Connections** to test the proposed direction of remote access.
5. Save supporting records in **Findings**. Explain what each one establishes and where you need independent verification.

## Review leads without a list of indicators

Open a case in the desktop app and select **Leads**. The local scan runs on the case index. It does not use the AI integration, an external reputation service, investigator notes or a preloaded list of suspicious names. Open **Event coverage** to check counts and UTC bounds for selected providers and IDs across the case. A zero may mean missing logs, an older parser or a quiet period. Check the log ranges and warnings in **Evidence coverage** before drawing conclusions.

Choose a group, read the observation and its limits, then expand **Evidence sample**. Open a row to inspect the original locator and source SHA-256. Save a finding only after verifying the evidence. A single event can support several leads. The counts do not measure incident severity.

| Review group | What to verify |
| --- | --- |
| Process activity | A recorded write followed within an hour by execution at the same path, a shell child, an outbound connection, or repeated connections with no retained start. Inspect host, process GUID, PID, path, time and hashes. A shared path alone does not identify file contents. |
| Remote access | RDP client records, terminal session logons and reconnects, WinRM initialization, network logons linked to WMI or WinRM processes, and repeated failed logons followed by success. Check remote sessions on both hosts using **Connections**. |
| Privilege changes | Linked logons for one identity, special privileges and a parent-child process transition. Check process GUIDs and PID lifetimes on the logged clock and, when available, Sysmon UtcTime. A competing start or exit breaks that link. An undated boundary can also block the link if it names the same computer and process GUID, or if its PID and Sysmon time conflict with the recorded lifetime on that computer. It cannot establish the link. A duplicate elevation flag or ambiguous privilege recipient also prevents this lead. Compare the omitted field names in Logon sessions with the original records. Legitimate elevation can produce the same sequence. Consent and bypass method remain open questions. |
| Tasks, services and alerts | Task definitions and action starts, unusual service installations and associated process or failure records, and recorded Defender classifications and responses. The task check omits common platform and updater names. The service check concentrates on shell and atypical paths. Search the full indexed events separately. |
| Collection and execution | Three distinct non-archive writes followed by an archive write in the same directory within five minutes, with a shared process identity. Only earlier writes and network observations qualify. Tied archive records can refer to the same preceding observations. An incomplete start or exit for the same computer and process GUID, or a competing PID boundary at the same Sysmon creation time, prevents the archive link. A conflicting Sysmon clock can also exclude a write or network record. The evidence sample includes recorded endpoint and process roles where available. An outbound observation alone cannot establish a completed transfer. Also review remote-thread events, process access and process tampering records. Backup software and management agents can trigger these checks. |
| Staging and transfers | Selected Windows database and dump names or paired registry hive names in unusual locations. A unique nearest earlier placement can be paired with a later SRUM row within one hour, at least 10 MiB sent and more sent than received. If placements tie, the leads flag the ambiguity and leave the SRUM row unlinked. When several SRUM rows tie for the highest send total, the lead counts them and cites up to ten in report time order. Compare each application, user SID and byte count separately. Verify the source computer independently. These are review thresholds. File content, destination and receipt require independent evidence. |

When an imported Security logon has duplicate account, address or logon fields, review the omitted field names in Evidence coverage and the timeline. STRATA preserves the observation and withholds authentication links that rely on it. A conflicting domain inside the username and in a separate domain field cannot support an account link.

When **Leads** connects process, logon or RDP activity by a local identifier, check **Limit** for an undated startup on the same computer. STRATA retains the linked records for review and cannot determine whether that startup separated them. The warning also appears in the HTML and JSON reports.

In **Connections**, the RDP summary shows the session's recorded user with its own domain when the fields agree. A domain on event 1149 alone never fills in a missing session domain. Compare the original fields in the expanded row. On new imports, rejected domain text leaves a field omission warning and prevents that record from corroborating an account. An earlier case may lack that warning. Event 1149 supplies no session number. Check the separate LocalSessionManager logon or reconnect before attributing a session.

An RDP session logon or reconnect with a recorded user and remote address stays visible in **Leads** even without supporting authentication. A conflicting domain prevents an account link. If a qualifier is missing, an authentication record with the same short name provides context only. Check the computer, client address, activity ID and account on each cited record. A recorded startup at either endpoint or in between blocks the link. On the client, a recorded process exit or a new process using the same PID can also break the link between a target and a connection. Missing events can hide reuse.

Task, service and Defender leads require a usable computer name to associate separate records. When a recorded name is a placeholder or malformed, check the individual citations. A standalone task change provides no count of later starts.

For **Defender**, compare the logged UTC time with the separate **Detection Time** field when present. Leads group detections and actions by recorded computer and detection ID. A conflicting path, resource type, resource PID or raw process start, threat name, threat ID or detection time stops further grouping for that ID. Resource fields can contradict a match. They cannot substitute for a missing detection ID. Ambiguous identifying fields are flagged on new imports. In large groups the lead cites up to 12 records, retaining each reported action event type and a nonzero error example for that type when present. Check the timeline for all observations. Simultaneous records are checked together and cannot establish order. Action errors include events 1008, 1118 and 1119. Check the result independently. A quarantine restore or an exclusion change stays separate in the timeline, even when the path or time matches.

System log Service Control Manager events distinguish installation (7045), a start type change (7040), a reported state (7036) and failures or timeouts (7000, 7009, 7011). For an unusual installation, Leads samples up to ten matching fault records within 30 seconds and reports the total when several match. Several records can describe one attempt. Compare the error codes and timeout durations in the timeline. The 7036 display label is not a service key. For 7040, compare the recorded previous and new start types and the separate key when present. These fields can be localized. A configuration or state alone cannot identify a process. For Security 4697, distinguish the installing subject from the configured service account. New imports keep only supported service program paths, without arguments. Check omission warnings for ambiguous or unsupported fields. Reimport into a new case to apply these rules to older logs.

For an unusual service installation, **Leads** looks for a unique matching child of `services.exe` in the next 30 seconds on the same recorded computer. A process tied with the installation cannot establish order. A Service Control Manager failure or timeout can provide same-time context when only one installation matches the name. A startup at either endpoint or between the records blocks the link. Another installation record for the same name within the window, including a routine configuration, blocks subsequent matches even if only one path looks unusual. An unusual installation without a usable name remains a separate lead. It can compete for a child by executable path but cannot receive a process or fault link. Undated installations block uncertain matches for the same name or child path on that computer. Check the recorded parent and child fields in each supporting process citation. A match cannot establish service ownership. An undated startup raises a caution because its position is unknown.

Expand **Evidence sample** to compare the recorded computer, provider, channel and clock fields with the source locator. The HTML and JSON reports include these citations. For Windows events, ordering uses the logged time. A Sysmon payload clock cannot fill in a missing event creation time.

**Event coverage** counts undated rows separately within the total. Direct Sysmon observations of cross-process threads, access to an image named `lsass.exe` and process tampering can appear in undated groups. The name alone cannot identify a Windows component. For Sysmon 8 and 10, **Account or SID** searches both the source and target user. A record mentioning the same account twice appears once. Compare the role labels with the original GUIDs in record details. Leads and compact reports show the reported process roles and access mask when present. A padded image field cannot support an exact filename match on new imports. Older indexes may have lost that spacing. New imports omit invalid or ambiguous fields and list their names in the record and coverage warnings. They do not establish a sequence, a shared process lifetime or a compromise.

The scan shows up to 80 leads per group and up to 12 source references per lead. A resource limit can skip a group, which raises a coverage warning. Check the dated source records in **Case timeline** for the wider context. Older case databases remain readable. To acquire additional provider fields, index the original image or a folder containing the original EVTX files into a **new case**. Preserve existing cases and their findings. Row numbers can change between imports.

## Check supplied indicators

In **Indicators**, paste one value per line or import UTF-8 CSV/text. Select a second case if useful, then choose **Search indicators**. Click a value and switch between case A and B. The list counts each record once per indicator. Field totals use the first matching field. An address in a query or a path is distinct from a network connection. TCP endpoints require an address and port on the same side and a recorded TCP protocol. SHA-256 matching excludes source artifact digests.

```csv
Type,Observable,Label
filename,Travel.pdf,Document mentioned by the reporter
ip,192.0.2.18,Address to investigate
tcp,192.0.2.25:443,Endpoint to investigate
domain,example.org,Host name
registry,HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run,Machine startup entries
```

For Registry indicators, supply a key under HKLM or HKCU. HKCU checks all indexed user hives. Registry relationships stay within the same source hive. Numbered control sets are literal. Use an account indicator to look up a profile SID.

Types include `filename`, `path`, `sha256`, `ip`, `tcp`, `domain`, `account`, `task`, `service` and `registry`. Use explicit types for bare account names, domains, tasks and services. Use brackets around IPv6 addresses in TCP endpoints. Paths are exact after slash and case normalization. Windows name comparisons in indicator and relationship searches use one character at a time. They keep non-ASCII characters distinct from ASCII lookalikes and never expand one letter into several. This conservative rule can miss aliases on a particular volume. Verify the original spelling in the source record. A volume-relative path does not imply a drive letter. Headered lists support optional **Assessment** or **Label** text. The limit is 128 input rows before deduplication and 128 KiB. Labels come from the list, never from evidence.

The app retains the latest completed result for each review tool in memory. A new scan of that type replaces it. Export HTML or JSON before switching cases. Indicator reports include complete counts and up to 25 example records per indicator and case. A 131,072-character limit on sample text can reduce that number for large records. STRATA warns when this happens and keeps the full identifiers of the examples shown. In Indicators and Relationships, expand **Source and verification** to check the source, locator, hash and available Windows event clocks. Treat both report types as sensitive. Desktop review endpoints are disabled on the standalone `view` server. From a checkout, equivalent read-only commands are available.

```sh
python -m strata leads ./primary.sqlite --format html > review.html
python -m strata indicators ./primary.sqlite ./observables.csv --peer ./second.sqlite > matches.json
```

## Trace a process

Both **Processes** and **Connections** use the Windows events already indexed in a case. If an older import lacks fields such as process or activity GUIDs, re-import the original evidence into a new case and keep the earlier database and notes.

1. Open **Processes** and choose a **Computer**. The tree uses Sysmon process creation (event 1) and network connection (event 3) records with a recorded computer name. You can also open a Sysmon event 1 in **Case timeline** and choose **Show process tree** in **Record details**.
2. Search by executable path, account, process GUID, decimal PID, or a linked source IP, destination IP or destination hostname. A digits-only query matches the exact PID. **With connections** restricts the results to processes with linked network events.
3. Select a process. Follow the **Ancestor chain** or **Direct children** to examine another process. **Open event 1** shows the creation record. Select a row in **Network activity** to inspect the underlying event 3. Check the computer, process GUID, full logged UTC timestamp, endpoints, source hash and record ID. Direction uses the recorded Sysmon `Initiated` flag. An absent or unrecognized flag leaves direction unknown. A connection alone cannot establish a file transfer.
4. Expand **Unlinked network records on this computer** when present. With a placeholder or malformed computer label, STRATA keeps the reported names visible and leaves all parents and network records unlinked. This list covers the selected computer independently of the search. Check the reported reason and **Evidence coverage** before drawing conclusions from missing links.

The process tree and Sysmon process leads compare full recorded computer names. The tree flags missing or differing image paths on a linked connection or parent. Compare the reported path with the process creation record, including directory names and spaces. A GUID link remains a lead. The archive check does not trim recorded paths to make them match. Process leads use logged UTC for ordering. When both records also provide Sysmon `UtcTime`, a conflicting lifetime or a write recorded after launch on that clock can rule out the lead. Neither clock fills in the other. Without a matching start, a repeated TCP lead requires three distinct logged instants. STRATA counts the largest set of observations with distinct logged times and distinct Sysmon timestamps where available. If copies share a logged instant, a missing Sysmon time cannot override a recorded one. Observations tied with a recorded PID boundary are excluded from that series. ASCII letters match regardless of case. Non-ASCII characters and DNS suffixes must match exactly. Check **Evidence coverage** for spelling variations before ruling out activity.

STRATA matches a parent GUID or connection's process GUID to one process creation on the same computer. Missing, invalid or duplicated GUIDs and conflicting PIDs leave the link unresolved. STRATA checks both child creation and network records against the recorded lifetime. A link is withheld if the event predates the proposed process, follows a Sysmon termination (event 5) for the process or its nonzero PID, or coincides with or follows a later creation using that PID. A competing start or exit at the proposed process’s creation time can also block a later link, even if the competing record lacks a GUID. A PID alone cannot establish one. A logged startup at or between the records also blocks the link. STRATA checks logged UTC and Sysmon `UtcTime` independently. A contradiction on either clock can block the link. A termination earlier than creation for the same unique GUID also rules out that process as a parent or network owner, even if another termination is later. A missing logged value stays undated. When the creation PID is missing, a connection PID or the child’s reported parent PID can reveal a conflicting boundary. Use **Inspect conflicting record** to review the other source. When a creation or network time is unavailable, a matching GUID remains a flagged lead unless a dated termination rules it out. Equal timestamps do not establish order. Missing events and clock changes can obscure the actual lifetime.

Process activity in **Leads** also checks for startup and PID reuse before pairing a process with a shell, a write or a TCP connection. Repeated connections and file writes before an archive must stay within one startup and PID interval, even without an observed launch. The archive lead excludes writes tied with a recorded exit. It cannot establish what went into the archive or whether it left the computer. A file written before a restart can still appear at the same path afterward.

**Executable written before launch** compares a Sysmon file write (11) with a later process creation (1) on the same computer, within one hour by logged UTC. Open both records to compare the writer image and GUID, target filename and launched image. An intervening recorded deletion (23 or 26), an unidentified replacement writer or tied writes block the earlier match. When both records have usable Sysmon UtcTime values, conflicting order or a competing file change in that interval also blocks the link. Missing records and path reuse remain possible. Verify file identity and causation separately.

STRATA removes cyclic parent links. A recorded parent path or reused PID alone cannot establish ancestry. The tree shows up to 24 ancestors at once. Select the oldest visible ancestor to continue.

The [process reader](strata/lineage.py) warns when the view is partial. It scans up to 500,000 indexed Windows events, prioritizing logs named for Sysmon in larger cases. Additional limits include 50,000 candidate rows and 256 computers. Treat links in a partial view as provisional because an omitted record can change which GUIDs are unique.

## Compare PID history

In **Processes → PID history**, enter the exact recorded computer name and a decimal or hexadecimal PID. You can also choose **Compare PID history** in a supported record, or compare the selected process in the tree. STRATA keeps every matching record in the case visible across startup intervals. Different Sysmon start GUIDs on a usable computer name flag possible reuse. STRATA also flags a Security 4688 creation, 4689 exit and another 4688 creation for that PID in one log when both the logged times and record numbers strictly increase. The warning cites the first qualifying sequence of consecutive Security observations. Other events remain unassigned to a lifetime. With a placeholder or malformed computer name, a selected record stands alone. A literal search still lists matching labels and PIDs with a warning.

1. Try **3280** on **demo.invalid** in a fresh demo. Security 4688 records the new process as `0xcd0`. Task Scheduler 129 records `3280`. Open the task record and choose **Compare PID history**. The Security event is 0.021 seconds earlier. The matching path and short interval support a possible link.
2. Compare signed differences from the selected event, the earlier recorded startup, image, account role and process GUID. Times are logged UTC. The Sysmon payload time appears separately. Missing startup events can conceal a reboot. Check **Clock changes** before interpreting the order.
3. Expand **Source** for the log, record locator, SHA-256 and available original clock values. CSV and JSON include these fields and clock warnings for every matching row across pages. An unusable Sysmon clock never replaces the logged time. The review reads the current case without modifying the index. Reimport older evidence into a new case if required fields are missing.

| Windows event | PID field and role |
| --- | --- |
| [Sysmon 1, 3, 5](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) | `ProcessId` on a creation, network connection or termination. Compare `ProcessGuid` across the three. |
| [Security 4688](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4688) | `NewProcessId` identifies the child. The creator has a separate PID and may have a different account. |
| [Security 4689](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4689) | `ProcessId` identifies the exited process. The subject records the termination requester. |
| Task Scheduler 129 | The event payload's `ProcessID` is the recorded task process. |
| WinRM 91 | [System / Execution / ProcessID](https://learn.microsoft.com/en-us/windows/win32/wes/eventschema-execution-systempropertiestype-element) identifies the event writer. Independently check the account and session. |

Only positive 32-bit PIDs qualify. A missing exit leaves the end time open. STRATA stops the comparison if a scan exceeds 500,000 candidate events or 512 MiB of details, or if the result exceeds 20,000 events or 32 MiB of text. Reduce the input set if this occurs.

![A separate synthetic test case with two Sysmon start GUIDs on one PID](docs/pids.png)

## Compare remote sessions

1. Create a separate case for each host. Check the relevant Windows logs, observed dates and parser warnings in **Evidence coverage** on both sides. Use the case manager to open the suspected **client** first. The single-case `view` command and demo cases do not support comparisons.
2. Open **Connections**. Choose the **server** from recent cases, use **Browse…** or select **Enter a case path…** and enter an absolute path to its STRATA database. Start with the default **Tolerance** of ±3 seconds and click **Compare cases**. Both databases stay read-only. To reverse the direction, open the other case first.
3. Filter by **RDP** or **WinRM**, or search matches by server account, host or IP. Expand a row to see both sets of records and the reason for the match. The signed difference in milliseconds is **server UTC minus client UTC**. Negative means the server timestamp was earlier. STRATA makes no clock correction.
4. Click an event to inspect its source. A client record opens in place. A server record opens its own case so findings stay with the corresponding evidence. Verify the original EVTX file's SHA-256, computer, provider, event ID, EventRecordID, timestamp and supporting fields. A case row ID is local to its database.
5. Review **Evidence checks** for skipped rows and unmatched client events. **HTML report** and **Export JSON** include the full comparison, including unmatched events, regardless of search or pagination. STRATA rechecks the comparison before download. If results changed, compare again and review the new output. Protect both reports as case material.

### How to verify a match

For RDP, check **Evidence checks** for conflicting client process records. STRATA looks for Sysmon creation and exit records on that host and PID from 120 seconds before through five seconds after event 1025, within the same observed startup interval. Competing process GUIDs on otherwise matching traffic can block the link. For the same GUID, either logged UTC or the separate Sysmon `UtcTime` can contradict a lifetime. A start or exit without logged UTC has no assigned startup interval. STRATA checks it separately across the client case only for the same computer, PID and process GUID. Its Sysmon clock can rule out a link when it puts traffic before creation or after exit. Missing process records or GUIDs leave identity uncertain.

In Sysmon 3, **Outbound** and **Inbound** describe the recorded `Initiated` flag. Only `true` and `1` indicate outbound traffic. Only `false` and `0` indicate inbound traffic. Letter case is ignored. Missing, conflicting, padded or otherwise malformed flags leave direction unknown. A connection alone cannot establish a completed transfer. On new imports, conflicting network fields and RDP client target aliases are omitted individually and flagged in coverage. Other fields stay available for review. Older cases are unchanged. Reimport into a new case to check for duplicate fields discarded by earlier versions.

If separate outbound traffic shows the same source address on multiple computers in the supporting case during the lookup window, STRATA leaves the pair unresolved. Open **Evidence checks** to compare the recorded computer names, clocks and source rows for each candidate server row. When several client events compete for one server row, the candidate shows the count. JSON and HTML exports retain the candidate references and any reported conflict even when the overall reason is ambiguous. A shared address or reassignment can explain the overlap.

The tolerance applies to the two events in the middle column. Supporting evidence can occur outside that interval. A pair must be the sole eligible match in both directions within this comparison. Competing candidates remain ambiguous. STRATA skips pairs whose computer names have the same first DNS label.

| Protocol | Client → server events | Supporting records to verify |
| --- | --- | --- |
| RDP | Client 1025 → LocalSessionManager 21 (logon) or 25 (reconnection) | Check client targets (1024 or 1102) within 120 seconds under the same provider, activity ID and PID. A connection consumes its pending attempts. Missing or competing targets and tied connections leave the destination unresolved. An omitted port compares as 3389. Check the original target in the citation. Check outbound Sysmon 3 within ±5 seconds for that PID, the specified TCP port (default 3389), a single matching destination IP and the client address observed by the server. Separate outbound traffic on the server within ±24 hours supports its IP association. Event 1149 can add authentication context. The 1149 label describes account support separately from the connection. |
| WinRM | Client 6 → server 91 | In the 10 seconds up to and including the server event, link its PID to a Sysmon 1 creation of `wsmprovhost.exe`. Match the process logon ID, shell SID and account to Security 4624 type 3. A logon recorded after provider creation or a provider recorded after the shell can make a pair ambiguous but cannot support a match. Confirm the source IP appears in outbound Sysmon traffic on the client within ±1 hour of event 6. A unique credential attempt and service ticket pair, or a DNS query, can add context. Multiple eligible pairs remain uncited. This optional evidence cannot establish a shell. |

Expand **Source and clocks** under any client or server record to check the case row, recorded computer, provider, channel, source path, locator, SHA-256 and available clock fields. The comparison uses logged UTC. A Sysmon payload timestamp is separate. The HTML and JSON exports retain these details.

Under **Evidence checks**, an unmatched client can list candidate server rows. Opening one switches to that case. These rows explain a conflict or ambiguity. STRATA does not assign the client to any of them.

Connections and remote-access leads exclude explicit channel conflicts. For example, ClientActiveXCore events use the RDPClient operational channel. A conflicting authentication record cannot corroborate a terminal session. Its absence alone does not invalidate a separately supported session. Check the original timeline for excluded observations and verify older cases that lack channel metadata.

For WinRM, check the network logon, provider creation and shell in recorded order. A competing creation or an exit for the same server PID from provider creation through shell creation blocks the match, including ties at either endpoint. A Security 4634 end or a competing 4624 with the same logon ID on the server blocks the link from logon through shell, including ties at either endpoint. A 4647 logoff request alone cannot confirm an end. In **Connections → Evidence checks**, expand a candidate server row to review the conflicting records and their source references. Equal timestamps cannot establish order. A missing account qualifier calls for a SID check. Conflicting qualifiers or an invalid SID prevent a match. A conflicting account on an optional ticket or credential attempt excludes that context.

For RDP, **Connections** and **Leads** check for a single 1149 on the same server in the ten seconds up to and including the session event. The client address, activity ID and short user name must match within one startup interval. Each side must have a single candidate, even if a competing logon or reconnect falls outside the client tolerance. Ambiguous authentication context is flagged and withheld. The session remains available for review. If the name matches but account qualifiers differ, **Connections** shows the conflict as context only and **Leads** omits that citation. An unqualified name leaves the account uncertain. A transport match can stand without 1149.

A local PID link is withheld if the same computer records a Sysmon process creation (1) after the first observation through the last, or a termination (5) from the first observation until just before the last. A creation at the first observation or an exit at the last is compatible. This check also applies to optional WinRM credential and DNS context. Gaps and equal timestamps can hide PID reuse. Treat matches as leads.

Separate traffic can precede or follow the session. Check clock differences, shared or reassigned addresses and short-name collisions. WinRM event 6 alone cannot identify a destination. A match cannot establish the human operator, authorization or commands run. Missing events, nonstandard ports and competing sessions can leave real activity unmatched. See the [comparison rules](strata/connections.py) for the exact conditions and processing limits.

### Compare from the command line

Use two distinct evidence databases without symbolic links. Supply the client first and the server second. The command writes JSON to standard output by default. `--format html` writes a self-contained report. Choose a fresh output filename for each run because shell redirection can replace an existing file.

```sh
.venv/bin/python -m strata compare ./client.sqlite ./server.sqlite --window 3 > ./sessions.json
.venv/bin/python -m strata compare ./client.sqlite ./server.sqlite --window 3 --format html > ./sessions.html
```

`--window` accepts whole seconds from 1 through 60. Increasing it can produce more ambiguous candidates. Record the case identities, STRATA version, direction and tolerance with your results. Comparisons stop at processing limits, including 50,000 relevant records per case, 1,000 client events used as time anchors and 5,000 candidate pair checks. Narrow the tolerance for competing sessions or build separate cases from smaller, documented collections.

## Review and export a timeline

In **Evidence coverage**, expand an artifact family and choose **Review source** for an input with indexed records. This opens **Case timeline** for just that source, including undated records. It starts with fresh filters. Refine the selection by time, activity or other fields. **Back to source** returns to the coverage entry. **Remove source** releases the source and artifact restriction while retaining other filters. **Reset** clears the selection.

Source IDs distinguish separate indexed entries even when paths and hashes match. For browser history, **Profile timeline** can combine visits and downloads. **Review source** keeps them separate. A source ID is local to a case and can change on reimport. Cite the case, record ID, source hash and locator together. Duplicate inputs do not establish independent corroboration.

The timeline, activity chart, full CSV/JSON exports and offline AI preview use the same selection. The appended `source_id` field in timeline records and exports is decimal text to preserve large IDs. Combined exports also include the case index. Timeline JSON still includes the full case inventory, even when records are filtered. Review it for sensitive names before sharing. A source filter does not grant access to additional fields in AI review.

**Case timeline** combines all artifact families. Search for the path present at each observation, or filter by NTFS record and sequence number to follow the same file across names. The path filter accepts either slash direction. Use **Filter & export** in a file history to start from a single group. A path-only group may include different files with the same name or location.

Select a record to inspect its source hash and locator. **View ±5 minutes** opens a new case-wide window around the selected second, clearing prior filters. It includes both whole UTC boundary seconds and stops at the limits of the Windows timeline (1601 through 9999). **Open file history** pivots from a timeline record to its group. Use **Reset** to clear all filters. UTC ranges include the entire first and last seconds. Setting either time boundary excludes undated references and snapshots.

Both export buttons include all matching records, across all pages. Allow the download to finish before quitting.

* **CSV** includes UTC timestamps, paths, observations, group IDs, record locators, source SHA-256 hashes and parser details. It uses UTF-8 with a byte order mark. Potential spreadsheet formulas are prefixed with an apostrophe. Import columns as text to preserve timestamps and identifiers.
* **JSON** preserves original strings and structured record details. It also includes the STRATA version, export time, applied filters and the complete case summary, including sources and parser warnings outside the filtered results. Use it when exact values matter.

Exports and databases contain sensitive names and paths in plaintext. Keep them with the case. Local record IDs refer to that database. Refer back to source hashes and locators when validating findings.

## Save a finding

In the case manager, open a record and choose **Bookmark or add note**. Open **Findings** to revise a note, remove a bookmark or download HTML, CSV or JSON.

- **All saved findings** is the default. HTML and JSON include the case title and full evidence coverage. CSV contains one row per saved finding and omits the case inventory.
- **Choose records** starts with nothing selected. Check **Include** beside each record and verify the included count. **Select all** in this mode still omits the original case title, image summary and evidence inventory. Selections affect these downloads only. They do not change bookmarks, combined timelines or AI review scopes.
- Check the selected notes and parser details for sensitive information before sharing. Selected findings retain source paths, record locators, source and case SHA-256 values, original clocks and investigator notes. A selected report cannot establish coverage of the rest of the case. Refer to the original case when verifying a finding.
- The workbench checks the case and ordered notebook revision before downloading. If either changes, reload Findings and review the selection again. The local viewer now sends an explicit selection to the manager in a POST request. Direct links to `findings.html` and `findings.json` no longer generate unreviewed reports.

CSV is UTF-8 with a byte order mark. `time` is the UTC observation time and stays blank for undated records. `saved_utc` dates the note. The `details` column contains JSON. Import columns as text to preserve long identifiers, hashes, precision and leading zeros. STRATA prefixes formula-like cells with an apostrophe. Use JSON to preserve the original strings and avoid spreadsheet cell limits.

**Evidence coverage** shows the first and last observed UTC time for each family across the whole case, even with filters or only one saved finding. Expand a family to see the source paths. Match a source number in the HTML report to `case.sources[].id` in the same case’s JSON. The `case.coverage_ranges` entries keep the stored timestamp, source ID and number of inputs sharing each endpoint. For ties, STRATA cites the lowest available ID. Equal times cannot establish event order. Partial, invalid or reversed input ranges are flagged and excluded from these endpoints. Record counts still include those inputs. Even a valid range can contain gaps.

STRATA hashes the case database on first notebook access. A library stores notes and record IDs in `.findings.sqlite` separately from the read-only case. Treat this plaintext file as sensitive. It contains the notes for **all cases in that library**. Identical database copies share notes within that library. A changed database has a different digest. Keep the library notebook with your case backups and export only the intended findings for review. The demo uses a separate temporary notebook. Each database supports up to 500 findings with 4,000 Unicode code points per note. If pasted text exceeds the limit, the editor keeps the whole draft visible and shows how much to remove before saving.

## Connecting an AI client

**Verify Zero Data Retention (ZDR) and your authority to disclose the evidence before sharing.** STRATA cannot verify the provider’s retention, account settings, residency, model routing or client logs. A subscription, API key or local endpoint alone guarantees none of these. If ZDR is required and cannot be confirmed for this exact workflow, keep the case offline. OpenAI describes [API data controls](https://developers.openai.com/api/docs/guides/your-data) separately from [Codex account access](https://developers.openai.com/codex/auth/). Review the [Claude Code data usage and retention guide](https://code.claude.com/docs/en/data-usage) for its client and service settings.

AI review is optional. Opening or importing a case does not contact any provider. The CLI read-only viewer exposes no assistant endpoints. To try the feature in the case manager, start with **Explore demo case**.

1. Select **AI review** to start with coverage totals. Alternatively, filter **Case timeline** and choose **Review with AI**, or choose that action on one record. You can also select saved findings. Investigator notes and case titles stay out of the evidence fields.
2. Review the preview. A timeline selection contains only the current page. A findings selection includes up to the first 75 saved records in chronological order. Each preview has a 96 KiB size limit. Narrow the selection if needed. **Include full file paths** and **Include sources and raw details** start off. Details can expose usernames, paths, private URLs or tokens even when full paths are otherwise excluded. Filenames and timestamps can themselves be sensitive.
3. Inspect the exact evidence JSON. Confirm permission to disclose it only after reviewing retention requirements. Treat evidence as untrusted input. Text from an artifact can try to misdirect a model. Verify every inference and record citation independently.

To narrow a timeline page, saved findings or a masked combined page, use **Choose records** before sharing. Check the records to retain and select **Keep selected**. This works entirely offline on the frozen preview. It drops coverage totals and original result counts, preserves the selected fields and citations, and recalculates shared labels among retained cases. Always cite the case letter with a combined record ID. A missing match in this subset says nothing about the rest of the case.

Inspect the revised JSON and confirm permission again. The previous preview ticket becomes invalid and the original preview expiry still applies. **Refresh preview** starts over from the selected scope and may include more records. Disconnect any active link first. Choosing records cannot recall information already shared.

### Review citations in the development checkout

Select **Include source hashes and locators** to add just those fields to the default preview. Leave paths, parser details and coverage off unless you intend to share them. A locator can contain names or identifiers, and matching hashes can reveal shared sources. Check the exact JSON, especially undated rows and potentially sensitive names. Changing the preview clears its approval. Disconnect any existing link separately to revoke access to its frozen selection. Revocation cannot remove copies a client already received.

The local `strata_search` tool can combine these optional arguments with existing filters. It never opens the case. No result can establish absence outside the selected records or in fields omitted from the preview.

| Argument | Effect within the approved selection |
| --- | --- |
| `time_scope` | Choose `dated` or `undated`. UTC bounds and `undated` are incompatible. |
| `citations` | Set to true to include available source SHA-256 hashes and locators in search results. Does not grant access to more fields. |
| `source_sha256` | Filter by a shared source digest. Check container and filesystem UUIDs separately for APFS. |
| `inode` | Match a decimal inode string in approved filesystem details. Verify generation, volume and hard links. |
| `memory_pid` | Match the primary numeric PID in approved memory details. Corroborate each lifetime independently. |

### Check clock coverage in a preview

Open **Clock coverage in this preview** from a timeline, finding or record preview. This local check uses only the selected records (up to 75). It needs no model or client and leaves the selection unchanged. Counts apply to this preview, even when the case inventory or timeline includes more records.

Each case and artifact group links to its earliest and latest indexed UTC readings and an example of any unresolved records. Missing or invalid UTC readings stay outside time ranges. A group’s bounds can span gaps. Check source clocks, precision and conversion basis on the original records.

**Inspect exact tie** shows other records at the same indexed instant. It selects the earliest tie across cases when available, otherwise the earliest tie in the preview. Equal times can reflect rounding or copies of the same evidence. They cannot establish order, identity or independent corroboration.

An approved MCP client can call `strata_clock_coverage` with `{}` and page through groups in first appearance order with `offset` and `limit` (up to ten). Follow `next_offset` until null. Counts cover all preview records. A coverage-only selection contains no individual readings. Use the ID and any case letter from `tie_example` with `strata_nearby` and `radius_seconds` set to zero. The summary omits paths, hashes, locators, notes and parser details. Even masked times can reveal sensitive patterns. Check retention before connecting a client. Disconnecting or reaching either link limit ends access. The client may retain anything it has already received.

### Find nearby times within a preview

Open **Case timeline → Review with AI** or **Combined timeline → Preview masked page for MCP**. Expand **Find nearby times in this preview**. Choose a dated reference record and 0 to 86,400 whole seconds on either side, then choose **Find nearby**. Zero finds other records at the same indexed instant. Select a result to verify its source. This local check works without an AI link or provider. It leaves the full preview selected for sharing. Narrow the original timeline first if you want to share fewer records.

The local MCP tool `strata_nearby` performs the same check on the frozen selection. For example, use `{"id":12,"radius_seconds":60}`. On a combined page use both identifiers, such as `{"case":"B","id":12,"radius_seconds":60}`. Read up to ten matches per call and use `next_offset` as the next `offset` until it is null. The tool omits paths, actions, notes, hashes, locators and parser details even if you approved additional fields.

The signed difference is the record’s indexed UTC time minus the reference time. Both endpoints are included. Results exclude the reference and sort by absolute difference, with ties in preview order. Nine decimal places preserve the indexed digits. Source precision can be coarser. Unresolved records are counted separately. Check clock changes and overlapping evidence. Timing alone cannot establish identity, elapsed time or causation. Records outside this preview are never searched.

### Compare one masked combined timeline page

In **Combined timeline**, select two to eight cases and filter events or saved findings. Review the results and choose **Preview masked page for MCP**. Select a preview row to verify its source, locator and clock in the combined timeline. Inspect the exact JSON and check retention before creating a link. This scope supports local MCP clients only. A client can still send data to a provider or keep a copy.

The preview contains only the current page (up to 75 records and 96 KiB). Each record carries its case letter, local record ID, artifact family, UTC time or an undated value, and any matching labels. Counts describe this page. Case titles, paths, notes, query text, actions, raw clocks, details, hashes and locators stay outside the link. Timing and matching patterns can still be sensitive.

* Use `strata_record` with `{"case":"B","id":12}`. IDs can repeat across cases, so cite both values.
* Use `strata_search` with `{"case":"A","source_group":"S1"}` to check an exact source SHA-256 match. Copies and multiple volumes can share the same hash.
* Use `{"host_group":"H1"}` to find an exact, case-sensitive computer name match from supported Windows events, PowerShell transcripts or Linux authentication logs. Verify host identity independently.

Labels appear only for values shared across cases on this page. They are leads and can change with each selection. A missing label cannot rule out a match elsewhere. Changing the page clears approval for a new preview. An existing link keeps its frozen selection until disconnected or either link limit is reached.

### Check shared citations without exposing locators

In the masked combined preview, turn on **Compare masked citations** and choose **Refresh preview**. This optional check runs locally without a client or model. **Shared citations** shows the UTC readings and undated observations for each group. Use a case and record button to check the original clock and source. **Select L2**, for example, checks that group's rows in the picker. Review the selection before **Keep selected**. Labels are assigned again using only retained rows. A group disappears when it no longer spans cases. Narrowing retires the prior preview without extending its expiry.

An `L` label means the artifact family, source SHA-256 and exact locator text match across cases. STRATA skips missing or invalid hashes, blank or common placeholder locators, nonprintable text and locators over 4,096 characters. One locator can describe several observations. Check clock roles, import settings, companion files and volumes before judging whether evidence is independent. No events are merged or retimed.

If you approve a link, these labels reveal overlap even though hashes and locators remain masked. `strata_summary` reports group counts in `combined.citation_review.groups`. Use `strata_search` with `{"citation_group":"L1","case":"A"}` to restrict results. `strata_nearby` also includes matching labels on dated rows.

### Use an existing Codex or Claude Code login

Choose **Codex**, **Claude Code** or **Other MCP client**. Review the masked selection and set **Private link limits** before approving. Choose 1, 5 or 15 minutes and 1, 5, 20 or 100 tool requests. The defaults are 15 minutes and 20 requests. Changing either limit clears consent.

The link ends at the first limit or on **Disconnect**. Each authenticated `tools/call` counts even if its arguments are invalid. Initialization and tool discovery are free and never extend the deadline. One request may return several records, so narrow the preview first. The server checks both limits immediately, even between status updates. An admitted request can finish after closure. Review a fresh preview to reconnect. Ending access cannot erase client copies.

STRATA serves a frozen read-only selection through the [Model Context Protocol](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports) on the same computer. STRATA never handles your subscription token. You ask questions inside your signed-in client, subject to that client’s account permissions and usage limits.

* For [Codex](https://developers.openai.com/codex/mcp/), add a Streamable HTTP server in MCP settings with the displayed URL, or copy the single-session CLI command. Use your own signed-in ChatGPT account.
* For [Claude Code](https://code.claude.com/docs/en/mcp), copy the single-session command into a terminal in an empty directory. It supplies the link using the [inline MCP configuration option](https://code.claude.com/docs/en/cli-reference). Use a shell that preserves the quoted JSON.
* Other local agents can use the same Streamable HTTP URL. Avoid cloud relays or public tunnels. Remove saved client entries after use.

Ask the client to use `strata_summary`, `strata_search` and `strata_record`, cite each observation by ID and distinguish alternative explanations. For example, select the demo rename records and ask “Which renames affected the spreadsheet and which affected its parent directory? Cite each old and new record.” The search supports literal path or action text, artifact family, exact NTFS reference, ISO UTC boundaries and pagination. This interface cannot execute SQL, shell commands, open other files or change findings. The external agent’s own tools and permissions are independent. Use a separate empty directory and restrict unrelated tools in your client.

**Protect the URL like a temporary password.** Anyone with the link on this computer can query the approved selection. Links can appear in shell history, clipboard history and client settings. The client name is a setup choice, not identity verification. Only one link per running STRATA instance can be active. A new preview never updates an active link. Click **Disconnect** or quit STRATA to revoke access. Closing a browser tab alone leaves the local server running. Revocation cannot retract data the client has already received.

### Ask inside STRATA

Choose a local [Ollama](https://docs.ollama.com/api/openai-compatibility), [LM Studio](https://lmstudio.ai/docs/developer/openai-compat) or compatible chat server, or choose OpenAI API or Anthropic API with a separate developer key. The local option accepts `http://127.0.0.1:PORT/v1` and localhost. Check that the chosen model is installed locally and that the server does not forward prompts. Enter a text model ID or use **List models**, which sends no evidence. Cloud providers require valid system CA certificates. STRATA keeps keys on the current page and in memory while processing a request. Avoid saving keys in browser autofill.

**Find records using my question** sends your question and the fixed filter instructions, then runs the proposed filters locally. The question may itself contain case details. Check the resulting selection and confirm again before sending the evidence. Direct questions include only the question, fixed analysis instructions and the reviewed selection. Each request stands alone. OpenAI requests set `store: false`. This setting does not establish ZDR. STRATA renders answers as text and links recognized citations to local records. A citation does not validate a conclusion.

## Import an image

Run `inspect` to see NTFS volume numbers, offsets in bytes, sizes and serials. It reads headers without creating a case. For an image with one NTFS volume, omit `--volume`. For several, select the number printed by `inspect`. Use a new output path on your working drive for each volume.

```sh
.venv/bin/python -m strata inspect ./evidence/workstation.E01
.venv/bin/python -m strata ingest ./evidence/workstation.E01 ./workstation.sqlite --volume 1
.venv/bin/python -m strata view ./workstation.sqlite
```

The same commands accept raw images, VMDKs and supported ZIP disks. The importer detects the format automatically. Specify `--format raw`, `--format e01`, `--format zip` or `--format vmdk` to override detection.

```sh
.venv/bin/python -m strata ingest ./evidence/volume.dd ./raw-case.sqlite
.venv/bin/python -m strata ingest ./evidence/windows.vmdk ./vm-case.sqlite
```

| Format | Select | Limits |
| --- | --- | --- |
| Raw | A single disk or volume file such as `.dd`, `.img` or `.raw` | No split raw sets or live devices |
| E01 | The first `.E01` file with every subsequent segment in the same directory | EWF1 only. Missing, ambiguous and out-of-order segments fail the import. No Ex01 or L01 |
| VMDK | The base descriptor or monolithic sparse file | Flat, VMFS flat, split flat/sparse, monolithic sparse and supported streamOptimized grains. Keep extents beside the UTF-8 descriptor. Parent chains, delta disks, linked files and external paths are rejected. Use a separately consolidated copy when necessary |
| ZIP / ZIP64 | One stored or DEFLATE-compressed .dd, .raw, .img, .ima, .bin or detached *-flat.vmdk | No encryption, split sets, multiple disks or snapshots. Compressed seeks can be slow. Import checks the member CRC and records SHA-256 for both archive and uncompressed member without writing a disk copy. |

A detached VMware *-flat.vmdk is treated as a single raw extent starting at sector zero. Confirm the layout and that the acquisition was complete. For a snapshot chain obtain a verified consolidated image.

STRATA checks for standalone NTFS and MBR or GPT partitions. It reads the selected MFT, the named USN stream when available and supported secondary artifacts found in allocated file records. It [reviews resident reparse metadata](#inspect-ntfs-symbolic-links-and-junctions) but never follows targets or attempts BitLocker decryption. Retain all original components. The disk is never mounted and the viewer does not send it anywhere.

**Evidence coverage** records the image format, partition offset, volume size, NTFS serial and SHA-256 of each physical input, including descriptors and segments. Artifact hashes cover their logical streams. These hashes identify the files read. Use independent acquisition verification for original media hashes, EWF checksums and acquisition errors. Hashing an entire disk or a logically large sparse journal can take time. Allow working space for the SQLite indexes and temporary files.

### Check GPT partition metadata

Run `python -m strata inspect disk.raw` or inspect an image under **New case** and expand **GPT checks**. For recognized GPT disks, STRATA reads the primary header at logical block 1 and the backup at the last logical block. For a ZIP disk the backup check waits for the member verification pass during import. Reopen **Evidence coverage** to see the saved results without reconnecting the disk. Existing cases stay unchanged.

* Compare stored and computed CRC-32 for each declared header and partition entry array. Offsets are logical disk bytes. Block padding is excluded. The reader checks basic layout fields, compares shared header fields including the disk GUID, and compares SHA-256 digests of both arrays. Copies can disagree even when each checksum matches.
* For each fully read table, check the used slot count, entry size and usable logical block addresses (LBAs). STRATA flags reversed ranges, endpoints outside the usable interval, overlaps, and missing or repeated partition GUIDs. A matching CRC can coexist with a layout conflict. A zero partition type GUID marks an unused slot.
* Each issue counts affected slots once and cites one example per table. Slot numbers start at 1 and can differ from volume selectors. Byte offsets locate the entries on the logical disk. Both ends of an LBA range are inclusive. The overlap example identifies the shared sectors. Review the entire table for additional conflicts.
* **Review required** calls for independent inspection of the partition layout. STRATA never repairs the image or substitutes the backup. A readable volume can still be imported after a mismatch. A protective MBR pointing away from block 1, an unsafe primary table or an unreadable volume can stop import. Each array check is limited to 65,536 entries and 16 MiB.
* Timeline JSON and full findings JSON and HTML retain the checks with the disk inventory. CSV records and selected findings keep their existing scope. No partition names, GUID values or raw entry bytes are added to the report. Older GPT reports show partition checks as unavailable. Reinspect the image to run the new checks without changing the old case.

These [UEFI GPT checks](https://uefi.org/specs/UEFI/2.11/05_GUID_Partition_Table_Format.html) cannot authenticate the disk, detect every invalid partition or validate a filesystem. Verify acquisition hashes separately.

### Hash a selected disk range

When importing a disk image, select a volume and enable **Hash selected disk range** to compare partition bytes across different disk layouts or formats. Changing volumes clears the checkbox. The option defaults to off because it adds a sequential read of the entire selected range. Cancel the import to stop the read. Existing cases remain unchanged.

```sh
python -m strata ingest disk.E01 disk.sqlite --volume 2 --hash-disk-range
python -m strata ingest partition.raw partition.sqlite --hash-disk-range
python -m strata compare-disks disk.sqlite partition.sqlite
```

**Evidence coverage** shows the SHA-256, starting byte offset and byte count. The range includes every decoded byte from that offset up to the recorded length, including unallocated space and any partition tail. For standalone filesystems it spans the logical disk. For APFS it covers the container partition shared by the volumes. For shadow copy cases it covers the current base NTFS range before shadow replay. STRATA reads through the image decoder for E01, VMDK and ZIP and retains the physical input hashes separately. A range hash cannot authenticate an acquisition or identify an individual shadow copy or APFS volume.

### Compare saved disk inputs across cases

In **Combined timeline**, add one to seven cases to the current case. Open **Compare disk inputs → Compare saved hashes**. Expand each case letter to check its selected volume, offset in bytes, physical input numbers and SHA-256 values. This read-only comparison uses the saved inventories even when the timeline filters match no rows. It never opens an image or reads notes.

- **Physical inputs** compare each saved SHA-256 and byte count. The report distinguishes a complete ordered match, the same inputs in another order, partial overlap and no overlap. Repeated components count up to the smaller number of occurrences in the two cases. A shared descriptor alone cannot establish that its VMDK extents match.
- **Disk hash** compares the entire raw input, inferred flat VMDK or uncompressed ZIP member. A raw image can match a disk in a ZIP while the physical input hashes differ. No whole-disk hash is inferred from E01 segments or VMDK descriptors.
- **Range hash** compares SHA-256 and byte count when both cases recorded the selected range. A match can occur at different offsets. Review both offsets in the case details. Missing range hashes stay unavailable.
- **GPT checks** appear beside an affected pair even when **Range hash** shows **Matched**. Select a warning to open that case's saved results. A partition table can change outside the selected range. Review the logical disk offsets, checksum mismatches and affected slot counts separately from hash and volume matches. Open **Evidence coverage** in the original case for the full saved checks.
- **Not recorded** means the inventory lacks a GPT report. **Partition checks unavailable** indicates missing layout results in an otherwise passing report. **Invalid GPT metadata** means the saved summary could not be interpreted consistently. Comparison never reopens the image or upgrades an old case. JSON and CSV include each side's GPT status and per-case notices, omitting partition names, identifiers and free text from the inventory.
- **Volume** compares the saved selections for matching disks at the same offset and size. When only range hashes and byte counts match, **Matching volume metadata** indicates that the saved identifiers agree across those ranges. In both comparisons, STRATA compares the NTFS serial, ext4 UUID or APFS volume UUID and slot. It ignores the import selector when deciding whether the selections agree. Two cases can share a disk hash and container range yet show **Different APFS volumes**.
- **Different views** distinguishes a Windows shadow copy from the current volume. For two shadow copies, STRATA compares the store IDs and checks the historical sizes and creation times for a matching ID.
- **Not compared** means neither comparison established a hash and size match. **Unresolved** means required selection data is missing or invalid. **Conflicting metadata** flags contradictions such as the same APFS slot with different UUIDs. Check **Evidence coverage** in each case before correlating events.
- **Unavailable** means the selected cases lack comparable data. Inventories over 4 MiB, inventories over 1,024 physical inputs and malformed component lists are excluded. Check inconsistent byte counts against the original hashes.

```sh
python -m strata compare-disks first.sqlite second.sqlite --format json
python -m strata compare-disks first.sqlite second.sqlite third.sqlite --format csv
```

Case letters follow selection or argument order. CSV and JSON include the selection result, its basis and any recognized APFS slot. Exports omit titles, paths, serial numbers, UUIDs, shadow store IDs and notes. The CSV separates pair comparisons, case context, individual inputs, whole-disk hashes and selected ranges. Keep a separate record of the case order. A match can reflect copied inputs or different volumes on one disk. It cannot establish host identity or a shared acquisition time. STRATA keeps each observation and finding separate.

### Recheck an input after a disk import

In the GUI open **Evidence coverage**, expand the disk image and choose **Verify input 1…** or another numbered input. Select a local copy of that physical file and choose **Compare SHA-256**. For a split E01 or VMDK, check each listed component separately in import order, including any descriptor. The saved names are labels only. A moved or renamed copy works. For ZIP imports, **Verify extracted member…** checks an already extracted disk against the member hash. Use **Verify input 1…** to check the ZIP archive itself.

```sh
python -m strata verify-disk case.sqlite copy.E01 --part 1
python -m strata verify-disk case.sqlite copy.E02 --part 2 --format csv
python -m strata verify-disk zip-case.sqlite extracted.raw --member
python -m strata verify-disk disk.sqlite partition.raw --range
```

For **Verify range copy…** or `--range`, supply a separate raw file containing exactly the saved byte range. The first byte of the copy corresponds to the saved disk offset. STRATA reads the copy from byte zero.

Use a regular file on local storage, outside linked directories. In the GUI supply its full path. The check reads one file without mounting, parsing or extracting it. Different byte counts skip hashing. Otherwise a streamed SHA-256 comparison can take time on large files. Cancelled reads and detected input or case changes produce no report. CSV and JSON include the scope, UTC check time, counts and available hashes, and omit filenames and paths. The CLI exits 0 for a match, 3 for a mismatch, 1 on a verification error and 130 on interruption.

A match relates only to the saved case hash. It cannot authenticate the case, check sibling segments, validate acquisition errors or verify the original media. Preserve independent acquisition hashes. The comparison does not update the case, findings or timelines. In the GUI, export before editing the selection, closing the dialog or starting another disk check.

Disk imports also hash selected allocated executables, libraries, drivers, installers, scripts and archives under Users, Tools, Shares, ProgramData and Windows/Temp. See [the scope and byte limits](strata/filehash.py). The maximum is 64 MiB per file and 2 GiB or 10,000 files per case. **File SHA-256** covers the unnamed data stream of a file at acquisition. **SHA-256 of source** on a snapshot covers the MFT. Earlier file versions can have different contents.

For a disk plus memory exports, use the optional GUI selection or the CLI. Supply a dedicated folder or select files explicitly. For externally supplied process, module and socket observations, first process the capture with [Volatility 3](https://volatility3.readthedocs.io/en/latest/getting-started-windows-tutorial.html).

For new Volatility CSV imports, open **Evidence coverage → Memory observations**. Compare the indexed, oversized, invalid and excluded row counts with the read status for each export. A file can reach the end with partial coverage. Select **Review indexed rows** to filter the case timeline to that source. Open **CSV location** on a record to check its physical lines (starting at 1), byte offset (starting at 0) and byte length including any line ending. These positions refer to the hashed CSV, separate from addresses in memory. Older cases remain unchanged.

The reader indexes logical rows up to 64 KiB, including quoted line breaks. It skips a larger data row only if the strict UTF-8 CSV reader can find its end within 4 MiB and 64 KiB of additional CSV structure and text markers. A malformed record, invalid UTF-8, oversized header or exceeded limit stops the reader. Check the first unprocessed row before interpreting gaps. Warning examples are limited, while the counts cover all processed rows.

Select **Review unresolved clocks** on a memory export to inspect indexed rows with at least one unresolved timestamp. Each row counts once even when several fields failed. This count can include dated rows. For example, a valid process creation time still places a row in UTC when its exit date is invalid. Use **Memory CSV clocks → Unresolved only** in the case timeline or the combined timeline’s **More filters** to compare exports. Clear UTC bounds and select **Dated and undated** to include every match. The filter includes Linux inode clocks, which cannot date an open file.

New imports retain recognizable timestamps with invalid dates, offsets or unsupported precision. An explicit `Unreadable` or `Unparsable` clock is unresolved. Blank and inapplicable fields supply no clock. Other short printable text in a time column is omitted and flagged. A clock field over 64 characters or containing embedded control characters can still invalidate a row. Check the original CSV using the source hash and row location. To recover rows omitted by earlier imports, build a separate case.

Open **CSV timestamps** in a memory record to compare recorded creation, module load and exit values with UTC. Timestamps without a zone or outside the supported UTC range stay unresolved. Windows CSV clocks finer than 100 ns also stay unresolved. STRATA retains the observation and flags the field in coverage. An exit time never dates a process observation. New imports flag an exit earlier than creation after UTC conversion. Compare both recorded clocks in **Programs → Source and verification** before linking a PID to another observation. Clear UTC bounds to see undated rows. The transcript and firewall clock settings do not apply to these CSVs.

In **Relationships** and indicator results, expand **Source and verification** to check the recorded memory clocks, PID, and any lifetime warning. HTML and JSON reports include those fields when present. An owner name in an endpoint row describes the CSV observation. Verify the host and capture separately.

For a Volatility DLL list, search the recorded module name or full path in **Indicators** or **Relationships**. The process name is a separate field. A UNC host in a loader path is a reference only. STRATA does not resolve the address, access the share or count a module as a process start.

Memory network observations label the local and foreign endpoints. Even an established socket leaves the initiator unknown. The arrow in older memory cases also represents endpoint order only. Compare the recorded state and owner against independently timed process records and the direction and action in firewall logs. A matching PID or endpoint alone cannot confirm a connection or a transfer.

STRATA checks selected CSV files against the inspected file metadata through import and again before saving. If a file cannot be opened or its identity changes, the import stops without creating a case. Keep the exports read-only and verify their SHA-256 values in **Evidence coverage**. A malformed CSV can still produce warnings or zero records. Check coverage before drawing conclusions from missing events.

```sh
.venv/bin/python -m strata ingest ./disk.raw ./case.sqlite --volume 3 --memory-dir ./exports --memory-file ws-pslist.csv --memory-file ws-sessions.csv
```

## Import an extracted collection

A FILETIME outside the supported UTC range in an MFT snapshot, USN v2 or v3 record or Recycle Bin metadata is retained as raw decimal ticks with a warning. Check **Evidence coverage** and the record locator. STRATA keeps the remaining fields and continues with the next bounded observation. A damaged journal record length can still prevent safe reading until the next page.

Use a directory of extracted files, preserving profile, volume and Recycle Bin folder context. Only supply artifacts from one volume and one acquisition. The importer rejects duplicate MFTs or journals but cannot independently verify that the remaining artifacts share a volume. It scans recursively by filename and skips symbolic links. Supply the journal's **named $J stream** as a separate file.

```text
evidence/
  $MFT
  $J
  $Recycle.Bin/S-1-5-21-…/$IABC123.pdf
  $Recycle.Bin/S-1-5-21-…/$RABC123.pdf
  Windows/System32/config/SYSTEM
  Windows/System32/config/SOFTWARE
  Windows/System32/Tasks/Northwind/Daily report
  Windows/System32/winevt/Logs/Microsoft-Windows-TaskScheduler%4Operational.evtx
  Windows/AppCompat/Programs/Amcache.hve
  Users/Casey/NTUSER.DAT
  Users/Casey/AppData/Local/Microsoft/Edge/User Data/Default/History
  Users/Casey/AppData/Local/Microsoft/Edge/User Data/Default/History-wal
  Users/Casey/AppData/Roaming/Microsoft/Windows/Recent/
    Budget.lnk
    AutomaticDestinations/example.automaticDestinations-ms
    CustomDestinations/example.customDestinations-ms
```

Subsets are supported. Choose a new case filename outside the input tree. On Windows, replace `.venv/bin/python` with `.\.venv\Scripts\python.exe`.

```sh
.venv/bin/python -m strata ingest ./evidence ./case-001.sqlite
.venv/bin/python -m strata view ./case-001.sqlite
```

The viewer opens SQLite read-only and binds to 127.0.0.1 on an automatically assigned port. Keep the printed URL private. The case database contains sensitive names, paths, timestamps and hashes in plaintext. Ingestion hashes the logical content of each parsed source file. Sparse journal exports can take time to hash. The database does not include full source binaries. Retain your originals. An interrupted import may leave a partial database, so use a fresh output filename for a retry.

## Reading the results

| Input | What is extracted | Limits |
| --- | --- | --- |
| `$MFT`, `$MFT.bin`, `mft.bin` | Non-DOS file names, parent references, allocation state, $SI and $FN timestamps | Starts at record zero. Supports common 1, 2 and 4 KiB records with 512-byte fixups. Metadata appears under undated snapshots. |
| `$J`, `$J.bin`, `$UsnJrnl:$J`, `$UsnJrnl_$J`, `$UsnJrnl.$J` | USN v2 and v3 names, file and parent IDs, times, change flags and offsets | Expects 4 KiB journal pages. Invalid filename bounds or encoding skip that record with a warning. An invalid record length stops parsing until the next page. Unsupported versions generate warnings. One record may combine multiple reasons. |
| [Zone.Identifier](#check-the-origin-of-a-downloaded-file) | Zone, recorded URLs, local references and browser download comparisons | The stream hash refers only to the metadata. No independent timestamp. |
| Firefox `places.sqlite` | Visits, visit types, place IDs, timestamps and supported Windows download destination annotations | Main database only. A destination annotation is undated and can span several visits. |
| `ActivitiesCache.db` | Activity identifiers, types, supported Windows application IDs and start/end clocks | Main database only. No payloads. Synced entries can describe another device. |
| Windows Search `Windows.edb` | SystemIndex_PropertyStore display paths | Decoded text columns only. Compressed properties and newer SQLite layouts are unsupported. |
| BITS `qmgr.db` | Jobs and Files identifiers, blob lengths and digests | ESE inventory only. No job blob reconstruction. Review BITS Client operational events separately. |
| `UsrClass.dat`, NTUSER.DAT | BagMRU key and value locators, bounded Shell items and supported names | Limited drive and file-entry layouts. No inferred navigation time. UsrClass reads the main hive only. |
| SYSTEM | USB and USBSTOR instance keys, current-control-set Shimcache paths and file modification times | Modern 10ts entries only. Enumeration and key times do not prove connection times or launches. |
| `$LogFile`, `$LogFile.bin` | NTFS log sequence numbers, transaction and redo/undo operation metadata | Single-page records with a supported 4 KiB restart layout. No replay or inferred wall clock. |
| Volume Shadow Copy catalog | Store identifiers, volume references and creation times on disk import | Catalog inventory works without native dependencies. In-volume historical imports require optional libvshadow-python. |
| Packet capture | Packet clocks, endpoints, DNS and SMB2 metadata, directional byte totals | Explicit collection folder only. No stream or file reassembly. |
| Recycle Bin `$I` v1/v2 | Original path, size and time sent to the bin | A paired $R name is checked in the same folder only. Available paired regular files up to 256 MiB can be hashed and exported separately. |
| `*.lnk` | Local, UNC, relative and literal environment paths, tracker and target metadata | Limited IDList support for This PC, drive and file entries. ANSI fallback uses Windows-1252. Target times cannot establish when the shortcut was used. |
| Automatic and Custom Jump Lists | Embedded links in OLE streams or by signature in custom files | DestList versions 1, 3, 4 and 6. Entry times describe list modifications. Signature matches require verification. |
| Chromium History, visits (Edge, Chrome) | Visit and URL IDs, URL, title, time, supported source, transition flags, duration and recorded referrer IDs | One selected History view. Check the recovery status and input hashes. Missing or ambiguous URL joins raise warnings. |
| Chromium History, downloads (Edge, Chrome) | Download destination, browser start time and available state, end time, URL chain, referrer, byte counts and browser hash | One selected History view. Check the recovery status and input hashes. Verify completion separately. The browser hash can describe partial content. |
| Task definitions | Windows/System32/Tasks XML with recorded name, principal, action and trigger types, supported daily and weekly schedules, boundaries, repetition, delays, executable paths and COM class IDs | Current configuration only. Arguments and scripts are excluded. |
| SOFTWARE, TaskCache | Separate Tree and Tasks records with original key locators, name, ID, available index and stored hash | A missing peer can reflect incomplete collection or Registry replay. |
| PowerShell_transcript.*.txt | Session headers, host and PID when present, recorded start, command and end markers | Recognized English frames only. Review skipped or incomplete sessions. No transcript body. |
| EVTX | Selected Security and System events including startup, shutdown, computer name and clock changes, Defender, Sysmon, Terminal Services client and server, WinRM, task, WMI and PowerShell events | Provider-aware subset. Out-of-range FILETIMEs raise warnings. An event with an out-of-range creation FILETIME remains undated with its raw ticks. Boot and clock-change details retain affected scalar ticks separately from event creation time. No slack carving. Validate in source XML. |
| Prefetch | SCCA and MAM files up to 16 MiB. Run slots, count and candidate path | No reliable user attribution. Limited slots. An accessed path alone cannot establish execution. |
| Report.wer | [Windows error reports](#compare-windows-error-reports) with event clocks and signature fields | Version 1 APPCRASH and AppHangB1 reports up to 1 MiB |
| PcaAppLaunchDic.txt | Windows 11 application compatibility paths and last recorded times | No complete launch history or user identity. |
| SRUDB.dat | Network Data Usage application, SID, report time and bytes | Main ESE database up to 512 MiB. No log replay, object names or destination. |
| MEGAsync.log | File transfer events and supporting dates | Selected plaintext formats only. Verify inferred time and file identity. |
| Memory capture or firewall log | Complete Windows Firewall TCP and UDP text rows | Explicit memory mode. Fixed offset optional. No process reconstruction from fragments. |
| Windows x64 bitmap dump | Stored and omitted page ranges with bitmap byte and bit citations | Explicit memory mode. Selected type 5 and 6 dumps only. No payload scan. |
| Windows x64 complete dump | Physical page runs, descriptor offsets, file offsets and gaps | Explicit memory mode. Type 1 only. No payload scan or timeline records. |
| Windows minidump | Virtual ranges, descriptor offsets, file offsets and coverage | Explicit memory mode. One supported list. No payload scan or timeline records. |
| Volatility 3 CSV | pslist, psscan, pstree, handles, svcscan, malfind, dlllist, sessions, netstat and netscan observations | Supply explicitly. Process and endpoint times differ from capture time. PID and address reuse require corroboration. |
| `NTUSER.DAT` | [RecentDocs order](#review-recentdocs-order), modern 72-byte UserAssist and per-hive Run and RunOnce entries | Optional transaction replay. Key last-write time is shared across entries. RecentDocs preserves the raw key FILETIME and all seven UTC fractional digits when available. A key write cannot date an individual reference. |
| SYSTEM | [Configured computer names](#compare-configured-names) and TCP/IP name settings in the selected control set | Undated. A shared key last write cannot date a rename. |
| SYSTEM | Services and drivers in the selected control set, start mode, service type, account and supported image or DLL paths | No guessing when Select\\Current is missing or ambiguous. |
| SOFTWARE | [Windows version](#compare-declared-operating-system-versions) from CurrentVersion | Undated product and build declaration. Verify the booted volume separately. |
| SOFTWARE | Machine Run and RunOnce entries and ProfileList SID mappings | Includes supported 32-bit startup keys and optional transaction replay. |
| SYSTEM, BAM and DAM | Classic and State UserSettings in the selected control set, SID, device path or identifier and UTC activity time | Supports 24-byte records. Activity alone cannot establish a precise start time or a complete launch history. |
| Amcache.hve | Modern InventoryApplicationFile entries with recorded path, available metadata and supported FileId SHA-1 | Inventory stays undated in Programs. The key timestamp and PE link date cannot establish a launch. Older layouts are unsupported. |

Disk import looks for machine hives in resolved System32\\config directories, Amcache.hve under Windows\\AppCompat\\Programs and active NTUSER.DAT files by filename. Check the full hive path for copies and alternate installations. Extracted collections use filenames. Independent readers can report the same source hash for a single hive.

To load a browser database on its own, choose **Artifact folder** and point to the directory containing the file named **History**. Keep the profile path for attribution. Image imports discover available History databases through active MFT records. Allow scratch space for private copies of the main file, the adjacent logs and a possible reconstructed view. Check [browser recovery](#compare-browser-history-with-its-transaction-logs) before interpreting a missing row. URLs are inert text. The demo shows a browser download for Travel.pdf, a file record and a Recycle Bin entry. A matching name or path requires corroboration.

## Historical paths

The timeline groups MFT and journal records by **record number plus sequence number**. The displayed name comes from the latest dated observation, or an undated snapshot when no timed entry exists. The resolver starts from allocated MFT directories and walks backward in numeric USN order, tracking parent references through directory renames, moves, creations and deletions. It isolates ambiguous or discontinuous journal intervals. The timeline itself displays timestamps in UTC.

Click a row to see its original name, parent reference, volume-relative path, supporting directory observations and any uncertainty. Search accepts either slash direction. Reconstructed paths start at the NTFS root without assigning a drive letter.

| Label | Interpretation |
| --- | --- |
| Reconstructed | The USN record identifies a root-level name or journal evidence supplies at least one directory. Details flag any ancestors taken from the snapshot. |
| MFT snapshot | The available parent names come from the acquisition snapshot. Earlier names may differ. |
| Partial path | Only a suffix is supported, or the file record was free. Treat the displayed path as tentative. |
| Unresolved | The parent chain or journal order cannot support a path. The original name remains searchable. |

Counts refer to observations, not distinct files. A directory rename can change the path of a child without generating a rename record for the child. Gaps, duplicate USNs, missing rename pairs, hard links and record reuse can limit reconstruction. Earlier STRATA databases still open. Re-import the original evidence into a new case to populate historical paths.

Other records group by path or name and may be separated by source or category. A memory row always stands alone. Separate groups with a common basename appear under **Possible matches**. Same-name records can describe unrelated files. No shortcut or Registry entry by itself establishes that a document was opened, edited or copied by a particular person.

STRATA uses the event’s recorded creation time for EVTX chronology. A text timestamp needs an explicit UTC designator or numeric offset and must be representable at 100 ns precision. Shorter fractions are padded. Extra digits must be zero. If the time is missing, invalid or outside the supported range, the selected observation stays undated. Check its creation status, recorded clock or FILETIME ticks when available, and the warning at the source offset. A clock inside a provider field does not replace the creation time.

Coverage distinguishes missing inputs, parser issues, empty sources and observed records. The time check compares the USN endpoints and the observed record span of each decoded EVTX log. Internal zero-filled pages and non-increasing USNs raise warnings. It cannot detect every gap, prove uninterrupted logging or rule out an event. The viewer reports the first six warnings and total issue count per source.

## Development

```sh
.venv/bin/python -m unittest discover -v
.venv/bin/python -m strata selftest
node --test tests/*.test.js
```

The Linux CI browser job runs the complete Chromium suite separately from the packaged runtimes. To use the same headless browser in a development environment with the project dependencies installed, run

```sh
python -m pip install --only-binary=:all: playwright==1.66.1 greenlet==3.5.6
python -m playwright install --only-shell chromium
STRATA_PLAYWRIGHT_CHROMIUM=1 python -m tests.check_layout
```

For optional browser checks with system Chromium, run `python -m tests.check_layout` in a development environment with the project dependencies, Playwright for Python and Chromium installed. These checks generate a temporary synthetic case, allow only local app requests and inspect the rendered workbench at 320, 390, 1100 and 1440 CSS pixels.

The offline self-test generates synthetic inputs in temporary storage and checks import, historical paths, SQLite integrity and both exports. In the development checkout it also exercises Linux and macOS artifacts, ext4 and APFS structures, flat RAM banners and task exports. It needs no case files. Run `./STRATA --selftest` from the extracted Linux folder or `.\runtime\python.exe -I -B -m strata selftest` from the extracted Windows folder in PowerShell. The Mac packaging script runs the test after relocating the app.

See the [Windows build](packaging/windows/README.md), [Linux build](packaging/linux/README.txt) and [Mac build](macos/README.md) instructions. The launcher at the root of a configured Mac checkout is for development and uses the adjacent virtual environment. Distribute the standalone archives from `dist/`. Run `python packaging/source.py` after building to generate a matching source ZIP, verify app sources inside available packages and refresh checksums. The [release checks](.github/workflows/release-checks.yml) run source tests on three operating systems and exercise the packaged Windows launcher.

The Python standard library supplies SQLite and the local HTTP server. [Dissect NTFS](https://github.com/fox-it/dissect.ntfs) handles MFT structures, [Dissect REGF](https://github.com/fox-it/dissect.regf) handles Registry cells and [olefile](https://github.com/decalage2/olefile) reads Automatic Jump List containers. Other readers are in [readers.py](strata/readers.py). The UI uses plain JavaScript and CSS. No build step is needed.

Format references include Microsoft's [USN_RECORD_V2](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ns-winioctl-usn_record_v2) and libyal's [Recycle Bin format notes](https://github.com/libyal/dtformats/blob/main/documentation/Windows%20Recycle.Bin%20file%20formats.asciidoc).

The disk readers use Dissect Evidence, Volume and Hypervisor. See [image access](strata/images.py), [VMDK mapping](strata/vmdk.py) and [path reconstruction](strata/paths.py). Tests generate small binary fixtures locally. The MVP does not acquire live evidence, carve deleted data or reconstruct every historical directory path. Validate against known-answer collections before operational use.

## License

STRATA is licensed under the GNU Affero General Public License version 3 or any later version (`AGPL-3.0-or-later`). See [LICENSE](LICENSE). Bundled third-party components retain their respective licenses.
