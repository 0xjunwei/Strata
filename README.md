# <img src="strata/static/strata.svg" alt="" width="34"> STRATA

**Digital Forensics Workbench** · Windows, Linux and macOS

STRATA brings filesystem and browser history, Windows event logs, Registry artifacts, network activity and memory observations into a local timeline. Start with an E01, raw disk, VMDK, supported single-disk ZIP or extracted folder. Add Volatility CSV exports for memory analysis. Each case represents one NTFS volume.

[Try the demo](#try-the-demo) · [Browser history](#follow-a-download-through-browser-history) · [Download origin](#check-the-origin-of-a-downloaded-file) · [Compare program evidence](#compare-program-evidence) · [Scheduled tasks](#compare-scheduled-tasks) · [Event coverage](#review-windows-log-coverage) · [Computer names](#review-computer-names) · [Boot activity](#check-boot-activity) · [Logon sessions](#review-logon-sessions) · [Clock changes](#check-clock-changes) · [Follow evidence across cases](#explore-relationships) · [Trace a process](#trace-a-process) · [PID history](#compare-pid-history) · [Compare remote sessions](#compare-remote-sessions) · [Read the Registry](#review-registry-configuration) · [Build from source](#first-time-setup-for-a-new-checkout)

![STRATA file history showing a spreadsheet renamed and later moved with its parent folder in the synthetic case](docs/workbench.png)

This is an early investigative aid. Validate important findings against the original artifacts. Keep your evidence on read-only media, work from a verified copy and use an isolated environment for untrusted files. The parser process has the same permissions as the account running it.

## Run the standalone app

STRATA 0.23.0 includes Python, SQLite and the artifact readers in its standalone packages. Extract the entire archive for your processor. No Python installation, terminal or internet connection is needed to investigate a case. A GitHub source download requires the [checkout setup](#first-time-setup-for-a-new-checkout).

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

In **Case library**, select a case name to review artifact counts and recorded date ranges, then select **Open case**. The date ranges show the earliest and latest observations. Gaps in collection can occur anywhere in between. Cases outside the library directory must be opened before inspection.

The Workbench layout keeps case navigation beside the records. On narrow screens, use **Toggle sidebar** to open the case tools.

On the timeline, select a bar in **Activity · UTC** to filter to that time interval. Both endpoints are inclusive. Select **Previous range** to step back. Undated records are counted separately and are excluded while a time range is applied.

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

Select **Explore demo case** in the case manager. A fresh demo contains 82 synthetic timeline records, including 26 Windows events. The command-line demo also remains available through `python -m strata demo` in the activated environment.

1. Search for `Planning\Budget`. The result shows the more recent name, `Budget Q1.xlsx`. Follow both sides of the file rename under reference `8:3`. The same file later appears under `\Finance` because its parent directory changed names. Search for `Planning` and select `Finance` to examine the directory's rename records.
2. Click a row to inspect it. In **Find a field or value**, type `sha-256` to locate the source digest or `time` to compare timestamps. Clear the search to restore every field. The Mac app has zoom controls under **View**. On Windows and Linux use browser zoom.
3. Open **Possible matches** to review three separate references from a shortcut, Jump List and RecentDocs.
4. Under **Evidence coverage**, enter 12 March 2026 from 08:00 to 10:00 UTC. Both boundaries exceed the observed journal range. Expand a source to see hashes, warnings and counts. Click **View in timeline** to review dated records in that window.
5. In **Case timeline**, choose **Renamed or moved** and apply the filter. The four records show both sides of two renames. Enter `8:3` in **NTFS reference** and apply again to isolate the two spreadsheet records.

## Build a timeline across cases

In the case manager, open the first case. Choose **Combined timeline → Case to add → Add case**. Select two to eight cases in total, including the open one. Review each title and case letter. Open a row to see its source, locator, SHA-256 and details. **Open record in case** returns you to the original case for a bookmark or note.

![Two synthetic cases showing client upload completion records with independent source citations](docs/combined.png)

1. Choose **All records** to look for a common time window or indicator. Try a narrow UTC range, then add an IP address or a literal field fragment. All selected filters must match. Use **Cases and filters** to change the selection.
2. Choose **Saved findings** to assemble reviewed observations across hosts, including your notes. Save individual findings from the original case first. Keep observed facts and hypotheses separate in your notes.
3. **Build timeline** orders timestamps at their stored precision. Ties follow the case selection order and then each local record ID. Undated records appear last and are excluded by either date bound. No time correction or deduplication is applied. Overlapping inputs can repeat the same event.
4. Export CSV or JSON for all matching rows. Preserve the case labels with local record IDs. Review sensitive fields and notes before sharing. Changes to the case or selected notes require a fresh review. Full-case searches and reading case hashes from large external disks can take time.

When investigating remote access, start with a process and its network record on the client. Compare the destination address with server-side authentication, reconnect and disconnect events. A process start on its own cannot prove a successful logon. Keep identifiers scoped to their host, source and boot interval.

## Check shortcuts and Jump Lists

Open **Case timeline → Shortcuts & Jump Lists**. In the demo choose the shortcut to `Budget Q1.xlsx`, then **Find related links**. Two rows share the tracker pair. Three name the same machine. Compare the volume and file IDs together. Machine names, drive serials and share names alone cannot establish file identity, movement or a responsible person.

![Synthetic shortcut with tracker pair, machine and volume comparisons](docs/links.png)

- Review recorded paths, target timestamps, volume information, arguments and icon location. Inspect the UNC host even if the main target is local. A remote icon reference alone cannot establish network access. Paths are inert and environment variables remain literal.
- The [Shell Link header](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-shllink/c3376b21-0931-45e4-b2fc-a48ac0e60d15) describes the target. Compare the low 32 bits of size carefully. The [tracker block](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-shllink/df8e3748-fba5-4524-968a-f72be06d71fc) stores machine and object references. A file-table reference in a shell item requires independent volume validation.
- For automatic Jump Lists, compare the hexadecimal OLE stream name and the decimal DestList entry number. The parser accepts versions 1, 3, 4 and 6. See [entry framing](https://github.com/EricZimmerman/JumpList/blob/master/JumpList/Automatic/DestList.cs) and [entry fields](https://github.com/EricZimmerman/JumpList/blob/master/JumpList/Automatic/DestListEntry.cs). An entry modification dates the list update. It cannot prove a user opened the file. Conflicting paths stay separate, and the timestamp stays with the index path. Inspect missing links, duplicates and warnings in **Evidence coverage**.
- Validate independently with LECmd and JLECmd on working copies. Compare exact source hashes, stream names, entry numbers, times, path fields and the reported interaction count. Tool versions can differ in how they interpret incomplete entries.

## Check client transfer logs

Supply a `MEGAsync.log` file in an evidence folder or select an NTFS image. Choose **Cloud transfers** to compare starts, finishes and explicit file completions. **Completed uploads** selects explicit file completion messages only. In the demo, open the completion for `Minutes.docx`. Its details retain the later client callback without counting a second upload.

The supported log format records a partial clock. STRATA assigns a UTC year only when two distinct SDK node timestamps corroborate a single year for the same date in that log segment, within 120 seconds of their respective response clocks. Inspect **Recorded time**, **Time basis** and **Year evidence**. An inferred time can still be wrong. Unresolved clocks stay undated. A client completion does not establish the destination account, remote retention or exact file contents. Compare local staging, hashes and independent server records.

## Check firewall fragments in memory

Choose **New case → Memory capture** for a flat capture or a Windows firewall log. The direct reader scans for complete, delimited ASCII TCP and UDP allow/drop records in the supported 17- and 18-field layouts. It preserves raw offsets, record hashes and duplicate occurrences. Other protocols, compressed regions, partial records and arbitrary memory structures are outside its scope. A recovered line alone cannot identify the originating file. Review [Windows firewall logging settings](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/configure-logging) and the source computer's clock.

![Creating a memory case with an optional UTC offset and same-host Volatility exports](docs/firewall.png)

Leave **Firewall log UTC offset** empty to preserve wall times as undated. Set one fixed offset only after establishing it applies to the interval. Compare both addresses, both ports and the protocol with an independent socket observation. Then check the PID, process lifetime and load time from the same capture. Use **Combined timeline** to compare these records to the disk case. Avoid importing the same memory exports twice.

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

In **New case**, inspect an artifact folder or disk image. Choose the **Browser history** setting for this import.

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

## Check the origin of a downloaded file

In a fresh demo choose **Evidence coverage → Zone.Identifier → Review in timeline**. Open `Travel.pdf` and select **Compare browser downloads**. The stream's `HostUrl` agrees with the recorded URL, and its `ReferrerUrl` agrees with the browser tab. The MFT snapshot places the file at `\Travel.pdf` while the browser recorded `C:\Documents\Travel.pdf`. Check the NTFS reference, other names and journal activity before explaining that difference. Open the candidate and choose **Compare zone streams** to check the reverse direction.

![Synthetic stream and download with matching URLs and different paths](docs/origins.png)

- **Read the zone.** In **Case timeline** select **Zone identifier**, choose a Zone ID and clear the date filters. These snapshots have no download time. The [Windows stream](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/6e3f7352-d11c-4d76-8c39-2516a9df36e8) records an assigned [security zone](https://learn.microsoft.com/en-us/previous-versions/windows/internet-explorer/ie-developer/platform-apis/ms537175(v=vs.85)). A file can lose or acquire this metadata. A zone alone establishes neither origin nor execution.
- **Compare the fields.** STRATA compares literal HTTP(S) HostUrl values with the recorded download URL and redirect chain. A matching tab or referrer URL alone cannot identify a download. A matching filename alone is a weak lead. Snapshot and browser paths are compared case-insensitively below the drive letter. An exact local drive path in ReferrerUrl can also point to a different downloaded file such as an archive. This separate local path reference does not establish extraction. The review checks up to 50,000 counterpart rows or 32 MiB of selected fields within the case, shows up to 24 candidates and flags limits or unusable rows.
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
5. Open **Coverage** before interpreting missing results. Check artifact warnings, partial replay and omitted records. A UTC range includes both boundary seconds and hides undated rows. CSV and JSON export all filtered observations, including case row IDs, source paths, locators and source SHA-256 digests. A source digest identifies the artifact supplying the record.

For an independent check on Windows, work from copies with [Eric Zimmerman's tools](https://ericzimmerman.github.io/). Compare event record IDs in EvtxECmd, Prefetch slots in PECmd, file inventory in AmcacheParser and SID-specific values in Registry Explorer. Match the hive replay setting and UTC display before comparing outputs in Timeline Explorer.

Cases created before 0.10 can review existing records using a temporary in-memory index rebuilt for each query. Import the originals into a fresh case for the persistent index and new BAM, DAM and Amcache readers. Opening a case leaves its existing index unchanged.

## Follow a process across sources

Expand **Windows events, PID, account, IP address and record details** in **Case timeline** or **More filters** in **Combined timeline**. Enter a **Process ID**. In the demo, try `3280` or `0xcd0`. Open a record to inspect the source field. On supported records, **Find PID** returns to the case timeline. Compare the computer, boot, time window and process start before linking records. A PID can be reused even during one boot.

- The filter checks specific fields including the child in Security 4688, the process in supported Sysmon events, the event writer in PowerShell 4103/4104, a recorded Defender resource PID and the transcript host. It also checks supported memory observations and firewall lines. It does not search arbitrary numbers in text. Windows-only filters can hide the other sources.
- Choose **PowerShell transcript markers** to inspect framed session headers and recorded command and end times. The transcript reader omits arguments, command text and output even when process command lines are enabled for event logs. Printed output could imitate a marker. Confirm details in the original file and compare the log records.
- For Defender, compare the detection and action with the resource, threat ID, user and result. Event 1009 records a successful restore and 1010 a failed restore. Inspect both sides of 5007 for a change to an exclusion or setting. Check for removal later. A nearby setting change alone cannot establish who made it. See the [Defender event reference](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus).

Import the original evidence into a fresh case for the new fields. Reopening an older case preserves its original records. Selecting both imports in a combined timeline can count the same evidence twice.

### Interpret PowerShell transcript times

In **New case**, inspect an artifact folder or choose an NTFS volume from a disk image. Under **PowerShell transcript times**, choose one interpretation for that source. Changing the source or volume clears the choice.

- **Keep undated** is the default. STRATA preserves wall times without placing them in UTC order.
- **Fixed UTC offset** applies one signed offset to every marker, for example `--transcript-offset=-03:00`. Use this only when it applies throughout the collection.
- **IANA time zone** uses the source zone you specify, for example `America/New_York`. Supply an exact, case-sensitive name. STRATA applies the historical rules independently to each start, command marker and end, even within one session. Separate sources with different zones into different cases.

```sh
python -m strata ingest ./collection ./seasonal.sqlite --transcript-zone America/New_York
```

Each row keeps the recorded second, session and frame offsets, line, source SHA-256 and time basis. Zeros after the second in UTC timestamps are storage padding. Open **Local clock and frame** for the selected zone, rule version and applied offset. A repeated local time has two possible UTC instants, each with its offset. A skipped time has none. Both stay as single undated observations with warnings in **Evidence coverage**. Clear UTC bounds to include them in timelines and exports. Check linked records independently before drawing conclusions about a host or process.

New builds read the pinned [tzdata](https://pypi.org/project/tzdata/) package offline on Windows, Linux and macOS. They never use the examiner’s timezone or system zone database. An unknown name or missing rule data stops a named-zone import before case creation. Correct the name, restore the complete package or import undated. Fixed offsets and undated imports work without the rule data. Installing updated rules does not reinterpret an existing case.

## Compare scheduled tasks

**Scheduled tasks** groups evidence by the full task name, ignoring case. One computer can reuse a task name. Several computers in a collection can use the same name. Use the group to find records worth reading together, then verify the computer and instance. Check full artifact paths for copies or alternate installations such as `Windows.old` before associating definitions with logs.

![A synthetic Daily report definition, two TaskCache keys and its logged activity](docs/tasks.png)

1. In a fresh demo, search **Scheduled tasks** for `report.exe`. Open `\Northwind\Daily report`. The XML file shows the configured program, principal, trigger type and explicit settings. **Compare program evidence** opens its entry in **Programs**. The current file cannot tell you which version was present during an earlier run.
2. Compare **TaskCache · Tree** with **TaskCache · Tasks**. STRATA pairs the [Registry mappings](https://winreg-kb.readthedocs.io/en/latest/sources/system-keys/Task-scheduler.html) only when the path and GUID agree in the same SOFTWARE source. The last-write time belongs to the key. A stored TaskCache hash is separate from the digest of the source hive.
3. In the event list, choose **Follow instance** on a task start or completion. The demo narrows to three records sharing the task name, host and instance GUID. The instance GUID is distinct from the registered task ID. A task start counts Scheduler event 100. Check action events, result codes and process creation records before describing the outcome.
4. Return to **Task names** and select **Task file only**. The demo has a disabled entry with no matching logs or Registry keys. **Event logs only** reverses the question. **Unpaired Registry keys** shows missing counterparts, including incomplete IDs. **Conflicting names or IDs** includes conflicting URI and file paths, multiple names for one GUID, or different IDs for one path in the same hive. No mismatch alone establishes tampering.
5. **Coverage** shows the whole case and flags parser or replay limits. Search selects groups and preserves all their supporting records. Once inside a group, filter by source or instance to narrow the export. CSV and JSON include all pages, with original locators, case IDs, source SHA-256 and selected artifact fields. In **Case timeline**, choose **Scheduled tasks** to apply a UTC window. Time filters exclude configuration snapshots.

Under **Configured triggers**, read each trigger separately. The demo repeats every hour for eight hours after logon. Random delay is a window for postponement. It does not set a repeat interval. Boundaries without an explicit zone remain local. Compare the configuration with Scheduler 107 (schedule request), 110 (user request), 129 (process) and 200 (action start). A user request alone cannot establish manual interaction. No events are generated from predicted times.

**Independent check on Windows.** Inspect a verified copy of the [task XML](https://learn.microsoft.com/en-us/windows/win32/taskschd/task-scheduler-schema) as plain text. In Registry Explorer, follow the matching Tree ID to its Tasks key under `Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache`. Compare the same hive view and replay status. Use EvtxECmd and Timeline Explorer to check TaskScheduler Operational and [Security audit records](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4698) against STRATA's record IDs, computer and UTC times. A Security subject and the configured task principal can differ.

**Scope.** Reimport evidence in 0.11 or later for task definitions and TaskCache. Older cases can still review their retained Windows events through a temporary index. Preserve the `Windows/System32/Tasks` directory structure for extracted files. Standalone XML exports from other directories, legacy binary jobs, binary Registry action or trigger blobs, and deleted task files are outside this reader. The XML reader limits each file to 1 MiB, omits arguments and free-text descriptions, and rejects document types and external entities. Trigger types describe the configured mechanism. STRATA does not calculate the next run time.

### Compare a scheduled process

1. In **Scheduled tasks**, choose **Process creation recorded** and open the daily report. Open **Compare process records** on event 129. In the demo, the Scheduler records PID 3280 and Security records the same child PID as `0xcd0` 21 milliseconds earlier. Check each record's source, timestamp and executable.
2. Review the signed time difference. A negative value means the process record precedes the Scheduler event. The comparison looks for the same computer name and child PID within three seconds on either side, using [Sysmon 1](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#event-id-1-process-creation) or the new process ID in [Security 4688](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4688). A matching absolute path adds support. Reused PIDs, clock differences and duplicate logs can mislead. Open the candidate to inspect it independently.
3. In **Programs**, compare the Task XML, Scheduler 129 and Security entries for `report.exe`. The first describes configuration. The other two can describe a single process start. None establishes the outcome of a later action.
4. Return to **Scheduled tasks** and select **Start or action failure**. The demo also includes a later launch failure with a different instance GUID. Failure counts include events 101, 103, 202 and 203. One attempted run may produce multiple failure events.

The [Task Scheduler event templates](https://github.com/repnz/etw-providers-docs/blob/master/Manifests-Win10-18990/Microsoft-Windows-TaskScheduler.xml#L377-L546) distinguish the child PID from the event writer and engine PIDs. Event 129 has no task instance GUID. **Follow instance** therefore excludes it. For queued requests, the queued and running GUIDs can be followed separately. If the full task path is unusable, inspect the timeline directly.

The comparison scans up to 50,000 nearby timeline rows and 16 MiB of process metadata, returning up to 50 candidates. Check any limit or skipped-record notices. Missing process evidence cannot rule out a run. Reimport in 0.12 or later for expanded task events, including triggers, queueing, process creation, interruption and failure observations.

## Review Registry configuration

Open **Registry** in the demo. For a real investigation, import a disk or an extracted collection with the original hive filenames. Cases indexed before 0.8 still open. Import the original evidence into a new case to populate this view. Reopening an older index cannot recover missing fields.

![Compare a synthetic service configuration with its main hive](docs/registry.png)

1. **Startup** lists [Run and RunOnce](https://learn.microsoft.com/en-us/windows/win32/setupapi/run-and-runonce-registry-keys) entries. Choose **User** and check the path of the source hive. Reset, then search for "ExampleMonitor" in the demo. Open the row, choose **Explore links** and compare the configured image path with other artifacts. A configured value alone cannot establish a launch.
2. **Services & drivers** shows [service parameters](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/hklm-system-currentcontrolset-services-registry-tree) under the control set selected by SYSTEM. Filter by **Automatic** or search for "ExampleService". A service name can match a Windows event in the same case even if the hive lacks a computer name. Verify the host, image path and timestamps independently. An installation event and a service start answer different questions.
3. **Profiles** maps recorded profile paths to SIDs. Open a mapping and follow the SID to a target SID in a Security event if available. Check the field role and logon outcome. A folder name cannot identify the person at a keyboard.
4. **Order by → Latest key change** uses the [Registry key last-write time](https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regqueryinfokeyw). Multiple values can share the same timestamp. The case timeline and exports keep these observations undated and preserve the key time in the record details. Time filters exclude undated records. CSV and JSON export the entire filtered selection, including each source locator and hive SHA-256.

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
3. Use **Compare another case** to attach a second index. Choose a case tab to search it. File hashes, account names, SIDs, hostnames, IP addresses, TCP endpoints, names and paths can span cases. Process GUIDs, logon IDs and activity IDs require the same case and recorded computer. NTFS references, task names and service names stay in one case. A PID alone never links processes.
4. Click an earlier step to branch from it. **Path report** and **Export JSON** preserve the selected records, field roles and source citations in review order. Verify the timestamps separately. Export before leaving the case or starting a new path. The current path lives in memory and holds up to 24 records.

Matching values are leads. An address can be shared, a name reused, or a browser hash computed on partial data. A match cannot establish transfer direction or prove that two machines shared one session. STRATA checks only supported indexed fields. Searches above 200,000 matching rows stop and ask for a more specific field. Review coverage and source warnings before interpreting an empty result.

## Review Windows log coverage

**What did STRATA leave out of the timeline?** Open **Evidence coverage → Windows log coverage** and choose a log. The source number distinguishes copies even when their filenames and record numbers match.

![Event ID breakdown of a synthetic Task Scheduler Operational log](docs/log-coverage.png)

1. In a fresh demo, select the TaskScheduler Operational log. Seven records were decoded and six were indexed. Choose **Outside timeline** to find event 411. The row gives the provider, record number and observed time. STRATA retains a count and locator for this event type without importing the event payload.
2. Reset and open event **129**. The timeline is scoped to the selected source, provider and event ID. Additional time, account and other filters narrow this selection. **Back to coverage** returns to the same breakdown. **All logs** removes the source and provider restrictions while keeping the other filters. **Reset** clears everything.
3. Compare the original EVTX record number, provider, computer and UTC time in a separate reader. Use **Source and verification** to check the path, SHA-256, parser version and warnings. CSV and JSON export the matching provider and ID groups across all pages. Timeline exports contain the actual indexed records.

The breakdown covers the entire source. The investigation window above it only checks time boundaries. First and last observations cannot establish continuous coverage. Counts exclude unreadable records and logs that were never collected. The reader groups up to 4,096 distinct provider and event ID pairs per source. It counts invalid and excess pairs separately. For an older index, STRATA shows the retained rows by ID and leaves unknown per-ID counts blank. Reimport the evidence into a new case to measure omissions.

## Review computer names

A case can contain several computer names. Start with **Computer names** to see which logs recorded each spelling. Open **Name changes** to review [System EventLog 6011](https://github.com/microsoft/win32metadata/blob/main/generation/WinSDK/RecompiledIdlHeaders/shared/netevent.h#L1773-L1779). STRATA keeps both reported labels separate from the event header.

![Recorded computer names and log coverage in a synthetic case](docs/hosts.png)

1. In a fresh demo, review the three logs for `demo.invalid`. Compare decoded and indexed counts. Expand a source to inspect its path and SHA-256. The first and last times and the lowest and highest record numbers are independent bounds. They cannot establish continuous collection.
2. Choose **Name changes**. Search for `DEMO-OLD` and open record 209. The event reports a change to `DEMO`. Its Computer field reads `demo.invalid`. Check all three fields in the original log. [EvtxECmd’s 6011 map](https://github.com/EricZimmerman/evtx/blob/master/evtx/Maps/System_EventLog_6011.map) is useful for a separate comparison.
3. **View timeline** selects indexed Windows events across logs for the full recorded Computer value. The filter ignores ASCII letter case and preserves DNS suffixes. The search on **Computer names** instead finds substrings. CSV and JSON cover the selected view and search across pages.

Verify a proposed identity link with acquisition records and independent host artifacts. A computer name can be reused or abbreviated. STRATA never joins two names by prefix. It retains both payload labels only when a two-position array contains valid single labels. Inspect the original event if either is unavailable.

Import the original logs into a new case for this view. Each log retains up to 1,024 distinct computer names, with missing and excess names counted separately from the displayed rows. Each view scans up to 50,000 rows or 32 MiB before filtering. Check any warnings before interpreting empty or partial results.

## Check boot activity

**Could the same logon ID belong to two sessions?** In **Case timeline**, open a Windows logon and choose **Check boot activity**. Compare the nearest earlier and later startup or shutdown observations for its exact recorded computer name. A missing or tied timestamp can leave either side unknown.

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

Use a new import for cases indexed before 0.15. Existing cases stay readable. Check **Evidence coverage** for omissions. The review reads up to 50,000 boot observations or 32 MiB before filtering. If the limit is exceeded, review a smaller set of logs.

## Review logon sessions

**Did the session end?** Open **Logon sessions** in a fresh demo. STRATA groups observations by recorded computer, logon ID and available startup markers. Inspect each field’s role before attributing activity to an account.

![Logon session evidence from the synthetic case](docs/sessions.png)

1. Choose **Start and end** and open Casey’s group. Security record 40 shows a [network logon (4624, type 3)](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624). Record 43 marks the [end of that session (4634)](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4634).
2. Inspect record 42. In this [process creation event (4688)](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4688), SYSTEM is the creator and Casey is the target. The same record can appear in two groups. Count the process creation once.
3. Close the record, choose **Back to results → No end record** and open Morgan’s group. Records 54 and 55 show a [disconnect](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4779) and [reconnection](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4778). Record 56 shows [logoff initiation (4647)](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4647). Without a matching 4634, the end time remains unknown.

CSV and JSON export all matching groups across pages. Open a group before exporting to include its individual observations and source citations. Missing startup records can hide logon ID reuse. Check account SIDs, source logs and clock changes. These records alone cannot identify the person using an account.

If your case predates 0.16, reimport the original logs into a new case. If the import exceeds 500,000 candidate events or 512 MiB of combined event details, STRATA shows a notice and leaves session review unavailable. Try a smaller set of logs.

## Check clock changes

When two records appear out of order, open **Clock changes** before drawing conclusions about their sequence. Each row separates the time Windows logged the event from the clock values before and after the change.

![A synthetic clock adjustment recorded in two logs](docs/clock.png)

1. Open a fresh demo. Set **Direction** to **Backward** and **Minimum size (s)** to `1`. Select Security record 52. Check the computer, event provider, original record ID and source hash.
2. Open the linked Kernel-General record 210. Both report the same five-minute change on the same computer. The two event creation times differ by one millisecond. Keep both citations when describing this possible single adjustment.
3. Select **View interval in timeline**. The timeline includes all case activity from the earlier reading through the later reading, including both whole seconds. Review the source and host on each record. A backward step can make a local clock reading occur twice. A forward step can leave a gap. The timeline preserves the original timestamps.
4. Return to **Clock changes**, reset the filters and select **Forward**. The System log also shows a 125 ms change with no matching Security record in this demo. Check log coverage before interpreting a missing counterpart.

STRATA compares [Security 4616](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4616) from the Security Auditing provider and [Kernel-General 1](https://github.com/repnz/etw-providers-docs/blob/master/Manifests-Win10-18990/Microsoft-Windows-Kernel-General.xml) from the System channel. It subtracts the old UTC reading from the new one using integer 100 ns ticks. The threshold applies to absolute size. Missing or invalid readings produce **Unknown**. An event can report identical readings.

A link requires a recorded computer name that matches without regard to case, identical old and new UTC readings, and a different provider. Matching rows remain separate. Each row links up to three counterparts and reports the total. Copies, reused computer names and repeated readings can be misleading. Establishing an offset between hosts requires independent evidence, such as a timestamp from a separately synchronized system. A clock change alone cannot establish tampering.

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
| Privilege changes | Linked logons for one identity, special privileges and a parent-child process transition. Legitimate elevation can produce the same sequence. Consent and bypass method remain open questions. |
| Tasks, services and alerts | Task definitions and action starts, unusual service installations and associated process or failure records, and recorded Defender classifications and responses. The task check omits common platform and updater names. The service check concentrates on shell and atypical paths. Search the full indexed events separately. |
| Collection and execution | Three distinct non-archive writes followed by an archive write in the same directory within five minutes, with a shared process identity. Also review remote-thread events, security process access and process tampering records. Backup software and management agents can trigger these checks. |
| Staging and transfers | Selected Windows database and dump names or paired registry hive names in unusual locations. A dated placement can be paired with a later SRUM row within one hour, at least 10 MiB sent and more sent than received. These are review thresholds. File content, destination and receipt require independent evidence. |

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

Types include `filename`, `path`, `sha256`, `ip`, `tcp`, `domain`, `account`, `task`, `service` and `registry`. Use explicit types for bare account names, domains, tasks and services. Use brackets around IPv6 addresses in TCP endpoints. Paths are exact after slash and case normalization. A volume-relative path does not imply a drive letter. Headered lists support optional **Assessment** or **Label** text. The limit is 128 input rows before deduplication and 128 KiB. Labels come from the list, never from evidence.

The app retains the latest completed result for each review tool in memory. A new scan of that type replaces it. Export HTML or JSON before switching cases. Indicator reports include complete counts and up to 25 example records per indicator and case. Treat both report types as sensitive. Desktop review endpoints are disabled on the standalone `view` server. From a checkout, equivalent read-only commands are available.

```sh
python -m strata leads ./primary.sqlite --format html > review.html
python -m strata indicators ./primary.sqlite ./observables.csv --peer ./second.sqlite > matches.json
```

## Trace a process

Both **Processes** and **Connections** use the Windows events already indexed in a case. If an older import lacks fields such as process or activity GUIDs, re-import the original evidence into a new case and keep the earlier database and notes.

1. Open **Processes** and choose a **Computer**. The tree uses Sysmon process creation (event 1) and network connection (event 3) records with a recorded computer name. You can also open a Sysmon event 1 in **Case timeline** and choose **Show process tree** in **Record details**.
2. Search by executable path, account, process GUID, decimal PID, or a linked source IP, destination IP or destination hostname. A digits-only query matches the exact PID. **With connections** restricts the results to processes with linked network events.
3. Select a process. Follow the **Ancestor chain** or **Direct children** to examine another process. **Open event 1** shows the creation record. Select a row in **Network activity** to inspect the underlying event 3. Check the computer, process GUID, time, endpoints, source hash and record ID. A connection alone cannot establish a file transfer.
4. Expand **Unlinked network records on this computer** when present. This list covers the selected computer independently of the search. Check the reported reason and **Evidence coverage** before drawing conclusions from missing links.

STRATA matches a parent GUID or connection's process GUID to one process creation on the same computer. Missing, invalid or duplicated GUIDs and conflicting PIDs leave the link unresolved. STRATA removes cyclic parent links. A recorded parent path or reused PID alone cannot establish ancestry. The tree shows up to 24 ancestors at once. Select the oldest visible ancestor to continue.

The [process reader](strata/lineage.py) warns when the view is partial. It scans up to 500,000 indexed Windows events, prioritizing logs named for Sysmon in larger cases. Additional limits include 50,000 candidate rows and 256 computers. Treat links in a partial view as provisional because an omitted record can change which GUIDs are unique.

## Compare PID history

In **Processes → PID history**, enter the exact recorded computer name and a decimal or hexadecimal PID. You can also choose **Compare PID history** in a supported record, or compare the selected process in the tree. STRATA keeps every matching record in the case visible across startup intervals. Different Sysmon start GUIDs flag possible reuse.

1. Try **3280** on **demo.invalid** in a fresh demo. Security 4688 records the new process as `0xcd0`. Task Scheduler 129 records `3280`. Open the task record and choose **Compare PID history**. The Security event is 0.021 seconds earlier. The matching path and short interval support a possible link.
2. Compare signed differences from the selected event, the earlier recorded startup, image, account role and process GUID. Times are logged UTC. The Sysmon payload time appears separately. Missing startup events can conceal a reboot. Check **Clock changes** before interpreting the order.
3. Open the individual record for the original fields, or expand **Source** for the log and its SHA-256. CSV and JSON include every matching row across pages. The review reads the current case without modifying the index. Reimport older evidence into a new case if required fields are missing.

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

The tolerance applies to the two events in the middle column. Supporting evidence can occur outside that interval. A pair must be the sole eligible match in both directions within this comparison. Competing candidates remain ambiguous. STRATA skips pairs whose computer names have the same first DNS label.

| Protocol | Client → server events | Supporting records to verify |
| --- | --- | --- |
| RDP | Client 1025 → LocalSessionManager 21 (logon) or 25 (reconnection) | Find a client target event 1024 or 1102 in the preceding 120 seconds with the same activity ID and PID. Check outbound Sysmon 3 within ±5 seconds for that PID, TCP 3389, a single matching destination IP and the client address observed by the server. Separate outbound traffic on the server within ±24 hours supports its IP association. Event 1149 can add authentication context. |
| WinRM | Client 6 → server 91 | Within ±10 seconds of the server event, link its PID to a Sysmon 1 creation of `wsmprovhost.exe`. Match the process logon ID, shell SID and account to Security 4624 type 3. Confirm the source IP appears in outbound Sysmon traffic on the client within ±1 hour of event 6. A correlated credential attempt and service ticket, or a DNS query, can add context. |

Separate traffic can precede or follow the session. Check clock differences, shared or reassigned addresses and short-name collisions. WinRM event 6 alone cannot identify a destination. A match cannot establish the human operator, authorization or commands run. Missing events, nonstandard ports and competing sessions can leave real activity unmatched. See the [comparison rules](strata/connections.py) for the exact conditions and processing limits.

### Compare from the command line

Use two distinct evidence databases without symbolic links. Supply the client first and the server second. The command writes JSON to standard output by default. `--format html` writes a self-contained report. Choose a fresh output filename for each run because shell redirection can replace an existing file.

```sh
.venv/bin/python -m strata compare ./client.sqlite ./server.sqlite --window 3 > ./sessions.json
.venv/bin/python -m strata compare ./client.sqlite ./server.sqlite --window 3 --format html > ./sessions.html
```

`--window` accepts whole seconds from 1 through 60. Increasing it can produce more ambiguous candidates. Record the case identities, STRATA version, direction and tolerance with your results. Comparisons stop at processing limits, including 50,000 relevant records per case, 1,000 client events used as time anchors and 5,000 candidate pair checks. Narrow the tolerance for competing sessions or build separate cases from smaller, documented collections.

## Review and export a timeline

**Case timeline** combines all artifact families. Search for the path present at each observation, or filter by NTFS record and sequence number to follow the same file across names. The path filter accepts either slash direction. Use **Filter & export** in a file history to start from a single group. A path-only group may include different files with the same name or location.

Select a record to inspect its source hash and locator. **View ±5 minutes** opens a new case-wide window around the selected second, clearing prior filters. **Open file history** pivots from a timeline record to its group. Use **Reset** to clear all filters. UTC ranges include the entire first and last seconds. Setting either time boundary excludes undated references and snapshots.

Both export buttons include all matching records, across all pages. Allow the download to finish before quitting.

* **CSV** includes UTC timestamps, paths, observations, group IDs, record locators, source SHA-256 hashes and parser details. It uses UTF-8 with a byte order mark. Potential spreadsheet formulas are prefixed with an apostrophe. Import columns as text to preserve timestamps and identifiers.
* **JSON** preserves original strings and structured record details. It also includes the STRATA version, export time, applied filters and the complete case summary, including sources and parser warnings outside the filtered results. Use it when exact values matter.

Exports and databases contain sensitive names and paths in plaintext. Keep them with the case. Local record IDs refer to that database. Refer back to source hashes and locators when validating findings.

## Save a finding

In the case manager, open a case and choose a record. **Bookmark or add note** keeps a record with an optional investigator note. **Findings** lets you revise the note, remove the bookmark or export a printable standalone HTML report and JSON. Reports distinguish the recorded observation from commentary, include case and source hashes and summarize coverage limitations. Reports may disclose sensitive paths and other metadata.

STRATA hashes the case database on first notebook access. A library stores notes and record IDs in `.findings.sqlite` separately from the read-only case. Treat this plaintext file as sensitive. It contains the notes for **all cases in that library**. Identical database copies share notes within that library. A changed database has a different digest. Keep the library notebook with your case backups and export only the intended findings for review. The demo uses a separate temporary notebook. Each database supports up to 500 findings with 4,000 characters per note.

## Connecting an AI client

**Verify Zero Data Retention (ZDR) and your authority to disclose the evidence before sharing.** STRATA cannot verify the provider’s retention, account settings, residency, model routing or client logs. A subscription, API key or local endpoint alone guarantees none of these. If ZDR is required and cannot be confirmed for this exact workflow, keep the case offline. OpenAI describes [API data controls](https://developers.openai.com/api/docs/guides/your-data) separately from [Codex account access](https://developers.openai.com/codex/auth/). Review the [Claude Code data usage and retention guide](https://code.claude.com/docs/en/data-usage) for its client and service settings.

AI review is optional. Opening or importing a case does not contact any provider. The CLI read-only viewer exposes no assistant endpoints. To try the feature in the case manager, start with **Explore demo case**.

1. Select **AI review** to start with coverage totals. Alternatively, filter **Case timeline** and choose **Review with AI**, or choose that action on one record. You can also select saved findings. Investigator notes and case titles stay out of the evidence fields.
2. Review the preview. A timeline selection contains only the current page. A findings selection includes up to the first 75 saved records in chronological order. Each preview has a 96 KiB size limit. Narrow the selection if needed. **Include full file paths** and **Include sources and raw details** start off. Details can expose usernames, paths, private URLs or tokens even when full paths are otherwise excluded. Filenames and timestamps can themselves be sensitive.
3. Inspect the exact evidence JSON. Confirm permission to disclose it only after reviewing retention requirements. Treat evidence as untrusted input. Text from an artifact can try to misdirect a model. Verify every inference and record citation independently.

### Use an existing Codex or Claude Code login

Choose **Codex**, **Claude Code** or **Other MCP client** and create a 15-minute link. STRATA serves a frozen read-only selection through the [Model Context Protocol](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports) on the same computer. STRATA never handles your subscription token. You ask questions inside your signed-in client, subject to that client’s account permissions and usage limits.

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

STRATA checks for standalone NTFS and MBR or GPT partitions. It reads the selected MFT, the named USN stream when available and supported secondary artifacts found in allocated file records. It skips reparse points and does not attempt BitLocker decryption. Retain all original components. The disk is never mounted and the viewer does not send it anywhere.

**Evidence coverage** records the image format, partition offset, volume size, NTFS serial and SHA-256 of each physical input, including descriptors and segments. Artifact hashes cover their logical streams. These hashes identify the files read. Use independent acquisition verification for original media hashes, EWF checksums and acquisition errors. Hashing an entire disk or a logically large sparse journal can take time. Allow working space for the SQLite indexes and temporary files.

Disk imports also hash selected allocated executables, libraries, drivers, installers, scripts and archives under Users, Tools, Shares, ProgramData and Windows/Temp. See [the scope and byte limits](strata/filehash.py). The maximum is 64 MiB per file and 2 GiB or 10,000 files per case. **File SHA-256** covers the unnamed data stream of a file at acquisition. **SHA-256 of source** on a snapshot covers the MFT. Earlier file versions can have different contents.

For a disk plus memory exports, use the optional GUI selection or the CLI. Supply a dedicated folder or select files explicitly. For process, module and socket observations, first process the capture with [Volatility 3](https://volatility3.readthedocs.io/en/latest/getting-started-windows-tutorial.html).

Open **CSV timestamps** in a memory record to compare recorded creation, module load and exit values with UTC. A timestamp without a zone, outside the supported Windows UTC range or finer than 100 ns stays unresolved. STRATA retains the observation and flags the field in coverage. An exit time never dates a process observation. Clear UTC bounds to see undated rows. The transcript and firewall clock settings do not apply to these CSVs.

STRATA checks selected CSV files against the inspected file metadata through import and again before saving. If a file cannot be opened or its identity changes, the import stops without creating a case. Keep the exports read-only and verify their SHA-256 values in **Evidence coverage**. A malformed CSV can still produce warnings or zero records. Check coverage before drawing conclusions from missing events.

```sh
.venv/bin/python -m strata ingest ./disk.raw ./case.sqlite --volume 3 --memory-dir ./exports --memory-file ws-pslist.csv --memory-file ws-sessions.csv
```

## Import an extracted collection

A FILETIME outside the supported UTC range in an MFT snapshot, USN v2 record or Recycle Bin metadata is retained as raw decimal ticks with a warning. Check **Evidence coverage** and the record locator. STRATA keeps the remaining fields and continues with the next bounded observation. A damaged journal record length can still prevent safe reading until the next page.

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
| `$J`, `$J.bin`, `$UsnJrnl:$J`, `$UsnJrnl_$J`, `$UsnJrnl.$J` | USN v2 names, file and parent IDs, times, change flags and offsets | Expects 4 KiB journal pages. Invalid filename bounds or encoding skip that record with a warning. An invalid record length stops parsing until the next page. Unsupported versions generate warnings. One record may combine multiple reasons. |
| [Zone.Identifier](#check-the-origin-of-a-downloaded-file) | Zone, recorded URLs, local references and browser download comparisons | The stream hash refers only to the metadata. No independent timestamp. |
| Recycle Bin `$I` v1/v2 | Original path, size and time sent to the bin | A paired $R name is checked in the same folder only. Its contents are neither hashed nor recovered. |
| `*.lnk` | Local, UNC, relative and literal environment paths, tracker and target metadata | Limited IDList support for This PC, drive and file entries. ANSI fallback uses Windows-1252. Target times cannot establish when the shortcut was used. |
| Automatic and Custom Jump Lists | Embedded links in OLE streams or by signature in custom files | DestList versions 1, 3, 4 and 6. Entry times describe list modifications. Signature matches require verification. |
| Chromium History, visits (Edge, Chrome) | Visit and URL IDs, URL, title, time, supported source, transition flags, duration and recorded referrer IDs | One selected History view. Check the recovery status and input hashes. Missing or ambiguous URL joins raise warnings. |
| Chromium History, downloads (Edge, Chrome) | Download destination, browser start time and available state, end time, URL chain, referrer, byte counts and browser hash | One selected History view. Check the recovery status and input hashes. Verify completion separately. The browser hash can describe partial content. |
| Task definitions | Windows/System32/Tasks XML with recorded name, principal, action and trigger types, supported daily and weekly schedules, boundaries, repetition, delays, executable paths and COM class IDs | Current configuration only. Arguments and scripts are excluded. |
| SOFTWARE, TaskCache | Separate Tree and Tasks records with original key locators, name, ID, available index and stored hash | A missing peer can reflect incomplete collection or Registry replay. |
| PowerShell_transcript.*.txt | Session headers, host and PID when present, recorded start, command and end markers | Recognized English frames only. Review skipped or incomplete sessions. No transcript body. |
| EVTX | Selected Security and System events including startup, shutdown, computer name and clock changes, Defender, Sysmon, Terminal Services client and server, WinRM, task, WMI and PowerShell events | Provider-aware subset. No slack carving. Validate in source XML. |
| Prefetch | SCCA and MAM files up to 16 MiB. Run slots, count and candidate path | No reliable user attribution. Limited slots. An accessed path alone cannot establish execution. |
| PcaAppLaunchDic.txt | Windows 11 application compatibility paths and last recorded times | No complete launch history or user identity. |
| SRUDB.dat | Network Data Usage application, SID, report time and bytes | Main ESE database up to 512 MiB. No log replay, object names or destination. |
| MEGAsync.log | File transfer events and supporting dates | Selected plaintext formats only. Verify inferred time and file identity. |
| Memory capture or firewall log | Complete Windows Firewall TCP and UDP text rows | Explicit memory mode. Fixed offset optional. No process reconstruction from fragments. |
| Volatility 3 CSV | pslist, dlllist, sessions, netstat and netscan observations | Supply explicitly. Process and endpoint times differ from capture time. PID and address reuse require corroboration. |
| `NTUSER.DAT` | RecentDocs, modern 72-byte UserAssist and per-hive Run and RunOnce entries | Optional transaction replay. Key last-write time is shared across entries. |
| SYSTEM | Services and drivers in the selected control set, start mode, service type, account and supported image or DLL paths | No guessing when Select\\Current is missing or ambiguous. |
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

Coverage distinguishes missing inputs, parser issues, empty sources and observed records. The time check compares the USN endpoints and the observed record span of each decoded EVTX log. Internal zero-filled pages and non-increasing USNs raise warnings. It cannot detect every gap, prove uninterrupted logging or rule out an event. The viewer reports the first six warnings and total issue count per source.

## Development

```sh
.venv/bin/python -m unittest discover -v
.venv/bin/python -m strata selftest
node --test tests/*.test.js
```

For optional browser checks, run `python -m tests.check_layout` in a development environment with the project dependencies, Playwright for Python and Chromium installed. These checks generate a temporary synthetic case, allow only local app requests and inspect the rendered workbench at 320, 390, 1100 and 1440 CSS pixels.

The offline self-test generates 21 synthetic input files in temporary storage and checks import, historical paths, SQLite integrity and both exports. It needs no case files. Run `./STRATA --selftest` from the extracted Linux folder or `.\runtime\python.exe -I -B -m strata selftest` from the extracted Windows folder in PowerShell. The Mac packaging script runs the test after relocating the app.

See the [Windows build](packaging/windows/README.md), [Linux build](packaging/linux/README.txt) and [Mac build](macos/README.md) instructions. The launcher at the root of a configured Mac checkout is for development and uses the adjacent virtual environment. Distribute the standalone archives from `dist/`. Run `python packaging/source.py` after building to generate a matching source ZIP, verify app sources inside available packages and refresh checksums. The [release checks](.github/workflows/release-checks.yml) run source tests on three operating systems and exercise the packaged Windows launcher.

The Python standard library supplies SQLite and the local HTTP server. [Dissect NTFS](https://github.com/fox-it/dissect.ntfs) handles MFT structures, [Dissect REGF](https://github.com/fox-it/dissect.regf) handles Registry cells and [olefile](https://github.com/decalage2/olefile) reads Automatic Jump List containers. Other readers are in [readers.py](strata/readers.py). The UI uses plain JavaScript and CSS. No build step is needed.

Format references include Microsoft's [USN_RECORD_V2](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ns-winioctl-usn_record_v2) and libyal's [Recycle Bin format notes](https://github.com/libyal/dtformats/blob/main/documentation/Windows%20Recycle.Bin%20file%20formats.asciidoc).

The disk readers use Dissect Evidence, Volume and Hypervisor. See [image access](strata/images.py), [VMDK mapping](strata/vmdk.py) and [path reconstruction](strata/paths.py). Tests generate small binary fixtures locally. The MVP does not acquire live evidence, carve deleted data or reconstruct every historical directory path. Validate against known-answer collections before operational use.

## License

STRATA is licensed under the GNU Affero General Public License version 3 or any later version (`AGPL-3.0-or-later`). See [LICENSE](LICENSE). Bundled third-party components retain their respective licenses.
