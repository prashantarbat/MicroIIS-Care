# MICRO-ISS-Manager — V0.1.0

Standalone Windows Forms application for local IIS 10 HTTPS certificate work. It inventories IIS
bindings, shows the HTTP.sys SSL mappings the server actually serves, verifies the certificate a TLS
client really receives, manages Central Certificate Store (CCS) settings and store files, plans and
commits handoff renewals (both CCS and LocalMachine), tracks certificate hygiene, exports compliance
reports, assigns certificates with per-binding backups and targeted rollback, and can relocate all
applications and virtual directories for a selected website to another folder or drive.

## Version history
- **V0.1.0** — Pure C# architecture (zero PowerShell/WinRM): native Win32 `httpapi.dll` HTTP.sys SSL binding engine, native Registry + DPAPI CCS management, CryptoAPI SAN self-signed certificates, Windows Update + `.msu` IIS patch scanner/installer with CVE & CVSS scoring, built-in RFC 8555 ACME v2 (Let's Encrypt HTTP-01) certificate issuer with `--renew-acme` Task Scheduler auto-renewal, External Reachability Check (DNS / Firewall / TLS), unified Recommended Server Security Pack, multi-server Farm Drift Remediation (`Fix drift across servers…`), Beginner-first Home with 1-click **Turn On HTTPS…**, and safe **Demo / Practice Mode**.
- **V1.0** — HTTPS binding discovery, certificate inventory, PFX import, controlled certificate assignment.
- **V1.1** — HTTP.sys SSL mapping discovery and reconciliation, live SNI/TLS verification, targeted per-binding rollback.
- **V1.2** — Central Certificate Store management (inspection, enable/configure/disable/clear, non-overwriting store-file import, explicit renewal rotation, rename/orphan removal with backups, CCS snapshot restore), handoff-based renewal plans & commits (both CCS store files and LocalMachine bindings, single and batch, with optional PFX password support and post-renewal site restart/re-probe), IPv6 binding parsing, scoped CCS reconciliation, smart compatible certificate picker with inline PFX import, per-tab filtering/sorting/color status & cross-tab jumps, LocalMachine certificate hygiene & unused cert removal, HTTP.sys sync/orphan cleanup, diagnostic certificate inspector, HTML/CSV/JSON report export, backup health & retention pruning, and configurable settings.
- **V1.3** — HTTPS coverage audit of every IIS website (plain HTTP endpoints, live endpoint check, finding aggregation), change journal with a SHA-256 hash chain, viewer, CSV/JSON audit export and legacy-entry handling, CLI webhook notification, crash log, Findings severity/category filters and Enter-to-act, per-monitor DPI, .NET analyzers with warnings as errors, an off-screen window smoke test, TLS hardening (SCHANNEL) with a preview, backup, apply, read-back check and restore, and a Help topic for every page.

## V1.0 scope
- Read-only discovery of IIS HTTPS bindings, run off the UI thread.
- Display full integer `SslFlags` and interpret SNI/CCS bits without reducing or rewriting the value.
- Inventory certificates in `LocalMachine\My`.
- PFX import to `LocalMachine\My` with a machine key set; the private key is not marked exportable.
- Certificate assignment to a selected non-CCS HTTPS binding.
- Basic DNS SAN/CN hostname coverage check, validity-date check, and private-key check.
- Warning when a non-SNI binding shares its IP:port endpoint with other non-SNI bindings, i.e. the bindings that will actually receive the same certificate. SNI and CCS bindings are excluded because they resolve their own certificate, and a wildcard binding and a specific-address binding on the same port are separate HTTP.sys mappings rather than a shared one.
- HTTPS coverage check of every IIS website: a site that has no HTTPS binding at all, or that still answers on plain HTTP endpoints next to HTTPS, is reported in Findings. The finding names the site, lists its `http://host:port` endpoints, and jumps to the **HTTP Coverage** tab, which lists every plain HTTP endpoint with its site, host name, port, binding, whether the site also has an HTTPS binding, and an assessment (`No HTTPS`, `Plain HTTP alongside HTTPS`, `Loopback only`). The tab has its own filter, a **Check endpoints** button that requests each endpoint once and fills a Live check column (`Redirects to HTTPS`, `Serves plain HTTP`, `Answers 404`, `No answer`), and an **Open IIS Manager** button for the add-binding or redirect step. Loopback-only endpoints (`localhost`, `127.x`, `::1`) are listed as Info so local development sites do not outrank real risk. Because most IIS sites carry a port 80 binding, findings are aggregated so genuine critical issues stay visible: up to five sites with no HTTPS binding get their own finding, any further ones become one summary finding, all sites that serve HTTP next to HTTPS become one finding, and all loopback-only sites become one Info finding. The HTTP Coverage tab always lists every endpoint. After **Check endpoints** runs, its live results feed back into the findings: a site whose plain HTTP endpoints all redirect to HTTPS stops producing a warning, and the aggregate finding then states how many checked endpoints redirect to HTTPS and how many serve content. A redirect only counts as safe when it stays on the same host; a redirect to another host is reported as `Redirects to another host`. Results carry a checked time and survive **Refresh IIS** until the endpoint disappears. The audit reads IIS `http` bindings directly, so it never guesses from HTTPS data.
- **Apply HSTS / HTTPS redirect** on the HTTP Coverage tab writes one site's `web.config`: a `Strict-Transport-Security` header (`max-age=31536000`) and one permanent rule named `MICRON redirect HTTP to HTTPS` for the URL Rewrite module. The page shows the file path and the exact text, and lets the operator pick either change or both. The current file is copied to the backup folder first, the copy is read back and hashed, and the written file is read back again; a failed read-back puts the original bytes back. The change is journalled. A file with a legacy declaration (for example `windows-1252`) is read with that encoding and written as UTF-8, and the declaration is changed to `utf-8` so it names the bytes that are really there; a declaration this tool cannot read stops the change before any write. **Restore web.config…** on the same tab lists the recorded backups for the selected site, checks the backup copy against its recorded SHA-256, writes it, reads the file back and hashes it again, and journals the result. A backup that failed its original read-back check is not restored, and a site that had no file before the change gets the file removed. These `webconfig-*.json` records are kept out of the binding list in **Backups & Rollback**, and retention pruning deletes them together with their copied files. Tests use temp folders, so they need no IIS.
- **Accepted risks for findings**: select a finding, click **Accept risk…**, give a reason of at least 5 characters and a review date after today. The finding leaves the Overview queue, the dashboard counts and the priority list, but stays in **Findings** under **Show accepted risks** with its reason and review date. Suppressions are keyed by category and target, are stored at `%ProgramData%\MICRON\IIS-SSL-Manager\finding-suppressions.json`, and return the finding to the queue when the review date passes; the record stays for the audit. Each acceptance and removal is written to the change journal. The CLI audit does not apply suppressions.
- **Add binding / Remove binding** on the IIS Bindings tab change one HTTP or HTTPS binding at a time. **Add binding…** takes the website, protocol, IP address, port and optional host name, checks that the address is free, and shows the plan before the write. **Remove binding…** acts on the selected row. Both actions copy `applicationHost.config` to the backup folder, write the copy and read it back, then read IIS again to confirm the binding is present or gone. A create is refused when the same binding appears after the preview, and a remove is refused when the binding's SSL flags or certificate changed after the preview. Every attempt is written to the change journal. Both records appear in **Backups & Restore** with their recorded change: a removed binding can be added back, and an added binding can be removed again when it still has the recorded flags and no certificate. A record that holds no previous certificate and no mapping says **Nothing to restore** and stays in the list for the audit trail only.
- **CIS IIS 10 hardening checklist** (View → **CIS IIS 10 Checklist…**). The dialog lists the CIS IIS 10 benchmark controls that MICRON can read and write in `applicationHost.config` (directory browsing, remote error detail, X-Powered-By and Server headers, request limits, non-ASCII and double-encoded URLs, TRACE, unlisted extensions, unlisted ISAPI/CGI), each with its CIS number, level, current value, target value and state. Mark the rows to apply; one commit writes them after `applicationHost.config` is copied to the backup folder and read back, then every selected control is read again. TLS, cipher and HSTS rows point to the existing TLS Hardening and HSTS workflows, and manual rows say what to check by hand. The change is machine-wide and is written to the journal. When an automated control does not match, Overview and Findings show one warning; double-click it to open the checklist.
- **Saved baseline and drift report** (View → **Saved Baseline && Drift…**). The baseline stores every HTTPS binding with its SSL flags, certificate thumbprint and store, every plain HTTP binding, every HTTP.sys mapping, and the CCS state, store path, identity and password-presence flags. It is JSON at `%ProgramData%\MICRON\IIS-SSL-Manager\baseline.json` and never holds a password or a private key. The page compares the baseline with the discovery data on screen and lists each Added, Removed or Changed item as one row per setting; a changed SSL flag and a changed certificate are separate rows. Thumbprints compare without case. The drift grid can be exported as CSV. It reads only; it does not roll anything back.
- Backup copy of `applicationHost.config` plus a binding metadata JSON record before assignment.
- A CCS configuration snapshot before every enable, reconfigure or disable: the enabled state, store path, share identity and whether each password is configured (never a password value). Its record name is shown in the confirmation and in the result, and it is listed under **Backups & Rollback**. These snapshots are records only; the app does not restore CCS settings from them.

## V1.1 scope
- HTTP.sys SSL mapping discovery from `netsh http show sslcert`, keyed by `ip:port`, `hostname:port`, and `ccs:<port>`. The structured `json=enable` output is preferred when the OS supports it. Otherwise the text table is split at block boundaries and each entry is classified by the shape of its endpoint value, so `ip:port` and `hostname:port` entries never depend on a field label and survive a localized netsh build. Central certificate store entries are the exception: their endpoint is a bare port, so they are recognized structurally (their own block plus the certificate fields every binding carries), confirmed against the ports HTTP.sys registers in `SslCcsBindingInfo`, and added from that key when the text table omits them. A bare-port block that matches neither pattern produces a warning instead of being merged into the entry above it.
- Reconciliation of those mappings against the IIS binding inventory: matched, certificate-hash mismatch, binding with no mapping, mapping with no IIS binding, and central certificate store (CCS) mappings. The HTTP.sys tab labels every column with the side it comes from (IIS binding / IIS SSL mode versus HTTP.sys key / HTTP.sys serves / HTTP.sys store), and the bindings tab states that it shows what IIS reports.
- The HTTP.sys tab reports its source, any parse warnings, and whether the IIS inventory could be read at all, so a partial result is never presented as a complete one.
- Live SNI/TLS verification (**Verify TLS (SNI)**): performs a real handshake against each discovered binding, sending the binding's host name as SNI, and reports the served certificate, host-name match, offline chain status, and expiry in the bindings grid. Bindings without a host name are probed without SNI because that is what HTTP.sys serves for them.
- Targeted rollback (**Backups & Rollback**): each assignment writes a readable JSON backup record (version 2) naming one website, one binding, its full `SslFlags`, the previous certificate and store, and the HTTP.sys mapping that binding used. Restoring it rewrites only that binding's certificate association and, when HTTP.sys still disagrees, only that one mapping (`netsh http add/update sslcert`), then re-reads the mappings to confirm what is served. `applicationHost.config` is never restored wholesale, so unrelated IIS changes made after the backup survive.

## Build & Authenticode-sign a portable self-contained EXE

Build on a Windows machine with the .NET 10 SDK installed:

```cmd
dotnet restore
dotnet publish .\MicronIISSSLManager.csproj -c Release -r win-x64 --self-contained true -p:EnablePortableRids=true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true -o .\publish
```

Or use the included `cmd.exe` publish & Authenticode signing helper (`Scripts\Publish-And-Sign.cmd` — see [SIGNING.md](SIGNING.md) for certificate discovery, thumbprint/PFX signing, and troubleshooting):

```cmd
:: Publish and sign using an enterprise Code Signing certificate in CurrentUser\My or LocalMachine\My:
Scripts\Publish-And-Sign.cmd --thumbprint YOUR_CODESIGN_THUMBPRINT

:: Or auto-select the newest valid Code Signing cert (pass --no-timestamp if offline/air-gapped):
Scripts\Publish-And-Sign.cmd --auto-cert

:: Or sign an already published binary with a PFX file:
Scripts\Publish-And-Sign.cmd --sign-only --pfx C:\Keys\codesign.pfx
```

The output is `publish\MICRO-ISS-Manager.exe` (with embedded multi-resolution application icon). Test on a non-production IIS server first.

For an ARM64 server, publish with `-r win-arm64`. For 32-bit Windows, this project should be retargeted and tested separately.

## Source layout

The window is one class split across six files. Each file holds one area: the tab it builds and the actions that tab runs. The constructor only calls the builders.

| File | Contents |
| --- | --- |
| `MainForm.cs` | Shared state only: the service instances, settings, backups, tab pages, top and status bars, data row lists, busy flags. Also the constructor, menu bar, context menus, shared guards and helpers, settings dialog, report export, readiness check. |
| `MainForm.Discovery.cs` | Refresh loop, background discovery, grid filters, TLS probing, findings, cross-tab jumps. |
| `MainForm.Overview.cs` | Overview page: health banner, metric cards, priority queue, guided workflows. |
| `MainForm.BindingsAndCerts.cs` | Tabs IIS Bindings, Certificates, What Windows Serves and HTTP Coverage, with PFX import, assignment, SSL mode, site restart, certificate details, CSR, HTTP.sys sync. |
| `MainForm.CcsAndRenewals.cs` | Tabs Central Store and Renewals, with CCS settings and store files, handoff, plan and batch renewal, ACME client. |
| `MainForm.BackupsAndFarm.cs` | Tabs Backups & Restore and Multi-Server, with rollback, retention pruning, CCS snapshot and store-file restore, farm audit and CSV export. |

`Services/` holds all server work and has no UI code. `Models/` holds the records that move between them.

## Development validation

Run the application build and Windows-targeted regression tests with:

```cmd
dotnet build .\MicronIISSSLManager.csproj
dotnet test .\Tests\MicronIISSSLManager.Tests.csproj
```

GitHub Actions runs the same build and test checks on Windows for pushes and pull requests.

.NET analyzers are on and warnings are errors, except two style rules (`CA1822`, `CA1859`) that do not fit the instance-service shape. The test project includes a smoke test that builds the real window and the Findings dialog on an STA thread, off screen, and checks that every tab has controls; it does not need IIS and never shows the window.

### IIS test lab

`Tests/Lab` holds the write tests that need a real IIS. They are skipped unless `MICRON_IIS_LAB=1`, so the normal test run stays self-contained. The **IIS lab writes** workflow runs them on a self-hosted runner, then removes its sites and folders even when a test fails.

The runner needs:
- Windows Server (or Windows 11) with the IIS Web Server role, static content, default document, management console, and the URL Rewrite module.
- A runner account that is a local administrator and can start W3SVC and write under the site root.
- The .NET 10 SDK.
- The labels `self-hosted`, `windows` and `iis-lab`.
- A disposable VM for the SCHANNEL test. `MICRON_IIS_LAB_ALLOW_SCHANNEL=1` lets that test change machine-wide SCHANNEL values; it restores the previous values in a `finally` block.
- The CIS checklist test writes two machine-level IIS settings (directory browsing and the Server header) and puts the runner's own values back in a `finally` block, so a normal test run leaves the configuration as it was.

`Lab/Setup-IisLab.cmd` installs the features and URL Rewrite via DISM/`cmd.exe`, and `Lab/Reset-IisLab.cmd` removes leftover `MicronLab-*` sites, pools and temp folders via pure C#. Run the reset script by hand after a cancelled or crashed run.

## Run
- Start normally for read-only discovery. The **Overview** page summarizes binding health, findings, upcoming renewals, and installed certificates, with shortcuts to common tasks and the System Readiness Check. Its priority queue shows only Critical and Warning findings; Info-only items stay in the Findings dialog. The detailed tabs remain available for IIS Bindings, Certificates, What Windows Serves (HTTP.sys), Central Store, Renewals, Backups & Restore, Multi-Server, and HTTP Coverage work.
- Before the first IIS scan, MICRON checks for the IIS Web Server installation. If IIS is not detected, it warns that binding workflows are unavailable and skips the IIS scan; install IIS and its management components, then select **Refresh IIS**. If the installation evidence is incomplete, MICRON warns and attempts discovery rather than assuming IIS is absent.
- The window title reads **V0.1.0** and includes a native **File / View / Help** menu bar (`F1` opens the searchable Help Center; **Help → About…** shows environment paths, architecture, and operational guarantees). When an action needs elevation, accept the prompt to relaunch; MICRON restores the active tab and selected binding when possible.
- **TLS hardening** (View → **Harden TLS (SCHANNEL)…**, or the button on HTTPS Bindings) offers two profiles: **Modern** (SSL 2.0/3.0 and TLS 1.0/1.1 off, RC4/RC2/3DES/DES/NULL and MD5 off, TLS 1.2/1.3 on, AEAD suites only) and **Compatibility** (the same weak items off but TLS 1.0/1.1 kept on, with AES-CBC and static RSA suites for old clients). It changes the whole machine, writes a JSON backup first, reads every value back, and can restore a backup or export a `.reg` file. Overview, Findings and the CLI audit show a TLS hardening finding when SCHANNEL policy does not turn these off; that finding opens the page. Restart IIS or Windows, then run **Audit TLS / Ciphers** and **Verify TLS**.
- **Administrator privileges** are required for PFX import, certificate assignment, SSL mode conversion, site restart, HTTP.sys sync/orphan removal, CCS configuration/store-file changes, unused certificate removal, CSR completion into `LocalMachine\My`, renewal commits, and binding/CCS rollback. The external ACME client may have its own privilege requirements.
- **Website content relocation** (right-click an HTTPS binding → **Move website content…**) requires Administrator privileges. Choose an empty destination folder with enough space. MICRON copies every application and virtual directory, preserves NTFS DACLs with Robocopy, keeps the site online for the initial copy, then stops it while the final sync and IIS physical-path update run. The original content is kept unless you explicitly confirm its removal after a successful switch; cleanup is refused if another IIS site still references an overlapping source path. Review and test the destination before removing the original folders.
- Website relocation moves only the selected site's IIS physical content paths. It does not change IIS access-log locations, application log/temp folders outside those paths, or Windows/IIS system temp directories; configure those separately if they are consuming disk space.
- Requires IIS role/management components and the IIS configuration API.
- HTTP.sys mapping discovery additionally needs permission to run `netsh http show sslcert`. When that is denied the HTTP.sys tab states the failure and the rest of the application keeps working. Use **Hide IIS Express / dev (44300–44399)** or **Issues only** to filter out local Visual Studio dev noise; filter checkbox preferences persist automatically in `%ProgramData%\MICRON\IIS-SSL-Manager\settings.json`.
- **Static & Live Domain/Subdomain Mismatch Checking**: Initial IIS discovery immediately validates non-CCS bindings against their assigned certificate's SAN DNS names / CN and flags `Host mismatch` / `No private key` in red before probing. **Verify TLS (SNI)** and **Verify Selected** connect locally to verify live TLS handshakes (`[stale]` if IIS thumbprint later changes), while **Audit TLS / Ciphers…** actively tests TLS 1.0, TLS 1.1, TLS 1.2, and TLS 1.3 acceptance plus weak cipher suites.
- **Change journal**: each certificate assignment, binding rollback, CCS change (enable, reconfigure, disable, clear, snapshot restore, store-file import, rename, removal or restore) and renewal commit is appended to `%ProgramData%\MICRON\IIS-SSL-Manager\journal\changes.jsonl` as one JSON line with time, target, detail, result and verification text (the live TLS probe output for renewals). Failed attempts are recorded as `Failed` with `Not applied.` SSL mode conversion, certificate removal, HTTP.sys sync and orphan mapping removal are recorded too. New entries record their time zone and are written in UTC. Entries written before the zone field existed show `(zone not recorded)` in the Time column and in the CSV, instead of being mislabelled as UTC or local. Each new entry carries a SHA-256 hash of the one before it, so **View Change Journal… → Verify chain** finds a line that was edited, removed or reordered inside the file. It cannot prove the file is complete: a removed tail leaves a shorter chain that still verifies. It cannot prove the file is authentic either: the hash has no secret key, so anyone with write access can rebuild the whole chain. Export the journal on a schedule and keep the export elsewhere for that. Entries written before the chain existed have no hash; they are marked `Legacy (no hash)` in the Chain column, are counted but not checked, and the chain starts at the first hashed entry. **File → Export Change Journal…** writes the whole journal as CSV or JSON for an audit.
- **Interactive Findings**: **Findings (N)** (`F8`) opens a filterable grid listing wrong-domain bindings, weak TLS protocols/ciphers, shared non-SNI endpoints, duplicate `host:port` conflicts, HTTP.sys drift, CCS mismatches, sites with no HTTPS binding, and plain HTTP endpoints. A severity list (`All severities`, `Critical`, `Warning`, `Info`) and a category list narrow the grid, and the text box still matches any column. Double-clicking any row jumps to the binding, mapping or plain HTTP endpoint and launches its quick fix. A row that only opens a tab, such as a grouped plain HTTP finding or any HTTP Coverage finding, hides **Quick fix** and the jump button names the tab (**Open HTTP Coverage**) instead. Enter runs the same action as a double-click: quick fix when the row has one, otherwise the jump.
- **Restore selected store file** (Backups & Rollback) requires Administrator: it copies the recorded previous file back over the current one, removes the file created by that import, or undoes a rename (removes the new name and puts the old one back).
- **Restore selected binding** (Backups & Rollback) requires Administrator: it rewrites the IIS binding and, only when the mapping still disagrees, that one HTTP.sys mapping. It never restores `applicationHost.config`.
- **Central Certificate Store**: confirms state natively without PowerShell from IIS feature registration and the 64-bit `CentralCertProvider` registry key (with DPAPI-protected passwords), supports Enable/Configure/Disable/Clear and snapshot restore, store path reachability testing, non-overwriting store-file import, backed-up rotation only through confirmed handoff renewals, SAN-aware rename (`Fix selected name…` with choice dialog for multi-SAN certificates), and orphan removal.
- **Renewal Posture & External ACME Client**: displays expiry, configurable review window (default 30 days via **Settings…**), and handoff PFX readiness alongside a live view of `%ProgramData%\MICRON\IIS-SSL-Manager\RenewalHandoff`. Select an installed `wacs.exe` or Certify executable under **Settings…**, then choose **Open ACME client…**. Configure ACME accounts, issuance, renewals, and PFX export inside that external client; MICRON stores only its executable path and does not handle ACME credentials. Export renewed PFX files to the handoff folder before running **Plan renewal (dry run)…**, **Renew from handoff…**, or **Renew all ready…** (both CCS and LocalMachine, with `SecureString` PFX password support and optional IIS site restart + TLS re-probe). Manual CCS imports refuse existing host files; confirmed handoff renewals may replace one after recording a backup.
- **System Readiness Check** (**Help → Run System Readiness Check…**): summarizes elevation, IIS and HTTP.sys discovery, CCS state/store access, backup-folder access, and ACME client/handoff readiness. Folder write checks create and immediately remove a uniquely named temporary file. Settings parse failures and partial inventory/backup failures are surfaced in Findings rather than presented as empty data.
- **LocalMachine Certificates, Hygiene, Revocation & CSRs**: cross-references `LocalMachine\My` against IIS bindings and HTTP.sys mappings (`In use`, `Superseded`, `Expired (unused)`, `Unused`), performs on-demand **Check Online Revocation (CRL/OCSP)** inside `CertificateDetailsDialog`, supports safe archival unused cert removal (saving a `.cer` + JSON backup first), and includes **Generate CSR / Complete…** (`CsrService`) to create LocalMachine CNG PEM CSRs (`RSA 2048/3072/4096`, `ECDSA P-256/P-384`) and install issued `.cer`/`.crt`/`.p7b` bundles.
- **Web Farm (Multi-Server) & Export**: audits IIS HTTPS bindings and CCS status across multiple comma-separated nodes concurrently in C# (reading `ADMIN$` `applicationHost.config` + Remote Registry + CryptoAPI, with zero PowerShell or remote shell execution), flagging cross-node `DRIFT` and exporting CSV/HTML/JSON compliance reports.

## Headless CLI Audit Mode (Task Scheduler / Automation)

Run without opening the desktop UI for automated daily audits:

```cmd
MICRO-ISS-Manager.exe --audit --tls --tls-audit --export C:\Reports\iis-ssl.json --fail-on-warn
```

- `--audit`: Runs IIS, HTTP.sys, CCS, Renewal, and Findings discovery headless.
- `--renew-acme`: Renews managed Let's Encrypt certificates within the renewal window (`acme-managed.json`), assigns matching non-CCS IIS bindings, and logs results to the Change Journal.
- `--tls`: Probes live SNI/TLS certificates on all bindings.
- `--tls-audit`: Checks TLS 1.0–1.3 protocols and weak ciphers per binding.
- `--export <path>`: Saves a `.json`, `.csv`, `.html` report, or full diagnostics `.zip` bundle (including `iis-security-patches.csv`, `cis-iis10-checklist.csv`, readiness summary, and change journal).
- `--window <days>`: Overrides the Settings renewal warning window.
- `--webhook <url>`: POSTs the audit summary (including missing IIS CVE counts) as JSON to that URL, for a chat hook or your own endpoint. The exit code does not change when the post fails; the failure is printed.
- `--fail-on-warn`: Returns exit code `2` on Warnings or due renewals as well (`0` = Healthy, `2` = Findings/Drift/Unpatched CVEs, `3` = Discovery/runtime error).
- **Simple View vs. IT Pro View**: Opens in a visual, beginner-friendly Simple View (persisted in `settings.json` and preserved across UAC elevation) with a 3-step certificate wizard, live handoff folder watcher, plain-language certificate summaries, one-click `Install / Force Patches…` (CVE & CVSS), `Export CSV…` on every table, and a pure C# **Automatic Daily Audits…** Task Scheduler UI.

## Operational Notes & Constraints
1. CCS bindings are detected and deliberately blocked from traditional certificate assignment. CCS certificate file naming and permissions use the dedicated CCS workflow.
2. `applicationHost.config` is copied as a recovery reference only. The app never restores the whole file wholescale, so unrelated IIS changes made after a backup survive; binding rollback rewrites just the recorded binding and HTTP.sys mapping.
3. Rollback is manual and per binding. A failed assignment that partially wrote `applicationHost.config` is rolled back cleanly when possible, and HTTP.sys changes require Administrator rights.
4. Certificate chain checks during background discovery and TLS probes run offline (`NoCheck`) for speed and air-gap safety; use **Check Online Revocation (CRL/OCSP)** inside **Certificate Details** when online CRL/OCSP verification is required.
5. On a non-English server, central certificate store entries in the netsh text table are recognized by block structure and by the `SslCcsBindingInfo` registry key rather than by label. If that key cannot be read **and** a port-only block carries no certificate fields, the app reports the block as unconfirmed instead of guessing.
6. The SAN hostname matcher supports exact names and a single left-most wildcard label (for example `*.example.com` matches `www.example.com`, not `example.com` or `a.b.example.com`).
7. **Publish-time Authenticode Signing**: The release executable should be signed with your internal enterprise Code Signing certificate via `Scripts\Publish-And-Sign.cmd` before production rollout.
8. CCS is disabled by default after the IIS feature is installed, and a CCS binding cannot be served in that state. Renaming needs DNS names inside the certificate; files whose certificate cannot be read or name no host can only be removed (with backup copy preserved) rather than renamed.
9. **Website relocation** copies all applications and virtual directories of a site selected from the HTTPS Bindings tab. Junctions and symbolic links are not followed; the migration stops and reports them for manual handling. The source content is not deleted automatically, and the destination folder must be empty.
10. Website relocation does not move IIS access logs or application/system log and temp folders outside the configured website physical paths.
11. **Crash log**: an unhandled error writes its message and stack to `%ProgramData%\MICRON\IIS-SSL-Manager\logs\app-yyyyMMdd.log` (14 daily files kept), keeps the window open where possible, and shows the file path in the dialog.
12. The window uses per-monitor DPI scaling (`PerMonitorV2`), so it stays sharp when it moves between displays with different scaling.
13. The change journal is append-only, one JSON object per line, and survives when the application is closed. It never stores certificates, passwords or private keys: only the action, target, result and verification text. A journal write failure does not block or undo the change, and a damaged line is skipped on read so the rest of the trail stays readable. The hash chain detects edits to the file, but it cannot stop someone with write access from rewriting the whole chain; for strong evidence, export the journal on a schedule and keep the export elsewhere.
