# India Cyber Watch

A local, browser-based Python threat-intelligence dashboard for authorized public reporting and licensed Ransomware.live / SOCRadar metadata feeds. It identifies potential Indian cyber threats from public RSS/Atom reporting, the fixed public CERT-In advisory index, explicitly configured public Telegram reporting channels/groups, and approved public onion RSS/Atom feeds through a locally running Tor SOCKS proxy.

**Reports are keyword matches, not verified attacks.** Collected report rows do not store credentials, stolen records, attachment contents or raw forum messages. Selected known public publisher headlines are bounded and redacted; entity names mentioned are not verified victims. API credentials are stored separately in the local .env file. Source URLs are report references, not download links. Never use the project to obtain leaked data or monitor private chats.

## Windows executable

Download [runme.exe (v2.0.0)](https://github.com/GulshanKumar0/dark-web-tracker/releases/latest/download/runme.exe). Close the older EXE, double-click `runme.exe`, enter the owner-provided startup password and your display name, then open the local dashboard. Click **Run** to launch a scan. It stores writable settings and SQLite data in `%LOCALAPPDATA%\IndiaCyberWatch`; select **Sources & keywords** to edit ignored local configuration files. The executable starts in manual mode; invoke it with `--automatic` to use automatic scheduled polling.

The website at https://gulshankumar0.github.io/dark-web-tracker/ is a browser-only CSV viewer. Use the Windows executable for real monitoring; your browser cannot directly execute a downloaded program.

## Quick start (Windows)

1. Install Python 3.10+ from https://www.python.org/downloads/ and make sure the Python launcher is enabled.
2. Download or clone the repository, then open its folder.
3. Double-click **start_windows.bat**. It creates a virtual environment, installs the dependencies and opens the local dashboard at http://127.0.0.1:8765.
4. The initial scan happens automatically. Click **Run** to request another scan.

Alternatively, in PowerShell:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python app.py
```

For an entirely offline preview, use `python app.py --offline --demo` and select **Include demo**. Synthetic examples are marked and never included in ordinary results unless selected. No real incident is asserted by demo data.

## Add sources in sources.txt

Each non-comment line has four pipe-separated fields:

```text
TYPE | LABEL | ADDRESS | SCOPE
```

- **rss**: public HTTPS RSS/Atom threat-reporting feed.
- **telegram**: a public reporting channel or group username (@username) or its public t.me URL. No invite links, private groups, or automated joining.
- **cert-in**: the fixed CERT-In public advisory index, not a general HTML crawler.
- **onion-rss**: approved public text-only RSS/Atom feed on an onion v3 address. An ordinary HTML forum URL is not a feed and is not supported.
- **global**: detect explicit India/Indian-region keywords in an item.
- **india**: only for genuinely India-focused reporting sources. It permits a threat match without a separate India keyword.

The included starter RSS feeds may be changed or unavailable; consult Source health. For private local configuration, copy sources.txt to sources.local.txt. The application uses that file in preference to sources.txt, and Git ignores it. New configuration is read on each scan.

## Upgrade to v2.0.0 – marketplace threat reporting

- New **Marketplace threat intelligence** panel and **Marketplace threat report** filter. Candidate India-related marketplace exposure, investigations and disruption reports can be identified in configured established publisher feeds and licensed SOCRadar incident metadata.
- The feature retains defensive categories, geography, bounded publisher references and a generic report headline; it does not connect to marketplaces or collect listings, leaked records, seller contacts, prices or transaction data. A report is a lead, not a verified incident.
- No new paid API, credential or source configuration is required; coverage depends on the existing authorized reporting sources. Other source integrations, local settings and approved onion reporting remain unchanged.
- Counts reflect the current report filters. Existing cached feeds will be reclassified on future available scans without resetting local data. Historical records that are no longer served by a feed may not receive the new tag.

## Upgrade to v1.9.1 – local Tor diagnostics

- In **API settings → Tor connection**, choose Auto (default), Tor Browser port 9150, or standalone Tor port 9050. Auto prefers a responding SOCKS5 listener on 9150, then 9050.
- Keep Tor running, select **Test local proxy**, then save API settings. The test checks only a local SOCKS5 handshake; it does not contact any website or prove that a reporting source is reachable.
- Onion source health distinguishes missing local listener, timeout, SOCKS support, connection failure, and HTTP errors. Collection still uses the existing reviewed reporting sources, bounded requests and no direct fallback.

## Upgrade to v1.9.0 – paste a public onion reporting index URL

- In **Sources & keywords**, append a plain, direct URL to a reviewed public onion reporting index on a single line. The shortcut only accepts an explicit reporting index path, not a generic onion homepage, marketplace, data dump, login, or file link. Review and confirm authorization using the checkbox, then save.
- The dashboard automatically expands the URL into the existing `onion-report` type with a generated label and `global` scope for report-level India relevance. It checks the Tor v3 hostname checksum and flags duplicate entries with the exact earlier line number. No network requests are made while saving.
- Run scans using the existing local Tor service. The collector still reads only bounded public reporting headline metadata from the supplied index. It does not follow report links, crawl the site, download files, or obtain personal data. Unsupported content, connectivity failures and empty matches appear through existing Source health and results.
- Existing formatted source entries, API keys, Telegram session, stored reports, password and local welcome name are retained. The shared registry and admin panel remain removed.

## Upgrade to v1.8.1

- The single Windows file is **runme.exe**. The existing password prompt and animated welcome now run in a separate short-lived GUI process before the dashboard server starts, isolating Tcl/Tk from server threads. The upper-right header displays the local operator; it is not a verified identity. Change it in Sources & keywords.
- All source settings, credentials, the Telegram session and SQLite reports stay in the existing local workspace. All stored dates are the default; filters cover all 28 states and 8 UTs. Older regional labels are retained until a report is reprocessed. Provider lookback and availability still limit collection.
- Shared-source submission, centralized synchronization and the website admin link are removed. No GitHub account or CLI is required for monitoring. Previously shared-only sources are not automatically imported; add authorized reporting sources locally if needed.
- Locally reviewed `onion-report` and `web-report` types accept public text reporting indexes with `global` scope for explicit India matching: one bounded page, same-origin report/advisory anchor text, no recursive crawling, logins, downloads or JavaScript. Onion indexes require Tor. Do not add unverified sources, file offers or stolen data. Reports retain defensive tags and vetted report references rather than raw content.

## Upgrade to v1.7.1 (examination integrity and direct password-protected EXE)

1. From the public browser viewer, select **Download Windows EXE**. Close the old dashboard, double-click the new EXE as the same Windows user and enter the owner-provided password. No archive extraction or additional software is required.
2. The release pipeline reads the startup password from the encrypted GitHub Actions repository secret `ICW_RELEASE_PASSWORD` and embeds only a random-salt scrypt verifier. Normal startup requires a valid password, including CLI/Telegram login mode. This is a local startup lock, not an encrypted executable, download gate, or DRM; users with source/build access or executable reverse-engineering capability may bypass it. Older public versions and the source remain public. Keep the same Windows account and existing local workspace to retain credentials and sessions.
3. Choose **Continuous monitoring → Telegram live**, optionally select **Include subscribed public broadcast channels for exam reports**, and click **Start Telegram live**. Existing approved feeds keep live monitoring and bounded catch-up. The optional setting inspects incoming posts from public unrestricted broadcast channels already subscribed to by the signed-in account (exam-integrity only); it does not join channels or collect private chat messages.
4. In **Examination paper leak intelligence**, choose a phrase and click **Search public posts**. Telegram's official global public-post search covers eligible public broadcast channels, including ones you have not joined. Searches are manual, one bounded batch of up to 50 results per request, subject to Telegram's free quota. No paid Stars are authorized. Search availability depends on Telegram account, API and connectivity; a search with zero matches is not proof of absence.
5. Use **View exam reports** or filter **Exam paper leak**. Built-in rules cover Indian medical, engineering, university, UPSC, State PSC, banking, railway, SSC, teacher, police, board and other recruitment exams. English, Hindi and selected regional-language terms are supported. Labels distinguish reported allegations, reported investigations, potential solicitation and denials; all remain unverified. No raw messages or attachments are saved, and possible seller/file references are withheld. Not every spelling, examination or Telegram channel can be covered; use custom phrases and independent official verification.
6. All local settings and past reports remain intact. Public viewer CSV import supports the exam category and generated exam labels. Built-in exam rules apply immediately to new items, not to every previously scanned Telegram post.

## Upgrade to v1.6 (banking intelligence engine; historical)

1. Download the latest tested [Windows executable](https://github.com/GulshanKumar0/dark-web-tracker/releases/download/windows-v1.6.0/IndiaCyberWatch.exe). Close the old EXE before launching under the same Windows user. SQLite, API keys, Telegram sessions and customized source lists stay in the existing local workspace.
2. Fresh installations include RBI press releases and notifications, NSE and BSE corporate announcements, SEBI RSS, ET BFSI news RSS (personal/local use), CERT-In's fixed official advisory index and the previous BleepingComputer source. An unchanged stock v1.5 source file is upgraded automatically. If you have a customized source list, open **Sources & keywords**, click **Add recommended sources**, then **Save sources & keywords**. Review the staged list before saving; no credentials or custom sources are overwritten. Only authorized public feeds may be enabled.
3. Click **Run**, expand **Source health**, and check each source's latest status. Use **Threat signal** to filter financial theft, credential compromise, cloud infrastructure breach, third-party vendor incident, malicious bot traffic or unauthorised transactions. Search for bank names, approved publisher headlines, signals and evidence labels; bank mentions are not verified victim attribution. The preloaded bank dictionary covers major public/private, payments, small finance, selected regional/cooperative institutions and NPCI.
4. Source evidence distinguishes exchange filing leads, regulatory publications, security advisories, public news reports and provider claims. An RSS filing lead is not a verified incident; official filings can be opened manually where the feed provides an allowlisted PDF reference. No attachments are fetched by the program. No automatic actor attribution or guaranteed verification.
5. Rules revisions invalidate old feed fingerprints/conditional validators so available recent items can be reconsidered. SQLite adds a separate metadata table without deleting historical rows. Older records are not reconstructed if the source no longer exposes them. CSV exports and GitHub report viewer support both old and new columns (headline, institutions, signals, evidence_type).
6. Automatic scans check recommended public feeds no more often than every five minutes; CERT-In no more often than every 15 minutes. The explicit CERT-In connector requests only its public advisory index (with a bounded prior-year fallback early in January), parses advisory ID/date/title, and never follows article/attachment links. RSS history is limited to returned entries, with bounded response sizes. If exchange feed metadata does not describe a cyber incident, the app may miss that filing; review the original disclosure for confirmation.
7. Source endpoint provenance: [RBI RSS](https://www.rbi.org.in/Scripts/rss.aspx), [NSE RSS](https://www.nseindia.in/static/rss-feed), [BSE public announcement feed](https://www.bseindia.com/data/xml/announcements.xml), [SEBI RSS](https://www.sebi.gov.in/rss.html), [ET BFSI RSS](https://bfsi.economictimes.indiatimes.com/rss/), [CERT-In advisories](https://www.cert-in.org.in/s2cMainServlet?pageid=PUBADVLIST). Public RSS is intended for local reading; institutional/commercial redistribution or licensed bulk feeds require checking terms. No live connection is guaranteed (network, feed format, rate limits, access terms). Source health reports failures, not fabricated incidents.

## Upgrade to v1.5 (SOC dashboard redesign)

1. Close your old application and download the [Windows executable](https://github.com/GulshanKumar0/dark-web-tracker/releases/download/windows-v1.5.0/IndiaCyberWatch.exe) or [complete source ZIP](https://github.com/GulshanKumar0/dark-web-tracker/archive/refs/tags/windows-v1.5.0.zip).
2. Run the updated EXE under the same Windows account. Existing database, source lists, keywords, Telegram session and local API settings are preserved; no API key re-entry is necessary if the original local workspace is intact.
3. Threat metrics and analytics remain visible at the top. Click **Continuous monitoring**, **Sources & keywords**, **API settings** or **Source health** to expand/collapse that section. All four start closed on a fresh browser; the browser remembers the last open/closed state. Only these boolean preferences are stored in browser local storage. Actual monitoring, settings, API keys and database continue to be managed by the existing local Python application.
4. Collapsed headers display real monitoring, source, credential configuration and health status. The Run button, live/scheduled controls, editable source lists, report/victim links, MITRE references, group report search and CSV export remain available.
5. The [GitHub report viewer](https://gulshankumar0.github.io/dark-web-tracker/) shares the premium theme, retains CSV import and download links, and collapses the setup, monitoring guide and privacy sections. It remains read-only with respect to the monitoring application; no remote scans or live credentials are supported by the public viewer.

## Upgrade to v1.4 (report and group links)

1. Close the old application, then download the new [Windows executable](https://github.com/GulshanKumar0/dark-web-tracker/releases/download/windows-v1.4.0/IndiaCyberWatch.exe) or [source ZIP](https://github.com/GulshanKumar0/dark-web-tracker/archive/refs/tags/windows-v1.4.0.zip).
2. Start the new executable under the same Windows user. Your existing local .env, source settings, keywords, and SQLite database remain in the same folder; you do not need to enter your keys again if that folder is intact.
3. Click **Run** to refresh previously collected reports still in your providers' current responses. A new reference table is created automatically. Older reports outside the provider's scan window may have no reference.
4. **Reported victim** opens a provider-hosted incident report if the response supplies a supported report URL or an identity-matching Ransomware.live record ID. If no reference can be determined, the victim remains visible as text with a clear unavailable label. No direct attacker-hosted URLs or raw leak data are imported.
5. **Group profile / reports** links to a supported provider group profile when supplied or when Ransomware.live provides a slug-like group identifier. The button always searches the collected reports for that claimed group. The **Defensive research** MITRE column remains separate. Provider link availability depends on the data/entitlement of the API response, and actual destination availability has not been tested against a live account.
6. New CSV exports include `victim_url` and `group_url`. The GitHub Pages viewer accepts both old and new CSV files, including the group search button. Never publish private intelligence or API credentials.

## Upgrade to v1.3 (attribution)

1. Close the old browser dashboard and stop the running IndiaCyberWatch.exe console (Ctrl+C).
2. Download the new EXE from Releases and open it. No Python installation is needed. Existing writable settings live under the same Windows user's %LOCALAPPDATA%\IndiaCyberWatch directory regardless of the EXE location.
3. Open API Settings and confirm Ransomware.live is enabled and its key is saved. You normally do not need to re-enter any API credentials, reinstall Python packages or sign in to Telegram again.
4. Click Run, wait for Source Health to show the provider result, and choose Ransomware.live from the platform filter.
5. The consolidated table includes Reported victim, Claimed group and Defensive research columns. The fields show explicit structured provider labels rather than inferred identities or verified attribution. Search now accepts victim and group names. References are curated MITRE ATT&CK group or related malware profiles for recognized names, with a generic MITRE group directory for other names. This does not fetch attacker-operated pages or store links to extortion or stolen data sites.
6. The SQLite schema adds an attribution table automatically without deleting previous events. A scan refreshes names on the same IDs for reports still returned by the provider (Ransomware.live latest 30 days). Older rows outside the provider's current response may remain blank. CSV exports include victim, actor, research_url, research_label and incident_id. The browser-only viewer accepts older exports too; never upload exported intelligence publicly.

Live credentials and subscription access remain user-provided; tests use synthetic data. Names and group labels reflect unverified claims from the source and can be missing, wrong or ambiguous. A related malware profile does not establish a particular group's responsibility.

## New in v1.2

- **Telegram live:** after saving API settings, signing in and adding authorized public reporting channels, click **Start Telegram live**. The client receives live new-message events for channels your account is subscribed to; it does not join channels or fetch media. A bounded catch-up (up to 200 posts per source per cycle) runs about every 30 seconds, subject to network/API limits. Channels not subscribed to are only checked by authorized public-history catch-up. Stop live monitoring before a new login. Source changes take effect during the next catch-up cycle; new-event processing also checks the current source list.
- **Incremental feed checks:** click **Start schedule** and choose an interval. RSS/Atom requests reuse ETag and Last-Modified validators if offered, and HTTP 304 avoids reprocessing. Per-source hashed entry IDs and content/rule fingerprints persist in SQLite even for nonmatches; changed or new entries are reclassified. No HTML crawling, discovery or downloads. Feed history is limited to entries the provider exposes. SOCRadar scheduled calls still require explicit opt-in because credits may be charged.
- **Sources & keywords:** edit the source text and add literal India phrases, per-category phrases, and authorized organization watchlist aliases (one organization per line, aliases separated by |). Built-in rules remain active. Save writes ignored sources.local.txt and keywords.local.json. Use keywords.example.json as a blank template. Changes apply on subsequent checks; existing historical records remain. To revise historical classifications, review/reimport or rescan only still-available entries. Avoid broad aliases like “bank”.
- **Cross-platform correlation:** reports with one common exact organization fingerprint, the same primary threat category and publication dates within a three-day anchored window are grouped if multiple platforms occur in the cluster. Provider metadata supplies an explicit organization name when present; reporting text is matched against your watchlist aliases. The application stores organization fingerprints for correlation; v1.3 additionally stores provider-supplied victim organization and claimed group display labels locally. Raw incoming messages are not stored. If no unambiguous name/date exists, the report stays separate. This conservative rule can miss matching reports or group separate incidents; all groups are potential reporting matches, not verified incidents. Expand evidence to see individual authorized report references. The grouping is recalculated on the current filtered results; legacy records without matching metadata remain individual rows. CSV exports keep each source row and an incident_id column, and the website groups imported rows by that ID.
- **Monitoring is local:** keep the EXE running and Tor running for onion feeds. GitHub Pages is a report viewer and download portal only. Offline mode disables background monitoring. Stopping a schedule allows an in-progress scan to finish.

## API settings — local dashboard

Open the EXE or run app.py, then click **API settings**. Enter credentials in the masked fields and select **Save API settings**. A private .env file in the configuration folder stores these values; saved secrets are not returned to the browser or committed to GitHub. This file is plaintext, so keep the local OS account and folder secure. System environment variables take precedence over saved settings. The source archive also contains a blank .env.example.

### Ransomware.live API PRO

Obtain your API key from https://www.ransomware.live/my and enable the Ransomware.live collector. The program requests victim metadata for India (country IN) for the latest 30 days from the API PRO victims route. It stores category/region/sector tags, reported victim organization and claimed group labels when present, a hashed record identifier and a provider overview reference, not leak links, screenshots or raw extortion material. A record is a reported claim, not confirmation of an attack. API documentation: https://api-pro.ransomware.live/docs.

### SOCRadar

Generate a scoped read-only API key under API Options/API Management in https://platform.socradar.com/ with permission for ransomware intelligence, incidents, or alerts. SOCRadar's authorized endpoints, auth method and company ID requirements depend on your subscription. Copy the exact GET endpoint from the provider's API Reference into the local textbox; use the auth selector matching the provider, and enter the numeric company ID if needed. A documented example path is /v2/feeds/ransomware-intelligence?limit=50; the hostname and auth scheme must be confirmed from your licensed reference. The implementation permits only recognized SOCRadar HTTPS API hosts and metadata routes. Use an India-filtered feed where offered. One request per manual scan is made, with no automatic pagination or retries; scheduled calls require a separate opt-in because credits may be charged. Returned metadata needs an explicit India country/keyword match. Provider details: https://socradar.io/socradar-apis/.

The authenticated live endpoints require your own credentials and plan; the adapters are tested using synthetic responses rather than live customer data. Provider references are overview links, not guaranteed per-incident links.

## Telegram configuration (optional)

Use the API settings form to save your Telegram API ID and hash, then select **Telegram sign-in** to start a local terminal login. You can also use CLI environment variables. Use your own authorized Telegram account, approved public news or security-reporting groups/channels, and comply with their rules. Create an API application at https://my.telegram.org, then in your PowerShell session:

```powershell
$env:TELEGRAM_API_ID = "YOUR_API_ID"
$env:TELEGRAM_API_HASH = "YOUR_API_HASH"
python app.py --telegram-login
python app.py
```

With the Windows executable, substitute `.\runme.exe --telegram-login` and `.\runme.exe` for the Python commands above (from the folder containing the executable). Enter Telegram authentication information only in your local terminal. Do not put keys in sources.txt or GitHub. The login creates a sensitive local session under data/; protect it. The initial scan checks up to 200 recent messages per configured channel. Later scans process up to 200 newer messages in order. Not every historical message is collected, and edited/deleted posts are not synchronized. Telegram rate limits and availability apply.

Do not configure channels that trade stolen data, distribute malicious files, or contain private user information. The dashboard extracts only matching category/region/sector tags and direct public post references.

## Authorized onion reporting (optional)

Run Tor Browser or a separately installed and appropriately configured local Tor service with a SOCKS listener on 127.0.0.1:9150 or 127.0.0.1:9050. Select the matching port (or Auto) in API settings. Use onion-rss only for a source that publishes an authorized RSS/Atom reporting feed, not a general dark-web search engine or forum. Requests use remote DNS via socks5h, do not fall back to a direct connection, and never follow cross-origin redirects. Onion references are copyable and not opened automatically. This is deliberately not a general-purpose dark-web crawler; it does not discover hidden services, crawl pages, bypass authentication, or retrieve data dumps.

## Features

- India and regional keyword filters, including basic Hindi keywords
- Ransomware, data breach, financial fraud, malware and broader cyber-threat categories
- Sector labels and rule-based priority, not severity predictions
- SQLite storage and duplicate suppression by source/entry ID
- Configurable polling; Run button; source status and error visibility
- Category/platform counters, search and time filters (detection time), filtered CSV export
- Latest 1,000 rows in dashboard; CSV/metrics limited to latest 10,000 matching rows
- Direct Telegram public-post references and same-origin RSS item references when available; onion report URLs copied without opening them
- A local-only web server, no cloud account needed for the dashboard

## Commands

```powershell
python app.py --interval 300
python app.py --once
python app.py --offline --demo
python -m unittest discover -v
```

## Limitations and safe operation

Keyword matches can be incomplete or false positives; verify independently. A source can include claims, rumors, simulations, or reports about defensive activity; this program does not establish that an attack occurred. RSS only provides entries exposed by the feed. Sources without a same-origin link will not have a direct reference. No content attachments are fetched. Feed and Telegram connectivity require valid user configuration, network access, and installed dependencies; live source performance is not guaranteed. The newspaper-style demo works offline with Python's standard library.

Collection is allowed only when the dashboard machine is running and connected. GitHub hosts this source code, not a continuously running Python service. Do not expose the local server publicly. SQLite, Telegram sessions, local source lists and environment variables must stay off GitHub. Delete data/watch.sqlite3 (with dashboard stopped) to erase saved report metadata.
