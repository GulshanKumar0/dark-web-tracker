# India Cyber Watch

A local, browser-based Python threat-intelligence dashboard for authorized public reporting and licensed Ransomware.live / SOCRadar metadata feeds. It identifies potential Indian cyber threats from public RSS/Atom reporting, explicitly configured public Telegram reporting channels/groups, and approved public onion RSS/Atom feeds through a locally running Tor SOCKS proxy.

**Reports are keyword matches, not verified attacks.** No credentials, stolen records, attachment contents, user identifiers, or raw forum messages are stored. Source URLs are report references, not download links. Never use the project to obtain leaked data or monitor private chats.

## Windows executable

Download the Windows build from the repository's [Releases page](https://github.com/GulshanKumar0/dark-web-tracker/releases). Open `IndiaCyberWatch.exe` to start the local dashboard. Click **Run** to launch a scan. It stores writable settings and SQLite data in `%LOCALAPPDATA%\IndiaCyberWatch`; select **Edit sources** to edit an ignored local copy. The executable starts in manual mode; invoke it with `--automatic` to use automatic scheduled polling.

The website at https://gulshankumar0.github.io/dark-web-tracker/ is a browser-only CSV viewer. Use the Windows executable for real monitoring; your browser cannot directly execute a downloaded program.

## Quick start (Windows)

1. Install Python 3.10+ from https://www.python.org/downloads/ and make sure the Python launcher is enabled.
2. Download or clone the repository, then open its folder.
3. Double-click **start_windows.bat**. It creates a virtual environment, installs the dependencies and opens the local dashboard at http://127.0.0.1:8765.
4. The initial scan happens automatically. Click **Scan now** to request another scan.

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
- **onion-rss**: approved public text-only RSS/Atom feed on an onion v3 address. An ordinary HTML forum URL is not a feed and is not supported.
- **global**: detect explicit India/Indian-region keywords in an item.
- **india**: only for genuinely India-focused reporting sources. It permits a threat match without a separate India keyword.

The included starter RSS feeds may be changed or unavailable; consult Source health. For private local configuration, copy sources.txt to sources.local.txt. The application uses that file in preference to sources.txt, and Git ignores it. New configuration is read on each scan.

## API settings — local dashboard

Open the EXE or run app.py, then click **API settings**. Enter credentials in the masked fields and select **Save API settings**. A private .env file in the configuration folder stores these values; saved secrets are not returned to the browser or committed to GitHub. This file is plaintext, so keep the local OS account and folder secure. System environment variables take precedence over saved settings. The source archive also contains a blank .env.example.

### Ransomware.live API PRO

Obtain your API key from https://www.ransomware.live/my and enable the Ransomware.live collector. The program requests victim metadata for India (country IN) for the latest 30 days from the API PRO victims route. It stores category/region/sector tags, a hashed record identifier and a provider overview reference, not leak links, screenshots or raw extortion material. A record is a reported claim, not confirmation of an attack. API documentation: https://api-pro.ransomware.live/docs.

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

With the Windows executable, substitute `.\IndiaCyberWatch.exe --telegram-login` and `.\IndiaCyberWatch.exe` for the Python commands above (from the folder containing the executable). Enter Telegram authentication information only in your local terminal. Do not put keys in sources.txt or GitHub. The login creates a sensitive local session under data/; protect it. The initial scan checks up to 200 recent messages per configured channel. Later scans process up to 200 newer messages in order. Not every historical message is collected, and edited/deleted posts are not synchronized. Telegram rate limits and availability apply.

Do not configure channels that trade stolen data, distribute malicious files, or contain private user information. The dashboard extracts only matching category/region/sector tags and direct public post references.

## Authorized onion reporting (optional)

Run a separately installed and appropriately configured local Tor service with a SOCKS listener on 127.0.0.1:9050. Use onion-rss only for a source that publishes an authorized RSS/Atom reporting feed, not a general dark-web search engine or forum. Requests use remote DNS via socks5h, do not fall back to a direct connection, and never follow cross-origin redirects. Onion references are copyable and not opened automatically. This is deliberately not a general-purpose dark-web crawler; it does not discover hidden services, crawl pages, bypass authentication, or retrieve data dumps.

## Features

- India and regional keyword filters, including basic Hindi keywords
- Ransomware, data breach, financial fraud, malware and broader cyber-threat categories
- Sector labels and rule-based priority, not severity predictions
- SQLite storage and duplicate suppression by source/entry ID
- Default 15-minute polling; scan-now button; source status and error visibility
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
