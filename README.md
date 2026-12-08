# ThreatIntelligence

A Rails 8 application that turns threat intelligence articles into actionable security assessments for your company's infrastructure. Paste a URL, get AI-enriched IOCs, then run an automated penetration-scoped analysis against your company profile — all powered by a local Ollama model and a Bolt MCP bridge.

---

## How it works

```
Threat Article URL
       │
       ▼
 IOC Extractor ──── regex extraction (IPs, domains, hashes, CVEs, …)
       │                         +
       │             LLM fallback (vulnerability advisories with no regex hits)
       │
       ▼
 IOC Enrichment Job  ──── Ollama reads the article and annotates every IOC:
       │                  role · context · severity · suggested tools
       │                  + article summary · threat actor · MITRE ATT&CK phases
       │
       ▼
 Threat Analysis  ──── company infrastructure profile +
       │                enriched IOCs fed to Bolt MCP bridge
       │
       ▼
 Bolt MCP Bridge  ──── Ollama decides which tools to call
       │                (nmap · nuclei · httpx · whois · dns_lookup · cve_check · …)
       │                streams tool events back in real time
       │
       ▼
 Structured Assessment  ──── CVSS score · threat level · relevant IOCs
                               · recommended actions
```

---

## Features

### IOC Extractor
- Fetches any public threat intelligence article and extracts IOCs by regex: IPv4/IPv6, domains, URLs, email addresses, MD5/SHA1/SHA256 hashes, CVEs, registry keys, Windows/Unix file paths, Bitcoin addresses, MAC addresses
- Handles defanged IOCs (`hxxp://`, `evil[.]com`, `user[@]domain`)
- **LLM fallback** — when regex finds nothing (e.g. a PostgreSQL vulnerability advisory), Ollama reads the full article and formulates indicators: CVE IDs, affected software/versions, vulnerability types, threat actors
- One-click Export JSON of all extracted IOCs

### AI IOC Enrichment
- Runs automatically as a background job after extraction
- Ollama annotates every IOC with: role in the attack, one-sentence context from the article, severity (critical/high/medium/low), and suggested MCP tools to run against it
- Also produces: article summary, threat actor attribution, campaign name, MITRE ATT&CK phases, recommended defender focus
- Results are shown on the extraction page in an intelligence summary card; LLM-derived indicators are clearly labelled

### Company Infrastructure Registry
- Store and manage company profiles: IP ranges, domains, mail servers, nameservers, ASNs, technology stack
- Infrastructure data is included in every threat analysis so the LLM can cross-reference IOCs against the company's actual assets

### Threat Analysis
- Combines an IOC extraction with a company profile and sends them to the Bolt MCP bridge
- **Live streaming** — bridge events arrive as NDJSON and are persisted to the database in real time; the show page polls and renders a live tool timeline as each MCP tool fires and completes
- After the bridge finishes, a second Ollama call produces a structured assessment: overall threat level (CRITICAL/HIGH/MEDIUM/LOW/NONE), CVSS 3.1 base score, relevant IOCs with DIRECT/INDIRECT/CONTEXTUAL relevance classification, recommended remediation actions
- Full job progress log is visible while the analysis runs and saved for review afterwards

---

## Tech stack

| Layer | Technology |
|---|---|
| Framework | Ruby 3.4.3 / Rails 8.0.5 |
| Database | PostgreSQL (primary + cache + queue + cable) |
| Background jobs | Solid Queue (in-process via Puma plugin) |
| Frontend | Hotwire (Turbo + Stimulus) · Tailwind CSS · daisyUI |
| LLM | Ollama (local, default model: `granite4.1:8b-bolt`) |
| Bridge | Bolt MCP bridge — Python API exposing 25 security tools over MCP |
| HTTP clients | HTTParty (sync) · Faraday (streaming NDJSON) · Net::HTTP (Ollama streaming) |
| Asset pipeline | Propshaft + ImportMap (no build step) |
| Deployment | Kamal + Thruster (Docker) |

---

## Prerequisites

- Ruby 3.4.3
- PostgreSQL
- [Ollama](https://ollama.ai) running locally with the `granite4.1:8b-bolt` model pulled
- Bolt MCP bridge running (default: `http://localhost:8080`)

---

## Setup

```bash
# Clone and install dependencies
git clone https://github.com/Sajawal007/threatintelligence.git
cd threatintelligence
bundle install

# Create and migrate the database
bin/rails db:prepare

# Start the dev server (Rails + Tailwind watcher)
bin/dev
```

The app will be available at `http://localhost:3000`.

### Environment variables

| Variable | Default | Description |
|---|---|---|
| `OLLAMA_URL` | `http://localhost:11434` | Ollama API base URL |
| `OLLAMA_MODEL` | `granite4.1:8b-bolt` | Model used for enrichment and assessment |
| `BOLT_BRIDGE_URL` | `http://localhost:8080` | Bolt MCP bridge base URL |

---

## Usage

### 1. Add a company profile
Go to **Companies** and create a profile for the organisation you want to assess. Add its IP ranges, domains, technologies, and ASNs — the more detail, the more relevant the IOC cross-referencing will be.

### 2. Extract IOCs from an article
Paste a threat intelligence article URL on the home page and click **Extract IOCs**. The app fetches the article, runs regex extraction, then queues an AI enrichment job. When enrichment completes the page shows a full intelligence summary card.

### 3. Run a threat analysis
From any completed extraction, click **Analyse** and select a company. The bridge streams tool events back in real time — you'll see each tool fire and complete in a live timeline. When done, a structured assessment shows threat level, CVSS score, and recommended actions.

---

## Architecture notes

**Data flow for streaming analyses**

The `ThreatAnalysisService` calls `BoltBridge.scan_stream`, which opens a persistent HTTP connection to `/scan/stream` on the bridge. Each NDJSON line (`tool_start`, `tool_end`, `final`, `error`) is parsed and written to the `scan_events` table immediately. The show page polls every 4 seconds and re-renders the `_scan_timeline` partial, giving a live view of what the LLM is doing. If the bridge doesn't support `/scan/stream` the service falls back to the synchronous `/scan` endpoint automatically.

**IOC enrichment at extraction time**

Enrichment runs once, immediately after extraction, via `IocEnrichmentJob`. The result is cached in the `enriched_context` JSONB column on `ioc_extractions`. Every subsequent threat analysis reads from this cache — enrichment is never re-run per analysis. This keeps analysis startup fast and makes the enriched data available to browse independently of any analysis.

**LLM-derived IOCs**

When an article yields zero regex matches (vulnerability advisories, patch notes, general threat reports), `IocEnrichmentService` switches to a different system prompt that instructs Ollama to formulate indicators from the article text. The output is stored in the same `enriched_context.iocs` array with extended type values (`Software`, `CVE`, `VulnerabilityType`, `Vendor`, etc.) and is labelled **AI-derived** in the UI.

---

## Development

```bash
bin/dev              # Start dev server
bin/rails test       # Run tests
bin/rubocop          # Lint
bin/brakeman         # Security scan
bin/rails db:migrate # Run pending migrations
```

To trigger an enrichment job manually:
```bash
bin/rails runner "IocEnrichmentJob.perform_now(IocExtraction.last.id)"
```
