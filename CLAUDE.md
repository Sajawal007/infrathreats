# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Purpose

This is a threat intelligence Rails 8 application that:
1. Extracts Indicators of Compromise (IOCs) from data sources
2. Maintains a database of companies' infrastructure information
3. Feeds extracted IOCs + infrastructure data into the Claude API
4. Triggers Bolt MCP system and returns threat analysis results

## Commands

**Development:**
```bash
bin/dev                  # Start dev server (Rails + Tailwind CSS watcher via Foreman)
bin/setup                # Full environment setup (install deps, prepare DB, optionally start server)
```

**Testing:**
```bash
bin/rails test           # Run unit and integration tests
bin/rails test:system    # Run browser/system tests
bin/rails test TEST=test/path/to/specific_test.rb  # Run a single test file
```

**Linting & Security:**
```bash
bin/rubocop              # Ruby linting (Rails Omakase style)
bin/brakeman             # Security vulnerability scan
bin/importmap audit      # JavaScript dependency audit
```

**Database:**
```bash
bin/rails db:prepare     # Create and migrate the database
bin/rails db:migrate     # Run pending migrations
```

**Deployment:**
```bash
bin/kamal deploy         # Deploy via Kamal (Docker-based)
```

## Architecture

**Stack:** Ruby 3.4.3 / Rails 8.0.5 / PostgreSQL / Hotwire (Turbo + Stimulus) / Tailwind CSS + daisyUI

**Four PostgreSQL databases** (configured in `config/database.yml`):
- `primary` — main app data
- `cache` — Solid Cache backing store
- `queue` — Solid Queue job store
- `cable` — Solid Cable (Action Cable) backing store

**Key Rails components:**
- `Solid Queue` — background job processing (in-process, configurable to dedicated machine)
- `Solid Cache` — production cache layer
- `Solid Cable` — WebSocket adapter
- `Propshaft` + `ImportMap` — asset pipeline with no JS build step
- `Hotwire` — SPA-like navigation (Turbo) + JavaScript controllers (Stimulus)
- `Kamal` + `Thruster` — Docker deployment with HTTP asset caching

**CI/CD** (`.github/workflows/ci.yml`): Runs Brakeman, importmap audit, RuboCop, and the full test suite with PostgreSQL on every PR and push to main.

## Current State

This is an early-stage scaffold. The only implemented route is the home page (`PageController#home`). No IOC, Company, or Infrastructure models/migrations exist yet. The Anthropic SDK gem is not yet added but is the next integration step per the README.

The planned data flow: IOC extractor → PostgreSQL → combined with infrastructure data → Claude API → Bolt MCP → threat analysis results returned to frontend.
