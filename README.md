# Automated Recon Tool

A modular pipeline for **passive and active reconnaissance** of a target
domain that produces structured HTML/PDF reports.

> ⚠️ **Authorized security testing only.** Scope and authorization are
> first-class inputs. The tool defaults to passive-only; every active module
> is gated behind an explicit `--active` flag and a scope confirmation.

## Status

Early build. Foundation is in place; recon modules are added one at a time.

- [x] Project scaffold
- [x] Config loader (`config.yaml`, env-var secrets, scope rules)
- [x] Normalized result schema (`{type, value, source, confidence, metadata, timestamp, host, target}`)
- [x] Store (SQLite + JSON, dedup, host-centric correlation view)
- [x] Orchestrator with passive/active gating
- [ ] Shodan module + minimal HTML report (first vertical slice)
- [ ] theHarvester + crt.sh (passive)
- [ ] Subdomain enumeration w/ wildcard + live-host filtering (active)
- [ ] Technology fingerprinting (active)
- [ ] Correlation + full HTML/PDF templates
- [ ] Async + token-bucket rate limiting

## Layout

```
.
├── main.py                 # CLI entry + orchestrator
├── config.yaml             # your config (gitignored) — copy from the example
├── config.example.yaml     # template: scope, API keys, rate limits
├── core/
│   ├── schema.py           # the normalized result schema (source of truth)
│   ├── config.py           # config loader + Scope helper
│   ├── store.py            # SQLite/JSON persistence + correlation view
│   ├── runner.py           # async scheduling + rate limiting (later)
│   └── normalizer.py       # output unification (later)
├── modules/
│   ├── base.py             # uniform ReconModule interface + ModuleContext
│   ├── subdomains.py       # Sublist3r + DNS brute-force (active)
│   ├── osint.py            # theHarvester wrapper (passive)
│   ├── shodan_lookup.py    # Shodan API (passive)
│   └── fingerprint.py      # Wappalyzer / tech detection (active)
├── report/
│   ├── templates/          # Jinja2 HTML templates
│   ├── html_report.py
│   └── pdf_report.py
└── wordlists/
```

## Setup

```bash
python -m venv .venv && . .venv/Scripts/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt

cp config.example.yaml config.yaml                 # then edit scope + keys
export SHODAN_API_KEY=...                           # secrets come from the env
```

Edit `config.yaml` and set `scope.domains` to the domains you are
**authorized** to test, plus an `authorization_note`.

## Usage

```bash
python main.py example.com                 # passive only (default)
python main.py example.com --active        # passive + active (confirms scope)
python main.py example.com --active --yes  # non-interactive scope confirm
python main.py example.com --config my.yaml --output-dir runs/
```

Each run writes a timestamped SQLite database and JSON export to the output
directory (default `data/`). Reports are added in a later phase.

## Design notes

- **One schema to rule them all.** Every module emits
  `{type, value, source, confidence, metadata, timestamp, host, target}`.
  The `host` field is the correlation key that stitches a subdomain to its
  IP, that IP's Shodan services, and the technologies detected on it.
- **Swappable tools.** Modules implement a single `ReconModule` interface, so
  subfinder/amass can replace sublist3r without touching the orchestrator.
- **Graceful failure.** A module that errors (exhausted Shodan quota, a dead
  theHarvester source) is logged and skipped; the run continues and the gap is
  recorded in the report metadata.
- **Secrets stay out of git.** API keys are referenced as `${ENV_VAR}` in
  config and `config.yaml` is gitignored.
