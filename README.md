# Email Authentication Checker

![KADIM Mohamed signature](static/signature.svg)

BY: KADIM Mohamed

Check SPF, DKIM and DMARC for **your own domain** — and find out whether anyone can send email pretending to be you. Passive DNS reads only: no email is sent, nothing is spoofed.

## What it checks

| Check | Why it matters |
| --- | --- |
| SPF record exists | Without SPF, anyone can send mail claiming to be from your domain |
| SPF ending (`-all` vs `~all` vs `+all`) | `+all` allows the whole world to send as you; `~all` only soft-fails forged mail; `-all` rejects it |
| SPF lookup count (> 10) | Over 10 DNS lookups, receivers treat SPF as a permanent error |
| SPF includes | Lists which services are allowed to send your mail |
| DKIM selector check | Tries `default`, `mail`, `google`, `selector1`, `selector2` — reports which selector was found, or that none was |
| DKIM key strength | A key shorter than 1024 bits is too weak to trust |
| DMARC record exists | Without DMARC, receivers get no instruction for mail that fails SPF/DKIM |
| DMARC policy (`none` / `quarantine` / `reject`) | `none` only monitors; `reject` is the strongest setting |
| DMARC `pct` and `rua` | `pct` below 100 means the policy only applies to some mail; no `rua` means you get no reports |
| MX record exists | Without MX, the domain cannot receive email at all |
| Spoofable? | No SPF **and** no DMARC means anyone can forge mail from the domain — critical |

Each problem gets a severity (critical / high / medium / low) and a fix in plain English. Score starts at 100 and drops per finding (critical −25, high −15, medium −8, low −3). Grades: A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 40, F below 40.

## What it does NOT do

- No sending email, no spoofing, no attacks. It only **reads** public DNS records, like any mail server does before accepting your mail.
- No login, no credentials, no email content. Past checks in the SQLite database keep DNS records and findings only.

## ⚠️ Legal warning

**Only check domains you own or have written permission to test.** Checking someone else's domain without permission can be illegal. This tool is for defending your own domains.

## Run it

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Web UI (port 3131)
python app.py
# open http://127.0.0.1:3131

# Command line
python cli.py --domain your-domain.com
python cli.py --demo good
python cli.py --demo no-spf --out report.md
python cli.py --domain your-domain.com --db checks.db --out report.md
```

DNS lookups use `dnspython` when installed, otherwise they fall back to the system `nslookup` command.

## Demo data

Three built-in demo domains (invented data, no real domain) so you can try it without a live domain:

- `good` — a small shop with SPF ending in `-all`, a DKIM key and DMARC `p=reject` (scores 100)
- `no-dmarc` — a shop with SPF `~all` and DKIM, but no DMARC record
- `no-spf` — a blog with no SPF, no DKIM and no DMARC — fully spoofable

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest -q
```

Tests mock all DNS lookups — they never touch the network.

## Project layout

```
checker.py      DNS lookups, SPF/DKIM/DMARC parsing, checks and scoring
demo_data.py    built-in demo domains with fake DNS records
db.py           SQLite storage for past checks
report.py       Markdown report generator
cli.py          command-line interface
app.py          Flask web UI (port 3131)
templates/      index + report pages
static/         stylesheet
tests/          pytest suite
```

## License

MIT — see `LICENSE`.

BY: KADIM Mohamed
