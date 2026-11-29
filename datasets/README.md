# PhishShield URL Classification Dataset

## Overview
`phishing_urls.csv` contains **260** labeled URLs (`127` benign / legitimate URLs, `label=0`; `133` phishing / impersonation URLs, `label=1`) curated for reproducible lexical & structural phishing classification research.

For large-scale production training against live public feeds, use `ml-service/fetch_public_dataset.py` to ingest and deduplicate public datasets (such as OpenPhish, PhishTank, and Tranco Top Domains) and pass the output file via `train_model.py --dataset <path>`.

## Columns
- `url`: Full URL string.
- `label`: Binary ground truth (`0` = legitimate, `1` = phishing).
- `root_domain`: Registrable root domain (or IPv4 literal using RFC 5737 documentation ranges `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).
- `source_category`: High-level domain or attack vector category (`ecommerce`, `banking`, `payments`, `brand_impersonation`, `homograph_punycode`, `subdomain_spoof`, `ip_hosted_phish`, `logistics_lure`, `fake_reward`, `credential_harvest`, `url_shortener_phish`, `open_redirect_phish`, etc.).

## Data Cleaning & Anti-Leakage Methodology
A well-known pitfall in phishing URL ML benchmarks is **duplicate-domain leakage**, where multiple URLs from the same domain (e.g. `amazon.com/dp/...` and `amazon.com/gp/...`) appear in both training and test splits, artificially inflating accuracy.

PhishShield enforces:
1. Exact URL deduplication and missing/malformed row filtering before feature extraction.
2. **Domain-grouped splitting** (`GroupShuffleSplit` on `root_domain`) in both the Python `ml-service/train_model.py` pipeline and the TypeScript `server/ml/engine.ts` fallback trainer so that **zero root domains appear in both train and test partitions**.

## Limitations & Ethical Notes
1. The bundled repository benchmark uses safe, non-routable RFC 5737 documentation IP addresses and historical phishing URL patterns rather than live active malware payloads.
2. Lexical features alone cannot inspect rendered webpage DOM content, TLS certificate issuer history, or post-redirect landing pages; HTTPS alone is never treated as proof of legitimacy. PhishShield combines ML scores with BrandGuard similarity checks, VirusTotal external reputation (when configured), and explicit uncertainty indicators (`inconclusive`).
