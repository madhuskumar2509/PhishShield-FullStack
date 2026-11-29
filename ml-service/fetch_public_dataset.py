"""Download, clean, deduplicate, and merge public phishing & benign URL datasets.

Supports:
  - OpenPhish public feed (https://openphish.com/feed.txt)
  - PhishTank public CSV (https://data.phishtank.com/data/online-valid.csv)
  - Tranco top domains benign baseline (https://tranco-list.eu/top-1m.csv.zip)
  - Custom local CSV files (--phish-csv / --benign-csv)

Usage:
  python fetch_public_dataset.py --output ../datasets/public_phishing_dataset.csv --max-per-class 2500
"""

import argparse
import csv
import io
import urllib.request
import zipfile
from pathlib import Path
from urllib.parse import urlparse

from feature_extractor import get_root_domain

OPENPHISH_FEED_URL = "https://openphish.com/feed.txt"
PHISHTANK_CSV_URL = "https://data.phishtank.com/data/online-valid.csv"
TRANCO_ZIP_URL = "https://tranco-list.eu/top-1m.csv.zip"


def normalize_url(raw: str) -> str:
    url = (raw or "").strip()
    if not url:
        return ""
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    try:
        parsed = urlparse(url)
        if not parsed.hostname:
            return ""
        return url
    except Exception:
        return ""


def fetch_text(url: str, timeout: int = 20) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "PhishShield-DatasetBuilder/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace")


def load_openphish(limit: int) -> list[tuple[str, str]]:
    text = fetch_text(OPENPHISH_FEED_URL)
    rows: list[tuple[str, str]] = []
    for line in text.splitlines():
        url = normalize_url(line)
        if url:
            rows.append((url, "openphish"))
            if len(rows) >= limit:
                break
    return rows


def load_phishtank(limit: int) -> list[tuple[str, str]]:
    text = fetch_text(PHISHTANK_CSV_URL)
    reader = csv.DictReader(io.StringIO(text))
    rows: list[tuple[str, str]] = []
    for row in reader:
        url = normalize_url(row.get("url", ""))
        if url:
            rows.append((url, "phishtank"))
            if len(rows) >= limit:
                break
    return rows


def load_tranco_benign(limit: int) -> list[tuple[str, str]]:
    req = urllib.request.Request(TRANCO_ZIP_URL, headers={"User-Agent": "PhishShield-DatasetBuilder/1.0"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        raw_bytes = resp.read()
    with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
        csv_name = zf.namelist()[0]
        rows: list[tuple[str, str]] = []
        with zf.open(csv_name) as fh:
            for line in io.TextIOWrapper(fh, encoding="utf-8", errors="replace"):
                parts = line.strip().split(",")
                if len(parts) < 2:
                    continue
                domain = parts[1].strip().lower()
                if domain:
                    rows.append((f"https://www.{domain}/", "tranco_benign"))
                    if len(rows) >= limit:
                        break
        return rows


def build_clean_dataset(output_path: Path, max_per_class: int) -> None:
    phish_rows: list[tuple[str, str]] = []
    benign_rows: list[tuple[str, str]] = []

    try:
        phish_rows.extend(load_openphish(max_per_class))
        print(f"Fetched {len(phish_rows)} phishing URLs from OpenPhish.")
    except Exception as exc:
        print(f"OpenPhish fetch skipped: {exc}")

    if len(phish_rows) < max_per_class:
        try:
            needed = max_per_class - len(phish_rows)
            pt_rows = load_phishtank(needed)
            phish_rows.extend(pt_rows)
            print(f"Fetched {len(pt_rows)} phishing URLs from PhishTank.")
        except Exception as exc:
            print(f"PhishTank fetch skipped: {exc}")

    try:
        benign_rows.extend(load_tranco_benign(max_per_class))
        print(f"Fetched {len(benign_rows)} benign URLs from Tranco.")
    except Exception as exc:
        print(f"Tranco fetch skipped: {exc}")

    if not phish_rows or not benign_rows:
        raise RuntimeError(
            "Unable to download both phishing and benign public feeds from this environment. "
            "Provide local CSV inputs or run in an environment with internet access."
        )

    seen_urls: set[str] = set()
    phish_domains: set[str] = set()
    cleaned: list[tuple[str, int, str, str]] = []

    for url, cat in phish_rows:
        if url in seen_urls:
            continue
        host = (urlparse(url).hostname or "").lower()
        root = get_root_domain(host)
        if not root:
            continue
        seen_urls.add(url)
        phish_domains.add(root)
        cleaned.append((url, 1, root, cat))

    for url, cat in benign_rows:
        if url in seen_urls:
            continue
        host = (urlparse(url).hostname or "").lower()
        root = get_root_domain(host)
        # Prevent cross-class domain overlap leakage
        if not root or root in phish_domains:
            continue
        seen_urls.add(url)
        cleaned.append((url, 0, root, cat))

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["url", "label", "root_domain", "source_category"])
        writer.writerows(cleaned)

    print(f"Saved {len(cleaned)} deduplicated URLs to {output_path}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Build deduplicated public phishing dataset")
    parser.add_argument(
        "--output",
        type=Path,
        default=Path(__file__).resolve().parent.parent / "datasets" / "public_phishing_dataset.csv",
    )
    parser.add_argument("--max-per-class", type=int, default=2000)
    args = parser.parse_args()
    build_clean_dataset(args.output, args.max_per_class)
