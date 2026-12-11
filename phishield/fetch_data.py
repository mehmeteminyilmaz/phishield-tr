"""Download real feeds into data/raw/. Run: python -m phishield.fetch_data

Sources (verify each provider's terms before redistributing; raw data is git-ignored):
  - PhishTank  online-valid.csv   (phish, has submission_time + target brand)
  - OpenPhish  community feed     (phish, fetch-time only)
  - Phishing.Database ACTIVE links (phish, large, filtered to Turkey-related)
  - Tranco top-1M                 (benign proxy; also the real .tr domains)
USOM (usom.gov.tr) currently serves a bot-challenge HTML page instead of the list; it is NOT
fetched. If USOM grants access, drop its URL list into data/raw/usom.txt (one URL per line).
"""
import csv
import io
import os
import re
import sys
import zipfile
import urllib.request

UA = {"User-Agent": "Mozilla/5.0 phishield-research"}
RAW = "data/raw"


def get(url, timeout=180):
    return urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=timeout).read()


def save(name, data):
    os.makedirs(RAW, exist_ok=True)
    with open(os.path.join(RAW, name), "wb") as f:
        f.write(data)
    print(f"saved {name}: {len(data)/1e6:.1f} MB")


def main():
    jobs = {
        "phishtank.csv": "https://data.phishtank.com/data/online-valid.csv",
        "openphish.txt": "https://openphish.com/feed.txt",
        "phishing_database.txt": "https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-links-ACTIVE.txt",
        "tranco.zip": "https://tranco-list.eu/top-1m.csv.zip",
    }
    for name, url in jobs.items():
        try:
            save(name, get(url))
        except Exception as e:
            print(f"FAILED {name}: {e}", file=sys.stderr)


if __name__ == "__main__":
    main()
