"""Download real feeds into data/raw_urls.csv (url,label,source,ts).
Check each source's terms before redistributing. Never visit the malicious URLs in a normal browser.
Usage: python -m phishield.fetch_data
"""
import csv, io, sys, time, zipfile, datetime as dt
import urllib.request

UA = {"User-Agent": "phishield-research/0.1"}
OUT = "data/raw_urls.csv"


def get(url, timeout=60):
    return urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=timeout).read()


def main():
    now = dt.datetime.utcnow().isoformat()
    rows = []
    try:  # OpenPhish community feed (no per-item timestamp -> use fetch time)
        for l in get("https://openphish.com/feed.txt").decode().split():
            rows.append((l, 1, "openphish", now))
    except Exception as e: print("openphish failed", e, file=sys.stderr)
    try:  # URLhaus recent CSV (malware distribution; has dateadded)
        txt = get("https://urlhaus.abuse.ch/downloads/csv_recent/").decode()
        for r in csv.reader(l for l in txt.splitlines() if not l.startswith("#")):
            if len(r) > 3: rows.append((r[2], 1, "urlhaus", r[1]))
    except Exception as e: print("urlhaus failed", e, file=sys.stderr)
    try:  # USOM (Turkey national CERT) malicious URL list
        for l in get("https://www.usom.gov.tr/url-list.txt").decode().split():
            rows.append((l, 1, "usom", now))
    except Exception as e: print("usom failed", e, file=sys.stderr)
    try:  # Tranco top-1M benign proxy
        z = zipfile.ZipFile(io.BytesIO(get("https://tranco-list.eu/top-1m.csv.zip", 120)))
        for i, l in enumerate(z.read("top-1m.csv").decode().splitlines()):
            if i >= 50000: break
            rows.append((l.split(",")[1], 0, "tranco", now))
    except Exception as e: print("tranco failed", e, file=sys.stderr)
    with open(OUT, "w", newline="", encoding="utf-8") as f:
        csv.writer(f).writerows([("url", "label", "source", "ts")] + rows)
    print(len(rows), "rows ->", OUT)


if __name__ == "__main__":
    main()
