from __future__ import annotations

import argparse
import sys
import zipfile
from pathlib import Path
from urllib.request import Request, urlopen

DATA_DIR = Path(__file__).resolve().parents[1] / "data"

CANDIDATES = {
    "cicids2017": "https://www.unb.ca/cic/datasets/ids-2017.html",
    "cicids2018": "https://www.unb.ca/cic/datasets/ids-2018.html",
    "unsw_nb15": "https://research.unsw.edu.au/projects/unsw-nb15-dataset",
    "cicddos2019": "https://www.unb.ca/cic/datasets/ddos-2019.html",
    "ctu13": "https://www.stratosphereips.org/datasets-ctu13",
}


def download(url: str, destination: Path, timeout: int = 30) -> bool:
    try:
        request = Request(url, headers={"User-Agent": "AegisMesh-Dataset-Downloader/1.0"})
        with urlopen(request, timeout=timeout) as response:
            destination.write_bytes(response.read())
        return True
    except Exception as exc:
        print(f"{destination.name}: download unavailable ({exc})", file=sys.stderr)
        return False


def find_archives(directory: Path) -> list[Path]:
    return sorted(set(directory.rglob("*.zip")) | set(directory.rglob("*.ZIP")))


def extract_archives(directory: Path) -> None:
    for archive in find_archives(directory):
        try:
            with zipfile.ZipFile(archive) as opened:
                opened.extractall(directory)
        except zipfile.BadZipFile:
            continue


def main() -> int:
    parser = argparse.ArgumentParser(description="Download public AegisMesh training datasets")
    parser.add_argument("--timeout", type=int, default=30)
    parser.add_argument("--url", action="append", default=[], help="name=url additional direct CSV/archive URL")
    args = parser.parse_args()

    DATA_DIR.mkdir(parents=True, exist_ok=True)
    for name, url in CANDIDATES.items():
        print(f"{name}: source page {url}")

    for item in args.url:
        if "=" not in item:
            print(f"invalid --url value: {item}", file=sys.stderr)
            continue
        name, url = item.split("=", 1)
        suffix = Path(url).suffix.lower().split("?")[0]
        if suffix not in {".csv", ".zip"}:
            print(f"{name}: direct URL must end in .csv or .zip", file=sys.stderr)
            continue
        destination = DATA_DIR / name / (Path(url).name or f"{name}{suffix}")
        destination.parent.mkdir(parents=True, exist_ok=True)
        if download(url, destination, args.timeout):
            print(f"{name}: downloaded {destination}")

    extract_archives(DATA_DIR)
    csv_count = sum(1 for _ in DATA_DIR.rglob("*.csv"))
    print(f"Available CSV files: {csv_count}")
    print("Place manually downloaded public datasets under data/<dataset-name>/ when a provider requires authentication.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
