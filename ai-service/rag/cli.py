from __future__ import annotations

import argparse
import json
from typing import Any

from rag.search import search_knowledge


def _parse_filter(values: list[str]) -> dict[str, Any]:
    result = {}
    for item in values:
        key, separator, value = item.partition("=")
        if not separator or not key or not value:
            raise ValueError(f"Filter must be FIELD=VALUE: {item}")
        result[key] = value
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Search the security knowledge base")
    parser.add_argument("query", help="Natural-language security question")
    parser.add_argument("--top-k", type=int, default=4)
    parser.add_argument("--filter", action="append", default=[], metavar="FIELD=VALUE")
    args = parser.parse_args(argv)
    results = search_knowledge(
        args.query,
        top_k=args.top_k,
        filter=_parse_filter(args.filter),
    )
    print(json.dumps(results, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
