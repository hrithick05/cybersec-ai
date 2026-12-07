from __future__ import annotations

import argparse

from rag.search import search_knowledge

EVAL_QUERIES = [
    ("many failed SSH logins from one IP", "T1110"),
    ("one password guessed repeatedly against a single account", "T1110.001"),
    ("the same password tried against many different usernames", "T1110.003"),
    ("automated sign-ins using credentials exposed in a data breach", "T1110.004"),
    ("a valid user account logs in at an unusual hour and location", "T1078"),
    ("an intruder moves laterally to another host over SSH", "T1021.004"),
    ("a host probes many ports to discover running network services", "T1046"),
    ("an external system probes public targets for exposed weaknesses", "T1595"),
    ("automated scanning for known vulnerabilities on internet hosts", "T1595.002"),
    ("a network service is overwhelmed by excessive attack traffic", "T1498"),
    ("a direct flood of packets exhausts a server's network capacity", "T1498.001"),
    ("SQL injection exploits a vulnerable public-facing application", "T1190"),
    ("HTTP requests are used as command-and-control communication", "T1071.001"),
    ("DNS queries carry command-and-control messages", "T1071.004"),
    ("stolen files leave through an existing command-and-control channel", "T1041"),
]


def evaluate() -> tuple[int, int]:
    hits = 0
    for query, expected_id in EVAL_QUERIES:
        results = search_knowledge(query, top_k=3)
        found = any(
            result["metadata"].get("technique_id") == expected_id
            for result in results
        )
        hits += int(found)
        print(f"{'HIT' if found else 'MISS'} {expected_id}: {query}")
    total = len(EVAL_QUERIES)
    print(f"Top-3 hit rate: {hits}/{total} = {hits / total:.1%}")
    return hits, total


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Evaluate ATT&CK retrieval hit rate")
    parser.parse_args(argv)
    evaluate()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
