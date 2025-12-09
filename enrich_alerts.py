from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List

from elasticsearch import Elasticsearch
from pull_iocs import search_misp_ioc

# ===== Elastic config =====
ELASTIC_HOST = "http://localhost:9200"
ELASTIC_USER = "elastic"
ELASTIC_PASS = "changeme123"

ALERT_INDEX = "alerts"
ENRICHED_INDEX = "alerts_enriched"
# ==========================


def get_es_client() -> Elasticsearch:
    """
    Create an Elasticsearch client for the lab.
    """
    return Elasticsearch(
        ELASTIC_HOST,
        basic_auth=(ELASTIC_USER, ELASTIC_PASS),
        verify_certs=False,
    )


def build_ioc_candidates(alert_doc: Dict[str, Any]) -> List[tuple[str, str]]:
    """
    Extract IoC candidates from an alert document and map them to MISP type hints.
    """
    candidates: List[tuple[str, str]] = []

    src_ip = alert_doc.get("source_ip")
    if src_ip:
        candidates.append(("ip-src", src_ip))

    dst_ip = alert_doc.get("dest_ip")
    if dst_ip:
        candidates.append(("ip-dst", dst_ip))

    domain = alert_doc.get("domain")
    if domain:
        candidates.append(("domain", domain))

    file_hash = alert_doc.get("file_hash")
    if file_hash:
        candidates.append(("md5", file_hash))  # adjust if you use other hash types

    return candidates


def enrich_alert(alert_doc: Dict[str, Any]) -> Dict[str, Any]:
    """
    Take a single alert document and enrich it with MISP threat intel.
    Returns a new document ready to be indexed into alerts_enriched.
    """
    ti_hits: List[Dict[str, Any]] = []

    for type_hint, value in build_ioc_candidates(alert_doc):
        results = search_misp_ioc(value, type_hint=type_hint, limit=5)
        if results:
            ti_hits.extend(results)

    enriched: Dict[str, Any] = {
        "@timestamp": datetime.now(timezone.utc).isoformat(),
        "original_alert": alert_doc,
        "ti_hits": ti_hits,
        "enriched": bool(ti_hits),
    }

    # Optional human-readable summary
    if ti_hits:
        first = ti_hits[0]
        value = first.get("ioc_value")
        event_info = first.get("event_info") or "Unknown event"
        first_seen = first.get("event_date") or "N/A"
        enriched["summary"] = (
            f"Alert IOC {value} matched MISP event '{event_info}' "
            f"(first seen {first_seen})"
        )
    else:
        enriched["summary"] = "No MISP matches for alert IoCs"

    return enriched


def fetch_alerts(es: Elasticsearch, size: int = 100) -> List[Dict[str, Any]]:
    """
    Fetch a batch of alerts from the alerts index.
    For now this just does a match_all; later you can add time-based filters.
    """
    resp = es.search(
        index=ALERT_INDEX,
        query={"match_all": {}},
        size=size,
    )
    return resp["hits"]["hits"]


def main() -> None:
    es = get_es_client()

    hits = fetch_alerts(es)
    print(f"Found {len(hits)} alerts to enrich")

    for hit in hits:
        alert_source = hit.get("_source", {})
        if not alert_source:
            continue

        enriched_doc = enrich_alert(alert_source)

        res = es.index(
            index=ENRICHED_INDEX,
            document=enriched_doc,
        )
        print(
            f"- Enriched alert_id={alert_source.get('alert_id')} "
            f"-> result={res.get('result')} "
            f"(enriched={enriched_doc['enriched']})"
        )


if __name__ == "__main__":
    main()


#	TGeazrdQCGY7AZY4gw0PBfU1Vu5M39f0jdGFO5KJ