from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List

from datetime import datetime, timezone, date
from typing import Any, Dict, List, Optional, Tuple


from elasticsearch import Elasticsearch
from pull_iocs import search_misp_ioc

import config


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
        candidates.append(("md5", file_hash))  

    return candidates


IOC_WEIGHTS = {
    "sha256": 40,
    "md5": 30,
    "domain": 30,
    "ip-dst": 20,
    "ip-src": 10,
}

BONUS_TO_IDS = 15
BONUS_HAS_TAGS = 10
BONUS_RECENT = 10   # within RECENT_DAYS
RECENT_DAYS = 180


def _parse_event_date(event_date: Optional[str]) -> Optional[date]:
    """
    MISP event_date is usually 'YYYY-MM-DD'. Return a date object or None.
    """
    if not event_date:
        return None
    try:
        return datetime.strptime(event_date, "%Y-%m-%d").date()
    except ValueError:
        return None


def score_single_hit(hit: Dict[str, Any]) -> int:
    """
    Score a single MISP 'hit' (ctx dict) deterministically.
    """
    score = 0

    ioc_type = hit.get("ioc_type")
    score += IOC_WEIGHTS.get(ioc_type, 0)

    if hit.get("to_ids") is True:
        score += BONUS_TO_IDS

    tags = hit.get("tags") or []
    if isinstance(tags, list) and len(tags) > 0:
        score += BONUS_HAS_TAGS

    d = _parse_event_date(hit.get("event_date"))
    if d is not None:
        age_days = (datetime.now(timezone.utc).date() - d).days
        if age_days >= 0 and age_days <= RECENT_DAYS:
            score += BONUS_RECENT

    # Optional small adjustment using threat_level_id
    # MISP threat_level_id is commonly 1(high) -> 4(low).
    tl = hit.get("threat_level_id")
    try:
        tl_int = int(tl)
        if tl_int == 1:
            score += 10
        elif tl_int == 2:
            score += 5
    except (TypeError, ValueError):
        pass

    return min(score, 100)


def calculate_confidence_score(ti_hits: List[Dict[str, Any]]) -> int:
    """
    B-style: confidence score is the strongest single hit.
    """
    if not ti_hits:
        return 0
    return max(score_single_hit(hit) for hit in ti_hits)



def enrich_alert(alert_doc: Dict[str, Any]) -> Dict[str, Any]:
    """
    Take a single alert document and enrich it with MISP threat intel.
    Returns a new document ready to be indexed into alerts_enriched.
    """
    ti_hits: List[Dict[str, Any]] = []

    # 1) Collect ALL hits first
    for type_hint, value in build_ioc_candidates(alert_doc):
        results = search_misp_ioc(value, type_hint=type_hint, limit=5)
        if results:
            ti_hits.extend(results)

    # 2) Compute per-hit scores + max (Option B)
    hit_scores = [(hit, score_single_hit(hit)) for hit in ti_hits]
    confidence_score = max((s for _, s in hit_scores), default=0)

    best_hit = None
    best_score = -1
    for hit, s in hit_scores:
        if s > best_score:
            best_score = s
            best_hit = hit

    max_hit_reason = None
    if best_hit:
        tag_count = len(best_hit.get("tags") or [])
        max_hit_reason = (
            f"type={best_hit.get('ioc_type')} "
            f"to_ids={best_hit.get('to_ids')} "
            f"date={best_hit.get('event_date')} "
            f"tags={tag_count}"
        )

    enriched: Dict[str, Any] = {
        "@timestamp": datetime.now(timezone.utc).isoformat(),
        "original_alert": alert_doc,
        "ti_hits": ti_hits,
        "enriched": bool(ti_hits),
        "confidence_score": confidence_score,
        "hit_count": len(ti_hits),
        "max_hit_reason": max_hit_reason,
    }

    # Optional human-readable summary
    if ti_hits:
        first = ti_hits[0]
        enriched["ti_primary_ioc"] = first.get("ioc_value")
        enriched["ti_primary_type"] = first.get("ioc_type")
        enriched["ti_primary_event"] = first.get("event_info")
        enriched["ti_primary_date"] = first.get("event_date")
        enriched["ti_tags"] = first.get("tags", [])
    else:
        enriched["ti_primary_ioc"] = None
        enriched["ti_primary_type"] = None
        enriched["ti_primary_event"] = None
        enriched["ti_primary_date"] = None
        enriched["ti_tags"] = []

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
