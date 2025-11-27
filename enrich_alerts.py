from datetime import datetime, timezone
from elasticsearch import Elasticsearch

ELASTIC_HOST = "http://localhost:9200"
ELASTIC_USER = "elastic"
ELASTIC_PASS = "changeme123"
ALERT_INDEX = "alerts"
ENRICHED_INDEX = "alerts_enriched"


def enrich_alert_no_ti(alert_doc: dict) -> dict:
    """
    For now, just wrap the original alert in an 'enriched' document
    without any real threat intel. This proves the pipeline works
    end-to-end.
    """
    enriched_doc = {
        "@timestamp": datetime.now(timezone.utc).isoformat(),
        "original_alert": alert_doc,
        "ti_hits": [],              # no TI yet
        "enriched": False,
        "summary": "No TI enrichment implemented yet (pipeline test)",
    }
    return enriched_doc


def main():
    es = Elasticsearch(
        ELASTIC_HOST,
        basic_auth=(ELASTIC_USER, ELASTIC_PASS),
        verify_certs=False,
    )

    # Get all alerts (small lab, so match_all is fine)
    resp = es.search(
        index=ALERT_INDEX,
        query={"match_all": {}},
        size=100,
    )

    hits = resp["hits"]["hits"]
    print(f"Found {len(hits)} alerts to enrich")

    for hit in hits:
        alert_source = hit["_source"]
        enriched_doc = enrich_alert_no_ti(alert_source)

        res = es.index(
            index=ENRICHED_INDEX,
            document=enriched_doc,
        )
        print(
            f"- Enriched alert_id={alert_source.get('alert_id')} "
            f"-> result={res.get('result')}"
        )


if __name__ == "__main__":
    main()
