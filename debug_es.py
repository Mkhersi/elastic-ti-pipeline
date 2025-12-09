from elasticsearch import Elasticsearch

ELASTIC_HOST = "http://localhost:9200"
ELASTIC_USER = "elastic"
ELASTIC_PASS = "changeme123"

es = Elasticsearch(
    ELASTIC_HOST,
    basic_auth=(ELASTIC_USER, ELASTIC_PASS),
    verify_certs=False,
)

print("=== es.info() ===")
info = es.info()
print(info)

print("\n=== _cat/indices ===")
indices = es.cat.indices(v=True)
print(indices)
