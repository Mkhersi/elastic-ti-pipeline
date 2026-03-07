
# ElasticSearch SIEM Alert Enrichment Pipeline 

This is a personal security engineering project that enriches SIEM style alerts from elasticSearch, extracts IOC candidates, queries the MISP threat intelligence platform via its REST API and enriches alerts that are stored in a new index in elasticSearch and can be brought up in Kibana for analysis. 

# Architecture 

Simulated SIEM Alerts
        |
        v
Elasticsearch (alerts index)
        |
        v
Python Enrichment Script (IoC extraction + MISP lookup + scoring)
        |
        v
MISP Threat Intel (REST API)
        |
        v
Elasticsearch (alerts_enriched index)
        |
        v
Kibana (Discover + Dashboards)



# What it does 
 - Takes alerts from elasticSearch's "alerts" index and pulls IOC candidates (source IP, destination IP, file hash etc.)
 - Queries MISP for matching events/attributes and normalises those results into ti_hits
 - Scores threat hits deterministically and computes a final confidence score based on the strongest hit. (anti-inflation)
 - Indexes enriched documents into alerts_enriched index 
 - Visualises enrichment coverage and prioritisation signals in Kibana dashboards.


# Repo Structure 

elastic-ti-lab/
├── docker-compose.yml
├── enrich_alerts.py
├── config_example.py
├── requirements.txt
├── README.md
├── mappings/
│   ├── alerts_mapping.json
│   └── alerts_enriched_mapping.json
└── screenshots/
    ├── dashboard.png
    └── discover_enriched_alert.png


# Prerequisites 

- Docker + Docker Compose 
- Python 3.10+
- A running MISP instance (local docker MISP is fine)



# Setup 

1. From the root of the repository run this command --> docker compose up -d
2. Check elasticSearch in terminal --> curl -u elastic:${ELASTIC_PASSWORD} http://localhost:9200 (note: replace <ELASTIC_PASSWORD> with the value defined in your .env file)
3. Open Kibana at http://localhost:5601
3. Python environment setup (run the commands below)
    # Windows PowerShell:
    python -m venv venv
    .\venv\Scripts\Activate.ps1
    pip install -r requirements.txt

4. Configure secrets - copy example config file and edit it. (cp config_example.py config.py)
5. Create indices (optional if they are already created). Mappings are stored under mappings/. You can create the indices via Kibana Dev Tools or curl using these mappings
6. Run enrichment - python enrich_alerts.py
    Expected outcomes include - 
    - Number of alerts found
    - Each enriched document indexed
    - enriched=True when MISP returns hits


# Example of enriched document 
- orignal_alert - raw alert
- ti_hits[] - normalised MISP hits
- enriched - boolean 
- hit_count
- confidence_score
- max_hit_reason (explainability string)

# Kibana Dashboards 

Suggested visuals:
- Enrichment coverage: enriched true vs false (donut)
- Top destination IPs (bar) filtered to enriched:true
- Confidence score distribution (histogram)
- Severity vs confidence (table)
- Screenshots are included under screenshots/.

# Next Steps 

- Add OpenCTI as alternative intelligence backend
- Integrate caching for IOC lookups to reduce API calls and improve throughput
- Evolve enrichment into elasticSearch ingestion pipeline (where appropriate)
- Add batching and bounded concurrency for higher alert volumes


