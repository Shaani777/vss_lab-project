# Containerized Cybersecurity Honeypot with Centralized Logging and Monitoring
ITL-422 Virtual Systems and Services, Bahria University Islamabad, Fall 2026

Pipeline: Kali -> Cowrie (Docker) -> JSON logs -> Filebeat -> Elasticsearch -> Kibana, plus Python enrichment and alert services.
All testing was done in an isolated lab against our own machines.

Run: ./scripts/setup_wsl.sh && docker compose up -d --build && ./scripts/create_dataviews.sh
Attack: docker compose --profile attack up -d kali && docker compose exec kali bash /attacks/run_attacks.sh

## Restore the dashboard
Kibana -> Stack Management -> Saved Objects -> Import -> select kibana/dashboards.ndjson
