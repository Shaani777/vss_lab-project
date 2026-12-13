"""Real-time alerts: brute-force bursts and malware download attempts."""
import os, time, requests
from elasticsearch import Elasticsearch

es = Elasticsearch(os.getenv("ES_URL", "http://localhost:9200"))
WEBHOOK = os.getenv("DISCORD_WEBHOOK", "")
THRESHOLD = int(os.getenv("THRESHOLD", "15"))
last = {}
seen_dl = set()

def send(msg):
    print("ALERT:", msg, flush=True)
    if WEBHOOK:
        try:
            requests.post(WEBHOOK, json={"content": msg}, timeout=10)
        except Exception as e:
            print("webhook error:", e, flush=True)

print("alert service started", flush=True)
while True:
    try:
        if es.indices.exists(index="cowrie-*"):
            r = es.search(index="cowrie-*", size=0,
                query={"bool": {"filter": [{"term": {"eventid": "cowrie.login.failed"}},
                                           {"range": {"@timestamp": {"gte": "now-1m"}}}]}},
                aggs={"ips": {"terms": {"field": "src_ip", "size": 20}}})
            for b in r["aggregations"]["ips"]["buckets"]:
                if b["doc_count"] >= THRESHOLD and time.time() - last.get(b["key"], 0) > 300:
                    send(f"Brute-force detected: {b['key']} made {b['doc_count']} failed SSH logins in 1 minute")
                    last[b["key"]] = time.time()
            d = es.search(index="cowrie-*", size=10,
                query={"bool": {"filter": [{"term": {"eventid": "cowrie.session.file_download"}},
                                           {"range": {"@timestamp": {"gte": "now-1m"}}}]}})
            for h in d["hits"]["hits"]:
                if h["_id"] not in seen_dl:
                    seen_dl.add(h["_id"])
                    s = h["_source"]
                    send(f"Malware download attempt from {s.get('src_ip')}: {s.get('url')}")
    except Exception as e:
        print("waiting/error:", e, flush=True)
    time.sleep(10)
