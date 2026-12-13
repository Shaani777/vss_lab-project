"""Tags Cowrie commands with MITRE ATT&CK techniques and classifies attacker IPs."""
import os, re, time
from datetime import datetime, timezone
from elasticsearch import Elasticsearch, helpers

es = Elasticsearch(os.getenv("ES_URL", "http://localhost:9200"))

MITRE = [
    (r"\b(wget|curl|tftp|scp)\b", "T1105", "Ingress Tool Transfer", "Command and Control"),
    (r"/etc/passwd|/etc/shadow|\bwhoami\b|\bid\b|\blast\b|\bw\b", "T1087", "Account Discovery", "Discovery"),
    (r"\buname\b|/proc/|\bhostname\b|\blscpu\b|ifconfig|\bip a|\bps\b", "T1082", "System Information Discovery", "Discovery"),
    (r"crontab|authorized_keys|rc\.local", "T1053", "Scheduled Task / Persistence", "Persistence"),
    (r"chmod|\./|\bsh\b|\bbash\b|\bpython", "T1059", "Command and Scripting Interpreter", "Execution"),
    (r"\brm\b|history -c|unset HISTFILE", "T1070", "Indicator Removal", "Defense Evasion"),
]

def tag_commands():
    query = {"bool": {"filter": [{"term": {"eventid": "cowrie.command.input"}}],
                      "must_not": [{"exists": {"field": "mitre_id"}}]}}
    actions = []
    for hit in helpers.scan(es, index="cowrie-*", query={"query": query}):
        msg = hit["_source"].get("message", "")
        cmd = msg[5:] if msg.startswith("CMD: ") else msg
        doc = {"mitre_id": "none", "mitre_name": "Unclassified", "mitre_tactic": "Unclassified"}
        for pattern, tid, name, tactic in MITRE:
            if re.search(pattern, cmd):
                doc = {"mitre_id": tid, "mitre_name": name, "mitre_tactic": tactic}
                break
        doc["command"] = cmd
        actions.append({"_op_type": "update", "_index": hit["_index"], "_id": hit["_id"], "doc": doc})
    if actions:
        helpers.bulk(es, actions)
        print(f"tagged {len(actions)} commands", flush=True)

def classify_attackers():
    agg = es.search(index="cowrie-*", size=0, aggs={
        "ips": {"terms": {"field": "src_ip", "size": 500},
                "aggs": {"types": {"terms": {"field": "eventid", "size": 30}}}}})
    for b in agg["aggregations"]["ips"]["buckets"]:
        c = {t["key"]: t["doc_count"] for t in b["types"]["buckets"]}
        failed = c.get("cowrie.login.failed", 0)
        ok = c.get("cowrie.login.success", 0)
        cmds = c.get("cowrie.command.input", 0)
        dl = c.get("cowrie.session.file_download", 0)
        if dl: kind = "Malware Dropper"
        elif ok and cmds: kind = "Interactive Intruder"
        elif failed >= 5: kind = "Brute-Forcer"
        else: kind = "Scanner"
        risk = min(100, failed * 2 + ok * 15 + cmds * 5 + dl * 30)
        es.index(index="attackers", id=b["key"], document={
            "src_ip": b["key"], "attacker_type": kind, "risk_score": risk,
            "failed_logins": failed, "successful_logins": ok, "commands": cmds,
            "downloads": dl, "updated": datetime.now(timezone.utc).isoformat()})

if __name__ == "__main__":
    print("enrichment service started", flush=True)
    while True:
        try:
            if es.indices.exists(index="cowrie-*"):
                tag_commands()
                classify_attackers()
        except Exception as e:
            print("waiting/error:", e, flush=True)
        time.sleep(10)
