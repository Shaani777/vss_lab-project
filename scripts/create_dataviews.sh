#!/bin/bash
K=http://localhost:5601
curl -s -X POST $K/api/data_views/data_view -H 'kbn-xsrf: true' -H 'Content-Type: application/json' \
  -d '{"data_view":{"id":"cowrie","title":"cowrie-*","name":"Cowrie Events","timeFieldName":"@timestamp"},"override":true}' >/dev/null
curl -s -X POST $K/api/data_views/data_view -H 'kbn-xsrf: true' -H 'Content-Type: application/json' \
  -d '{"data_view":{"id":"attackers","title":"attackers","name":"Attackers"},"override":true}' >/dev/null
echo "Data views created: Cowrie Events, Attackers"
