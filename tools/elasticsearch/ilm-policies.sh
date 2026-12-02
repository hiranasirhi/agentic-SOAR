#!/bin/sh
set -e

# ES_URL = ELASTICSEARCH_URL from .env (e.g. https://192.168.56.10:9200).
# -k because the lab node uses a self-signed cert.
# NOTE: the Wazuh indexer is OpenSearch, whose lifecycle API is ISM
# (_plugins/_ism/policies), not Elasticsearch ILM (_ilm/policy). This script
# targets a real Elasticsearch node; on the Wazuh indexer configure retention
# through ISM in the Wazuh dashboard instead.
AUTH=""
if [ -n "$ES_USER" ]; then AUTH="-u $ES_USER:$ES_PASSWORD"; fi

if [ -z "$ES_URL" ]; then
  echo "[ES-INIT] ES_URL not set — aborting" >&2
  exit 1
fi

echo "[ES-INIT] applying ILM policy: wazuh-alerts-policy (delete after 3 days)"
curl -sk $AUTH -X PUT "${ES_URL}/_ilm/policy/wazuh-alerts-policy" \
  -H 'Content-Type: application/json' \
  -d '{
    "policy": {
      "phases": {
        "hot": { "actions": {} },
        "delete": {
          "min_age": "3d",
          "actions": { "delete": {} }
        }
      }
    }
  }' \
  --fail-with-body \
  && echo "" && echo "[ES-INIT] wazuh-alerts-policy OK"

echo "[ES-INIT] applying ILM policy: soar-events-policy (delete after 7 days)"
curl -sk $AUTH -X PUT "${ES_URL}/_ilm/policy/soar-events-policy" \
  -H 'Content-Type: application/json' \
  -d '{
    "policy": {
      "phases": {
        "hot": { "actions": {} },
        "delete": {
          "min_age": "7d",
          "actions": { "delete": {} }
        }
      }
    }
  }' \
  --fail-with-body \
  && echo "" && echo "[ES-INIT] soar-events-policy OK"

# Attach the policies to the actual index templates so NEW indices pick them up.
# If wazuh-alerts-* and soar-events indices already exist without a lifecycle
# policy attached, existing indices won't retroactively get one just from the
# policy existing — you also need to PUT it onto the index/template settings.
# Adjust the index/template names below to match what's actually in your ES
# (check with: curl -sk $AUTH "$ES_URL/_cat/indices?v").

echo "[ES-INIT] attaching soar-events-policy to soar-events index"
curl -sk $AUTH -X PUT "${ES_URL}/soar-events/_settings" \
  -H 'Content-Type: application/json' \
  -d '{ "index.lifecycle.name": "soar-events-policy" }' \
  --fail-with-body \
  && echo "" && echo "[ES-INIT] soar-events index attached"

echo "[ES-INIT] attaching wazuh-alerts-policy to wazuh-alerts-* indices"
curl -sk $AUTH -X PUT "${ES_URL}/wazuh-alerts-*/_settings" \
  -H 'Content-Type: application/json' \
  -d '{ "index.lifecycle.name": "wazuh-alerts-policy" }' \
  --fail-with-body \
  && echo "" && echo "[ES-INIT] wazuh-alerts-* indices attached"

echo "[ES-INIT] done"
