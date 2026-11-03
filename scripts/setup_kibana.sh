#!/usr/bin/env bash
# Create Kibana data views for the two demo indices.
set -euo pipefail

KIBANA="${KIBANA:-http://127.0.0.1:5601}"

echo "Waiting for Kibana at $KIBANA ..."
until curl -fs "$KIBANA/api/status" >/dev/null 2>&1; do sleep 5; done

for name in vulnerable secure; do
  curl -fs -X POST "$KIBANA/api/data_views/data_view" \
    -H 'kbn-xsrf: true' -H 'Content-Type: application/json' \
    -d "{\"data_view\": {\"title\": \"demo-$name\", \"name\": \"demo-$name\", \"timeFieldName\": \"@timestamp\"}, \"override\": true}" \
    >/dev/null && echo "Created data view demo-$name"
done

echo "Open $KIBANA/app/discover and pick demo-vulnerable or demo-secure."
