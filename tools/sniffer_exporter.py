# MOVED - do not edit or deploy this file.
#
# The canonical sniffer exporter lives in the monitoring repo:
#   ~/Projects/Personal/monitoring/sniffer-exporter/sniffer_exporter.py
# and deploys from /opt/stacks/monitoring-stack/sniffer-exporter on the
# inspiron (compose service sniffer-exporter, built from that context).
#
# This copy drifted stale and was then edited as if canonical on 2026-12-10,
# which clobbered the deployed exporter twice in one evening and briefly
# removed the publish-timestamp liveness metrics the alerting depends on.
# Kept as a tombstone so references fail loudly instead of silently using
# a wrong-version file.
raise SystemExit("sniffer_exporter.py moved to the monitoring repo - see header comment")
