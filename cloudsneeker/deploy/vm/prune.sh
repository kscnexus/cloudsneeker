#!/usr/bin/env bash
# Free disk space on the Cloudsneeker VM by dropping old Docker images and
# build cache.
#
#   bash prune.sh            # defaults below
#   IMAGE_AGE=72h CACHE_LIMIT=4gb bash prune.sh
#
# Removes dangling images, images no container uses that are older than
# IMAGE_AGE, build cache beyond CACHE_LIMIT, and systemd journals beyond
# JOURNAL_LIMIT. Images of running containers, containers and volumes (the
# database, scan output and other data) are never touched.
#
# bootstrap.sh runs it before each build and installs it as
# /usr/local/bin/cloudsneeker-prune with a daily timer, so the disk is also
# freed when no deploy runs. On 2026-12-02 the disk filled between deploys,
# which stopped the Azure VM agent and with it the next deploy.
set -uo pipefail

IMAGE_AGE="${IMAGE_AGE:-72h}"
CACHE_LIMIT="${CACHE_LIMIT:-4gb}"
JOURNAL_LIMIT="${JOURNAL_LIMIT:-500M}"

echo "before: $(df -h / | tail -1)"
docker image prune -f >/dev/null || true
docker image prune -af --filter "until=$IMAGE_AGE" >/dev/null || true
# Docker 28 renamed --keep-storage to --max-used-space.
docker builder prune -f --max-used-space "$CACHE_LIMIT" >/dev/null 2>&1 ||
  docker builder prune -f --keep-storage "$CACHE_LIMIT" >/dev/null 2>&1 || true
if [[ $EUID -eq 0 ]]; then
  journalctl --vacuum-size="$JOURNAL_LIMIT" >/dev/null 2>&1 || true
fi
echo "after:  $(df -h / | tail -1)"
