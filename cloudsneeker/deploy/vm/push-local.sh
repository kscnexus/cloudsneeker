#!/usr/bin/env bash
# Deploy the local backend changes to the VM over SSH, without GitHub Actions.
#
#   cloudsneeker/deploy/vm/push-local.sh            # build api + mcp, restart
#   SKIP_AUDIT=1 cloudsneeker/deploy/vm/push-local.sh   # faster, skips brand audit
#
# Ships every backend file that differs from main (committed or not) to
# the VM's build clone, rebuilds the images there and restarts the stack.
# shortcut: the next GitHub deploy resets the VM to main, so changes that are not
# merged disappear then; the UI (Vercel) and vm/compose.yml are not pushed.
# Restarting kills any running scan.
set -euo pipefail

HOST="${CLOUDSNEEKER_VM:-cloudsneeker}"
PATHS=(api prowler mcp_server cloudsneeker pyproject.toml uv.lock)
cd "$(git rev-parse --show-toplevel)"

git fetch -q github main
# Deploying a tree that lacks commits already on main would roll the live site back.
if ! git merge-base --is-ancestor github/main HEAD && [[ "${FORCE:-0}" != "1" ]]; then
  echo "This branch is behind github/main: merge or rebase first (FORCE=1 to deploy anyway)"; exit 1
fi
BASE="$(git merge-base HEAD github/main)"
TAG="local-$(git rev-parse --short=8 HEAD)-$(date -u +%m%d%H%M)"
bundle="$(mktemp)"
trap 'rm -f "$bundle" "$bundle.deleted"' EXIT

# --no-renames: a rename must list its old path as deleted, or the VM keeps both copies.
git diff --name-only -z --no-renames --diff-filter=D "$BASE" -- "${PATHS[@]}" >"$bundle.deleted"
{ git diff --name-only -z --no-renames --diff-filter=d "$BASE" -- "${PATHS[@]}"
  git ls-files -z -o --exclude-standard -- "${PATHS[@]}"; } |
  tar -czf "$bundle" --null -T - "$bundle.deleted" --transform "s|.*\.deleted$|.push-deleted|"
echo "==> Changes vs github/main ($(git rev-parse --short "$BASE")):"
tar -tzf "$bundle" | grep -v '^\.push-deleted$' || echo "(none; deploying github/main)"

scp -q "$bundle" "$HOST:/tmp/cloudsneeker-push.tgz"
ssh "$HOST" bash -s -- "$BASE" "$TAG" "${SKIP_AUDIT:-0}" <<'REMOTE'
set -euo pipefail
BASE="$1" TAG="$2"
SRC="$HOME/cloudsneeker-src"
DEPLOY="$HOME/cloudsneeker/cloudsneeker/deploy"
export PATH="$HOME/.local/bin:$PATH"
exec 9>/tmp/cloudsneeker-push.lock
flock -n 9 || { echo "Another push is running on the VM"; exit 1; }
if systemctl is-active --quiet cloudsneeker-deploy.service; then
  echo "The GitHub deploy is running on the VM; try again when it ends"; exit 1
fi

echo "==> Resetting $SRC to $BASE and applying the changes"
git -C "$SRC" fetch -q origin main
git -C "$SRC" checkout -q --detach "$BASE"
git -C "$SRC" reset -q --hard
git -C "$SRC" clean -fdq
tar -xzf /tmp/cloudsneeker-push.tgz -C "$SRC"
if [[ -s "$SRC/.push-deleted" ]]; then
  (cd "$SRC" && xargs -0 rm -f -- <.push-deleted)
fi
rm -f "$SRC/.push-deleted" /tmp/cloudsneeker-push.tgz

df -h / | tail -1
echo "==> Building images $TAG"
(cd "$SRC" && SKIP_CLI=1 SKIP_UI=1 SKIP_AUDIT="$3" bash cloudsneeker/deploy/scripts/build.sh "$TAG")

echo "==> Restarting the stack on $TAG"
cd "$DEPLOY"
sed -i "s/^CLOUDSNEEKER_API_VERSION=.*/CLOUDSNEEKER_API_VERSION=$TAG/; s/^CLOUDSNEEKER_MCP_VERSION=.*/CLOUDSNEEKER_MCP_VERSION=$TAG/" .env
docker compose -f docker-compose.yml -f vm/compose.yml up -d --remove-orphans
docker compose -f docker-compose.yml -f vm/compose.yml ps --format '{{.Name}} {{.Status}}'
REMOTE
echo "==> Live on $TAG"
