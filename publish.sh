#!/usr/bin/env bash
# Used by GitHub Actions. Puts the lists and the history database on the "lists"
# branch as one single commit, so the repository does not grow with every update.
set -euo pipefail
case "${1:-}" in
restore)
  # If the branch exists but the database cannot be read, stop. Starting over would erase the history.
  if git ls-remote --exit-code --heads origin lists >/dev/null; then
    git fetch --depth=1 origin lists
    git show FETCH_HEAD:lessclucked.db.gz | gunzip > lessclucked.db
  else
    code=$?
    [ "$code" -eq 2 ] || exit "$code"   # 2 = no such branch, anything else is a real error
    echo "No lists branch yet, starting fresh."
  fi ;;
push)
  work=$(mktemp -d)
  cp -r dist/public/. "$work"
  gzip -9 -n -c lessclucked.db > "$work/lessclucked.db.gz"
  remote=$(git remote get-url origin)
  cd "$work"
  git init -q -b lists
  git add -A
  git -c user.name="github-actions[bot]" -c user.email="41898282+github-actions[bot]@users.noreply.github.com" \
    commit -q -m "Lists $(date -u +%FT%RZ)"
  if [ -n "${GH_PUSH_TOKEN:-}" ]; then
    auth="AUTHORIZATION: basic $(printf 'x-access-token:%s' "$GH_PUSH_TOKEN" | base64 -w0)"
    git config http.https://github.com/.extraheader "$auth"
  fi
  git push -q --force "$remote" lists ;;
*) echo "usage: publish.sh restore|push" >&2; exit 2 ;;
esac
