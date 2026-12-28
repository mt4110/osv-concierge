#!/bin/bash
# Post-install smoke test. Only changes a new temporary Git repository.
set -eu
umask 077
export PATH=/usr/bin:/bin
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_COMMON_DIR GIT_OBJECT_DIRECTORY GIT_CONFIG_COUNT
cli=$HOME/.local/bin/osv-concierge
test -x "$cli"
repo=$(mktemp -d)
printf '試験用 Git ディレクトリ %s\n' "$repo"
cd "$repo"
git init -q --template=
git config user.email qa@example.invalid
git config user.name QA
printf 'FROM scratch\nUSER 1001\nHEALTHCHECK NONE\n' > Dockerfile
git add Dockerfile
time "$cli" guard --staged
mkdir -p .git/hooks
cat > .git/hooks/pre-commit <<'HOOK'
#!/bin/sh
exec "$HOME/.local/bin/osv-concierge" guard --staged
HOOK
chmod 700 .git/hooks/pre-commit
git commit -qm clean
dummy=VGhpcyBpcyBhIGhhcm1sZXNzIHRlc3QgZml4dHVyZSBvbmx5
printf '%s\n' '-----BEGIN PRIVATE KEY-----' "$dummy" '-----END PRIVATE KEY-----' > sample.txt
git add sample.txt
echo fixed > sample.txt
rc=0
"$cli" guard --staged > .git/blocked 2>&1 || rc=$?
test "$rc" = 3
if git commit -qm secret >> .git/blocked 2>&1; then exit 1; fi
if grep -Fq "$dummy" .git/blocked; then exit 1; fi
test "$(git rev-list --count HEAD)" = 1
git add sample.txt
git commit -qm fixed
test "$(git rev-list --count HEAD)" = 2
echo '確認完了。正常通過、ステージ上のダミー鍵で停止、再ステージ後の通過。'
