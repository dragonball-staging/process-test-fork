#!/usr/bin/env python3
"""
Minimal zero-dependency Aone CI outbound sync script:
1. Placeholder hook for pre-outbound security & internal Agent scan.
2. Mints a short-lived GitHub App installation token using stdlib + openssl.
3. Unshallows git history if needed and pushes the scanned branch to the public staging fork.
4. Prints the one-click URL for the developer to open the upstream PR personally.
"""

import base64
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

UPSTREAM_REPO = os.environ.get("UPSTREAM_REPO", "dragonball-staging/upstream-test")
STAGING_FORK_REPO = os.environ.get("STAGING_FORK_REPO", "dragonball-staging/process-test-fork")
BASE_BRANCH = os.environ.get("BASE_BRANCH", "main")


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def detect_branch() -> str:
    candidate_keys = (
        "CI_COMMIT_REF_NAME",
        "AONE_BRANCH",
        "AONE_CI_BRANCH",
        "AONE_SOURCE_BRANCH",
        "GIT_BRANCH",
        "BRANCH_NAME",
        "GITHUB_HEAD_REF",
        "GITHUB_REF_NAME",
        "GITHUB_REF",
    )
    for key in candidate_keys:
        val = os.environ.get(key, "").strip()
        if val and val != "HEAD":
            return val.removeprefix("refs/heads/").removeprefix("origin/")

    # Check git symbolic-ref first
    abbrev = subprocess.check_output(["git", "rev-parse", "--abbrev-ref", "HEAD"], text=True).strip()
    if abbrev and abbrev != "HEAD":
        return abbrev

    # Fallback for detached HEAD in CI: match HEAD SHA against origin heads
    head_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    ls_out = subprocess.check_output(["git", "ls-remote", "--heads", "origin"], text=True)
    matched = []
    for line in ls_out.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[0] == head_sha and parts[1].startswith("refs/heads/"):
            bname = parts[1].removeprefix("refs/heads/")
            matched.append(bname)
    # Prefer non-base branch if multiple point to same SHA
    for bname in matched:
        if bname != BASE_BRANCH:
            return bname
    return matched[0] if matched else "HEAD"


def ensure_full_history() -> None:
    is_shallow = subprocess.check_output(
        ["git", "rev-parse", "--is-shallow-repository"], text=True
    ).strip()
    if is_shallow == "true":
        print("      Repository is shallow; running 'git fetch --unshallow origin'...")
        subprocess.run(["git", "fetch", "--unshallow", "origin"], check=True)


def run_placeholder_scan(branch: str) -> None:
    print(f"[1/3] Running pre-outbound security & internal Agent check on branch '{branch}' (placeholder)...")
    commit_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    author_email = subprocess.check_output(["git", "log", "-1", "--format=%ae"], text=True).strip()
    print(f"      Commit: {commit_sha}")
    print(f"      Author email: {author_email}")
    print("      Scan status: PASS")


def load_pem_private_key(raw: str) -> bytes:
    cleaned = raw.strip()
    if "BEGIN" in cleaned:
        cleaned = cleaned.replace("\\n", "\n")
        return (cleaned + "\n").encode("utf-8")
    decoded = base64.b64decode(cleaned)
    return decoded if decoded.endswith(b"\n") else decoded + b"\n"


def mint_github_app_token(app_id: str, installation_id: str, pem_bytes: bytes) -> str:
    now = int(time.time())
    header = b64url(json.dumps({"alg": "RS256", "typ": "JWT"}, separators=(",", ":")).encode())
    payload = b64url(
        json.dumps({"iat": now - 60, "exp": now + 540, "iss": app_id}, separators=(",", ":")).encode()
    )
    signing_input = f"{header}.{payload}".encode("ascii")

    with tempfile.NamedTemporaryFile(mode="wb", delete=True) as key_file:
        key_file.write(pem_bytes)
        key_file.flush()
        sig = subprocess.check_output(
            ["openssl", "dgst", "-sha256", "-sign", key_file.name],
            input=signing_input,
        )
    jwt_token = f"{header}.{payload}.{b64url(sig)}"

    url = f"https://api.github.com/app/installations/{installation_id}/access_tokens"
    req = urllib.request.Request(
        url,
        method="POST",
        headers={
            "Authorization": f"Bearer {jwt_token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "dragonball-aone-outbound-sync",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            body = json.loads(resp.read().decode("utf-8"))
            return body["token"]
    except urllib.error.HTTPError as e:
        err_body = e.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"Failed to mint GitHub App installation token (HTTP {e.code}): {err_body}") from e


def push_to_staging_fork(token: str, branch: str) -> None:
    ensure_full_history()
    print(f"[2/3] Pushing scanned branch '{branch}' to https://github.com/{STAGING_FORK_REPO}.git ...")
    remote_url = f"https://x-access-token:{token}@github.com/{STAGING_FORK_REPO}.git"
    proc = subprocess.run(
        ["git", "push", "--force", remote_url, f"HEAD:refs/heads/{branch}"],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        safe_err = proc.stderr.replace(token, "***")
        safe_out = proc.stdout.replace(token, "***")
        raise RuntimeError(f"git push to staging fork failed:\n{safe_out}\n{safe_err}")


def main() -> int:
    branch = detect_branch()
    if not branch or branch == "HEAD":
        print("ERROR: Could not determine branch name.", file=sys.stderr)
        return 1
    if branch == BASE_BRANCH:
        print(f"Branch is '{BASE_BRANCH}'; skipping feature-branch outbound push to staging fork.")
        return 0

    run_placeholder_scan(branch)

    app_id = os.environ.get("GH_APP_ID", "").strip()
    installation_id = os.environ.get("GH_APP_INSTALLATION_ID", "").strip()
    raw_key = os.environ.get("GH_APP_PRIVATE_KEY", "").strip()
    if not (app_id and installation_id and raw_key):
        print(
            "ERROR: Missing GH_APP_ID, GH_APP_INSTALLATION_ID, or GH_APP_PRIVATE_KEY in Aone CI secrets.",
            file=sys.stderr,
        )
        return 1

    pem_bytes = load_pem_private_key(raw_key)
    token = mint_github_app_token(app_id, installation_id, pem_bytes)
    push_to_staging_fork(token, branch)

    fork_owner, fork_name = STAGING_FORK_REPO.split("/", 1)
    encoded_branch = urllib.parse.quote(branch, safe="/-._")
    pr_url = (
        f"https://github.com/{UPSTREAM_REPO}/compare/"
        f"{BASE_BRANCH}...{fork_owner}:{fork_name}:{encoded_branch}?expand=1"
    )
    print("\n" + "=" * 76)
    print("[3/3] Outbound sync succeeded!")
    print("Click the link below to open the PR with your personal GitHub account:")
    print(f"  {pr_url}")
    print("=" * 76 + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
