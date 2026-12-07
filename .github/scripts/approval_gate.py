#!/usr/bin/env python3
"""Approval gate: decide whether the bot approves a pull request.

Reads everything through the GitHub API (never checks out or runs PR code):
  - CODEOWNERS from the PR's base branch
  - the PR's changed files
  - the PR's reviews

Rule:
  - no finding in the PR                      -> bot approves
  - finding on a path                         -> bot approves only if at least
    APPROVALS_WHEN_FINDING distinct code owners of that path have approved

A "finding" is simulated: any added line containing FINDING_MARKER.
Without APPROVER_TOKEN the script only reports its decision (dry run).
"""
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

API = os.environ.get("GITHUB_API_URL", "https://api.github.com")
REPO = os.environ["GITHUB_REPOSITORY"]
READ_TOKEN = os.environ["GH_TOKEN"]
APPROVER_TOKEN = os.environ.get("APPROVER_TOKEN", "")
MARKER = os.environ.get("FINDING_MARKER", "SECURITY_FINDING")
NEEDED = int(os.environ.get("APPROVALS_WHEN_FINDING", "2"))
CURRENT_HEAD_ONLY = os.environ.get("CURRENT_HEAD_ONLY", "true").lower() == "true"
CODEOWNERS_PATHS = (".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS")


def api(method, path, token, body=None, raw=False):
    req = urllib.request.Request(
        f"{API}{path}",
        method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github.raw" if raw else "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "approval-gate",
        },
    )
    with urllib.request.urlopen(req) as resp:
        data = resp.read().decode()
    return data if raw else (json.loads(data) if data else None)


def api_all(path, token):
    items, page = [], 1
    sep = "&" if "?" in path else "?"
    while True:
        chunk = api("GET", f"{path}{sep}per_page=100&page={page}", token)
        items.extend(chunk)
        if len(chunk) < 100:
            return items
        page += 1


# ---------- CODEOWNERS ----------

def load_codeowners(ref):
    for path in CODEOWNERS_PATHS:
        try:
            quoted = urllib.parse.quote(path)
            text = api("GET", f"/repos/{REPO}/contents/{quoted}?ref={urllib.parse.quote(ref)}", READ_TOKEN, raw=True)
            return path, parse_codeowners(text)
        except urllib.error.HTTPError as err:
            if err.code != 404:
                raise
    return None, []


def parse_codeowners(text):
    rules = []
    for line in text.splitlines():
        tokens = []
        for token in line.split():
            if token.startswith("#"):
                break
            tokens.append(token)
        if tokens:
            rules.append((tokens[0], tokens[1:], pattern_to_regex(tokens[0])))
    return rules


def pattern_to_regex(pattern):
    """Translate a CODEOWNERS pattern (gitignore-style subset) to a regex."""
    anchored = pattern.startswith("/") or "/" in pattern.rstrip("/")
    dir_only = pattern.endswith("/")
    direct_children_only = pattern.endswith("/*")
    body = pattern.strip("/")
    out, i = "", 0
    while i < len(body):
        if body.startswith("**/", i):
            out += "(?:.*/)?"
            i += 3
        elif body.startswith("**", i):
            out += ".*"
            i += 2
        elif body[i] == "*":
            out += "[^/]*"
            i += 1
        elif body[i] == "?":
            out += "[^/]"
            i += 1
        else:
            out += re.escape(body[i])
            i += 1
    prefix = "^" if anchored else "^(?:.*/)?"
    if dir_only:
        suffix = "/.*$"
    elif direct_children_only:
        suffix = "$"
    else:
        suffix = "(?:/.*)?$"
    return re.compile(prefix + out + suffix)


def owners_for(path, rules):
    """Last matching rule wins, as on GitHub."""
    match = None
    for pattern, owners, regex in rules:
        if regex.match(path):
            match = (pattern, owners)
    return match or (None, [])


_team_cache = {}


def expand_owner(owner):
    """Return (set of lowercase logins, note). Teams are expanded to members."""
    if not owner.startswith("@"):
        return set(), "email owners are not supported"
    name = owner[1:]
    if "/" not in name:
        return {name.lower()}, None
    if owner not in _team_cache:
        org, slug = name.split("/", 1)
        try:
            members = api_all(f"/orgs/{org}/teams/{slug}/members", READ_TOKEN)
            _team_cache[owner] = ({m["login"].lower() for m in members}, None)
        except urllib.error.HTTPError as err:
            _team_cache[owner] = (set(), f"cannot read team members (HTTP {err.code})")
    return _team_cache[owner]


# ---------- PR data ----------

def files_with_findings(files):
    found = set()
    for item in files:
        for line in (item.get("patch") or "").splitlines():
            if line.startswith("+") and not line.startswith("+++") and MARKER in line:
                found.add(item["filename"])
                break
    return found


def latest_reviews(reviews):
    """Latest decisive review per user (comments do not change a decision)."""
    latest = {}
    for review in reviews:
        if review.get("user") and review["state"] in ("APPROVED", "CHANGES_REQUESTED", "DISMISSED"):
            latest[review["user"]["login"].lower()] = review
    return latest


def resolve_pr_number():
    if os.environ.get("PR_NUMBER"):
        return int(os.environ["PR_NUMBER"])
    head_sha = os.environ.get("RUN_HEAD_SHA", "")
    if head_sha:
        for pr in api_all(f"/repos/{REPO}/pulls?state=open", READ_TOKEN):
            if pr["head"]["sha"] == head_sha:
                return pr["number"]
    return None


# ---------- main ----------

def main():
    number = resolve_pr_number()
    if number is None:
        report(["### approval-gate", "No open pull request found for this event; nothing to do."])
        return

    pr = api("GET", f"/repos/{REPO}/pulls/{number}", READ_TOKEN)
    head_sha = pr["head"]["sha"]
    author = pr["user"]["login"].lower()
    files = api_all(f"/repos/{REPO}/pulls/{number}/files", READ_TOKEN)
    reviews = api_all(f"/repos/{REPO}/pulls/{number}/reviews", READ_TOKEN)
    codeowners_path, rules = load_codeowners(pr["base"]["ref"])

    bot_login = os.environ.get("BOT_LOGIN", "github-actions[bot]").lower()
    if APPROVER_TOKEN:
        try:
            bot_login = api("GET", "/user", APPROVER_TOKEN)["login"].lower()
        except urllib.error.HTTPError:
            pass

    latest = latest_reviews(reviews)
    approvers, stale = set(), set()
    for login, review in latest.items():
        if login in (author, bot_login) or review["state"] != "APPROVED":
            continue
        if CURRENT_HEAD_ONLY and review["commit_id"] != head_sha:
            stale.add(login)
        else:
            approvers.add(login)

    findings = files_with_findings(files)
    rows, blocked = [], []
    for item in files:
        path = item["filename"]
        pattern, owners = owners_for(path, rules)
        logins, notes = set(), []
        for owner in owners:
            members, note = expand_owner(owner)
            logins |= members
            if note:
                notes.append(f"{owner}: {note}")
        approving = sorted(logins & approvers)
        if path in findings:
            ok = len(approving) >= NEEDED
            status = f"finding, {len(approving)}/{NEEDED} owner approvals" + (" - OK" if ok else " - BLOCKS")
            if not ok:
                blocked.append(path)
        else:
            status = "no finding"
        rows.append((path, pattern or "(no rule)", " ".join(owners) or "(none)", ", ".join(approving) or "-", status, "; ".join(notes)))

    approve = not blocked
    if not findings:
        reason = "no findings"
    elif approve:
        reason = f"every path with a finding has at least {NEEDED} code-owner approvals"
    else:
        reason = f"{len(blocked)} path(s) with a finding lack {NEEDED} code-owner approvals"

    lines = [
        f"### approval-gate: PR #{number}",
        f"- head: `{head_sha[:7]}`, base: `{pr['base']['ref']}`, author: `{author}`",
        f"- CODEOWNERS: `{codeowners_path or 'not found'}` (read from base branch), {len(rules)} rule(s)",
        f"- counted approvals: {', '.join(sorted(approvers)) or 'none'}"
        + (f"; ignored as stale (older commit): {', '.join(sorted(stale))}" if stale else ""),
        "",
        "| Path | Matching rule | Owners | Approving owners | Status |",
        "|---|---|---|---|---|",
    ]
    for path, pattern, owners, approving, status, notes in rows:
        lines.append(f"| `{path}` | `{pattern}` | {owners} | {approving} | {status}{' (' + notes + ')' if notes else ''} |")
    lines += ["", f"**Decision: {'APPROVE' if approve else 'DO NOT APPROVE'}** - {reason}"]
    lines.append(f"**Action:** {act(number, head_sha, approve, reason, latest.get(bot_login), bot_login)}")
    report(lines)


def act(number, head_sha, approve, reason, bot_review, bot_login):
    if not APPROVER_TOKEN:
        return "dry run (no APPROVER_TOKEN); nothing was changed"
    bot_approved = bool(bot_review) and bot_review["state"] == "APPROVED"
    try:
        if approve:
            if bot_approved and bot_review["commit_id"] == head_sha:
                return f"`{bot_login}` has already approved this commit"
            api("POST", f"/repos/{REPO}/pulls/{number}/reviews", APPROVER_TOKEN,
                {"event": "APPROVE", "commit_id": head_sha, "body": f"approval-gate: {reason}."})
            return f"approved as `{bot_login}`"
        if bot_approved:
            api("PUT", f"/repos/{REPO}/pulls/{number}/reviews/{bot_review['id']}/dismissals", APPROVER_TOKEN,
                {"message": f"approval-gate: {reason}.", "event": "DISMISS"})
            return f"dismissed the earlier approval by `{bot_login}`"
        return "no approval given"
    except urllib.error.HTTPError as err:
        detail = err.read().decode()[:300]
        return f"FAILED to update the review (HTTP {err.code}): {detail}"


def report(lines):
    text = "\n".join(lines) + "\n"
    print(text)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as handle:
            handle.write(text)


if __name__ == "__main__":
    sys.exit(main())
