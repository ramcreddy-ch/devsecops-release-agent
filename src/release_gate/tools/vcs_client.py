"""VCS status-check client, abstracted behind a Protocol so the gate can
target GitHub-style commit statuses or GitLab-style pipeline statuses
without the graph knowing which. The Gate Decision Agent posts a status
check back to the VCS after every evaluation -- including fail-closed
blocks, so "the gate never ran" is never indistinguishable from "the gate
passed" on the PR itself.
"""

from __future__ import annotations

from typing import Protocol

from release_gate.tools.models import VCSStatusCheck


class VCSClient(Protocol):
    def post_status_check(self, check: VCSStatusCheck) -> bool: ...

    def get_last_status_check(self, repo: str, commit_sha: str) -> VCSStatusCheck | None: ...


class FakeVCSClient:
    """In-memory stand-in recording every posted status check, keyed by
    (repo, commit_sha) -> latest check, plus the full history for
    idempotency/audit assertions in tests.
    """

    def __init__(self) -> None:
        self._latest: dict[tuple[str, str], VCSStatusCheck] = {}
        self.history: list[VCSStatusCheck] = []
        self._unavailable = False

    def mark_unavailable(self) -> None:
        self._unavailable = True

    def post_status_check(self, check: VCSStatusCheck) -> bool:
        if self._unavailable:
            raise ConnectionError("VCS API unavailable")
        self._latest[(check.repo, check.commit_sha)] = check
        self.history.append(check)
        return True

    def get_last_status_check(self, repo: str, commit_sha: str) -> VCSStatusCheck | None:
        return self._latest.get((repo, commit_sha))


class GitHubVCSClient:
    """Real GitHub Commit Status API implementation. Requires a VCS API
    token with `repo:status` scope; not exercised in unit tests."""

    def __init__(self, base_url: str, api_token: str, timeout_seconds: float = 10.0) -> None:
        import httpx

        self._base_url = base_url.rstrip("/")
        self._timeout = timeout_seconds
        self._client = httpx.Client(
            base_url=self._base_url,
            headers={
                "Authorization": f"token {api_token}",
                "Accept": "application/vnd.github+json",
            },
            timeout=timeout_seconds,
        )

    def post_status_check(self, check: VCSStatusCheck) -> bool:
        github_state = {
            "success": "success",
            "failure": "failure",
            "error": "error",
            "pending": "pending",
        }[check.state]
        resp = self._client.post(
            f"/repos/{check.repo}/statuses/{check.commit_sha}",
            json={
                "state": github_state,
                "context": check.context,
                "description": check.description[:140],
                "target_url": check.target_url,
            },
        )
        resp.raise_for_status()
        return True

    def get_last_status_check(self, repo: str, commit_sha: str) -> VCSStatusCheck | None:
        resp = self._client.get(f"/repos/{repo}/commits/{commit_sha}/status")
        if resp.status_code != 200:
            return None
        body = resp.json()
        statuses = [
            s for s in body.get("statuses", []) if s.get("context") == "devsecops/release-gate"
        ]
        if not statuses:
            return None
        latest = statuses[0]
        return VCSStatusCheck(
            repo=repo,
            commit_sha=commit_sha,
            state=latest["state"],
            description=latest.get("description", ""),
            target_url=latest.get("target_url"),
        )
