"""Slack approval-notification client, abstracted behind a Protocol.
Notifies the security-lead channel when a gate evaluation needs human
waiver approval; the actual approval decision is always made through the
RBAC-protected API endpoint (api/routes/waivers.py), never inferred from a
Slack reply -- Slack is a notification surface, not an approval channel,
so a spoofed/replayed Slack message can never itself approve a waiver.
"""

from __future__ import annotations

from typing import Protocol


class SlackApprovalClient(Protocol):
    def notify_approval_needed(
        self, *, channel: str, waiver_id: str, service: str, commit_sha: str, summary: str
    ) -> bool: ...

    def notify_decision(
        self, *, channel: str, waiver_id: str, decision: str, actor: str
    ) -> bool: ...


class FakeSlackApprovalClient:
    def __init__(self) -> None:
        self.sent_messages: list[dict[str, str]] = []
        self._unavailable = False

    def mark_unavailable(self) -> None:
        self._unavailable = True

    def notify_approval_needed(
        self, *, channel: str, waiver_id: str, service: str, commit_sha: str, summary: str
    ) -> bool:
        if self._unavailable:
            return False
        self.sent_messages.append(
            {
                "channel": channel,
                "type": "approval_needed",
                "waiver_id": waiver_id,
                "service": service,
                "commit_sha": commit_sha,
                "summary": summary,
            }
        )
        return True

    def notify_decision(self, *, channel: str, waiver_id: str, decision: str, actor: str) -> bool:
        if self._unavailable:
            return False
        self.sent_messages.append(
            {
                "channel": channel,
                "type": "decision",
                "waiver_id": waiver_id,
                "decision": decision,
                "actor": actor,
            }
        )
        return True


class WebhookSlackApprovalClient:
    """Real implementation posting to a Slack incoming webhook. Not
    exercised in unit tests."""

    def __init__(self, webhook_url: str, timeout_seconds: float = 10.0) -> None:
        import httpx

        self._webhook_url = webhook_url
        self._client = httpx.Client(timeout=timeout_seconds)

    def notify_approval_needed(
        self, *, channel: str, waiver_id: str, service: str, commit_sha: str, summary: str
    ) -> bool:
        resp = self._client.post(
            self._webhook_url,
            json={
                "channel": channel,
                "text": (
                    f"Waiver approval needed: {waiver_id} for {service}@{commit_sha[:8]}\n{summary}"
                ),
            },
        )
        return resp.status_code < 300

    def notify_decision(self, *, channel: str, waiver_id: str, decision: str, actor: str) -> bool:
        resp = self._client.post(
            self._webhook_url,
            json={"channel": channel, "text": f"Waiver {waiver_id} {decision} by {actor}"},
        )
        return resp.status_code < 300
