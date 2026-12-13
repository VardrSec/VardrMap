"""
Outbound webhook notifications.

Users configure a Discord/Slack-style incoming webhook URL in Settings.
The payload includes both "content" (Discord) and "text" (Slack) keys so
either platform accepts it without per-platform configuration.

Delivery is best-effort: send_webhook never raises, and callers dispatch it
via FastAPI BackgroundTasks so a slow webhook never delays an API response.

SSRF model: the backend itself makes the outbound POST, so a webhook URL is an
attacker-controlled request target. Two layers guard it:

  1. validate_webhook_url() — a cheap, no-network check run when the URL is
     saved. Requires HTTPS and rejects loopback/private/link-local *IP literals*
     and obvious local names. Gives immediate feedback on bad input.

  2. send_webhook() — re-validates and then *resolves the host and blocks any
     private/loopback/link-local/reserved address* immediately before sending.
     This is the authoritative guard: it runs at request time, so it also
     catches DNS names that resolve (or have been re-pointed via rebinding) to
     internal addresses such as cloud-metadata endpoints. A blocked or
     unresolvable host means the request is never made.
"""
import asyncio
import html
import ipaddress
import logging
import re
import urllib.parse
from typing import Optional

import httpx
from outbound import is_blocked_ip, public_addresses

logger = logging.getLogger("vardrmap.notifications")

_WEBHOOK_TIMEOUT = 5  # seconds
_DELIVERIES = asyncio.Semaphore(8)

# Severity ordering for threshold comparison
_SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
VALID_SEVERITIES = set(_SEVERITY_ORDER)


def severity_meets_threshold(severity: str, minimum: str) -> bool:
    """True if `severity` is at or above `minimum`. Unknown severities never match."""
    sev = _SEVERITY_ORDER.get((severity or "").lower())
    floor = _SEVERITY_ORDER.get((minimum or "").lower())
    if sev is None or floor is None:
        return False
    return sev >= floor


def validate_webhook_url(url: str) -> Optional[str]:
    """Return an error message if the URL is not a safe webhook target, else None.

    Fast, no-network pre-check used when a webhook URL is saved. Requires HTTPS
    and rejects local names and private/loopback/link-local IP literals. DNS
    names that resolve to private ranges are intentionally *not* caught here —
    that check is enforced authoritatively at send time by send_webhook(), so it
    cannot be bypassed by DNS rebinding.
    """
    if re.search(r"[\x00-\x20\x7f]", url):
        return "webhook_url must not contain whitespace or control characters"
    try:
        parsed = urllib.parse.urlparse(url)
        _ = parsed.port  # validate bracket/port syntax before delivery
    except ValueError:
        return "webhook_url is malformed"
    if parsed.username is not None or parsed.password is not None:
        return "webhook_url must not contain credentials"
    if parsed.scheme != "https":
        return "webhook_url must use https"
    host = parsed.hostname or ""
    if not host:
        return "webhook_url must include a hostname"
    if host == "localhost" or host.endswith(".localhost") or host.endswith(".internal"):
        return "webhook_url must not point to a local address"
    try:
        if is_blocked_ip(ipaddress.ip_address(host)):
            return "webhook_url must not point to a private address"
    except ValueError:
        pass  # hostname, not an IP literal — resolution is checked at send time
    return None


async def _post_to_address(url: str, address: str, message: str) -> None:
    original = httpx.URL(url)
    # Connect to the validated literal, with the original HTTP host and TLS
    # identity. No second hostname lookup can rebind the request inward.
    target = original.copy_with(host=address)
    discord_text = re.sub(r"([\\*\x60_~|<>\[\]()#\-+!])", r"\\\1", message)
    payload = {
        "content": discord_text,
        "allowed_mentions": {"parse": []},
        "flags": 4,  # Discord suppresses link embeds.
        "text": html.escape(message, quote=False),
        "mrkdwn": False,
        "unfurl_links": False,
        "unfurl_media": False,
    }
    async with httpx.AsyncClient(trust_env=False) as client:
        async with client.stream(
            "POST", target, headers={"Host": original.netloc.decode("ascii")},
            extensions={"sni_hostname": original.raw_host.decode("ascii")},
            json=payload, timeout=_WEBHOOK_TIMEOUT, follow_redirects=False,
        ) as response:
            response.raise_for_status()


async def send_webhook(url: str, message: str) -> bool:
    """POST a notification message. Never raises — returns False on any failure
    or if the SSRF guard rejects the target.

    The guard runs again here (not only at config time) because this is where the
    outbound request is actually made: re-validating and re-resolving immediately
    before sending blocks names that point — or have been re-pointed — at private
    or metadata addresses.

    Failures are logged: delivery is dispatched from a background task, so the
    caller never inspects the return value, and a silent swallow here would make
    a misconfigured or blocked webhook invisible.
    """
    error = validate_webhook_url(url)
    if error is not None:
        logger.warning("webhook not sent — rejected by validation: %s", error)
        return False
    try:
        host = urllib.parse.urlparse(url).hostname or ""
        async with asyncio.timeout(_WEBHOOK_TIMEOUT), _DELIVERIES:
            addresses = await asyncio.to_thread(public_addresses, host)
            if not addresses:
                logger.warning("webhook not sent — host %r did not resolve to a public address", host)
                return False
            await _post_to_address(url, addresses[0], message)
        logger.debug("webhook delivered to %s", host)
        return True
    except Exception as exc:
        # HTTP errors may include the complete URL (and its webhook secret).
        logger.warning("webhook delivery to %s failed: %s", host, type(exc).__name__)
        return False
