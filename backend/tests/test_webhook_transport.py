"""Webhook delivery pins the approved address without losing TLS identity."""
import asyncio
from unittest.mock import MagicMock, patch

import httpx
import pytest
from notifications import _post_to_address, send_webhook, validate_webhook_url


@pytest.mark.parametrize("url", ["https://[broken/h", "https://example.com:bad/h", "https://user:secret@example.com/h", "https://example.com/h\n", "https://100.64.0.1/h"])
def test_malformed_webhook_urls_are_rejected(url):
    assert validate_webhook_url(url) is not None


def test_transport_pins_ip_preserves_hostname_and_checks_status():
    with patch("notifications.httpx.AsyncClient") as factory:
        client = factory.return_value.__aenter__.return_value
        client.stream = MagicMock()
        response = client.stream.return_value.__aenter__.return_value
        response.raise_for_status = MagicMock()
        asyncio.run(_post_to_address(
            "https://hooks.example:8443/private-hook", "93.184.216.34", "<!channel> **hello**"
        ))
        factory.assert_called_once_with(trust_env=False)
        args, kwargs = client.stream.call_args
        assert args[0] == "POST"
        assert args[1].host == "93.184.216.34"
        assert args[1].port == 8443
        assert kwargs["headers"]["Host"] == "hooks.example:8443"
        assert kwargs["extensions"]["sni_hostname"] == "hooks.example"
        assert kwargs["follow_redirects"] is False
        assert kwargs["json"]["allowed_mentions"] == {"parse": []}
        assert "<!channel>" not in kwargs["json"]["content"]
        assert "&lt;!channel&gt;" in kwargs["json"]["text"]
        assert kwargs["json"]["mrkdwn"] is False
        response.raise_for_status.assert_called_once()
        response.aread.assert_not_called()


def test_rebinding_cannot_trigger_a_second_hostname_resolution():
    public = [(2, 1, 6, "", ("93.184.216.34", 443))]
    private = [(2, 1, 6, "", ("127.0.0.1", 443))]
    with patch("outbound.socket.getaddrinfo", side_effect=[public, private]) as dns, patch("notifications._post_to_address") as post:
        assert asyncio.run(send_webhook("https://hooks.example/h", "hello"))
        assert dns.call_count == 1
        post.assert_called_once_with("https://hooks.example/h", "93.184.216.34", "hello")


def test_delivery_deadline_cancels_the_request():
    async def stalled(*args):
        await asyncio.sleep(10)

    with patch("notifications._WEBHOOK_TIMEOUT", 0.05), patch(
        "notifications._post_to_address", side_effect=stalled,
    ) as send:
        assert not asyncio.run(send_webhook("https://93.184.216.34/h", "hello"))
        send.assert_awaited_once()


def test_delivery_errors_do_not_log_webhook_secret(caplog):
    secret_url = "https://93.184.216.34/private-webhook-secret"
    with patch("notifications._post_to_address", side_effect=httpx.ConnectError(secret_url)):
        assert not asyncio.run(send_webhook(secret_url, "hello"))
    assert "private-webhook-secret" not in caplog.text
