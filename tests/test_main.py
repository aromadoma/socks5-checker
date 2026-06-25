import asyncio
from datetime import datetime, timezone
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from main import (
    _check_proxy,
    decode_port,
    parse_js_variables,
    parse_proxies,
    retrieve_csrf_token,
    save_to_redis,
)


# --- parse_js_variables ---

def test_parse_js_variables_no_script():
    assert parse_js_variables("<html></html>") == {}


def test_parse_js_variables_simple_assignments():
    html = '<script type="text/javascript">x0=1;x1=5;</script>'
    assert parse_js_variables(html) == {"x0": 1, "x1": 5}


def test_parse_js_variables_xor_assignment():
    # x1 = 1 XOR x0 = 1 XOR 3 = 2
    html = '<script type="text/javascript">x0=3;x1=1^x0;</script>'
    result = parse_js_variables(html)
    assert result["x0"] == 3
    assert result["x1"] == 2


def test_parse_js_variables_xor_unknown_ref():
    html = '<script type="text/javascript">x0=1;x1=5^unknown;</script>'
    result = parse_js_variables(html)
    assert "x0" in result
    assert "x1" not in result


# --- decode_port ---

def test_decode_port_no_pairs():
    assert decode_port("no pairs here", {"x0": 1}) is None


def test_decode_port_missing_variable():
    assert decode_port("document.write((x0^x9))", {"x0": 1}) is None


def test_decode_port_single_pair():
    # 3 XOR 2 = 1
    assert decode_port("document.write((x0^x1))", {"x0": 3, "x1": 2}) == 1


def test_decode_port_multi_pair_1080():
    # (1^0)(0^0)(8^0)(0^0) → "1080" → 1080
    js_vars = {"x0": 1, "x1": 0, "x2": 0, "x3": 0, "x4": 8, "x5": 0, "x6": 0, "x7": 0}
    script = "document.write((x0^x1)(x2^x3)(x4^x5)(x6^x7))"
    assert decode_port(script, js_vars) == 1080


# --- retrieve_csrf_token ---

def test_retrieve_csrf_token_found():
    response = MagicMock()
    response.text = '<html><body><input name="xx0" value="abc123"></body></html>'
    assert retrieve_csrf_token(response) == "abc123"


def test_retrieve_csrf_token_missing():
    response = MagicMock()
    response.text = "<html><body></body></html>"
    with pytest.raises(RuntimeError):
        retrieve_csrf_token(response)


# --- parse_proxies ---

SOCKS5_HTML = """
<html>
<head>
<script type="text/javascript">x0=5;x1=0;</script>
</head>
<body><table>
<tr class="spy1x">
<td>
<font class="spy14">1.2.3.4</font>
<script type="text/javascript">document.write((x0^x1))</script>
</td>
<td>SOCKS5</td>
</tr>
</table></body>
</html>
"""


def test_parse_proxies_empty_html():
    assert parse_proxies("<html></html>") == []


def test_parse_proxies_skips_non_socks5():
    html = """
    <html>
    <head><script type="text/javascript">x0=1;x1=0;</script></head>
    <body><table>
    <tr class="spy1x">
    <td><font class="spy14">1.2.3.4</font>
    <script type="text/javascript">document.write((x0^x1))</script></td>
    <td>HTTP</td>
    </tr>
    </table></body>
    </html>
    """
    assert parse_proxies(html) == []


def test_parse_proxies_extracts_socks5():
    # x0=5, x1=0 → 5 XOR 0 = 5
    result = parse_proxies(SOCKS5_HTML)
    assert result == [("1.2.3.4", 5)]


# --- _check_proxy ---

async def test_check_proxy_reachable():
    with patch("main.socket.socket"), \
         patch("main.asyncio.get_running_loop", return_value=MagicMock()), \
         patch("main.asyncio.wait_for", new_callable=AsyncMock) as mock_wait_for:
        mock_wait_for.return_value = None
        host, port, is_alive, checked_at = await _check_proxy("1.2.3.4", 1080)
    assert (host, port, is_alive) == ("1.2.3.4", 1080, True)
    assert isinstance(checked_at, datetime)


async def test_check_proxy_unreachable():
    with patch("main.socket.socket"), \
         patch("main.asyncio.get_running_loop", return_value=MagicMock()), \
         patch("main.asyncio.wait_for", new_callable=AsyncMock) as mock_wait_for:
        mock_wait_for.side_effect = OSError("Connection refused")
        host, port, is_alive, checked_at = await _check_proxy("1.2.3.4", 1080)
    assert (host, port, is_alive) == ("1.2.3.4", 1080, False)
    assert isinstance(checked_at, datetime)


async def test_check_proxy_timeout():
    with patch("main.socket.socket"), \
         patch("main.asyncio.get_running_loop", return_value=MagicMock()), \
         patch("main.asyncio.wait_for", new_callable=AsyncMock) as mock_wait_for:
        mock_wait_for.side_effect = asyncio.TimeoutError()
        host, port, is_alive, checked_at = await _check_proxy("1.2.3.4", 1080)
    assert (host, port, is_alive) == ("1.2.3.4", 1080, False)
    assert isinstance(checked_at, datetime)


# --- save_to_redis ---

def test_save_to_redis_no_url():
    with patch("main.redis.from_url") as mock_from_url:
        save_to_redis([("1.2.3.4", 1080)], redis_url=None)
        mock_from_url.assert_not_called()


def test_save_to_redis_with_url():
    mock_pipe = MagicMock()
    mock_redis = MagicMock()
    mock_redis.pipeline.return_value.__enter__.return_value = mock_pipe

    now = datetime(2024, 1, 1, 12, 0, 0, tzinfo=timezone.utc)
    with patch("main.redis.from_url", return_value=mock_redis):
        save_to_redis([("1.2.3.4", 1080, now), ("5.6.7.8", 8080, now)], redis_url="redis://localhost:6379/0")

    assert mock_pipe.set.call_count == 2
    mock_pipe.execute.assert_called_once()
