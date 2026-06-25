import asyncio
import re
import socket
from datetime import datetime, timezone
from enum import StrEnum

import redis
import requests
from requests.exceptions import Timeout, ConnectionError, HTTPError
from bs4 import BeautifulSoup

from env import URL, TIMEOUT, MAX_RETRIES, REDIS_MAX_RETRIES, REDIS_URL

HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.5",
    "Referer": "https://spys.one/en/",
}
POST_HEADERS = {**HEADERS, "Content-Type": "application/x-www-form-urlencoded"}


class FormFields(StrEnum):
    CSRF_TOKEN = "xx0"
    LIMIT = "xpp"
    ANONYMITY_FILTER = "xf1"
    SSL_FILTER = "xf2"
    SORT_BY = "xf3"
    PORT_FILTER = "xf4"
    PROXY_TYPE = "xf5"


def retrieve_csrf_token(response):
    soup = BeautifulSoup(response.text, "lxml")
    csrf_token_input = soup.find("input", {"name": FormFields.CSRF_TOKEN})
    if csrf_token_input is None:
        raise RuntimeError("Could not extract CSRF token. Site may be blocking the request")
    token = csrf_token_input["value"]

    return token


def fetch_page(url: str) -> str:
    with requests.Session() as session:
        response = session.get(url, headers=HEADERS, timeout=15)
        response.raise_for_status()

        csrf_token = retrieve_csrf_token(response)
        post_data = {
            FormFields.CSRF_TOKEN: csrf_token,
            FormFields.LIMIT: "5",
            FormFields.ANONYMITY_FILTER: "0",
            FormFields.SSL_FILTER: "0",
            FormFields.SORT_BY: "0",
            FormFields.PORT_FILTER: "0",
            FormFields.PROXY_TYPE: "2"
        }
        response = session.post(url, headers=POST_HEADERS, data=post_data, timeout=15)
        response.raise_for_status()

    return response.text


def parse_js_variables(html: str) -> dict[str, int]:
    """
    Сайт скрывает порты прокси за js-скриптом, судя по всему, чтобы затруднить парсинг.
    Функция восстанавливает номера портов, вычисляя их из выражений.
    """
    script_match = re.search(r"<script type=\"text/javascript\">(\w+=\d+[^<]+?)</script>", html)
    if not script_match:
        return {}
    script_content = script_match.group(1)

    variables: dict[str, int] = {}

    for match in re.finditer(r"(\w+)=(\d+);", script_content):
        var_name = match.group(1)
        variables[var_name] = int(match.group(2))

    for match in re.finditer(r"(\w+)=(\d+)\^(\w+);", script_content):
        var_name = match.group(1)
        xor_left = int(match.group(2))
        xor_right_var = match.group(3)
        if xor_right_var in variables:
            variables[var_name] = xor_left ^ variables[xor_right_var]

    return variables


def decode_port(script_text: str, js_variables: dict[str, int]) -> int | None:
    """
    Каждая цифра порта закодирована отдельным XOR-выражением.
    Например, порт 1080 в HTML выглядит как: document.write((x3^x1)(x0^x4)(x2^x7)(x5^x3))
    где каждая пара скобок даёт одну цифру: (x3^x1)=1, (x0^x4)=0, (x2^x7)=8, (x5^x3)=0.

    Функция извлекает все такие пары, вычисляет каждую цифру через js_variables
    и собирает их в итоговый номер порта.
    """
    xor_pairs = re.findall(r"\((\w+)\^(\w+)\)", script_text)
    if not xor_pairs:
        return None

    port_digits = []
    for left_var, right_var in xor_pairs:
        if left_var not in js_variables or right_var not in js_variables:
            return None
        port_digits.append(str(js_variables[left_var] ^ js_variables[right_var]))

    return int("".join(port_digits))


def parse_proxies(html: str) -> list[tuple[str, int]]:
    js_variables = parse_js_variables(html)
    soup = BeautifulSoup(html, "lxml")
    rows = soup.find_all("tr", class_=re.compile(r"^spy1x{0,2}$"))

    proxies = []
    for row in rows:
        tds = row.find_all("td", recursive=False)
        if len(tds) < 2:
            continue

        proxy_type = tds[1].get_text(strip=True)
        if proxy_type != "SOCKS5":
            continue

        font = tds[0].find("font", class_="spy14")
        if not font or not font.contents:
            continue
        ip = str(font.contents[0]).strip()

        script_tag = tds[0].find("script")
        if not script_tag or not script_tag.string:
            continue

        port = decode_port(script_tag.string, js_variables)
        if port and ip:
            proxies.append((ip, port))

    return proxies


async def _check_proxy(host: str, port: int) -> tuple[str, int, bool, datetime]:
    checked_at = datetime.now(timezone.utc)
    loop = asyncio.get_running_loop()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setblocking(False)
        try:
            await asyncio.wait_for(loop.sock_connect(sock, (host, port)), timeout=TIMEOUT)
            return host, port, True, checked_at
        except Exception:
            return host, port, False, checked_at


async def _run_checks(proxies: list[tuple[str, int]]) -> list[tuple[str, int, datetime]]:
    tasks = [_check_proxy(host, port) for host, port in proxies]
    results = await asyncio.gather(*tasks)
    return [(host, port, checked_at) for host, port, is_alive, checked_at in results if is_alive]


def check_all_proxies(proxies: list[tuple[str, int]]) -> list[tuple[str, int, datetime]]:
    return asyncio.run(_run_checks(proxies))


def save_to_redis(live_proxies: list[tuple[str, int, datetime]], redis_url: str = REDIS_URL) -> None:
    if redis_url is None:
        print("      Redis is not set")
        print(f"      Live proxies: {live_proxies}")
        return

    r = redis.from_url(redis_url)
    with r.pipeline() as pipe:
        for host, port, checked_at in live_proxies:
            timestamp = checked_at.strftime("%Y-%m-%dT%H:%M:%SZ")
            pipe.set(f"{host}:{port}", timestamp)
        pipe.execute()


def main() -> None:

    print("[1/4] Fetching proxy list...")

    for attempt in range(1, MAX_RETRIES + 1):
        try:
            html = fetch_page(URL)
            break
        except Timeout:
            print(f"      Timeout (attempt {attempt}/{MAX_RETRIES})")
        except ConnectionError:
            print(f"      Connection error (attempt {attempt}/{MAX_RETRIES})")
        except HTTPError as e:
            print(f"      HTTP {e.response.status_code} (attempt {attempt}/{MAX_RETRIES})")
    else:
        print("      Could not fetch proxy list after all retries. Exiting.")
        return

    print("[2/4] Parsing proxies...")
    proxies = parse_proxies(html)
    print(f"      Found {len(proxies)} SOCKS5 proxies")

    print("[3/4] Checking availability...")
    live_proxies = check_all_proxies(proxies)
    print(f"      {len(live_proxies)} live proxies found")

    print("[4/4] Saving to Redis...")
    for attempt in range(1, REDIS_MAX_RETRIES + 1):
        try:
            save_to_redis(live_proxies)
            break
        except redis.exceptions.ConnectionError:
            print(f"      Redis connection error (attempt {attempt}/{REDIS_MAX_RETRIES})")
        except redis.exceptions.TimeoutError:
            print(f"      Redis timeout (attempt {attempt}/{REDIS_MAX_RETRIES})")
    else:
        print("      Could not save to Redis after all retries.")
        print(f"\nLive proxies: {live_proxies}")
        return

    print("      Done.")


if __name__ == "__main__":
    main()
