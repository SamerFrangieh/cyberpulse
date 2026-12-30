import pytest
import requests

import app as cyberpulse
from scanner import shodan_lookup
from scanner.targets import clean_target

HEADERS = {"X-Requested-With": "CyberPulse"}


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(cyberpulse, "run_nmap", lambda target: [])
    monkeypatch.setattr(cyberpulse, "get_shodan_info", lambda target: {})
    return cyberpulse.create_app("sqlite:///:memory:").test_client()


@pytest.mark.parametrize("target", ["8.8.8.8", "::1", "localhost", "scanme.nmap.org", " 10.0.0.5 "])
def test_accepts_one_host(target):
    assert clean_target(target) == target.strip()


@pytest.mark.parametrize("target", [
    None, "", "-oN /tmp/out", "--script=vuln", "host -sU", "10.0.0.0/8", "10.0.0.1-50",
    "a.com;id", "a.com\n-A", "1.2.3", "999.1.1.1", "-a.com", "a" * 254,
])
def test_rejects_anything_else(target):
    with pytest.raises(ValueError):
        clean_target(target)


def test_scan_works(client):
    response = client.post("/scan", data={"target": "127.0.0.1"}, headers=HEADERS)
    assert response.status_code == 200
    assert response.json == {"nmap": [], "shodan": {}}


def test_bad_target_never_reaches_nmap(client, monkeypatch):
    monkeypatch.setattr(cyberpulse, "run_nmap", lambda target: pytest.fail("Nmap ran"))
    assert client.post("/scan", data={"target": "-iL /etc/passwd"}, headers=HEADERS).status_code == 400


def test_other_sites_cannot_start_a_scan(client):
    assert client.post("/scan", data={"target": "127.0.0.1"}).status_code == 403


def test_page_blocks_inline_scripts(client):
    policy = client.get("/").headers["Content-Security-Policy"]
    assert "script-src 'self'" in policy and "unsafe-inline" not in policy


def test_shodan_errors_never_show_the_key(monkeypatch):
    monkeypatch.setenv("SHODAN_API_KEY", "not-a-real-key")

    def fail(url, params, timeout):
        raise requests.ConnectionError(f"{url}?key={params['key']}")

    monkeypatch.setattr(shodan_lookup.requests, "get", fail)
    assert "not-a-real-key" not in str(shodan_lookup.get_shodan_info("127.0.0.1"))
