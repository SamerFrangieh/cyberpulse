import os
import socket

import requests


def get_shodan_info(target):
    api_key = os.environ.get("SHODAN_API_KEY")
    if not api_key:
        return {"error": "Set SHODAN_API_KEY to include Shodan data."}
    try:
        # Shodan looks up addresses, not hostnames.
        ip = socket.gethostbyname(target)
        response = requests.get(
            f"https://api.shodan.io/shodan/host/{ip}",
            params={"key": api_key},
            timeout=10,
        )
        if response.status_code == 404:
            return {"error": "Shodan has no data for this host."}
        response.raise_for_status()
        return response.json()
    except (OSError, ValueError):
        # The request URL contains the key, so never pass the original error on.
        return {"error": "The Shodan lookup failed."}
