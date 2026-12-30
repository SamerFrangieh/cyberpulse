import ipaddress
import re

HOSTNAME = re.compile(
    r"(?=.{1,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*"
    # The last part starts with a letter, which rules out ranges like 10.0.0.1-50.
    r"[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?\Z",
    re.IGNORECASE,
)


def clean_target(value):
    """Return a single IP address or hostname, or raise ValueError.

    The target ends up on the Nmap command line, so anything that could be read
    as an option, a list or a range is rejected.
    """
    target = (value or "").strip()
    try:
        return str(ipaddress.ip_address(target))
    except ValueError:
        pass
    if not HOSTNAME.match(target):
        raise ValueError("Enter one IP address or hostname.")
    return target.lower()
