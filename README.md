<img src="assets/banner.svg" width="100%" alt="CyberPulse. Open ports and Shodan data for one host.">

A small Flask app that scans one host with Nmap, looks it up on Shodan, and shows both results on one page.

> [!CAUTION]
> Only scan hosts you own or have permission to test.

## How it works

```mermaid
flowchart LR
    B["Browser"] --> F["Flask app"]
    F --> V["Check the target"]
    V --> N["Nmap<br/>ports, services, versions"]
    V --> S["Shodan API<br/>provider, hostnames"]
    N --> D[("SQLite")]
    S --> D
    D --> B
```

## Run it

You need Python and [Nmap](https://nmap.org/download.html). A Shodan API key is optional.

```bash
git clone https://github.com/SamerFrangieh/cyberpulse.git
cd cyberpulse
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
export SHODAN_API_KEY=your-key   # PowerShell: $env:SHODAN_API_KEY = "your-key"
python app.py
```

Then open http://127.0.0.1:5000.

## Security

A scanner takes untrusted input from both sides: the person typing the target, and the server being scanned.

| Risk | What the app does |
|:--|:--|
| A target that smuggles in Nmap options | Accepts one IP address or hostname and rejects everything else |
| A scanned server sending HTML in its banner | Adds results to the page as text, and blocks inline scripts with a content security policy |
| Another website starting scans through your browser | Requires a header that other sites can't send |
| A leaked API key | Reads the key from the environment and keeps it out of error messages |
| Strangers using the scanner | Listens on your own machine only, with debug mode off |

Tests for these run on every push, along with Bandit and pip-audit.
