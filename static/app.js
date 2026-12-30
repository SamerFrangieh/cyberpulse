const form = document.querySelector('form');
const button = form.querySelector('button');
const status = document.querySelector('#status');
const results = document.querySelector('#results');

// Scanned servers choose their own banners, so everything is added as text, never as HTML.
function el(tag, text, children = []) {
  const node = document.createElement(tag);
  if (text) node.textContent = text;
  node.append(...children);
  return node;
}

function portRow(item) {
  const product = [item.product, item.version].filter(Boolean).join(' ');
  const row = el('tr', '', [
    el('td', String(item.port)),
    el('td', item.common_name || item.name || 'Unknown'),
    el('td', item.state),
    el('td', product || 'Not detected'),
  ]);
  if (product) {
    const link = el('a', 'Search CVEs');
    link.href = `https://nvd.nist.gov/vuln/search/results?query=${encodeURIComponent(product)}`;
    link.target = '_blank';
    link.rel = 'noopener';
    row.append(el('td', '', [link]));
  } else {
    row.append(el('td'));
  }
  return row;
}

function show({ nmap, shodan }) {
  results.append(el('h2', 'Ports'));
  if (nmap.length) {
    const head = el('tr', '', ['Port', 'Service', 'State', 'Product', ''].map((name) => el('th', name)));
    const table = el('table', '', [el('thead', '', [head]), el('tbody', '', nmap.map(portRow))]);
    const scroll = el('div', '', [table]);
    scroll.className = 'scroll';
    results.append(scroll);
  } else {
    results.append(el('p', 'Nmap didn’t find any ports to report.'));
  }

  results.append(el('h2', 'Shodan'));
  if (shodan.error) {
    results.append(el('p', shodan.error));
    return;
  }
  const facts = {
    Address: shodan.ip_str, Provider: shodan.isp, Organization: shodan.org,
    Hostnames: (shodan.hostnames || []).join(', '),
  };
  results.append(el('dl', '', Object.entries(facts).flatMap(([name, value]) => [
    el('dt', name), el('dd', value || 'Not listed'),
  ])));
}

form.addEventListener('submit', async (event) => {
  event.preventDefault();
  results.replaceChildren();
  button.disabled = true;
  status.textContent = 'Scanning. This can take a minute.';
  try {
    const response = await fetch('/scan', {
      method: 'POST',
      headers: { 'X-Requested-With': 'CyberPulse' },
      body: new FormData(form),
    });
    const data = await response.json();
    status.textContent = data.error || '';
    if (!data.error) show(data);
  } catch {
    status.textContent = 'The scan didn’t finish. Check that the app is still running.';
  } finally {
    button.disabled = false;
  }
});
