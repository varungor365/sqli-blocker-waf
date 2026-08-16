# SQLi-Blocker-WAF

[![Python](https://img.shields.io/badge/Python-3.8%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Flask-3A7?style=flat-square&logo=flask&logoColor=white)](https://flask.palletsprojects.com/)
[![License](https://img.shields.io/badge/License-GPL--3.0-2D6A4F?style=flat-square)](LICENSE)

A small defensive Flask reverse-proxy reference implementation for detecting common SQL-injection patterns, applying a request-rate limit, and forwarding permitted traffic to a configured backend.

> **Status:** This is a research and portfolio project. It is not a replacement for parameterized queries, framework protections, TLS, authentication, network controls, or a professionally reviewed production WAF.

## Capabilities

The implementation inspects query parameters, form fields, JSON values, and selected headers. It recognizes common SQL-injection signatures, bounds request bodies, limits repeated requests per client address, and sends blocked-event logs containing value lengths and fingerprints rather than raw payloads. The proxy preserves repeated query parameters, applies an upstream timeout, and filters hop-by-hop headers.

Detection is heuristic. It can produce both false positives and false negatives, and the project does not include a machine-learning model or an automatic IP-ban database. Treat its results as one signal in a layered defensive design.

## Quick start

```bash
git clone https://github.com/varungor365/sqli-blocker-waf.git
cd sqli-blocker-waf
python -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
python sqli_blocker_waf.py --backend http://127.0.0.1:8080 --port 5000
```

The default listener is `127.0.0.1:5000`, and the default backend is `http://localhost:8080`. The process is intended to be placed behind a production-grade TLS terminator and service manager rather than exposed directly to the public internet.

## Configuration

| Option | Default | Purpose |
|---|---:|---|
| `--backend` | `http://localhost:8080` | Upstream application URL. |
| `--port` | `5000` | Local WAF listener port. |
| `--rate-limit` | `100` | Requests per minute per observed client address. |
| `--stats-token` | unset | Optional token required for `/_waf/stats`. |
| `WAF_MAX_BODY_BYTES` | `1048576` | Maximum request body size inspected by Flask. |
| `WAF_REQUEST_TIMEOUT` | `10` | Upstream request timeout in seconds. |
| `WAF_STATS_TOKEN` | unset | Environment equivalent of `--stats-token`. |

For a local test backend, the legacy `--create-test-app` option can generate an intentionally vulnerable demonstration app. Never deploy that generated app outside an isolated lab.

## Endpoints

`/_waf/health` is a lightweight health endpoint. `/_waf/stats` returns counters and is protected when `WAF_STATS_TOKEN` is configured. All other supported paths are forwarded to the configured backend after inspection.

## Security notes

The strongest defense against SQL injection remains parameterized database access. This project should be evaluated with a representative test suite before use, operated with least privilege, and monitored for resource exhaustion. Do not log raw credentials, cookies, or request bodies. See [SECURITY.md](SECURITY.md) for responsible reporting and authorized-use guidance.

## License

GPL-3.0. See [LICENSE](LICENSE).
