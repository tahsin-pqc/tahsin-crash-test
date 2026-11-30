# Tahsin Crash-Test (v2 backend, alpha)

Backend MVP for testing post-quantum crypto readiness: inventory import, dependency graph, scenarios, compatibility checks, benchmarks, risk analysis, migration planning and evidence reports. Free and open source (MIT). **Alpha: not for production use, not an audit or compliance tool.**

Related project (separate repo, not changed by this one): https://github.com/tahsin-pqc/tahsin

## Honest status
- Backend only. **No UI** (a React front end is planned, not built).
- Storage is **SQLite**. PostgreSQL and Redis are planned, not built.
- Tests: the author's run reports **84 tests** (pytest) against a real OpenSSL 3.5.0 build. In the public-repo check, run without OpenSSL 3.5 (system OpenSSL 3.0.2), **42 pass and 42 are skipped**; the 84-test run was not repeated there. Set `OSSL` and `OSSL_LIB` to an OpenSSL 3.5+ build to run all of them.
- **Docker files (`Dockerfile`, `docker-compose.yml`) were written but never run.**
- Samples in `samples/`: open-source CBOM fixtures (CycloneDX, cdxgen) and one **synthetic** sample written by hand for tests (`synthetic-webapp-cbom.json`, labelled inside the file). The large cdxgen fixture `cdxgen-bom-cbom-js-fixture.json` (331 KB) is not included; fetch it from the cdxgen project if you want the full discovery test. Tests use whichever fixtures are present.
- Benchmark numbers (`bench_runs.json`, `bench_summary.txt`) come from one local machine, not from hosted environments.
- Not built or not verified: React UI, PostgreSQL, Redis, background workers, container isolation (process-level only), vendor scanner parsers, SPDX, HSM tests, Java/Go/Node clients, report digital signatures, MFA and rate limiting, browser (Playwright) tests. See `docs/COVERAGE.md`.
- Tahsin v1 was not touched and not re-tested by this project.
- No secrets are stored in this repo. A few tests contain fake key and password strings on purpose, to check that the tool redacts or rejects them.

## Run
    python3 -m venv v && v/bin/pip install -r requirements.txt
    # OpenSSL >= 3.5 is needed for the full test set (build from source or use an Alpine 3.22 image):
    export OSSL=/path/to/openssl OSSL_LIB=/path/to/lib   # OSSL_LIB only if non-system
    python3 -m pytest -q tests
    python3 demo_e2e.py                  # org -> import -> scenario -> approved jobs -> PDF/JSON report
    uvicorn --factory tahsin_ct.api:create_app --ssl-keyfile k.pem --ssl-certfile c.pem   # API over TLS
    python3 -m tahsin_ct.agent --approval-key-file KEY discover|run-job   # local agent

## Layout
- `tahsin_ct/`: model, discovery, graph, scenarios, compat, bench, analyzer, planner, evidence, api (org, projects, RBAC), agent (local agent), security, db, runner.
- `migrations/`: SQL schema. `docs/openapi.json`: API spec generated from the app.
- `tests/`, `samples/`, `demo_e2e.py`, `demo_bench.py`.

## License
MIT, copyright 2026 Osama Mohamed. See `LICENSE`.
