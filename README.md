# Tahsin Crash-Test (v2 backend, alpha)

Backend MVP for testing post-quantum crypto readiness: inventory import, dependency graph, scenarios, compatibility checks, benchmarks, risk analysis, migration planning and evidence reports. Free and open source (MIT). **Alpha: not for production use, not an audit or compliance tool.**

Related project (separate repo, not changed by this one): https://github.com/tahsin-pqc/tahsin

## Honest status
Built and tested by the author (details in the "What is built" list). Not built or not verified items are listed under "Not done".

### What is built
- Python backend (FastAPI) with SQLite storage, org/project/RBAC API, a local agent, and a hash-chained evidence log.
- Importers: CycloneDX CBOM/SBOM, SPDX 2.x JSON and SPDX 2.x tag-value and SPDX 3.0 JSON-LD (packages and relationships only), testssl.sh JSON, sslyze JSON, nmap `-oX` XML (open TLS/SSH ports, ssl-enum-ciphers, ssl-cert).
- Web UI source (React + TypeScript + Vite) in `ui/`. Build it yourself: `cd ui && npm install && npx vite build`. The build output `ui/dist` is not in the repo. The graph is shown as counts only, and job approval by a second user is API-only.
- Compatibility client tests for JavaScript, Go and Java (`clients/`). The compiled Go binary is not in the repo.
- Report signing: Ed25519 and ML-DSA-65. MFA (TOTP) with single-use recovery codes and login lockout. Per-minute and heavy-endpoint rate limits (in-memory, single process by default).
- Optional backends: PostgreSQL (`TAHSIN_DB_URL`) and a Redis rate limiter (`TAHSIN_REDIS_URL`). SQLite and the in-memory limiter remain the defaults.

### Tests
The author reports **all passing in their own sandbox** against a real OpenSSL 3.5.0 build (the author's last reported counts were 121 passing, and PostgreSQL 19.0 and Redis 8.12 were used for the backend runs). The count in a public checkout differs because large fixtures are left out of this repo. The counts measured for this repository are listed in `docs/TEST_RESULTS.md` (kept current with each push; per environment, with what skipped and why).
- Set `OSSL` and `OSSL_LIB` to an OpenSSL 3.5+ build to run the OpenSSL-dependent tests; without it they are skipped.
- `TAHSIN_TEST_PG=postgresql://... TAHSIN_TEST_REDIS=redis://... python3 -m pytest tests` runs the suite on PostgreSQL and Redis (each test gets a fresh schema).

### Not done / untested
- **Docker files (`Dockerfile`, `docker-compose.yml`) were written but never run.** No Docker, podman or runc was available.
- No container or sandbox isolation for test runs (process-level only). The engine does not run tests inside `bwrap`.
- No external KMS or HSM; keys are local files. No HSM tests.
- No background workers. The hash-chained evidence log is still its own SQLite file per project, even with PostgreSQL.
- Not tested: concurrent multi-process load, connection pooling, TLS to PostgreSQL or Redis, hosted-environment benchmarks.
- SPDX 3.0 and tag-value: files and licences are not imported (licence relationships are kept as unsupported).
- nmap: tested on one real nmap 7.95 scan of a local OpenSSL 3.5 test server (`samples/nmap-7.95-real-ssl-enum-ciphers-localhost.xml`), a real nmap file without TLS scripts, and one hand-written SYNTHETIC file. No production scans.
- Left out of this repo because of file size limits: `samples/cdxgen-bom-cbom-js-fixture.json` (331 KB; fetch it from the cdxgen project for the full discovery test), the compiled Go client, and `ui/dist`. Tests use whichever fixtures are present.
- `samples/scanner-sslyze-6.3.1-localhost.json` is a whitespace-compacted copy (same data, JSON re-serialised without indentation) of a real sslyze 6.3.1 localhost scan, because the 102 KB pretty-printed file would not upload through the tooling used for this push.
- Benchmark numbers (`bench_runs.json`, `bench_summary.txt`) come from one local machine.
- See `docs/COVERAGE.md` for the spec coverage. Tahsin v1 was not touched and not re-tested by this project.
- No secrets are stored in this repo. A few tests contain fake key and password strings on purpose, to check that the tool redacts or rejects them.

## Run
    python3 -m venv v && v/bin/pip install -r requirements.txt
    # OpenSSL >= 3.5 is needed for the full test set:
    export OSSL=/path/to/openssl OSSL_LIB=/path/to/lib   # OSSL_LIB only if non-system
    python3 -m pytest -q tests
    python3 demo_e2e.py                  # org -> import -> scenario -> approved jobs -> PDF/JSON report
    uvicorn --factory tahsin_ct.api:create_app --ssl-keyfile k.pem --ssl-certfile c.pem   # API over TLS
    python3 -m tahsin_ct.agent --approval-key-file KEY discover|run-job   # local agent

## Layout
- `tahsin_ct/`: model, discovery, graph, scenarios, compat, bench, analyzer, planner, evidence, api, agent, security, db, runner, mfa, signing.
- `migrations/`: SQL schema (001 to 004). `docs/openapi.json`: API spec generated from the app.
- `ui/`: UI source. `clients/`: JS, Go and Java compatibility clients. `tests/`, `samples/`, `demo_e2e.py`, `demo_bench.py`.

## License
MIT, copyright 2026 Osama Mohamed. See `LICENSE`.
