# Test results by environment

| Environment | Date | Result | Notes |
|---|---|---|---|
| Author's sandbox, OpenSSL 3.5.0 built from source, plus PostgreSQL 19.0 and Redis 8.12 for the backend runs | 2026-12-01 | All passing, reported by the author (121 passing in the last pass reported to me; later packages added tests, no new total was reported to me) | Not reproduced by me. |
| Public-repo check, Python 3.10, system OpenSSL 3.0.2, no PostgreSQL or Redis, no Playwright | 2026-12-01 | **64 passed, 58 skipped, 0 failed** (122 collected) | 56 skips are "OpenSSL 3.5 not available" and 2 are "go not available" (Go client tests). Run on the repo contents of this commit, without the left-out large fixtures. |

An OpenSSL 3.5.0 build from source was started in the public-repo check environment (1 CPU) but not finished, so the OpenSSL 3.5 count was not reproduced there. UI end-to-end (Playwright), Go, Java and Node client tests were not run in that environment unless they appear as passed above.
