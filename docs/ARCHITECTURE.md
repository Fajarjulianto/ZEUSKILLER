# Architecture

One Python process owns the CLI, bounded asyncio workers and an aiosqlite connection. The optional Linux renderer runs as a separate process. Importing a package starts no network clients or scans.

```text
File / inventory / search API / sitemap / mock
                      |
             Candidate + provenance
                      v
       URL policy -> normalized URL -> SQLite scan_jobs
                                            |
                                      bounded queue
                                            v
                         robots / scope / budget / rate
                                            |
                               pinned HTTP connection
                                            v
                          HTTP response -> extracted Page
                                            |           \
                                            |        thin page
                                            |           v
                                            |    bounded offline renderer
                                            v           |
                              rules + approved baseline <-
                                            |
                             Decision + quoted matches
                                            v
                        atomic result + evidence checkpoint
                                     |               |
                               ambiguous text     suspected
                                     v               |
                            bounded AI queue         |
                                     |               v
                                cached opinion -> finding
                                                     |
                                              analyst review
                                                     v
                                          local verified export
```

| Boundary | Input | Output and durability |
|---|---|---|
| Discovery | Async provider of Candidate records | Original and normalized URL, source identity, timestamp and context. Unique source associations survive re-import. |
| Scheduling | Approved hosts, session limits, profile | Unique session/URL jobs in SQLite. A bounded memory queue draws batches from indexed rows. |
| HTTP | Normalized scoped URL | Final URL, redirect history, wire bytes, status, timing and UTC timestamp, or a reason code. Each connection validates every DNS answer before dialing a numeric address. |
| Extraction | Bounded HTML bytes | Page with sanitized text fields, language, public links and content hash. A rendered page retains the wire hash and a separate rendered hash. |
| Classification | Page, rules version, optional approved baseline | Category, bounded score, matched field, excerpt and contribution, evidence quality, Indonesian relevance and anomalies. |
| AI | Ambiguous rule decision and redacted text | Validated opinion with grounded quotes, or deterministic fallback. A reserved call counts before transmission. |
| Evidence | Page and decision | Atomic result, matched-rule rows, evidence and finding or durable AI_PENDING state. |
| Human review | Finding, decision, note | Append-only review history and current status. Machine output remains separately queryable. |
| Export | Raw candidates or verified local records | UTF-8 or XLSX, streamed through a private temporary file and published without overwriting an existing path. |

## Identity and recovery

The normalized URL retains meaningful query order and path case. The scan database tracks shared final URLs and exact response hashes. Optional RapidFuzz hints never remove a candidate. The competition form has its own canonical key. Keep individual page and source records for audit.

The database enables WAL and foreign keys and checks the schema version. A transaction lock serializes multi-statement writes within a process. SQLite handles writers from separate commands. An advisory file lock protects a running session from a second resume. Queued work lives on disk. On restart, intermediate HTTP states return to QUEUED, durable AI work resumes from stored evidence, and final rows stay intact. A crash during seed import requires replaying the original input. A hard kill can lose the elapsed time since the last accounting update.

Robots rules are origin-specific. The limiter groups by registered domain using the bundled Public Suffix List, including private suffixes. No background PSL refresh is needed. The normal crawler accepts plain HTML only; sitemap and robots have separate MIME policies. Optional Scrapy link expansion reuses the same HTTP budget, scope and network checks.

## Integration references

The uv lock resolves the declared Python range. The CLI and wheel are exercised locally on ARM64 Python 3.12. The CI definition covers macOS and Linux. Keep the HTTPX/httpcore backend compatibility test whenever updating the lock. The public HTTPX stream API handles raw chunks and connection release. [uv lock and sync](https://docs.astral.sh/uv/concepts/projects/sync/) · [HTTPX async interface](https://www.python-httpx.org/async/) · [httpcore network backends](https://www.encode.io/httpcore/network-backends/)

The optional crawl extra uses the Scrapy link extractor. The AI adapter uses the documented JSON chat-completions contract with a configured endpoint and model. [Scrapy link extractors](https://docs.scrapy.org/en/latest/topics/link-extractors.html) · [DeepSeek structured output](https://api-docs.deepseek.com/guides/json_mode/)
