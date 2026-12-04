# Security model

## Candidate traffic

The crawler performs public HTTP(S) GETs on the default web ports. Every hostname must match an explicit scope entry. Relative links and redirects go through the URL validator. Embedded credentials, common signed URL parameters, alternate numeric IP representations, unsafe IPv4/IPv6 destinations and non-web schemes are rejected. Scope describes operator intent. Permission to access a source still comes from its operator or terms.

The transport resolves DNS when opening a TCP connection. It checks **all** returned addresses and connects to a validated numeric address. The original hostname remains the HTTP pool key, Host header, TLS SNI and certificate identity. HTTP proxy environment variables are disabled. The bundled suffix snapshot supports offline domain grouping. The backend injection depends on HTTPX internals and the locked httpcore interface.

Robots policy is cached by origin within a session run. A 404 or 410 permits normal processing. A denied, redirected or unreadable robots response blocks the page. Robots delays, request intervals and Retry-After influence scheduling. The scanner counts attempted robots reads, redirects and retries before sending them. Page visits, scoped hosts and request reservations survive resume. Concurrency limits apply per running session. Operators sharing an egress IP should coordinate sessions against the same site.

Application checks cannot detect private services intentionally exposed on publicly routed addresses, unusual network translation or a compromised OS resolver or routing table. Deploy live workers with outbound network controls appropriate to the host. Run as an unprivileged account.

## Untrusted content and resources

The crawler requests identity encoding. It rejects compressed responses, attachments and unexpected MIME types. It bounds time, redirect count, wire bytes, markup complexity, extracted fields, candidate count and in-flight work. The default HTTP pipeline parses HTML as data with Beautiful Soup and lxml. Sitemap XML disables network access, DTD loading and entity resolution. IN/OUT link policy covers each followed link. Browser work has one worker and two waiting slots. A busy queue keeps the static result.

Linux rendering requires a working Bubblewrap network/mount namespace, a separate temporary home, Chromium with its own sandbox, blocked service workers, denied browser requests and a wall-clock deadline. Its environment omits application keys. The worker emits escaped title and text. The parent keeps both wire and rendered hashes. Local JavaScript can still consume CPU or memory until termination. An OS memory limit is appropriate on a dedicated render worker. Host-specific Linux Chromium startup needs validation with the opt-in test. macOS uses static extraction.

The benchmark transport targets a single program-created loopback port and is constructed inside the benchmark harness. It accepts only its synthetic hostname. The live CLI has no private-network override. The fixture transport requires the reserved fixture host and validates filenames.

## Evidence, secrets and output

The CLI uses a private process umask. SQLite files are opened with mode 0600, and new output and log directories have restricted permissions. Use a trusted operator-owned directory. Database paths, local rule files and API configuration are administrative inputs. SQLite storage and reports are plaintext. Full-disk encryption and local account controls determine protection at rest.

Extracted text is Unicode-normalized. Terminal control characters are stripped, links are defanged and untrusted markup is disabled. Spreadsheet writers neutralize formula prefixes after text normalization. JSON preserves data types. Local exports use exclusive publication to a new file. Retention removes eligible evidence via the explicit operator command, while existing exports, backups and approved baselines need their own handling. Deleting SQLite rows provides logical expiration.

The AI adapter sends a limited excerpt after masking recognizable emails, phone-like numbers, URLs and credential patterns. Pattern redaction has limited coverage for free-form names and addresses. Enable external AI only when the provider may receive the remaining text. Website text occupies a separate untrusted message. There are no tool calls. Schema validation, verbatim supporting quotes and manual review constrain the effect of misleading content. Prompt injection and classification errors remain possible. Provider keys stay in the HTTPS authorization header. The configured model endpoint is trusted administrator input. Logs record event codes, attempts and counts.

Machine findings express suspicion. Human decisions and original machine outputs remain separate. A competition export prepares local form input. The application makes no submission, takedown request, account change or payment interaction.
