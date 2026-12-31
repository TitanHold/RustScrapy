# Middlewares & Pipelines

## Downloader Middlewares (priority ascending on request, descending on response)

| Priority | Middleware | Purpose |
| --- | --- | --- |
| 100 | `DefaultHeadersMiddleware` | Inserts `default_request_headers` if absent |
| 200 | `UserAgentMiddleware` | Applies `user_agent` or rotates `user_agents` round-robin |
| 250 | `DeltaFetchMiddleware` | Incremental crawl deduplication across runs via `deltafetch_path` |
| 275 | `BudgetMiddleware` | Enforces `max_total_bytes` and `default_domain_pages` budgets |
| 300 | `RobotsTxtMiddleware` | RFC 9309 `/robots.txt` fetch/cache, allow/disallow enforcement, `Crawl-delay` propagation |
| 350 | `OffsiteMiddleware` | Enforces `allowed_domains` (subdomain-safe, spoof-proof) |
| 400 | `HttpProxyMiddleware` | Round-robin proxy pool selection (credentials redacted in logs) |
| 450 | `CookiesMiddleware` | Named RFC 6265 cookie jars with JSON persistence |
| 500 | `HttpCacheMiddleware` | Disk cache (`Dummy` and `Rfc7234` policies, `ETag`/`304`, ignored status codes) |
| 600 | `ChallengeGuardMiddleware` | Classifies Cloudflare/Turnstile/reCAPTCHA/hCaptcha/AWS WAF/DataDome/Akamai/PerimeterX/Arkose/Altcha/429/401 blockers; enforces `skip_and_log`, `quarantine_and_skip`, `circuit_break_domain`, `pause`, or `abort` |
| 700 | `AutoThrottleMiddleware` | Scrapy adaptive per-domain delay updates (clamped, never lowers on non-200) |
| 800 | `RetryMiddleware` | Exponential backoff + deterministic jitter + `Retry-After` honoring |

## Spider Middlewares

| Priority | Middleware | Purpose |
| --- | --- | --- |
| 100 | `HttpErrorMiddleware` | Drops non-2xx unless in `httperror_allowed_codes` |
| 200 | `DepthMiddleware` | Tracks depth, enforces `depth_limit`, applies `depth_priority` |
| 300 | `RefererMiddleware` | Attaches `Referer` (blocks HTTPS→HTTP downgrade leak) |
| 400 | `UrlLengthMiddleware` | Drops follow-up URLs exceeding `url_length_limit` |

## Item Pipelines

| Priority | Pipeline | Purpose |
| --- | --- | --- |
| 100 | `TrimWhitespacePipeline` | Recursively trims string values |
| 200 | `RequiredFieldsPipeline` | Drops items missing required non-empty fields |
| 250 | `JsonSchemaPipeline` | Validates items against JSON Schema (`item_schema_path`) |
| 300 | `DropDuplicatesPipeline` | Drops duplicate items by key fields or full JSON SHA-256 |
| 350 | `ValidationPipeline` | Custom predicate closure |
| 400 | `TransformPipeline` | Custom mapping closure |
| 900 | `FeedExportPipeline` | Atomic export to JSON, JSONL, CSV, XML, Markdown, or SQLite (`sqlite` feature) |
| 950 | `WebhookPipeline` | Batched SSRF-safe HTTP POST JSON delivery |

> For `FeedFormat` matrices, `HttpCache` (`Dummy` vs `Rfc7234`), `AutoThrottle`, `RetryPolicy`, cookie jars, and custom middleware/pipeline recipes, see the [Middlewares, Pipelines, and Exports](https://github.com/TitanHold/RustScrapy/wiki/Middlewares-Pipelines-and-Exports) and [Common Practices and Recipes](https://github.com/TitanHold/RustScrapy/wiki/Common-Practices-and-Recipes) wiki pages.
