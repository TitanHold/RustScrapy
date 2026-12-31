# CLI Reference

| Command | Description |
| --- | --- |
| `rustscrapy startproject <name> [--dir .]` | Scaffold a new project with `rustscrapy.toml`, `Cargo.toml`, `src/main.rs`, and `spiders/example.toml` |
| `rustscrapy genspider <name> <domain> [-t basic\|crawl\|sitemap\|xml\|csv\|json]` | Generate a declarative spider TOML file |
| `rustscrapy crawl <spider> [-o out] [-O out] [-s K=V] [--jobdir dir] [--tui]` | Crawl a spider inside a project |
| `rustscrapy runspider <file.toml\|json> [-o out] [-O out] [-s K=V] [--jobdir dir] [--tui]` | Run a standalone declarative spider without compiling |
| `rustscrapy fetch <url> [-H "K: V"] [--show-headers] [--cdp ws://...] [--allow-private]` | Fetch one URL through the SSRF-safe downloader (or CDP browser) |
| `rustscrapy parse <url\|file> [--css\|--xpath\|--json\|--regex expr] [--as-json]` | One-shot selector extraction |
| `rustscrapy shell <url\|file> [--allow-private]` | Interactive selector/link REPL |
| `rustscrapy list` | List spiders in the current project |
| `rustscrapy check [spider] [--allow-private]` | Execute declarative spider contracts (`@url`, `@returns`, `@scrapes`) |
| `rustscrapy settings [--get KEY] [--all] [-s K=V]` | Inspect effective settings (secrets redacted) |
| `rustscrapy robots <url> [--user-agent UA] [--allow-private]` | Evaluate RFC 9309 `robots.txt` rules and `Crawl-delay` |
| `rustscrapy export <in> <out> [-f fmt] [--overwrite]` | Convert feeds across JSON, JSONL, CSV, XML, Markdown, and SQLite |
| `rustscrapy bench [--pages 200] [--concurrency 16]` | Local loopback benchmark (zero external network traffic) |
| `rustscrapy version` | Show version and enabled features |
