# Selectors & `#[derive(FromResponse)]`

## Unified `Selector` API

Every `Response` exposes `.css()`, `.xpath()`, `.jsonpath()`, and `.regex()` returning `SelectorList` (`.get()`, `.get_or()`, `.getall()`, `.re()`, `.re_first()`, chaining via `.css()` / `.xpath()` / `.jsonpath()`).

### CSS Selectors (with Scrapy Pseudo-Elements)
- `h1::text` — Direct text nodes of matching elements
- `p::alltext` — Concatenated descendant text
- `a::attr(href)` — Attribute extraction

### HTML5-Native Pure-Rust XPath 1.0+
Executes directly over `html5ever`'s parsed DOM (handles unclosed/messy HTML5 safely without rejecting non-XML markup):
- Axes: `child::`, `descendant::`, `descendant-or-self::` (`//`), `self::` (`.`), `parent::` (`..`), `attribute::` (`@`), `ancestor::`, `ancestor-or-self::`, `following-sibling::`, `preceding-sibling::`
- Node tests: tag names, `*`, `text()`, `node()`, `comment()`
- Predicates: `[1]`, `[last()]`, `[position() < 3]`, `[@data-price < 20]`, `[contains(@class, 'book')]`, `and`, `or`, `not(...)`
- Unions: `//h1/text() | //h2/text()`
- Functions: `text()`, `string()`, `normalize-space()`, `contains()`, `starts-with()`, `ends-with()`, `concat()`, `substring()`, `substring-before()`, `substring-after()`, `string-length()`, `translate()`, `count()`, `last()`, `position()`, `not()`, `true()`, `false()`, `name()`, `local-name()`, `number()`, `sum()`
- Bounded caps: `MAX_XPATH_DEPTH = 32`, `MAX_XPATH_STEPS = 100_000`, `MAX_XPATH_LEN = 4096`

### JSONPath & RFC 6901 JSON Pointer
- Pointers: `/store/books/0/title`
- JSONPath: `$.store.books[*].author`, `$..price`, `$.items[-1]`, `$.items[0:2]`, `$.books[?(@.price < 20)].title`
- Bounded cap: `MAX_JSONPATH_STEPS = 100_000`

## `#[derive(FromResponse)]`

Struct-level attributes:
- `#[scrape(container_css = "...")]` — generates `extract_all(&Response) -> Result<Vec<Self>>`
- `#[scrape(container_xpath = "...")]`
- `#[scrape(container_json = "...")]`

Field-level attributes:
- `css = "..."`, `xpath = "..."`, `json = "..."`, `regex = "..."`
- `attr = "..."` — extract attribute value
- `html` — return raw outer HTML instead of text
- `trim` / `trim = false` (default: `true`)
- `lowercase`, `uppercase`
- `urljoin` — resolve relative URLs against `response.url`
- `default = "..."` — fallback value when empty
- `nested` — recursively invoke `FromElement::from_selector` on matched elements
- Automatic `Option<T>` (optional) and `Vec<T>` (multi-match) handling.

> For full `SelectorList` chaining, `ItemLoader` (12 processors), and nested `FromResponse` examples, see the [Selectors and FromResponse](https://github.com/TitanHold/RustScrapy/wiki/Selectors-and-FromResponse) wiki page.
