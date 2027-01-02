//! Pure-Rust JSONPath and RFC 6901 JSON Pointer evaluator.
//!
//! Supports:
//! - RFC 6901 pointers starting with `/` (e.g. `/store/book/0/title`)
//! - JSONPath starting with `$`:
//!   - Child property access: `$.store.book`, `$['store']['book']`
//!   - Wildcards: `$.store.book[*].author`, `$.*`
//!   - Array index / negative index: `$.items[0]`, `$.items[-1]`
//!   - Array slice: `$.items[1:3]`
//!   - Recursive descent: `$..price`, `$..['isbn']`
//!   - Simple filters: `[?(@.price < 10)]`, `[?(@.active == true)]`, `[?(@.tag)]`, `[?(@.name != 'x')]`
//!   - Bounded step count to avoid runaway recursive descent.

use serde_json::Value;

use crate::error::{Result, RustScrapyError};

/// Maximum evaluation steps per JSONPath query.
pub const MAX_JSONPATH_STEPS: usize = 100_000;
/// Maximum byte length of a JSONPath/JSON Pointer expression.
pub const MAX_JSONPATH_LEN: usize = 4096;
/// Maximum segment/recursion nesting depth in a JSONPath query.
pub const MAX_JSONPATH_DEPTH: usize = 64;

/// Evaluates either a JSON Pointer (`/a/b`) or JSONPath (`$.a.b[*]`) against `root`.
pub fn eval_json<'a>(root: &'a Value, expr: &str) -> Result<Vec<&'a Value>> {
    let trimmed = expr.trim();
    if trimmed.is_empty() {
        return Err(RustScrapyError::InvalidSelector {
            kind: "json",
            expr: expr.to_string(),
            reason: "empty expression".to_string(),
        });
    }
    if trimmed.len() > MAX_JSONPATH_LEN {
        return Err(RustScrapyError::LimitExceeded {
            resource: "jsonpath_length",
            actual: trimmed.len(),
            max: MAX_JSONPATH_LEN,
        });
    }
    if trimmed.starts_with('/') {
        return Ok(root.pointer(trimmed).into_iter().collect());
    }
    let segments = parse_jsonpath(trimmed)?;
    let mut steps = 0usize;
    let mut current = vec![root];
    for seg in segments {
        let mut next = Vec::new();
        for val in current {
            tick(&mut steps, trimmed)?;
            match &seg {
                Seg::Key(k) => {
                    if let Value::Object(map) = val
                        && let Some(v) = map.get(k)
                    {
                        next.push(v);
                    }
                }
                Seg::Index(idx) => {
                    if let Value::Array(arr) = val
                        && let Some(pos) = resolve_index(*idx, arr.len())
                    {
                        next.push(&arr[pos]);
                    }
                }
                Seg::Slice(start, end) => {
                    if let Value::Array(arr) = val {
                        let len = arr.len() as isize;
                        let s = start
                            .map(|v| if v < 0 { (len + v).max(0) } else { v.min(len) })
                            .unwrap_or(0) as usize;
                        let e = end
                            .map(|v| if v < 0 { (len + v).max(0) } else { v.min(len) })
                            .unwrap_or(len) as usize;
                        if s < e {
                            for item in &arr[s..e] {
                                tick(&mut steps, trimmed)?;
                                next.push(item);
                            }
                        }
                    }
                }
                Seg::Wildcard => match val {
                    Value::Array(arr) => {
                        for item in arr {
                            tick(&mut steps, trimmed)?;
                            next.push(item);
                        }
                    }
                    Value::Object(map) => {
                        for item in map.values() {
                            tick(&mut steps, trimmed)?;
                            next.push(item);
                        }
                    }
                    _ => {}
                },
                Seg::RecursiveKey(k) => {
                    collect_recursive_key(val, k, &mut next, &mut steps, 0, trimmed)?;
                }
                Seg::RecursiveWildcard => {
                    collect_recursive_all(val, &mut next, &mut steps, 0, trimmed)?;
                }
                Seg::Filter(filter) => match val {
                    Value::Array(arr) => {
                        for item in arr {
                            tick(&mut steps, trimmed)?;
                            if eval_filter(item, filter) {
                                next.push(item);
                            }
                        }
                    }
                    Value::Object(_) if eval_filter(val, filter) => next.push(val),
                    _ => {}
                },
            }
        }
        current = next;
    }
    Ok(current)
}

fn tick(steps: &mut usize, expr: &str) -> Result<()> {
    *steps += 1;
    if *steps > MAX_JSONPATH_STEPS {
        return Err(RustScrapyError::LimitExceeded {
            resource: "jsonpath_steps",
            actual: *steps,
            max: MAX_JSONPATH_STEPS,
        });
    }
    let _ = expr;
    Ok(())
}

fn resolve_index(idx: isize, len: usize) -> Option<usize> {
    if idx >= 0 {
        let u = idx as usize;
        (u < len).then_some(u)
    } else {
        let abs = idx.unsigned_abs();
        len.checked_sub(abs)
    }
}

fn collect_recursive_key<'a>(
    val: &'a Value,
    key: &str,
    out: &mut Vec<&'a Value>,
    steps: &mut usize,
    depth: usize,
    expr: &str,
) -> Result<()> {
    if depth > MAX_JSONPATH_DEPTH {
        return Err(RustScrapyError::LimitExceeded {
            resource: "jsonpath_depth",
            actual: depth,
            max: MAX_JSONPATH_DEPTH,
        });
    }
    tick(steps, expr)?;
    match val {
        Value::Object(map) => {
            if let Some(found) = map.get(key) {
                out.push(found);
            }
            for child in map.values() {
                collect_recursive_key(child, key, out, steps, depth + 1, expr)?;
            }
        }
        Value::Array(arr) => {
            for child in arr {
                collect_recursive_key(child, key, out, steps, depth + 1, expr)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn collect_recursive_all<'a>(
    val: &'a Value,
    out: &mut Vec<&'a Value>,
    steps: &mut usize,
    depth: usize,
    expr: &str,
) -> Result<()> {
    if depth > MAX_JSONPATH_DEPTH {
        return Err(RustScrapyError::LimitExceeded {
            resource: "jsonpath_depth",
            actual: depth,
            max: MAX_JSONPATH_DEPTH,
        });
    }
    tick(steps, expr)?;
    match val {
        Value::Object(map) => {
            for child in map.values() {
                out.push(child);
                collect_recursive_all(child, out, steps, depth + 1, expr)?;
            }
        }
        Value::Array(arr) => {
            for child in arr {
                out.push(child);
                collect_recursive_all(child, out, steps, depth + 1, expr)?;
            }
        }
        _ => {}
    }
    Ok(())
}

#[derive(Debug, Clone)]
enum Seg {
    Key(String),
    Index(isize),
    Slice(Option<isize>, Option<isize>),
    Wildcard,
    RecursiveKey(String),
    RecursiveWildcard,
    Filter(FilterExpr),
}

#[derive(Debug, Clone)]
enum FilterOp {
    Exists,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

#[derive(Debug, Clone)]
struct FilterExpr {
    path: Vec<String>,
    op: FilterOp,
    rhs: Option<Value>,
}

fn parse_jsonpath(input: &str) -> Result<Vec<Seg>> {
    let bytes = input.as_bytes();
    let mut i = 0usize;
    let err = |reason: &str| RustScrapyError::InvalidSelector {
        kind: "json",
        expr: input.to_string(),
        reason: reason.to_string(),
    };
    if bytes.first() == Some(&b'$') {
        i = 1;
    }
    let mut segs = Vec::new();
    while i < bytes.len() {
        if segs.len() >= MAX_JSONPATH_DEPTH {
            return Err(RustScrapyError::LimitExceeded {
                resource: "jsonpath_depth",
                actual: segs.len() + 1,
                max: MAX_JSONPATH_DEPTH,
            });
        }
        match bytes[i] {
            b'.' => {
                if bytes.get(i + 1) == Some(&b'.') {
                    i += 2;
                    if bytes.get(i) == Some(&b'*') {
                        segs.push(Seg::RecursiveWildcard);
                        i += 1;
                    } else if bytes.get(i) == Some(&b'[') {
                        let (seg, next_i) = parse_bracket(input, i)?;
                        if let Seg::Key(k) = seg {
                            segs.push(Seg::RecursiveKey(k));
                        } else {
                            segs.push(Seg::RecursiveWildcard);
                            segs.push(seg);
                        }
                        i = next_i;
                    } else {
                        let (key, next_i) = read_ident(input, i);
                        if key.is_empty() {
                            return Err(err("expected identifier after '..'"));
                        }
                        segs.push(Seg::RecursiveKey(key.to_string()));
                        i = next_i;
                    }
                } else {
                    i += 1;
                    if bytes.get(i) == Some(&b'*') {
                        segs.push(Seg::Wildcard);
                        i += 1;
                    } else {
                        let (key, next_i) = read_ident(input, i);
                        if key.is_empty() {
                            return Err(err("expected property name after '.'"));
                        }
                        segs.push(Seg::Key(key.to_string()));
                        i = next_i;
                    }
                }
            }
            b'[' => {
                let (seg, next_i) = parse_bracket(input, i)?;
                segs.push(seg);
                i = next_i;
            }
            _ => {
                let (key, next_i) = read_ident(input, i);
                if key.is_empty() {
                    return Err(err("unexpected character in JSONPath"));
                }
                segs.push(Seg::Key(key.to_string()));
                i = next_i;
            }
        }
    }
    Ok(segs)
}

fn read_ident(input: &str, start: usize) -> (&str, usize) {
    let mut len = 0usize;
    for ch in input[start..].chars() {
        if ch.is_alphanumeric() || matches!(ch, '_' | '-') {
            len += ch.len_utf8();
        } else {
            break;
        }
    }
    (&input[start..start + len], start + len)
}

fn parse_bracket(input: &str, start: usize) -> Result<(Seg, usize)> {
    let err = |reason: &str| RustScrapyError::InvalidSelector {
        kind: "json",
        expr: input.to_string(),
        reason: reason.to_string(),
    };
    let rest = &input[start + 1..];
    let close = find_matching_bracket(rest)?.ok_or_else(|| err("unterminated '['"))?;
    let inside = rest[..close].trim();
    let next_i = start + 1 + close + 1;

    if inside == "*" {
        return Ok((Seg::Wildcard, next_i));
    }
    if (inside.starts_with('\'') && inside.ends_with('\'')) || (inside.starts_with('"') && inside.ends_with('"')) {
        if inside.len() < 2 {
            return Err(err("invalid quoted key"));
        }
        return Ok((Seg::Key(inside[1..inside.len() - 1].to_string()), next_i));
    }
    if let Some(filter_raw) = inside.strip_prefix("?(").and_then(|s| s.strip_suffix(')')) {
        return Ok((Seg::Filter(parse_filter(filter_raw, input)?), next_i));
    }
    if let Some((a, b)) = inside.split_once(':') {
        let s = if a.trim().is_empty() {
            None
        } else {
            Some(a.trim().parse::<isize>().map_err(|_| err("invalid slice start"))?)
        };
        let e = if b.trim().is_empty() {
            None
        } else {
            Some(b.trim().parse::<isize>().map_err(|_| err("invalid slice end"))?)
        };
        return Ok((Seg::Slice(s, e), next_i));
    }
    let idx = inside
        .parse::<isize>()
        .map_err(|_| err("invalid array index or bracket expression"))?;
    Ok((Seg::Index(idx), next_i))
}

fn find_matching_bracket(s: &str) -> Result<Option<usize>> {
    let mut depth = 0usize;
    let mut quote: Option<char> = None;
    for (idx, ch) in s.char_indices() {
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            '\'' | '"' => quote = Some(ch),
            '[' => {
                depth += 1;
                if depth > MAX_JSONPATH_DEPTH {
                    return Err(RustScrapyError::LimitExceeded {
                        resource: "jsonpath_depth",
                        actual: depth,
                        max: MAX_JSONPATH_DEPTH,
                    });
                }
            }
            ']' => {
                if depth == 0 {
                    return Ok(Some(idx));
                }
                depth -= 1;
            }
            _ => {}
        }
    }
    Ok(None)
}

fn parse_filter(raw: &str, full_expr: &str) -> Result<FilterExpr> {
    let err = |reason: &str| RustScrapyError::InvalidSelector {
        kind: "json",
        expr: full_expr.to_string(),
        reason: reason.to_string(),
    };
    let s = raw.trim();
    let after_at = s
        .strip_prefix('@')
        .ok_or_else(|| err("filter must start with '@'"))?
        .trim();

    for (token, op) in [
        ("==", FilterOp::Eq),
        ("!=", FilterOp::Ne),
        ("<=", FilterOp::Le),
        (">=", FilterOp::Ge),
        ("<", FilterOp::Lt),
        (">", FilterOp::Gt),
    ] {
        if let Some((lhs, rhs)) = after_at.split_once(token) {
            let path = parse_rel_path(lhs.trim());
            let val = parse_literal(rhs.trim())?;
            return Ok(FilterExpr {
                path,
                op,
                rhs: Some(val),
            });
        }
    }
    Ok(FilterExpr {
        path: parse_rel_path(after_at),
        op: FilterOp::Exists,
        rhs: None,
    })
}

fn parse_rel_path(s: &str) -> Vec<String> {
    s.trim_start_matches('.')
        .split('.')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(String::from)
        .collect()
}

fn parse_literal(s: &str) -> Result<Value> {
    if (s.starts_with('\'') && s.ends_with('\'')) && s.len() >= 2 {
        return Ok(Value::String(s[1..s.len() - 1].to_string()));
    }
    if let Ok(v) = serde_json::from_str::<Value>(s) {
        return Ok(v);
    }
    Ok(Value::String(s.to_string()))
}

fn eval_filter(item: &Value, filter: &FilterExpr) -> bool {
    let mut cur = item;
    for key in &filter.path {
        match cur {
            Value::Object(map) => {
                if let Some(next) = map.get(key) {
                    cur = next;
                } else {
                    return matches!(filter.op, FilterOp::Ne);
                }
            }
            _ => return false,
        }
    }
    match filter.op {
        FilterOp::Exists => !cur.is_null() && !matches!(cur, Value::Bool(false)),
        FilterOp::Eq => filter.rhs.as_ref().is_some_and(|r| values_eq(cur, r)),
        FilterOp::Ne => filter.rhs.as_ref().is_some_and(|r| !values_eq(cur, r)),
        FilterOp::Lt => filter
            .rhs
            .as_ref()
            .and_then(|r| cmp_num(cur, r))
            .is_some_and(|o| o.is_lt()),
        FilterOp::Le => filter
            .rhs
            .as_ref()
            .and_then(|r| cmp_num(cur, r))
            .is_some_and(|o| !o.is_gt()),
        FilterOp::Gt => filter
            .rhs
            .as_ref()
            .and_then(|r| cmp_num(cur, r))
            .is_some_and(|o| o.is_gt()),
        FilterOp::Ge => filter
            .rhs
            .as_ref()
            .and_then(|r| cmp_num(cur, r))
            .is_some_and(|o| !o.is_lt()),
    }
}

fn values_eq(a: &Value, b: &Value) -> bool {
    if let (Some(an), Some(bn)) = (a.as_f64(), b.as_f64()) {
        return (an - bn).abs() < f64::EPSILON;
    }
    a == b
}

fn cmp_num(a: &Value, b: &Value) -> Option<std::cmp::Ordering> {
    a.as_f64()?.partial_cmp(&b.as_f64()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jsonpath_and_pointer_queries() {
        let doc: Value = serde_json::json!({
            "store": {
                "books": [
                    { "title": "Rust", "price": 15.0, "in_stock": true },
                    { "title": "Go", "price": 30.0, "in_stock": false },
                    { "title": "Python", "price": 9.5, "in_stock": true }
                ]
            }
        });
        assert_eq!(
            eval_json(&doc, "/store/books/0/title").expect("ok"),
            vec![&Value::from("Rust")]
        );
        assert_eq!(
            eval_json(&doc, "$.store.books[*].title").expect("ok"),
            vec![&Value::from("Rust"), &Value::from("Go"), &Value::from("Python")]
        );
        assert_eq!(
            eval_json(&doc, "$.store.books[-1].title").expect("ok"),
            vec![&Value::from("Python")]
        );
        assert_eq!(
            eval_json(&doc, "$..price").expect("ok"),
            vec![&Value::from(15.0), &Value::from(30.0), &Value::from(9.5)]
        );
        assert_eq!(
            eval_json(&doc, "$.store.books[?(@.price < 20)].title").expect("ok"),
            vec![&Value::from("Rust"), &Value::from("Python")]
        );
        assert_eq!(
            eval_json(&doc, "$.store.books[?(@.in_stock == true)].title").expect("ok"),
            vec![&Value::from("Rust"), &Value::from("Python")]
        );
        assert_eq!(
            eval_json(&doc, "$.store.books[0:2].title").expect("ok"),
            vec![&Value::from("Rust"), &Value::from("Go")]
        );
        let too_long = format!("$.{}", "a".repeat(MAX_JSONPATH_LEN));
        assert!(eval_json(&doc, &too_long).is_err());
        let too_deep = format!("${}", ".a".repeat(MAX_JSONPATH_DEPTH + 2));
        assert!(eval_json(&doc, &too_deep).is_err());
    }
}
