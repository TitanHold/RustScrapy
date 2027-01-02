//! Pure-Rust JSON Schema subset validator for item validation pipelines.
//!
//! Supports `type`, `required`, `properties`, `minLength`, `maxLength`,
//! `minimum`, `maximum`, `enum`, `pattern`, and `additionalProperties`.

use serde_json::Value;

/// Maximum JSON Schema nesting depth evaluated by [`validate_json_schema`].
pub const MAX_SCHEMA_DEPTH: usize = 64;

/// Validates `value` against `schema`, returning a list of human-readable violation messages.
pub fn validate_json_schema(schema: &Value, value: &Value) -> Vec<String> {
    let mut errors = Vec::new();
    validate_at(schema, value, "$", 0, &mut errors);
    errors
}

fn validate_at(schema: &Value, value: &Value, path: &str, depth: usize, errors: &mut Vec<String>) {
    if depth > MAX_SCHEMA_DEPTH {
        errors.push(format!("{path}: schema depth exceeded {MAX_SCHEMA_DEPTH}"));
        return;
    }
    let Some(obj) = schema.as_object() else {
        return;
    };

    if let Some(ty) = obj.get("type") {
        let ok = match ty {
            Value::String(s) => matches_type(value, s),
            Value::Array(arr) => arr.iter().filter_map(Value::as_str).any(|s| matches_type(value, s)),
            _ => true,
        };
        if !ok {
            errors.push(format!("{path}: expected type {ty}, got {}", type_name(value)));
            return;
        }
    }

    if let Some(allowed) = obj.get("enum").and_then(Value::as_array)
        && !allowed.contains(value)
    {
        errors.push(format!("{path}: value {value} is not in enum {allowed:?}"));
    }

    match value {
        Value::String(s) => {
            let char_len = s.chars().count();
            if let Some(min_l) = obj.get("minLength").and_then(Value::as_u64)
                && (char_len as u64) < min_l
            {
                errors.push(format!("{path}: string length {char_len} < minLength {min_l}"));
            }
            if let Some(max_l) = obj.get("maxLength").and_then(Value::as_u64)
                && (char_len as u64) > max_l
            {
                errors.push(format!("{path}: string length {char_len} > maxLength {max_l}"));
            }
            if let Some(pat) = obj.get("pattern").and_then(Value::as_str) {
                match crate::sanitize::compile_bounded_regex(pat) {
                    Ok(re) => {
                        if !re.is_match(s) {
                            errors.push(format!("{path}: string '{s}' does not match pattern '{pat}'"));
                        }
                    }
                    Err(err) => {
                        errors.push(format!("{path}: invalid schema pattern '{pat}': {err}"));
                    }
                }
            }
        }
        Value::Number(n) => {
            if let Some(num) = n.as_f64() {
                if let Some(min) = obj.get("minimum").and_then(Value::as_f64)
                    && num < min
                {
                    errors.push(format!("{path}: value {num} < minimum {min}"));
                }
                if let Some(max) = obj.get("maximum").and_then(Value::as_f64)
                    && num > max
                {
                    errors.push(format!("{path}: value {num} > maximum {max}"));
                }
            }
        }
        Value::Object(map) => {
            if let Some(req) = obj.get("required").and_then(Value::as_array) {
                for r in req.iter().filter_map(Value::as_str) {
                    if !map.contains_key(r) || map.get(r).is_some_and(Value::is_null) {
                        errors.push(format!("{path}.{r}: required field missing or null"));
                    }
                }
            }
            let props = obj.get("properties").and_then(Value::as_object);
            if let Some(p) = props {
                for (k, prop_schema) in p {
                    if let Some(v) = map.get(k) {
                        validate_at(prop_schema, v, &format!("{path}.{k}"), depth + 1, errors);
                    }
                }
            }
            if obj.get("additionalProperties").and_then(Value::as_bool) == Some(false) {
                for k in map.keys() {
                    if props.is_none_or(|p| !p.contains_key(k)) {
                        errors.push(format!("{path}.{k}: additional property not allowed"));
                    }
                }
            }
        }
        Value::Array(arr) => {
            if let Some(item_schema) = obj.get("items") {
                for (i, item) in arr.iter().enumerate() {
                    validate_at(item_schema, item, &format!("{path}[{i}]"), depth + 1, errors);
                }
            }
        }
        _ => {}
    }
}

fn matches_type(value: &Value, expected: &str) -> bool {
    match expected {
        "string" => value.is_string(),
        "number" => value.is_number(),
        "integer" => value.is_i64() || value.is_u64(),
        "boolean" => value.is_boolean(),
        "object" => value.is_object(),
        "array" => value.is_array(),
        "null" => value.is_null(),
        _ => true,
    }
}

fn type_name(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_schema_validator_checks_required_types_bounds_and_patterns() {
        let schema = serde_json::json!({
            "type": "object",
            "required": ["title", "price"],
            "additionalProperties": false,
            "properties": {
                "title": { "type": "string", "minLength": 2 },
                "price": { "type": "number", "minimum": 0.0, "maximum": 1000.0 },
                "currency": { "type": "string", "enum": ["USD", "CAD", "EUR"] }
            }
        });
        let good = serde_json::json!({"title": "Rust", "price": 29.99, "currency": "CAD"});
        assert!(validate_json_schema(&schema, &good).is_empty());

        let bad = serde_json::json!({"title": "R", "price": -5.0, "currency": "XYZ", "extra": 1});
        let errs = validate_json_schema(&schema, &bad);
        assert_eq!(errs.len(), 4, "{errs:?}");
    }

    #[test]
    fn json_schema_fails_closed_on_invalid_pattern_and_excess_depth() {
        let invalid = serde_json::json!({"type": "string", "pattern": "[unclosed"});
        let errs = validate_json_schema(&invalid, &serde_json::json!("abc"));
        assert!(!errs.is_empty());
        assert!(errs[0].contains("invalid schema pattern"));

        let mut schema = serde_json::json!({"type": "string"});
        let mut value = serde_json::json!("leaf");
        for _ in 0..=MAX_SCHEMA_DEPTH + 2 {
            schema = serde_json::json!({"type": "object", "properties": {"n": schema}});
            value = serde_json::json!({"n": value});
        }
        let depth_errs = validate_json_schema(&schema, &value);
        assert!(depth_errs.iter().any(|e| e.contains("schema depth exceeded")));
    }
}
