//! Read-only HTML `<form>` extraction (inspired by Katana `-fx` and Scrapy `FormRequest.from_response`).
//! Does not perform blind automated form filling on external sites.

use scraper::{Html, Selector};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::Result;
use crate::http::{Body, Method, Request};
use crate::url_util::resolve_url;

/// Extracted HTML form control (`input`, `textarea`, `select`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormField {
    pub name: String,
    pub field_type: String,
    pub value: String,
    pub required: bool,
    pub options: Vec<String>,
}

/// Extracted HTML `<form>` descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HtmlForm {
    pub id: Option<String>,
    pub action: String,
    pub method: Method,
    pub enctype: String,
    pub fields: Vec<FormField>,
}

impl HtmlForm {
    /// Builds an explicit [`Request`] from this form using caller-supplied `overrides`.
    pub fn to_request(&self, overrides: &[(&str, &str)]) -> Result<Request> {
        let mut pairs: Vec<(String, String)> = self
            .fields
            .iter()
            .filter(|f| !f.name.is_empty() && !matches!(f.field_type.as_str(), "submit" | "button" | "reset" | "file"))
            .map(|f| (f.name.clone(), f.value.clone()))
            .collect();
        for (k, v) in overrides {
            if let Some(existing) = pairs.iter_mut().find(|(ek, _)| ek == *k) {
                existing.1 = (*v).to_string();
            } else {
                pairs.push(((*k).to_string(), (*v).to_string()));
            }
        }
        let mut req = Request::get(&self.action)?;
        req.method = self.method;
        if self.method == Method::Get {
            let mut url = req.url.clone();
            {
                let mut qp = url.query_pairs_mut();
                qp.clear();
                for (k, v) in &pairs {
                    qp.append_pair(k, v);
                }
            }
            req.url = url;
        } else {
            let mut ser = url::form_urlencoded::Serializer::new(String::new());
            for (k, v) in &pairs {
                ser.append_pair(k, v);
            }
            req.headers.insert("content-type", "application/x-www-form-urlencoded");
            req.body = Body::Text(ser.finish());
        }
        Ok(req)
    }
}

/// Extracts all `<form>` elements from HTML, resolving relative `action` URLs against `base_url`.
pub fn extract_forms(html: &str, base_url: &Url) -> Vec<HtmlForm> {
    let doc = Html::parse_document(html);
    let Ok(form_sel) = Selector::parse("form") else {
        return Vec::new();
    };
    let Ok(ctrl_sel) = Selector::parse("input, textarea, select") else {
        return Vec::new();
    };
    let Ok(opt_sel) = Selector::parse("option") else {
        return Vec::new();
    };

    let mut forms = Vec::new();
    for form in doc.select(&form_sel) {
        let raw_action = form.value().attr("action").unwrap_or("").trim();
        let action = if raw_action.is_empty() {
            base_url.to_string()
        } else {
            resolve_url(base_url, raw_action)
                .map(|u| u.to_string())
                .unwrap_or_else(|| base_url.to_string())
        };
        let method = match form
            .value()
            .attr("method")
            .unwrap_or("get")
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "post" => Method::Post,
            "put" => Method::Put,
            "delete" => Method::Delete,
            "patch" => Method::Patch,
            _ => Method::Get,
        };
        let enctype = form
            .value()
            .attr("enctype")
            .unwrap_or("application/x-www-form-urlencoded")
            .to_string();
        let id = form.value().attr("id").map(str::to_string);

        let mut fields = Vec::new();
        for ctrl in form.select(&ctrl_sel) {
            let tag = ctrl.value().name();
            let name = ctrl.value().attr("name").unwrap_or("").to_string();
            let required = ctrl.value().attr("required").is_some();
            match tag {
                "input" => {
                    let ftype = ctrl.value().attr("type").unwrap_or("text").to_ascii_lowercase();
                    let val = ctrl.value().attr("value").unwrap_or("").to_string();
                    fields.push(FormField {
                        name,
                        field_type: ftype,
                        value: val,
                        required,
                        options: Vec::new(),
                    });
                }
                "textarea" => {
                    let val: String = ctrl.text().collect();
                    fields.push(FormField {
                        name,
                        field_type: "textarea".to_string(),
                        value: val,
                        required,
                        options: Vec::new(),
                    });
                }
                "select" => {
                    let mut options = Vec::new();
                    let mut selected = String::new();
                    for opt in ctrl.select(&opt_sel) {
                        let txt: String = opt.text().collect();
                        let val = opt.value().attr("value").unwrap_or(txt.trim()).to_string();
                        if opt.value().attr("selected").is_some() || selected.is_empty() {
                            selected = val.clone();
                        }
                        options.push(val);
                    }
                    fields.push(FormField {
                        name,
                        field_type: "select".to_string(),
                        value: selected,
                        required,
                        options,
                    });
                }
                _ => {}
            }
        }
        forms.push(HtmlForm {
            id,
            action,
            method,
            enctype,
            fields,
        });
    }
    forms
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg_attr(
        miri,
        ignore = "upstream servo_arc-0.5.0 / tendril-0.5.1 Tree Borrows / int-to-ptr limitation inside scraper/html5ever"
    )]
    fn extracts_form_and_builds_request() {
        let html = r#"
        <form id="search" action="/items" method="post">
          <input type="hidden" name="csrf" value="tok123">
          <input type="text" name="q" required>
          <select name="sort"><option value="new">New</option><option value="price" selected>Price</option></select>
          <button type="submit">Go</button>
        </form>
        "#;
        let base = Url::parse("https://example.com/").expect("url");
        let forms = extract_forms(html, &base);
        assert_eq!(forms.len(), 1);
        assert_eq!(forms[0].action, "https://example.com/items");
        assert_eq!(forms[0].method, Method::Post);
        let req = forms[0].to_request(&[("q", "rust")]).expect("req");
        assert_eq!(req.method, Method::Post);
        let body = std::str::from_utf8(req.body.as_bytes()).expect("utf8");
        assert!(body.contains("csrf=tok123"));
        assert!(body.contains("q=rust"));
        assert!(body.contains("sort=price"));
    }
}
