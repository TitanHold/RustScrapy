//! Pure-Rust, panic-free HTML5-native XPath 1.0+ evaluator over `scraper::Html` DOM.
//!
//! Unlike XML-only XPath libraries, this operates directly on `html5ever`'s parsed
//! HTML5 DOM tree so real-world unclosed/messy HTML works cleanly. Supports:
//! - Axes: `child::`, `descendant::`, `descendant-or-self::` (`//`), `self::` (`.`),
//!   `parent::` (`..`), `attribute::` (`@`), `ancestor::`, `ancestor-or-self::`,
//!   `following-sibling::`, `preceding-sibling::`
//! - Node tests: tag names, `*`, `text()`, `node()`, `comment()`
//! - Predicates: positional (`[1]`, `[last()]`, `[position() < 3]`), attribute
//!   (`[@href]`, `[@class='foo']`), logical (`and`, `or`, `not(...)`), comparisons
//!   (`=`, `!=`, `<`, `<=`, `>`, `>=`), nested paths and functions
//! - Unions (`|`)
//! - Functions: `text()`, `string()`, `normalize-space()`, `contains()`, `starts-with()`,
//!   `ends-with()`, `concat()`, `substring()`, `substring-before()`, `substring-after()`,
//!   `string-length()`, `translate()`, `count()`, `last()`, `position()`, `not()`,
//!   `true()`, `false()`, `name()`, `local-name()`, `number()`, `sum()`
//! - Bounded step and recursion limits to defend against pathological expressions.

use std::collections::HashSet;

use ego_tree::NodeRef;
use scraper::{Html, Node};

use crate::error::{Result, RustScrapyError};

/// Maximum AST recursion depth.
pub const MAX_XPATH_DEPTH: usize = 32;
/// Maximum evaluation steps per query.
pub const MAX_XPATH_STEPS: usize = 100_000;
/// Maximum expression byte length.
pub const MAX_XPATH_LEN: usize = 4096;

/// Extracted XPath value: either a DOM node, an attribute/text string, number, or boolean.
#[derive(Debug, Clone, PartialEq)]
pub enum XPathItem {
    Element { node_id: ego_tree::NodeId },
    Text(String),
    Number(f64),
    Bool(bool),
}

impl XPathItem {
    /// Converts this item into its string value inside `doc`.
    pub fn into_string_value(self, doc: &Html) -> String {
        match self {
            Self::Element { node_id } => doc.tree.get(node_id).map(node_string_value).unwrap_or_default(),
            Self::Text(s) => s,
            Self::Number(n) => format_xpath_number(n),
            Self::Bool(b) => if b { "true" } else { "false" }.to_string(),
        }
    }

    /// Returns the inner HTML for an element node, or text value otherwise.
    pub fn html_value(&self, doc: &Html) -> String {
        match self {
            Self::Element { node_id } => doc
                .tree
                .get(*node_id)
                .and_then(scraper::ElementRef::wrap)
                .map(|el| el.html())
                .unwrap_or_else(|| self.clone().into_string_value(doc)),
            other => other.clone().into_string_value(doc),
        }
    }

    /// Extracts an attribute value if this item refers to an HTML element.
    pub fn attr(&self, doc: &Html, name: &str) -> Option<String> {
        match self {
            Self::Element { node_id } => doc
                .tree
                .get(*node_id)
                .and_then(scraper::ElementRef::wrap)
                .and_then(|el| el.value().attr(name))
                .map(str::to_string),
            _ => None,
        }
    }
}

/// Evaluates an XPath expression against `doc` starting from the document root.
pub fn eval_xpath(doc: &Html, expr: &str) -> Result<Vec<XPathItem>> {
    eval_xpath_from(doc, doc.tree.root().id(), expr)
}

/// Evaluates an XPath expression against `doc` starting from `context_node`.
pub fn eval_xpath_from(doc: &Html, context_node: ego_tree::NodeId, expr: &str) -> Result<Vec<XPathItem>> {
    let trimmed = expr.trim();
    if trimmed.is_empty() {
        return Err(RustScrapyError::InvalidSelector {
            kind: "xpath",
            expr: expr.to_string(),
            reason: "empty expression".to_string(),
        });
    }
    if trimmed.len() > MAX_XPATH_LEN {
        return Err(RustScrapyError::LimitExceeded {
            resource: "xpath_length",
            actual: trimmed.len(),
            max: MAX_XPATH_LEN,
        });
    }
    let tokens = tokenize(trimmed)?;
    let mut parser = Parser::new(&tokens, trimmed);
    let ast = parser.parse_expr(0)?;
    if parser.pos < parser.tokens.len() {
        return Err(RustScrapyError::InvalidSelector {
            kind: "xpath",
            expr: trimmed.to_string(),
            reason: format!("unexpected token {:?}", parser.tokens[parser.pos]),
        });
    }
    let mut ctx = EvalCtx { doc, steps: 0 };
    let val = ctx.eval_expr(&ast, &XVal::Nodes(vec![XNode::Node(context_node)]), 1, 1)?;
    Ok(match val {
        XVal::Nodes(list) => list
            .into_iter()
            .map(|n| match n {
                XNode::Node(id) => match doc.tree.get(id).map(|nr| nr.value()) {
                    Some(Node::Text(t)) => XPathItem::Text(t.text.to_string()),
                    Some(Node::Comment(c)) => XPathItem::Text(c.comment.to_string()),
                    _ => XPathItem::Element { node_id: id },
                },
                XNode::Attr(s) => XPathItem::Text(s),
            })
            .collect(),
        XVal::String(s) => vec![XPathItem::Text(s)],
        XVal::Number(n) => vec![XPathItem::Number(n)],
        XVal::Bool(b) => vec![XPathItem::Bool(b)],
    })
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Slash,
    DoubleSlash,
    Pipe,
    Dot,
    DotDot,
    At,
    DoubleColon,
    LParen,
    RParen,
    LBracket,
    RBracket,
    Comma,
    Star,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Plus,
    Minus,
    Ident(String),
    Str(String),
    Num(f64),
}

fn tokenize(input: &str) -> Result<Vec<Tok>> {
    let bytes = input.as_bytes();
    let mut i = 0usize;
    let mut out = Vec::new();
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        match b {
            b'/' => {
                if bytes.get(i + 1) == Some(&b'/') {
                    out.push(Tok::DoubleSlash);
                    i += 2;
                } else {
                    out.push(Tok::Slash);
                    i += 1;
                }
            }
            b'|' => {
                out.push(Tok::Pipe);
                i += 1;
            }
            b'.' => {
                if bytes.get(i + 1) == Some(&b'.') {
                    out.push(Tok::DotDot);
                    i += 2;
                } else if bytes.get(i + 1).is_some_and(u8::is_ascii_digit) {
                    let start = i;
                    i += 1;
                    while i < bytes.len() && bytes[i].is_ascii_digit() {
                        i += 1;
                    }
                    let num = input[start..i]
                        .parse::<f64>()
                        .map_err(|_| RustScrapyError::InvalidSelector {
                            kind: "xpath",
                            expr: input.to_string(),
                            reason: "invalid number literal".to_string(),
                        })?;
                    out.push(Tok::Num(num));
                } else {
                    out.push(Tok::Dot);
                    i += 1;
                }
            }
            b'@' => {
                out.push(Tok::At);
                i += 1;
            }
            b':' if bytes.get(i + 1) == Some(&b':') => {
                out.push(Tok::DoubleColon);
                i += 2;
            }
            b'(' => {
                out.push(Tok::LParen);
                i += 1;
            }
            b')' => {
                out.push(Tok::RParen);
                i += 1;
            }
            b'[' => {
                out.push(Tok::LBracket);
                i += 1;
            }
            b']' => {
                out.push(Tok::RBracket);
                i += 1;
            }
            b',' => {
                out.push(Tok::Comma);
                i += 1;
            }
            b'*' => {
                out.push(Tok::Star);
                i += 1;
            }
            b'=' => {
                out.push(Tok::Eq);
                i += 1;
            }
            b'!' if bytes.get(i + 1) == Some(&b'=') => {
                out.push(Tok::Ne);
                i += 2;
            }
            b'<' => {
                if bytes.get(i + 1) == Some(&b'=') {
                    out.push(Tok::Le);
                    i += 2;
                } else {
                    out.push(Tok::Lt);
                    i += 1;
                }
            }
            b'>' => {
                if bytes.get(i + 1) == Some(&b'=') {
                    out.push(Tok::Ge);
                    i += 2;
                } else {
                    out.push(Tok::Gt);
                    i += 1;
                }
            }
            b'+' => {
                out.push(Tok::Plus);
                i += 1;
            }
            b'-' => {
                out.push(Tok::Minus);
                i += 1;
            }
            b'\'' | b'"' => {
                let quote = b;
                i += 1;
                let start = i;
                while i < bytes.len() && bytes[i] != quote {
                    i += 1;
                }
                if i >= bytes.len() {
                    return Err(RustScrapyError::InvalidSelector {
                        kind: "xpath",
                        expr: input.to_string(),
                        reason: "unterminated string literal".to_string(),
                    });
                }
                out.push(Tok::Str(input[start..i].to_string()));
                i += 1;
            }
            d if d.is_ascii_digit() => {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
                    i += 1;
                }
                let num = input[start..i]
                    .parse::<f64>()
                    .map_err(|_| RustScrapyError::InvalidSelector {
                        kind: "xpath",
                        expr: input.to_string(),
                        reason: format!("invalid number '{}'", &input[start..i]),
                    })?;
                out.push(Tok::Num(num));
            }
            _ => {
                let start = i;
                let rest = &input[i..];
                let mut len = 0usize;
                for ch in rest.chars() {
                    if ch.is_alphanumeric() || matches!(ch, '_' | '-') {
                        len += ch.len_utf8();
                    } else if ch == ':' && !rest[len..].starts_with("::") && len > 0 {
                        // Namespace prefix (e.g., xml:lang)
                        len += ch.len_utf8();
                    } else {
                        break;
                    }
                }
                if len == 0 {
                    return Err(RustScrapyError::InvalidSelector {
                        kind: "xpath",
                        expr: input.to_string(),
                        reason: format!("unexpected character at byte {start}"),
                    });
                }
                out.push(Tok::Ident(input[start..start + len].to_string()));
                i += len;
            }
        }
    }
    Ok(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Axis {
    Child,
    Descendant,
    DescendantOrSelf,
    SelfNode,
    Parent,
    Attribute,
    Ancestor,
    AncestorOrSelf,
    FollowingSibling,
    PrecedingSibling,
}

#[derive(Debug, Clone)]
enum NodeTest {
    Any,
    Tag(String),
    Text,
    Node,
    Comment,
}

#[derive(Debug, Clone)]
struct Step {
    axis: Axis,
    test: NodeTest,
    predicates: Vec<Expr>,
}

#[derive(Debug, Clone)]
struct PathExpr {
    absolute: bool,
    steps: Vec<Step>,
}

#[derive(Debug, Clone, Copy)]
enum BinOp {
    Or,
    And,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Add,
    Sub,
}

#[derive(Debug, Clone)]
enum Expr {
    Union(Vec<Expr>),
    Binary(BinOp, Box<Expr>, Box<Expr>),
    Neg(Box<Expr>),
    Path(PathExpr),
    Func { name: String, args: Vec<Expr> },
    Str(String),
    Num(f64),
    Filter { base: Box<Expr>, predicates: Vec<Expr> },
}

struct Parser<'a> {
    tokens: &'a [Tok],
    raw: &'a str,
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(tokens: &'a [Tok], raw: &'a str) -> Self {
        Self { tokens, raw, pos: 0 }
    }

    fn err(&self, reason: impl Into<String>) -> RustScrapyError {
        RustScrapyError::InvalidSelector {
            kind: "xpath",
            expr: self.raw.to_string(),
            reason: reason.into(),
        }
    }

    fn check_depth(&self, depth: usize) -> Result<()> {
        if depth > MAX_XPATH_DEPTH {
            return Err(RustScrapyError::LimitExceeded {
                resource: "xpath_depth",
                actual: depth,
                max: MAX_XPATH_DEPTH,
            });
        }
        Ok(())
    }

    fn peek(&self) -> Option<&Tok> {
        self.tokens.get(self.pos)
    }

    fn bump(&mut self) -> Option<&Tok> {
        let t = self.tokens.get(self.pos);
        if t.is_some() {
            self.pos += 1;
        }
        t
    }

    fn parse_expr(&mut self, depth: usize) -> Result<Expr> {
        self.check_depth(depth)?;
        self.parse_or(depth + 1)
    }

    fn parse_or(&mut self, depth: usize) -> Result<Expr> {
        let mut lhs = self.parse_and(depth + 1)?;
        while matches!(self.peek(), Some(Tok::Ident(s)) if s == "or") {
            self.bump();
            let rhs = self.parse_and(depth + 1)?;
            lhs = Expr::Binary(BinOp::Or, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_and(&mut self, depth: usize) -> Result<Expr> {
        let mut lhs = self.parse_eq(depth + 1)?;
        while matches!(self.peek(), Some(Tok::Ident(s)) if s == "and") {
            self.bump();
            let rhs = self.parse_eq(depth + 1)?;
            lhs = Expr::Binary(BinOp::And, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_eq(&mut self, depth: usize) -> Result<Expr> {
        let mut lhs = self.parse_rel(depth + 1)?;
        loop {
            let op = match self.peek() {
                Some(Tok::Eq) => BinOp::Eq,
                Some(Tok::Ne) => BinOp::Ne,
                _ => break,
            };
            self.bump();
            let rhs = self.parse_rel(depth + 1)?;
            lhs = Expr::Binary(op, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_rel(&mut self, depth: usize) -> Result<Expr> {
        let mut lhs = self.parse_add(depth + 1)?;
        loop {
            let op = match self.peek() {
                Some(Tok::Lt) => BinOp::Lt,
                Some(Tok::Le) => BinOp::Le,
                Some(Tok::Gt) => BinOp::Gt,
                Some(Tok::Ge) => BinOp::Ge,
                _ => break,
            };
            self.bump();
            let rhs = self.parse_add(depth + 1)?;
            lhs = Expr::Binary(op, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_add(&mut self, depth: usize) -> Result<Expr> {
        let mut lhs = self.parse_unary(depth + 1)?;
        loop {
            let op = match self.peek() {
                Some(Tok::Plus) => BinOp::Add,
                Some(Tok::Minus) => BinOp::Sub,
                _ => break,
            };
            self.bump();
            let rhs = self.parse_unary(depth + 1)?;
            lhs = Expr::Binary(op, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self, depth: usize) -> Result<Expr> {
        self.check_depth(depth)?;
        if matches!(self.peek(), Some(Tok::Minus)) {
            self.bump();
            let inner = self.parse_unary(depth + 1)?;
            return Ok(Expr::Neg(Box::new(inner)));
        }
        self.parse_union(depth + 1)
    }

    fn parse_union(&mut self, depth: usize) -> Result<Expr> {
        let first = self.parse_path_or_primary(depth + 1)?;
        if !matches!(self.peek(), Some(Tok::Pipe)) {
            return Ok(first);
        }
        let mut items = vec![first];
        while matches!(self.peek(), Some(Tok::Pipe)) {
            self.bump();
            items.push(self.parse_path_or_primary(depth + 1)?);
        }
        Ok(Expr::Union(items))
    }

    fn parse_path_or_primary(&mut self, depth: usize) -> Result<Expr> {
        self.check_depth(depth)?;
        match self.peek() {
            Some(Tok::Str(s)) => {
                let s = s.clone();
                self.bump();
                Ok(Expr::Str(s))
            }
            Some(Tok::Num(n)) => {
                let n = *n;
                self.bump();
                Ok(Expr::Num(n))
            }
            Some(Tok::LParen) => {
                self.bump();
                let inner = self.parse_expr(depth + 1)?;
                if !matches!(self.bump(), Some(Tok::RParen)) {
                    return Err(self.err("expected ')'"));
                }
                let predicates = self.parse_predicates(depth + 1)?;
                let base = if predicates.is_empty() {
                    inner
                } else {
                    Expr::Filter {
                        base: Box::new(inner),
                        predicates,
                    }
                };
                // Allow trailing `/step` after `(expr)[pred]`
                if matches!(self.peek(), Some(Tok::Slash | Tok::DoubleSlash)) {
                    let mut steps = Vec::new();
                    self.parse_trailing_steps(&mut steps, depth + 1)?;
                    if !steps.is_empty() {
                        // Represent as a filter path anchored cleanly by returning Binary?
                        // Better: handle directly via path wrapper!
                        return Ok(Expr::Func {
                            name: "__pipe_steps__".to_string(),
                            args: std::iter::once(base)
                                .chain(std::iter::once(Expr::Path(PathExpr { absolute: false, steps })))
                                .collect(),
                        });
                    }
                }
                Ok(base)
            }
            Some(Tok::Ident(name))
                if matches!(self.tokens.get(self.pos + 1), Some(Tok::LParen))
                    && !matches!(name.as_str(), "text" | "node" | "comment") =>
            {
                let name = name.clone();
                self.bump(); // ident
                self.bump(); // '('
                let mut args = Vec::new();
                if !matches!(self.peek(), Some(Tok::RParen)) {
                    loop {
                        args.push(self.parse_expr(depth + 1)?);
                        if matches!(self.peek(), Some(Tok::Comma)) {
                            self.bump();
                        } else {
                            break;
                        }
                    }
                }
                if !matches!(self.bump(), Some(Tok::RParen)) {
                    return Err(self.err("expected ')' after function arguments"));
                }
                Ok(Expr::Func { name, args })
            }
            _ => self.parse_path(depth + 1).map(Expr::Path),
        }
    }

    fn parse_path(&mut self, depth: usize) -> Result<PathExpr> {
        self.check_depth(depth)?;
        let mut steps = Vec::new();
        let absolute = match self.peek() {
            Some(Tok::Slash) => {
                self.bump();
                true
            }
            Some(Tok::DoubleSlash) => {
                self.bump();
                steps.push(Step {
                    axis: Axis::DescendantOrSelf,
                    test: NodeTest::Node,
                    predicates: Vec::new(),
                });
                true
            }
            _ => false,
        };

        // Bare `/` refers to document root.
        if absolute && steps.is_empty() && !self.starts_step() {
            return Ok(PathExpr { absolute, steps });
        }

        if self.starts_step() {
            steps.push(self.parse_step(depth + 1)?);
        } else if !absolute {
            return Err(self.err("expected path step or primary expression"));
        }
        self.parse_trailing_steps(&mut steps, depth + 1)?;
        Ok(PathExpr { absolute, steps })
    }

    fn parse_trailing_steps(&mut self, steps: &mut Vec<Step>, depth: usize) -> Result<()> {
        loop {
            match self.peek() {
                Some(Tok::Slash) => {
                    self.bump();
                    steps.push(self.parse_step(depth + 1)?);
                }
                Some(Tok::DoubleSlash) => {
                    self.bump();
                    steps.push(Step {
                        axis: Axis::DescendantOrSelf,
                        test: NodeTest::Node,
                        predicates: Vec::new(),
                    });
                    steps.push(self.parse_step(depth + 1)?);
                }
                _ => break,
            }
        }
        Ok(())
    }

    fn starts_step(&self) -> bool {
        matches!(
            self.peek(),
            Some(Tok::Dot | Tok::DotDot | Tok::At | Tok::Star | Tok::Ident(_))
        )
    }

    fn parse_step(&mut self, depth: usize) -> Result<Step> {
        self.check_depth(depth)?;
        match self.peek() {
            Some(Tok::Dot) => {
                self.bump();
                let predicates = self.parse_predicates(depth + 1)?;
                return Ok(Step {
                    axis: Axis::SelfNode,
                    test: NodeTest::Node,
                    predicates,
                });
            }
            Some(Tok::DotDot) => {
                self.bump();
                let predicates = self.parse_predicates(depth + 1)?;
                return Ok(Step {
                    axis: Axis::Parent,
                    test: NodeTest::Node,
                    predicates,
                });
            }
            _ => {}
        }

        let axis = if matches!(self.peek(), Some(Tok::At)) {
            self.bump();
            Axis::Attribute
        } else if let Some(Tok::Ident(axis_name)) = self.peek()
            && matches!(self.tokens.get(self.pos + 1), Some(Tok::DoubleColon))
        {
            let a = match axis_name.as_str() {
                "child" => Axis::Child,
                "descendant" => Axis::Descendant,
                "descendant-or-self" => Axis::DescendantOrSelf,
                "self" => Axis::SelfNode,
                "parent" => Axis::Parent,
                "attribute" => Axis::Attribute,
                "ancestor" => Axis::Ancestor,
                "ancestor-or-self" => Axis::AncestorOrSelf,
                "following-sibling" => Axis::FollowingSibling,
                "preceding-sibling" => Axis::PrecedingSibling,
                other => return Err(self.err(format!("unsupported axis '{other}'"))),
            };
            self.bump();
            self.bump();
            a
        } else {
            Axis::Child
        };

        let test = match self.bump().cloned() {
            Some(Tok::Star) => NodeTest::Any,
            Some(Tok::Ident(name)) => {
                if matches!(self.peek(), Some(Tok::LParen)) {
                    self.bump();
                    if !matches!(self.bump(), Some(Tok::RParen)) {
                        return Err(self.err("expected ')' in node test"));
                    }
                    match name.as_str() {
                        "text" => NodeTest::Text,
                        "node" => NodeTest::Node,
                        "comment" => NodeTest::Comment,
                        other => return Err(self.err(format!("unknown node test '{other}()'"))),
                    }
                } else {
                    NodeTest::Tag(name.to_ascii_lowercase())
                }
            }
            other => return Err(self.err(format!("expected node test, found {other:?}"))),
        };

        let predicates = self.parse_predicates(depth + 1)?;
        Ok(Step { axis, test, predicates })
    }

    fn parse_predicates(&mut self, depth: usize) -> Result<Vec<Expr>> {
        let mut preds = Vec::new();
        while matches!(self.peek(), Some(Tok::LBracket)) {
            self.bump();
            preds.push(self.parse_expr(depth + 1)?);
            if !matches!(self.bump(), Some(Tok::RBracket)) {
                return Err(self.err("expected ']'"));
            }
        }
        Ok(preds)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum XNode {
    Node(ego_tree::NodeId),
    Attr(String),
}

#[derive(Debug, Clone)]
enum XVal {
    Nodes(Vec<XNode>),
    String(String),
    Number(f64),
    Bool(bool),
}

struct EvalCtx<'a> {
    doc: &'a Html,
    steps: usize,
}

impl<'a> EvalCtx<'a> {
    fn tick(&mut self) -> Result<()> {
        self.steps += 1;
        if self.steps > MAX_XPATH_STEPS {
            return Err(RustScrapyError::LimitExceeded {
                resource: "xpath_eval_steps",
                actual: self.steps,
                max: MAX_XPATH_STEPS,
            });
        }
        Ok(())
    }

    fn eval_expr(&mut self, expr: &Expr, ctx_val: &XVal, pos: usize, size: usize) -> Result<XVal> {
        self.tick()?;
        match expr {
            Expr::Str(s) => Ok(XVal::String(s.clone())),
            Expr::Num(n) => Ok(XVal::Number(*n)),
            Expr::Neg(inner) => {
                let v = self.eval_expr(inner, ctx_val, pos, size)?;
                Ok(XVal::Number(-self.to_number(&v)))
            }
            Expr::Union(items) => {
                let mut combined = Vec::new();
                let mut seen = HashSet::new();
                for item in items {
                    if let XVal::Nodes(ns) = self.eval_expr(item, ctx_val, pos, size)? {
                        for n in ns {
                            self.tick()?;
                            if seen.insert(n.clone()) {
                                combined.push(n);
                            }
                        }
                    }
                }
                Ok(XVal::Nodes(combined))
            }
            Expr::Filter { base, predicates } => {
                let val = self.eval_expr(base, ctx_val, pos, size)?;
                if let XVal::Nodes(nodes) = val {
                    Ok(XVal::Nodes(self.apply_predicates(nodes, predicates)?))
                } else {
                    Ok(val)
                }
            }
            Expr::Binary(op, lhs, rhs) => {
                let lv = self.eval_expr(lhs, ctx_val, pos, size)?;
                match op {
                    BinOp::Or => {
                        if self.to_bool(&lv) {
                            return Ok(XVal::Bool(true));
                        }
                        let rv = self.eval_expr(rhs, ctx_val, pos, size)?;
                        Ok(XVal::Bool(self.to_bool(&rv)))
                    }
                    BinOp::And => {
                        if !self.to_bool(&lv) {
                            return Ok(XVal::Bool(false));
                        }
                        let rv = self.eval_expr(rhs, ctx_val, pos, size)?;
                        Ok(XVal::Bool(self.to_bool(&rv)))
                    }
                    _ => {
                        let rv = self.eval_expr(rhs, ctx_val, pos, size)?;
                        Ok(match op {
                            BinOp::Eq => XVal::Bool(self.compare(&lv, &rv, |a, b| a == b, |a, b| a == b)?),
                            BinOp::Ne => XVal::Bool(self.compare(&lv, &rv, |a, b| a != b, |a, b| a != b)?),
                            BinOp::Lt => XVal::Bool(self.compare_num(&lv, &rv, |a, b| a < b)?),
                            BinOp::Le => XVal::Bool(self.compare_num(&lv, &rv, |a, b| a <= b)?),
                            BinOp::Gt => XVal::Bool(self.compare_num(&lv, &rv, |a, b| a > b)?),
                            BinOp::Ge => XVal::Bool(self.compare_num(&lv, &rv, |a, b| a >= b)?),
                            BinOp::Add => XVal::Number(self.to_number(&lv) + self.to_number(&rv)),
                            BinOp::Sub => XVal::Number(self.to_number(&lv) - self.to_number(&rv)),
                            BinOp::Or | BinOp::And => unreachable!(),
                        })
                    }
                }
            }
            Expr::Path(path) => {
                let start = if path.absolute {
                    vec![XNode::Node(self.doc.tree.root().id())]
                } else {
                    match ctx_val {
                        XVal::Nodes(ns) => ns.clone(),
                        _ => Vec::new(),
                    }
                };
                let mut current = start;
                for step in &path.steps {
                    let mut next = Vec::new();
                    let mut seen = HashSet::new();
                    for node in &current {
                        self.tick()?;
                        let step_nodes = self.select_step_nodes(node, step)?;
                        let filtered = self.apply_predicates(step_nodes, &step.predicates)?;
                        for item in filtered {
                            self.tick()?;
                            if seen.insert(item.clone()) {
                                next.push(item);
                            }
                        }
                    }
                    current = next;
                }
                Ok(XVal::Nodes(current))
            }
            Expr::Func { name, args } => self.eval_func(name, args, ctx_val, pos, size),
        }
    }

    fn apply_predicates(&mut self, mut nodes: Vec<XNode>, predicates: &[Expr]) -> Result<Vec<XNode>> {
        for pred in predicates {
            let size = nodes.len();
            let mut kept = Vec::new();
            for (idx, node) in nodes.into_iter().enumerate() {
                let pos = idx + 1;
                let single = XVal::Nodes(vec![node.clone()]);
                let res = self.eval_expr(pred, &single, pos, size)?;
                let keep = match res {
                    XVal::Number(n) => (n - pos as f64).abs() < f64::EPSILON,
                    other => self.to_bool(&other),
                };
                if keep {
                    kept.push(node);
                }
            }
            nodes = kept;
        }
        Ok(nodes)
    }

    fn select_step_nodes(&mut self, current: &XNode, step: &Step) -> Result<Vec<XNode>> {
        let XNode::Node(id) = current else {
            return Ok(Vec::new());
        };
        let Some(nr) = self.doc.tree.get(*id) else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        match step.axis {
            Axis::SelfNode => {
                if self.matches_test(&nr, &step.test) {
                    out.push(XNode::Node(nr.id()));
                }
            }
            Axis::Parent => {
                if let Some(p) = nr.parent().filter(|p| self.matches_test(p, &step.test)) {
                    out.push(XNode::Node(p.id()));
                }
            }
            Axis::Child => {
                for c in nr.children() {
                    self.tick()?;
                    if self.matches_test(&c, &step.test) {
                        out.push(XNode::Node(c.id()));
                    }
                }
            }
            Axis::Descendant => {
                for d in nr.descendants().skip(1) {
                    self.tick()?;
                    if self.matches_test(&d, &step.test) {
                        out.push(XNode::Node(d.id()));
                    }
                }
            }
            Axis::DescendantOrSelf => {
                for d in nr.descendants() {
                    self.tick()?;
                    if self.matches_test(&d, &step.test) {
                        out.push(XNode::Node(d.id()));
                    }
                }
            }
            Axis::Ancestor => {
                for a in nr.ancestors() {
                    self.tick()?;
                    if self.matches_test(&a, &step.test) {
                        out.push(XNode::Node(a.id()));
                    }
                }
            }
            Axis::AncestorOrSelf => {
                for a in std::iter::once(nr).chain(nr.ancestors()) {
                    self.tick()?;
                    if self.matches_test(&a, &step.test) {
                        out.push(XNode::Node(a.id()));
                    }
                }
            }
            Axis::FollowingSibling => {
                for s in nr.next_siblings() {
                    self.tick()?;
                    if self.matches_test(&s, &step.test) {
                        out.push(XNode::Node(s.id()));
                    }
                }
            }
            Axis::PrecedingSibling => {
                for s in nr.prev_siblings() {
                    self.tick()?;
                    if self.matches_test(&s, &step.test) {
                        out.push(XNode::Node(s.id()));
                    }
                }
            }
            Axis::Attribute => {
                let Some(el) = nr.value().as_element() else {
                    return Ok(Vec::new());
                };
                match &step.test {
                    NodeTest::Any => {
                        for (_, v) in el.attrs() {
                            self.tick()?;
                            out.push(XNode::Attr(v.to_string()));
                        }
                    }
                    NodeTest::Tag(attr_name) => {
                        if let Some((_, v)) = el.attrs().find(|(k, _)| k.eq_ignore_ascii_case(attr_name)) {
                            out.push(XNode::Attr(v.to_string()));
                        }
                    }
                    _ => {}
                }
            }
        }
        Ok(out)
    }

    fn matches_test(&self, nr: &NodeRef<'_, Node>, test: &NodeTest) -> bool {
        match test {
            NodeTest::Node => true,
            NodeTest::Any => matches!(nr.value(), Node::Element(_)),
            NodeTest::Text => matches!(nr.value(), Node::Text(_)),
            NodeTest::Comment => matches!(nr.value(), Node::Comment(_)),
            NodeTest::Tag(name) => nr
                .value()
                .as_element()
                .is_some_and(|el| el.name().eq_ignore_ascii_case(name)),
        }
    }

    fn eval_func(&mut self, name: &str, args: &[Expr], ctx_val: &XVal, pos: usize, size: usize) -> Result<XVal> {
        if name == "__pipe_steps__" && args.len() == 2 {
            let base = self.eval_expr(&args[0], ctx_val, pos, size)?;
            return self.eval_expr(&args[1], &base, 1, 1);
        }
        match name {
            "last" => Ok(XVal::Number(size as f64)),
            "position" => Ok(XVal::Number(pos as f64)),
            "true" => Ok(XVal::Bool(true)),
            "false" => Ok(XVal::Bool(false)),
            "not" => {
                let v = self.arg_val(args, 0, ctx_val, pos, size, "not")?;
                Ok(XVal::Bool(!self.to_bool(&v)))
            }
            "count" => {
                let v = self.arg_val(args, 0, ctx_val, pos, size, "count")?;
                Ok(XVal::Number(match v {
                    XVal::Nodes(ns) => ns.len() as f64,
                    _ => 0.0,
                }))
            }
            "sum" => {
                let v = self.arg_val(args, 0, ctx_val, pos, size, "sum")?;
                let total = match v {
                    XVal::Nodes(ns) => ns
                        .iter()
                        .map(|n| self.xnode_string(n).trim().parse::<f64>().unwrap_or(f64::NAN))
                        .sum(),
                    _ => f64::NAN,
                };
                Ok(XVal::Number(total))
            }
            "string" => {
                let v = if args.is_empty() {
                    ctx_val.clone()
                } else {
                    self.eval_expr(&args[0], ctx_val, pos, size)?
                };
                Ok(XVal::String(self.to_string(&v)))
            }
            "normalize-space" => {
                let v = if args.is_empty() {
                    ctx_val.clone()
                } else {
                    self.eval_expr(&args[0], ctx_val, pos, size)?
                };
                let norm = self.to_string(&v).split_whitespace().collect::<Vec<_>>().join(" ");
                Ok(XVal::String(norm))
            }
            "contains" => {
                let a0 = self.arg_val(args, 0, ctx_val, pos, size, "contains")?;
                let a1 = self.arg_val(args, 1, ctx_val, pos, size, "contains")?;
                let hay = self.to_string(&a0);
                let needle = self.to_string(&a1);
                Ok(XVal::Bool(hay.contains(&needle)))
            }
            "starts-with" => {
                let a0 = self.arg_val(args, 0, ctx_val, pos, size, "starts-with")?;
                let a1 = self.arg_val(args, 1, ctx_val, pos, size, "starts-with")?;
                let hay = self.to_string(&a0);
                let prefix = self.to_string(&a1);
                Ok(XVal::Bool(hay.starts_with(&prefix)))
            }
            "ends-with" => {
                let a0 = self.arg_val(args, 0, ctx_val, pos, size, "ends-with")?;
                let a1 = self.arg_val(args, 1, ctx_val, pos, size, "ends-with")?;
                let hay = self.to_string(&a0);
                let suffix = self.to_string(&a1);
                Ok(XVal::Bool(hay.ends_with(&suffix)))
            }
            "concat" => {
                let mut out = String::new();
                for arg in args {
                    let v = self.eval_expr(arg, ctx_val, pos, size)?;
                    out.push_str(&self.to_string(&v));
                }
                Ok(XVal::String(out))
            }
            "string-length" => {
                let v = if args.is_empty() {
                    ctx_val.clone()
                } else {
                    self.eval_expr(&args[0], ctx_val, pos, size)?
                };
                Ok(XVal::Number(self.to_string(&v).chars().count() as f64))
            }
            "substring" => {
                let a0 = self.arg_val(args, 0, ctx_val, pos, size, "substring")?;
                let a1 = self.arg_val(args, 1, ctx_val, pos, size, "substring")?;
                let s = self.to_string(&a0);
                let start = self.to_number(&a1);
                let len = if args.len() >= 3 {
                    let a2 = self.eval_expr(&args[2], ctx_val, pos, size)?;
                    Some(self.to_number(&a2))
                } else {
                    None
                };
                // XPath substring is 1-indexed.
                let chars: Vec<char> = s.chars().collect();
                let start_idx = bounded_f64_to_usize(start.round() - 1.0, chars.len());
                let end_idx = match len {
                    Some(l) if l.is_finite() => bounded_f64_to_usize((start.round() - 1.0) + l.round(), chars.len()),
                    Some(_) | None => chars.len(),
                };
                let slice: String = if start_idx < end_idx && start_idx < chars.len() {
                    chars[start_idx..end_idx.min(chars.len())].iter().collect()
                } else {
                    String::new()
                };
                Ok(XVal::String(slice))
            }
            "substring-before" => {
                let a0 = self.arg_val(args, 0, ctx_val, pos, size, "substring-before")?;
                let a1 = self.arg_val(args, 1, ctx_val, pos, size, "substring-before")?;
                let s = self.to_string(&a0);
                let delim = self.to_string(&a1);
                Ok(XVal::String(
                    s.split_once(&delim).map(|(a, _)| a.to_string()).unwrap_or_default(),
                ))
            }
            "substring-after" => {
                let a0 = self.arg_val(args, 0, ctx_val, pos, size, "substring-after")?;
                let a1 = self.arg_val(args, 1, ctx_val, pos, size, "substring-after")?;
                let s = self.to_string(&a0);
                let delim = self.to_string(&a1);
                Ok(XVal::String(
                    s.split_once(&delim).map(|(_, b)| b.to_string()).unwrap_or_default(),
                ))
            }
            "translate" => {
                let a0 = self.arg_val(args, 0, ctx_val, pos, size, "translate")?;
                let a1 = self.arg_val(args, 1, ctx_val, pos, size, "translate")?;
                let a2 = self.arg_val(args, 2, ctx_val, pos, size, "translate")?;
                let s = self.to_string(&a0);
                let from: Vec<char> = self.to_string(&a1).chars().collect();
                let to: Vec<char> = self.to_string(&a2).chars().collect();
                let out: String = s
                    .chars()
                    .filter_map(|c| match from.iter().position(|f| *f == c) {
                        Some(idx) => to.get(idx).copied(),
                        None => Some(c),
                    })
                    .collect();
                Ok(XVal::String(out))
            }
            "number" => {
                let v = if args.is_empty() {
                    ctx_val.clone()
                } else {
                    self.eval_expr(&args[0], ctx_val, pos, size)?
                };
                Ok(XVal::Number(self.to_number(&v)))
            }
            "name" | "local-name" => {
                let v = if args.is_empty() {
                    ctx_val.clone()
                } else {
                    self.eval_expr(&args[0], ctx_val, pos, size)?
                };
                let n = match v {
                    XVal::Nodes(ns) => ns
                        .first()
                        .and_then(|node| match node {
                            XNode::Node(id) => self
                                .doc
                                .tree
                                .get(*id)?
                                .value()
                                .as_element()
                                .map(|e| e.name().to_string()),
                            XNode::Attr(_) => None,
                        })
                        .unwrap_or_default(),
                    _ => String::new(),
                };
                Ok(XVal::String(n))
            }
            other => Err(RustScrapyError::InvalidSelector {
                kind: "xpath",
                expr: other.to_string(),
                reason: format!("unsupported XPath function '{other}'"),
            }),
        }
    }

    fn arg_val(
        &mut self,
        args: &[Expr],
        idx: usize,
        ctx_val: &XVal,
        pos: usize,
        size: usize,
        fn_name: &str,
    ) -> Result<XVal> {
        let expr = args.get(idx).ok_or_else(|| RustScrapyError::InvalidSelector {
            kind: "xpath",
            expr: fn_name.to_string(),
            reason: format!("missing argument {}", idx + 1),
        })?;
        self.eval_expr(expr, ctx_val, pos, size)
    }

    fn xnode_string(&self, node: &XNode) -> String {
        match node {
            XNode::Node(id) => self.doc.tree.get(*id).map(node_string_value).unwrap_or_default(),
            XNode::Attr(s) => s.clone(),
        }
    }

    fn to_string(&self, val: &XVal) -> String {
        match val {
            XVal::String(s) => s.clone(),
            XVal::Number(n) => format_xpath_number(*n),
            XVal::Bool(b) => if *b { "true" } else { "false" }.to_string(),
            XVal::Nodes(ns) => ns.first().map(|n| self.xnode_string(n)).unwrap_or_default(),
        }
    }

    fn to_number(&self, val: &XVal) -> f64 {
        match val {
            XVal::Number(n) => *n,
            XVal::Bool(b) => {
                if *b {
                    1.0
                } else {
                    0.0
                }
            }
            XVal::String(s) => s.trim().parse::<f64>().unwrap_or(f64::NAN),
            XVal::Nodes(_) => self.to_string(val).trim().parse::<f64>().unwrap_or(f64::NAN),
        }
    }

    fn to_bool(&self, val: &XVal) -> bool {
        match val {
            XVal::Bool(b) => *b,
            XVal::Number(n) => *n != 0.0 && !n.is_nan(),
            XVal::String(s) => !s.is_empty(),
            XVal::Nodes(ns) => !ns.is_empty(),
        }
    }

    fn compare(
        &mut self,
        lv: &XVal,
        rv: &XVal,
        str_cmp: impl Fn(&str, &str) -> bool,
        num_cmp: impl Fn(f64, f64) -> bool,
    ) -> Result<bool> {
        Ok(match (lv, rv) {
            (XVal::Nodes(ln), XVal::Nodes(rn)) => {
                for a in ln {
                    let sa = self.xnode_string(a);
                    for b in rn {
                        self.tick()?;
                        if str_cmp(&sa, &self.xnode_string(b)) {
                            return Ok(true);
                        }
                    }
                }
                false
            }
            (XVal::Nodes(ln), XVal::String(rs)) => {
                for a in ln {
                    self.tick()?;
                    if str_cmp(&self.xnode_string(a), rs) {
                        return Ok(true);
                    }
                }
                false
            }
            (XVal::String(ls), XVal::Nodes(rn)) => {
                for b in rn {
                    self.tick()?;
                    if str_cmp(ls, &self.xnode_string(b)) {
                        return Ok(true);
                    }
                }
                false
            }
            (XVal::Nodes(ln), XVal::Number(rn)) => {
                for a in ln {
                    self.tick()?;
                    if num_cmp(self.xnode_string(a).trim().parse::<f64>().unwrap_or(f64::NAN), *rn) {
                        return Ok(true);
                    }
                }
                false
            }
            (XVal::Number(ln), XVal::Nodes(rn)) => {
                for b in rn {
                    self.tick()?;
                    if num_cmp(*ln, self.xnode_string(b).trim().parse::<f64>().unwrap_or(f64::NAN)) {
                        return Ok(true);
                    }
                }
                false
            }
            (XVal::Number(ln), XVal::Number(rn)) => num_cmp(*ln, *rn),
            (XVal::Bool(lb), XVal::Bool(rb)) => {
                str_cmp(if *lb { "true" } else { "false" }, if *rb { "true" } else { "false" })
            }
            _ => str_cmp(&self.to_string(lv), &self.to_string(rv)),
        })
    }

    fn compare_num(&mut self, lv: &XVal, rv: &XVal, num_cmp: impl Fn(f64, f64) -> bool) -> Result<bool> {
        Ok(match (lv, rv) {
            (XVal::Nodes(ln), other) => {
                let r = self.to_number(other);
                for a in ln {
                    self.tick()?;
                    if num_cmp(self.xnode_string(a).trim().parse::<f64>().unwrap_or(f64::NAN), r) {
                        return Ok(true);
                    }
                }
                false
            }
            (other, XVal::Nodes(rn)) => {
                let l = self.to_number(other);
                for b in rn {
                    self.tick()?;
                    if num_cmp(l, self.xnode_string(b).trim().parse::<f64>().unwrap_or(f64::NAN)) {
                        return Ok(true);
                    }
                }
                false
            }
            _ => num_cmp(self.to_number(lv), self.to_number(rv)),
        })
    }
}

fn node_string_value(nr: NodeRef<'_, Node>) -> String {
    match nr.value() {
        Node::Text(t) => t.text.to_string(),
        Node::Comment(c) => c.comment.to_string(),
        _ => {
            let mut out = String::new();
            for desc in nr.descendants() {
                if let Node::Text(t) = desc.value() {
                    out.push_str(&t.text);
                }
            }
            out
        }
    }
}

fn format_xpath_number(n: f64) -> String {
    if n.is_nan() {
        "NaN".to_string()
    } else if n.is_infinite() {
        if n.is_sign_positive() {
            "Infinity".to_string()
        } else {
            "-Infinity".to_string()
        }
    } else if n.fract() == 0.0 && n.abs() < 1e15 {
        #[allow(clippy::cast_possible_truncation)]
        {
            format!("{}", n as i64)
        }
    } else {
        format!("{n}")
    }
}

fn bounded_f64_to_usize(val: f64, max: usize) -> usize {
    if !val.is_finite() || val <= 0.0 {
        return 0;
    }
    let clamped = val.min(max as f64);
    #[allow(clippy::cast_possible_truncation)]
    {
        clamped as usize
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
    <html><body>
      <div class="catalog">
        <article class="book featured" data-price="19.99"><h3 id="b1">Rust in Action</h3><a href="/book/1">Read</a></article>
        <article class="book" data-price="45.00"><h3 id="b2">Async Tokio</h3><a href="/book/2">Read</a></article>
        <article class="book" data-price="9.50"><h3 id="b3">Zero Cost</h3><a href="/book/3">Buy</a></article>
      </div>
    </body></html>
    "#;

    #[test]
    #[cfg_attr(
        miri,
        ignore = "upstream servo_arc-0.5.0 / tendril-0.5.1 Tree Borrows / int-to-ptr limitation inside scraper/html5ever"
    )]
    fn xpath_axes_predicates_functions_and_unions() {
        let doc = Html::parse_document(SAMPLE);
        let titles: Vec<String> = eval_xpath(&doc, "//article[contains(@class, 'book')]/h3/text()")
            .expect("ok")
            .into_iter()
            .map(|i| i.into_string_value(&doc))
            .collect();
        assert_eq!(titles, vec!["Rust in Action", "Async Tokio", "Zero Cost"]);

        let cheap: Vec<String> = eval_xpath(&doc, "//article[@data-price < 20]/h3/text()")
            .expect("ok")
            .into_iter()
            .map(|i| i.into_string_value(&doc))
            .collect();
        assert_eq!(cheap, vec!["Rust in Action", "Zero Cost"]);

        let last_href: Vec<String> = eval_xpath(&doc, "(//article/a/@href)[last()]")
            .expect("ok")
            .into_iter()
            .map(|i| i.into_string_value(&doc))
            .collect();
        assert_eq!(last_href, vec!["/book/3"]);

        let count = eval_xpath(&doc, "count(//article)").expect("ok");
        assert_eq!(count[0].clone().into_string_value(&doc), "3");

        let buy_parent: Vec<String> = eval_xpath(&doc, "//a[text()='Buy']/preceding-sibling::h3/text()")
            .expect("ok")
            .into_iter()
            .map(|i| i.into_string_value(&doc))
            .collect();
        assert_eq!(buy_parent, vec!["Zero Cost"]);

        let union: Vec<String> = eval_xpath(&doc, "//h3[@id='b1']/text() | //h3[@id='b3']/text()")
            .expect("ok")
            .into_iter()
            .map(|i| i.into_string_value(&doc))
            .collect();
        assert_eq!(union, vec!["Rust in Action", "Zero Cost"]);
    }
}
