//! Finds the OTLP endpoints in Codex's `config.toml` without adding a TOML dependency.
//!
//! Codex rejects a file that is not valid TOML, so the scanner gives up on anything it cannot
//! read instead of guessing where a value ends: a wrong guess can print half a password or miss
//! the real destination.

const MAX_DEPTH: usize = 64;
const BLANK: [char; 2] = [' ', '\t'];

/// Returns the `endpoint` of every exporter under `[otel]`, or `None` if `text` is malformed.
pub(crate) fn otlp_endpoints(text: &str) -> Option<Vec<String>> {
    let mut scanner = Scanner {
        rest: text.strip_prefix('\u{feff}').unwrap_or(text),
        endpoints: Vec::new(),
    };
    scanner.document()?;
    Some(scanner.endpoints)
}

fn is_exporter_endpoint(path: &[String]) -> bool {
    match path {
        [otel, exporter, inner @ .., endpoint] => {
            otel == "otel"
                && exporter.ends_with("exporter")
                && inner.len() <= 1
                && inner.iter().all(|key| key != "headers")
                && endpoint == "endpoint"
        }
        _ => false,
    }
}

struct Scanner<'a> {
    rest: &'a str,
    endpoints: Vec<String>,
}

impl Scanner<'_> {
    fn document(&mut self) -> Option<()> {
        let mut table = Vec::new();
        loop {
            self.skip_lines();
            if self.rest.is_empty() {
                return Some(());
            }
            if self.eat("[[") {
                table = self.key_path()?;
                self.expect("]]")?;
            } else if self.eat("[") {
                table = self.key_path()?;
                self.expect("]")?;
            } else {
                self.key_value(&table, 0)?;
            }
            self.end_of_line()?;
        }
    }

    fn key_value(&mut self, table: &[String], depth: usize) -> Option<()> {
        let mut path = table.to_vec();
        path.extend(self.key_path()?);
        self.expect("=")?;
        self.skip_blank();
        self.value(&path, depth)
    }

    fn key_path(&mut self) -> Option<Vec<String>> {
        let mut path = Vec::new();
        loop {
            self.skip_blank();
            path.push(if self.rest.starts_with(['"', '\'']) {
                self.single_line_string()?
            } else {
                let key = self.take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'));
                (!key.is_empty()).then(|| key.to_string())?
            });
            self.skip_blank();
            if !self.eat(".") {
                return Some(path);
            }
        }
    }

    fn value(&mut self, path: &[String], depth: usize) -> Option<()> {
        if depth > MAX_DEPTH {
            return None;
        }
        if self.rest.starts_with(['"', '\'']) {
            let text = self.string()?;
            if is_exporter_endpoint(path) {
                self.endpoints.push(text);
            }
            Some(())
        } else if self.eat("{") {
            self.items("}", |s| s.key_value(path, depth + 1))
        } else if self.eat("[") {
            self.items("]", |s| s.value(path, depth + 1))
        } else {
            self.scalar()
        }
    }

    fn items(&mut self, close: &str, mut item: impl FnMut(&mut Self) -> Option<()>) -> Option<()> {
        loop {
            self.skip_lines();
            if self.eat(close) {
                return Some(());
            }
            item(self)?;
            self.skip_lines();
            if !self.eat(",") {
                return self.expect(close);
            }
        }
    }

    /// Numbers, dates and booleans. Dates may contain a space.
    fn scalar(&mut self) -> Option<()> {
        let text = self
            .take_while(|c| c.is_ascii_alphanumeric() || "+-_.: ".contains(c))
            .trim_end();
        let valid = matches!(text, "true" | "false" | "inf" | "nan")
            || text.starts_with(|c: char| c.is_ascii_digit() || matches!(c, '+' | '-'));
        valid.then_some(())
    }

    fn string(&mut self) -> Option<String> {
        for (open, quote) in [("\"\"\"", '"'), ("'''", '\'')] {
            if self.eat(open) {
                if !self.eat("\n") {
                    self.eat("\r\n");
                }
                return self.multi_line_string(quote);
            }
        }
        self.single_line_string()
    }

    fn single_line_string(&mut self) -> Option<String> {
        let quote = self.next()?;
        let mut text = String::new();
        loop {
            match self.next()? {
                c if c == quote => return Some(text),
                '\\' if quote == '"' => text.push(self.escape()?),
                c if c.is_ascii_control() && c != '\t' => return None,
                c => text.push(c),
            }
        }
    }

    fn multi_line_string(&mut self, quote: char) -> Option<String> {
        let mut text = String::new();
        loop {
            match self.next()? {
                c if c == quote => {
                    // One or two quotes are content, even directly before the closing three.
                    let mut run = 1;
                    while run < 5 && self.rest.starts_with(quote) {
                        self.next();
                        run += 1;
                    }
                    let closed = run >= 3;
                    let content = if closed { run - 3 } else { run };
                    text.extend(std::iter::repeat_n(quote, content));
                    if closed {
                        return Some(text);
                    }
                }
                '\\' if quote == '"' => {
                    let after_blank = self.rest.trim_start_matches(BLANK);
                    if after_blank.starts_with('\n') || after_blank.starts_with("\r\n") {
                        self.rest = after_blank.trim_start_matches([' ', '\t', '\r', '\n']);
                    } else {
                        text.push(self.escape()?);
                    }
                }
                c if c.is_ascii_control() && !matches!(c, '\t' | '\r' | '\n') => return None,
                c => text.push(c),
            }
        }
    }

    fn escape(&mut self) -> Option<char> {
        let digits = match self.next()? {
            'b' => return Some('\u{8}'),
            't' => return Some('\t'),
            'n' => return Some('\n'),
            'f' => return Some('\u{c}'),
            'r' => return Some('\r'),
            'e' => return Some('\u{1b}'),
            c @ ('"' | '\\') => return Some(c),
            'x' => 2,
            'u' => 4,
            'U' => 8,
            _ => return None,
        };
        let mut code = 0;
        for _ in 0..digits {
            code = code * 16 + self.next()?.to_digit(16)?;
        }
        char::from_u32(code)
    }

    fn end_of_line(&mut self) -> Option<()> {
        self.skip_blank();
        self.skip_comment();
        (self.rest.is_empty() || self.eat("\n") || self.eat("\r\n")).then_some(())
    }

    fn skip_lines(&mut self) {
        loop {
            self.take_while(|c| matches!(c, ' ' | '\t' | '\r' | '\n'));
            if !self.skip_comment() {
                return;
            }
        }
    }

    fn skip_comment(&mut self) -> bool {
        let found = self.rest.starts_with('#');
        if found {
            self.take_while(|c| c != '\n');
        }
        found
    }

    fn skip_blank(&mut self) {
        self.rest = self.rest.trim_start_matches(BLANK);
    }

    fn take_while(&mut self, accept: impl Fn(char) -> bool) -> &str {
        let end = self.rest.find(|c| !accept(c)).unwrap_or(self.rest.len());
        let (taken, rest) = self.rest.split_at(end);
        self.rest = rest;
        taken
    }

    fn next(&mut self) -> Option<char> {
        let c = self.rest.chars().next()?;
        self.rest = &self.rest[c.len_utf8()..];
        Some(c)
    }

    fn eat(&mut self, token: &str) -> bool {
        let rest = self.rest.strip_prefix(token);
        self.rest = rest.unwrap_or(self.rest);
        rest.is_some()
    }

    fn expect(&mut self, token: &str) -> Option<()> {
        self.eat(token).then_some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn endpoint(literal: &str) -> Option<Vec<String>> {
        otlp_endpoints(&format!(
            "[otel.exporter.otlp-http]\nendpoint = {literal}\n"
        ))
    }

    #[test]
    fn reads_every_string_form_to_its_end() {
        for (literal, expected) in [
            (r#""a\"b\\""#, r#"a"b\"#),
            (r#""\u0068\U00000074\x74p""#, "http"),
            (r"'a\'", r"a\"),
            ("''", ""),
            ("\"\"\"\"\"\"", ""),
            ("'''a'b''c'''", "a'b''c"),
            ("'''a'''''", "a''"),
            ("\"\"\"\na\"b\\\"\"\"c\"\"\"\"", "a\"b\"\"\"c\""),
            ("\"\"\"a\\  \n\n  b\"\"\"", "ab"),
            ("'''\r\na\n#b'''", "a\n#b"),
        ] {
            assert_eq!(
                endpoint(literal),
                Some(vec![expected.to_string()]),
                "{literal}"
            );
        }
    }

    #[test]
    fn rejects_malformed_toml() {
        for literal in [
            "\"a",
            "'a",
            "'''a''",
            "\"\"\"a\"\"",
            "\"a\nb\"",
            r#""\q""#,
            r#""\ud800""#,
            "http://a",
            "",
            "{ a = 1",
            "[1",
            "'a' 'b'",
            "'''a''''''",
            "bare",
        ] {
            assert_eq!(endpoint(literal), None, "{literal}");
        }
        for text in [
            "[otel",
            "[otel]]",
            "[]",
            "a",
            "a.=1",
            "= 1",
            "'''a''' = 1",
            "a = 1 b = 2",
        ] {
            assert_eq!(otlp_endpoints(text), None, "{text}");
        }
        let nested = format!("a = {}", "[".repeat(100_000));
        assert_eq!(otlp_endpoints(&nested), None);
    }

    #[test]
    fn tracks_paths_across_tables_dotted_keys_and_inline_tables() {
        let text = r##"
            # endpoint = "comment"
            endpoint = "root"
            otel.trace_exporter."otlp-grpc".endpoint = "dotted" # endpoint = "comment"
            notify = ["a", 'endpoint = "array"', { endpoint = "array" }, 1979-05-27 07:32:00Z,] # x
            [otel]
            environment = "endpoint = \"string\""
            exporter = { otlp-http = { headers = { endpoint = "header" }, endpoint = "inline", tls = {} } }
            [ otel . metrics_exporter . 'otlp-http' ]
            protocol = """
            endpoint = "multi-line"
            """
            endpoint="table"
            [otel.metrics_exporter.otlp-http.headers]
            endpoint = "header"
            [otel.exporter.headers]
            endpoint = "header"
            [profiles.otel.exporter.otlp-http]
            endpoint = "elsewhere"
            [[mcp_servers]]
            endpoint = "server"
        "##;
        assert_eq!(
            otlp_endpoints(text),
            Some(vec!["dotted".into(), "inline".into(), "table".into()])
        );
        assert_eq!(otlp_endpoints(""), Some(vec![]));
        assert_eq!(otlp_endpoints("\u{feff}a = 1\r\n"), Some(vec![]));
    }
}
