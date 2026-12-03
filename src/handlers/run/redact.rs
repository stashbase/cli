//! Replaces real credential values in proxy responses with their placeholders.
//!
//! The proxy injects a credential into an approved request. If the upstream
//! reflects it back (an echo endpoint, a debug route, an error page quoting the
//! request), the agent would otherwise read the real value. This catches the
//! value as sent and its common encodings; it can't catch a value the upstream
//! transforms in other ways (hashed, split, re-encoded), so it is a safety net
//! behind the egress rules, not a replacement for them.

use base64::Engine as _;
use hyper::body::Bytes;

/// Shorter values would match ordinary response text too often to be useful.
const MIN_SECRET_LEN: usize = 4;

struct Needle {
    pattern: Vec<u8>,
    replacement: Vec<u8>,
}

pub(crate) struct Redactor {
    /// Longest first, so a longer encoding wins over a shorter one at the same
    /// position.
    needles: Vec<Needle>,
}

impl Redactor {
    /// `secrets` maps each placeholder to its real value. Returns `None` when
    /// no value is long enough to redact (or in remote mode, where values are
    /// never held locally).
    pub(crate) fn new<'a>(
        secrets: impl IntoIterator<Item = (&'a String, &'a String)>,
    ) -> Option<Self> {
        let mut needles: Vec<Needle> = Vec::new();
        for (placeholder, value) in secrets {
            if value.len() < MIN_SECRET_LEN {
                continue;
            }
            let replacement = placeholder.as_bytes().to_vec();
            let raw = value.as_bytes();
            let mut patterns = vec![
                raw.to_vec(),
                base64::engine::general_purpose::STANDARD_NO_PAD
                    .encode(raw)
                    .into_bytes(),
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .encode(raw)
                    .into_bytes(),
                percent_encode(raw),
            ];
            patterns.sort();
            patterns.dedup();
            for pattern in patterns {
                if !needles.iter().any(|needle| needle.pattern == pattern) {
                    needles.push(Needle {
                        pattern,
                        replacement: replacement.clone(),
                    });
                }
            }
        }
        if needles.is_empty() {
            return None;
        }
        needles.sort_by(|a, b| b.pattern.len().cmp(&a.pattern.len()));
        Some(Self { needles })
    }

    /// `input` with every value replaced, or `None` when nothing matched.
    pub(crate) fn redact(&self, input: &[u8]) -> Option<Vec<u8>> {
        let (output, consumed, matched) = self.scan(input, true);
        debug_assert_eq!(consumed, input.len());
        matched.then_some(output)
    }

    /// Scans `input`. When `final_piece` is true, the whole
    /// input is consumed. Otherwise scanning stops at the first position whose
    /// remaining bytes could be the start of a value that continues in the next
    /// chunk; the caller keeps those bytes. Returns the output, how many input
    /// bytes it covers, and whether anything was replaced.
    fn scan(&self, input: &[u8], final_piece: bool) -> (Vec<u8>, usize, bool) {
        let mut output = Vec::with_capacity(input.len());
        let mut matched = false;
        let mut index = 0;
        'outer: while index < input.len() {
            let rest = &input[index..];
            for needle in &self.needles {
                if rest.starts_with(&needle.pattern) {
                    output.extend_from_slice(&needle.replacement);
                    index += needle.pattern.len();
                    matched = true;
                    continue 'outer;
                }
            }
            if !final_piece
                && self.needles.iter().any(|needle| {
                    rest.len() < needle.pattern.len() && needle.pattern.starts_with(rest)
                })
            {
                return (output, index, matched);
            }
            output.push(input[index]);
            index += 1;
        }
        (output, index, matched)
    }
}

/// Redacts a body that arrives in chunks. Only bytes that could begin a value
/// split across chunks are held back, so streamed responses (SSE) stay live.
pub(crate) struct StreamRedactor {
    redactor: std::sync::Arc<Redactor>,
    pending: Vec<u8>,
    pub(crate) matched: bool,
}

impl StreamRedactor {
    pub(crate) fn new(redactor: std::sync::Arc<Redactor>) -> Self {
        Self {
            redactor,
            pending: Vec::new(),
            matched: false,
        }
    }

    pub(crate) fn push(&mut self, chunk: &[u8]) -> Bytes {
        self.pending.extend_from_slice(chunk);
        let (output, consumed, matched) = self.redactor.scan(&self.pending, false);
        self.matched |= matched;
        self.pending.drain(..consumed);
        Bytes::from(output)
    }

    /// The held-back tail, redacted, at the end of the body.
    pub(crate) fn finish(&mut self) -> Bytes {
        let pending = std::mem::take(&mut self.pending);
        let (output, _, matched) = self.redactor.scan(&pending, true);
        self.matched |= matched;
        Bytes::from(output)
    }
}

/// Percent-encodes everything outside RFC 3986's unreserved set, as a query
/// string or form body would carry the value.
fn percent_encode(input: &[u8]) -> Vec<u8> {
    let mut output = Vec::with_capacity(input.len());
    for &byte in input {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            output.push(byte);
        } else {
            output.extend_from_slice(format!("%{byte:02X}").as_bytes());
        }
    }
    output
}

#[cfg(test)]
mod tests {
    use super::{Redactor, StreamRedactor};
    use base64::Engine as _;
    use std::collections::HashMap;
    use std::sync::Arc;

    fn redactor(value: &str) -> Redactor {
        let secrets = HashMap::from([("**STASHBASE_TOKEN**".to_owned(), value.to_owned())]);
        Redactor::new(&secrets).unwrap()
    }

    fn redact(redactor: &Redactor, input: &str) -> String {
        String::from_utf8(
            redactor
                .redact(input.as_bytes())
                .unwrap_or_else(|| input.as_bytes().to_vec()),
        )
        .unwrap()
    }

    #[test]
    fn replaces_a_reflected_value_with_its_placeholder() {
        let redactor = redactor("sk_live_abc/123+x");
        assert_eq!(
            redact(
                &redactor,
                r#"{"Authorization": "Bearer sk_live_abc/123+x"}"#
            ),
            r#"{"Authorization": "Bearer **STASHBASE_TOKEN**"}"#
        );
    }

    #[test]
    fn replaces_base64_and_percent_encoded_copies() {
        let value = "sk_live_abc/123+x";
        let redactor = redactor(value);
        for encoded in [
            base64::engine::general_purpose::STANDARD.encode(value),
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(value),
            "sk_live_abc%2F123%2Bx".to_owned(),
        ] {
            let output = redact(&redactor, &format!("echo={encoded}&"));
            assert!(!output.contains(encoded.trim_end_matches('=')), "{output}");
            assert!(output.contains("**STASHBASE_TOKEN**"), "{output}");
        }
    }

    #[test]
    fn leaves_unrelated_bodies_alone() {
        let redactor = redactor("sk_live_abc");
        assert!(redactor.redact(b"sk_live_ab only a prefix").is_none());
    }

    #[test]
    fn skips_values_too_short_to_match_safely() {
        let secrets = HashMap::from([("**STASHBASE_PIN**".to_owned(), "123".to_owned())]);
        assert!(Redactor::new(&secrets).is_none());
        let empty = HashMap::from([("**STASHBASE_REMOTE**".to_owned(), String::new())]);
        assert!(Redactor::new(&empty).is_none());
    }

    #[test]
    fn catches_a_value_split_across_chunks() {
        let redactor = Arc::new(redactor("sk_live_abc123"));
        for split in 1.."sk_live_abc123".len() {
            let body = "data: sk_live_abc123\n\n";
            let (first, second) = body.split_at("data: ".len() + split);
            let mut stream = StreamRedactor::new(redactor.clone());
            let mut output = stream.push(first.as_bytes()).to_vec();
            output.extend_from_slice(&stream.push(second.as_bytes()));
            output.extend_from_slice(&stream.finish());
            assert_eq!(
                String::from_utf8(output).unwrap(),
                "data: **STASHBASE_TOKEN**\n\n"
            );
            assert!(stream.matched);
        }
    }

    #[test]
    fn holds_back_only_a_possible_start_of_a_value() {
        let mut stream = StreamRedactor::new(Arc::new(redactor("sk_live_abc123")));
        // A complete SSE event with no partial match is passed on at once.
        assert_eq!(&stream.push(b"data: hello\n\n")[..], b"data: hello\n\n");
        // A tail that could start the value waits for the next chunk.
        assert_eq!(&stream.push(b"data: sk_li")[..], b"data: ");
        // It turns out not to be the value, so it is released unchanged.
        assert_eq!(&stream.push(b"ke\n\n")[..], b"sk_like\n\n");
        assert_eq!(&stream.finish()[..], b"");
        assert!(!stream.matched);
    }
}
