//! Bounded XML escaping, tag scanning, and attribute helpers for SmartLink RPC bodies.

use std::{io, ops::ControlFlow};

/// Generic leaf tag/attribute captured from a read-only SmartLink XML response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlFieldEntry {
    pub name: String,
    pub value: String,
}

/// Simple XML body summary for capability/traffic actions whose field names are
/// stable in the action schema.
pub struct SimpleXmlResponse {
    pub return_code: i32,
    pub reply_size: u32,
    pub root_tag: String,
    pub fields: Vec<XmlFieldEntry>,
}

pub(super) fn push_escaped_xml_tag(
    out: &mut String,
    tag: &str,
    value: &str,
    max_bytes: usize,
) -> io::Result<()> {
    if value.len() > max_bytes || value.bytes().any(|b| b == 0 || (b < 0x20 && b != b'\t')) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid XML field value",
        ));
    }
    out.push('<');
    out.push_str(tag);
    out.push('>');
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out.push_str("</");
    out.push_str(tag);
    out.push('>');
    Ok(())
}

fn for_each_xml_attr<'a>(
    raw_tag: &'a str,
    mut visit: impl FnMut(&'a str, &'a str) -> ControlFlow<()>,
) {
    let Some((_, mut rest)) = raw_tag.split_once(char::is_whitespace) else {
        return;
    };
    rest = rest.trim_start();
    while !rest.is_empty() {
        let Some(eq) = rest.find('=') else {
            break;
        };
        let key = rest[..eq].trim();
        let after_eq = rest[eq + 1..].trim_start();
        let Some(quote) = after_eq.chars().next().filter(|q| *q == '"' || *q == '\'') else {
            break;
        };
        let val_start = &after_eq[1..];
        let Some(val_end) = val_start.find(quote) else {
            break;
        };
        let val = &val_start[..val_end];
        if visit(key, val).is_break() {
            break;
        }
        rest = val_start[val_end + 1..].trim_start();
    }
}

pub(super) fn extract_xml_attr<'a>(raw_tag: &'a str, attr_name: &str) -> Option<&'a str> {
    let mut found = None;
    for_each_xml_attr(raw_tag, |key, val| {
        if key == attr_name {
            found = Some(val);
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    });
    found
}

pub(super) fn extract_xml_attrs(raw_tag: &str, output: &mut Vec<XmlFieldEntry>) {
    for_each_xml_attr(raw_tag, |key, val| {
        if !key.is_empty() && output.len() < 128 {
            output.push(XmlFieldEntry {
                name: key.to_string(),
                value: unescape_xml_text(val),
            });
        }
        if output.len() >= 128 {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    });
}

pub(super) fn unescape_xml_text(raw: &str) -> String {
    if !raw.contains('&') {
        return raw.to_owned();
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        if let Some((entity, tail)) = after.split_once(';') {
            let mapped = match entity {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                _ => None,
            };
            if let Some(ch) = mapped {
                out.push(ch);
                rest = tail;
                continue;
            }
        }
        out.push('&');
        rest = after;
    }
    out.push_str(rest);
    out
}

pub(super) fn scan_xml_tags(
    xml: &[u8],
    mut on_open: impl FnMut(&[&str], &str, &str),
    mut on_leaf: impl FnMut(&[&str], &str, &str),
) -> io::Result<String> {
    let text = std::str::from_utf8(xml)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 RPC XML"))?
        .trim();
    if text.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "empty RPC XML body",
        ));
    }
    let mut stack: Vec<(String, String)> = Vec::new();
    let mut root_tag: Option<String> = None;
    let mut rest = text;
    while !rest.is_empty() {
        let Some(lt) = rest.find('<') else {
            break;
        };
        let leading = &rest[..lt];
        if let Some((_, value)) = stack.last_mut() {
            if value.len() + leading.len() > 4096 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "XML text node exceeds bound",
                ));
            }
            value.push_str(leading);
        }
        let after_lt = &rest[lt + 1..];
        if after_lt.starts_with("!--") {
            let Some(end) = after_lt.find("-->") else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unclosed XML comment",
                ));
            };
            rest = &after_lt[end + 3..];
            continue;
        }
        if after_lt.starts_with('?') {
            let Some(end) = after_lt.find("?>") else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unclosed XML PI",
                ));
            };
            rest = &after_lt[end + 2..];
            continue;
        }
        if after_lt.starts_with('!') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "disallowed XML declaration or entity",
            ));
        }
        let Some(gt) = after_lt.find('>') else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unclosed XML tag",
            ));
        };
        let raw_tag = after_lt[..gt].trim();
        rest = &after_lt[gt + 1..];
        if let Some(name) = raw_tag.strip_prefix('/') {
            use zeroize::Zeroize;
            let close_name = name.trim();
            let Some((open_name, mut value)) = stack.pop() else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected closing XML tag",
                ));
            };
            if open_name != close_name {
                value.zeroize();
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "mismatched XML tag",
                ));
            }
            let parents: Vec<&str> = stack.iter().map(|(n, _)| n.as_str()).collect();
            on_leaf(&parents, &open_name, &value);
            value.zeroize();
        } else if let Some(self_closed) = raw_tag.strip_suffix('/') {
            let tag_name = self_closed
                .split_whitespace()
                .next()
                .unwrap_or("")
                .to_string();
            if tag_name.is_empty() {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "empty XML tag"));
            }
            if root_tag.is_none() {
                root_tag = Some(tag_name.clone());
            }
            let parents: Vec<&str> = stack.iter().map(|(n, _)| n.as_str()).collect();
            on_open(&parents, &tag_name, self_closed);
            on_leaf(&parents, &tag_name, "");
        } else {
            let tag_name = raw_tag.split_whitespace().next().unwrap_or("").to_string();
            if tag_name.is_empty() || stack.len() >= 16 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid or deeply nested XML tag",
                ));
            }
            if root_tag.is_none() {
                root_tag = Some(tag_name.clone());
            }
            let parents: Vec<&str> = stack.iter().map(|(n, _)| n.as_str()).collect();
            on_open(&parents, &tag_name, raw_tag);
            stack.push((tag_name, String::new()));
        }
    }
    if !stack.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unclosed XML elements",
        ));
    }
    root_tag.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing XML root"))
}

pub(crate) fn field_value<'a>(fields: &'a [XmlFieldEntry], names: &[&str]) -> Option<&'a str> {
    fields
        .iter()
        .rev()
        .find(|field| {
            names
                .iter()
                .any(|name| field.name.eq_ignore_ascii_case(name))
        })
        .map(|field| field.value.trim())
        .filter(|value| !value.is_empty())
}

pub(super) fn non_empty_field(fields: &[XmlFieldEntry], names: &[&str]) -> Option<String> {
    field_value(fields, names).map(str::to_string)
}

pub(super) fn numeric_counter(fields: &[XmlFieldEntry], names: &[&str]) -> Option<String> {
    let value = field_value(fields, names)?;
    if value.len() <= 32 && value.bytes().all(|b| b.is_ascii_digit()) {
        Some(value.to_string())
    } else {
        None
    }
}

pub(super) fn parse_u32_field(fields: &[XmlFieldEntry], names: &[&str]) -> Option<u32> {
    field_value(fields, names).and_then(|value| value.parse::<u32>().ok())
}

pub(super) fn parse_bool_value(value: &str) -> Option<bool> {
    match value.trim() {
        "1" | "true" | "True" | "TRUE" | "enabled" => Some(true),
        "0" | "false" | "False" | "FALSE" | "disabled" => Some(false),
        _ => None,
    }
}
