//! Content blocks and result sizes (design Sections 10.9 and 10.10).
//!
//! | Mode | Result | Copies |
//! |---|---|---|
//! | [`ContentMode::Plain`] | The envelope alone: CLI stdout and `jsonl` lines | 1 |
//! | [`ContentMode::Structured`] | `structuredContent` and an empty `content` list | 1 |
//! | [`ContentMode::Text`] | One text block with the compact envelope | 1 |
//! | [`ContentMode::Both`] | `structuredContent` and one text block | 2 |
//!
//! A text block holds the envelope as a JSON string. So each `"` and `\` of the envelope costs
//! one more character in that copy. [`cost`] counts every copy exactly.

use ghidorah_json::{Object, Value};

/// The content mode of one result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub enum ContentMode {
    /// The envelope alone (CLI and `jsonl`).
    #[default]
    Plain,
    /// MCP `structuredContent` only.
    Structured,
    /// MCP text block only.
    Text,
    /// MCP `structuredContent` and a text block.
    Both,
}

impl ContentMode {
    /// All modes.
    pub const ALL: [Self; 4] = [Self::Plain, Self::Structured, Self::Text, Self::Both];

    /// Gives the number of envelope copies in the result: 2 for [`ContentMode::Both`], else 1.
    #[must_use]
    pub const fn copies(self) -> u64 {
        match self {
            Self::Both => 2,
            Self::Plain | Self::Structured | Self::Text => 1,
        }
    }

    /// Parses the value of the server flag `--content`: `both`, `structured` or `text`.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "both" => Some(Self::Both),
            "structured" => Some(Self::Structured),
            "text" => Some(Self::Text),
            _ => None,
        }
    }
}

/// Gives the number of characters of `text`.
#[must_use]
pub fn chars(text: &str) -> u64 {
    u64::try_from(text.chars().count()).unwrap_or(u64::MAX)
}

/// Gives the number of characters of compact JSON `json` inside a JSON string.
///
/// Each `"` and `\` gains one escape character. Compact JSON holds no raw control character.
#[must_use]
pub fn escaped_chars(json: &str) -> u64 {
    TextSize::of(json).escaped()
}

/// Gives the characters that the compact JSON fragment `json` adds to a result in `mode`.
#[must_use]
pub fn cost(json: &str, mode: ContentMode) -> u64 {
    match mode {
        ContentMode::Plain | ContentMode::Structured => chars(json),
        ContentMode::Text => escaped_chars(json),
        ContentMode::Both => chars(json).saturating_add(escaped_chars(json)),
    }
}

/// Gives the MCP result with the text block `text` and the `structuredContent` `structured`.
fn mcp_result(text: Option<String>, structured: Option<Value>, is_error: bool) -> Value {
    let block = text
        .map(|text| Value::object([("type", Value::from("text")), ("text", Value::String(text))]));
    let mut out = Object::new();
    out.push("content", Value::Array(block.into_iter().collect()));
    if let Some(envelope) = structured {
        out.push("structuredContent", envelope);
    }
    out.push("isError", Value::Bool(is_error));
    Value::Object(out)
}

/// Gives the result of one tool call in `mode` for the envelope `envelope`.
///
/// `is_error` sets the MCP `isError` member. [`ContentMode::Plain`] gives the envelope itself.
#[must_use]
pub fn tool_result(envelope: &Value, is_error: bool, mode: ContentMode) -> Value {
    let text = || Some(ghidorah_json::write(envelope));
    match mode {
        ContentMode::Plain => envelope.clone(),
        ContentMode::Structured => mcp_result(None, Some(envelope.clone()), is_error),
        ContentMode::Text => mcp_result(text(), None, is_error),
        ContentMode::Both => mcp_result(text(), Some(envelope.clone()), is_error),
    }
}

/// Gives the result of [`tool_result`] and its size of [`result_chars`].
///
/// The function moves the envelope into the result. It writes the text of the envelope at most
/// one time, and the size comes from that text.
#[must_use]
pub fn into_sized_result(envelope: Value, is_error: bool, mode: ContentMode) -> (Value, u64) {
    let (size, result) = match mode {
        ContentMode::Plain => (TextSize::of_value(&envelope), envelope),
        ContentMode::Structured => (
            TextSize::of_value(&envelope),
            mcp_result(None, Some(envelope), is_error),
        ),
        ContentMode::Text | ContentMode::Both => {
            let text = ghidorah_json::write(&envelope);
            let structured = (mode == ContentMode::Both).then_some(envelope);
            (
                TextSize::of(&text),
                mcp_result(Some(text), structured, is_error),
            )
        }
    };
    (result, sized_result_chars(size, is_error, mode))
}

/// One open array or object of the walk of [`TextSize::of_value`].
enum Open<'a> {
    /// The items after the current one.
    Array(std::slice::Iter<'a, Value>),
    /// The members after the current one.
    Object(std::slice::Iter<'a, (String, Value)>),
}

/// The size of one compact JSON text: its characters and its `"` and `\` marks.
///
/// Sizes add up: the text of a value holds the texts of its parts without a change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TextSize {
    /// The number of characters.
    pub chars: u64,
    /// The number of `"` and `\` characters. Each one gains an escape in a JSON string.
    pub marks: u64,
}

impl TextSize {
    /// The size of `null`.
    pub const NULL: Self = Self { chars: 4, marks: 0 };

    /// Gives the size of the compact JSON text `json`.
    #[must_use]
    pub fn of(json: &str) -> Self {
        let marks = json.bytes().filter(|b| matches!(b, b'"' | b'\\')).count();
        Self {
            chars: chars(json),
            marks: u64::try_from(marks).unwrap_or(u64::MAX),
        }
    }

    /// Gives the size of the compact JSON text of `value`, with no write of the text.
    ///
    /// The result is the same as `TextSize::of(&ghidorah_json::write(value))`. The function
    /// keeps the open arrays and objects on a heap stack, so a deep value cannot overflow the
    /// call stack.
    #[must_use]
    pub fn of_value(value: &Value) -> Self {
        let mut size = Self::default();
        let mut stack: Vec<Open<'_>> = Vec::new();
        let mut next = Some(value);
        loop {
            if let Some(value) = next.take() {
                let add = match value {
                    Value::Null | Value::Bool(true) => Self::raw("null"),
                    Value::Bool(false) => Self::raw("false"),
                    Value::Number(n) => Self::raw(n.as_str()),
                    Value::String(s) => Self::string(s),
                    Value::Array(items) => {
                        stack.push(Open::Array(items.iter()));
                        Self::brackets(items.len(), 0)
                    }
                    Value::Object(object) => {
                        let members = object.members();
                        stack.push(Open::Object(members.iter()));
                        Self::brackets(members.len(), members.len())
                    }
                };
                size = size.plus(add);
            }
            let Some(open) = stack.last_mut() else {
                return size;
            };
            next = match open {
                Open::Array(items) => items.next(),
                Open::Object(members) => members.next().map(|(key, item)| {
                    size = size.plus(Self::string(key));
                    item
                }),
            };
            if next.is_none() {
                stack.pop();
            }
        }
    }

    /// Gives the size of text with no `"` and no `\`.
    fn raw(text: &str) -> Self {
        Self {
            chars: chars(text),
            marks: 0,
        }
    }

    /// Gives the size of the brackets, commas and colons of an array or an object.
    fn brackets(items: usize, colons: usize) -> Self {
        let count = |n: usize| u64::try_from(n).unwrap_or(u64::MAX);
        Self {
            chars: 2_u64
                .saturating_add(count(items.saturating_sub(1)))
                .saturating_add(count(colons)),
            marks: 0,
        }
    }

    /// Gives the size of `text` as a JSON string, with the escapes of `ghidorah_json::write`.
    fn string(text: &str) -> Self {
        // Each count is at most 6 times the length of `text`, so no sum can wrap.
        let (mut chars, mut marks) = (text.len().wrapping_add(2), 2_usize);
        for &b in text.as_bytes() {
            match b {
                b'"' | b'\\' => {
                    chars = chars.wrapping_add(1);
                    marks = marks.wrapping_add(2);
                }
                0x08 | 0x0c | b'\n' | b'\r' | b'\t' => {
                    chars = chars.wrapping_add(1);
                    marks = marks.wrapping_add(1);
                }
                0..=0x1f => {
                    chars = chars.wrapping_add(5);
                    marks = marks.wrapping_add(1);
                }
                // A UTF-8 continuation byte adds no character.
                0x80..=0xbf => chars = chars.wrapping_sub(1),
                _ => {}
            }
        }
        let count = |n: usize| u64::try_from(n).unwrap_or(u64::MAX);
        Self {
            chars: count(chars),
            marks: count(marks),
        }
    }

    /// Gives the size of the two texts together.
    #[must_use]
    pub const fn plus(self, other: Self) -> Self {
        Self {
            chars: self.chars.saturating_add(other.chars),
            marks: self.marks.saturating_add(other.marks),
        }
    }

    /// Gives the size with the part `other` taken out.
    #[must_use]
    pub const fn minus(self, other: Self) -> Self {
        Self {
            chars: self.chars.saturating_sub(other.chars),
            marks: self.marks.saturating_sub(other.marks),
        }
    }

    /// Gives the number of characters of the text inside a JSON string.
    #[must_use]
    pub const fn escaped(self) -> u64 {
        self.chars.saturating_add(self.marks)
    }
}

/// Gives the exact size in characters of the serialized result of [`tool_result`].
#[must_use]
pub fn result_chars(envelope: &Value, is_error: bool, mode: ContentMode) -> u64 {
    sized_result_chars(
        TextSize::of(&ghidorah_json::write(envelope)),
        is_error,
        mode,
    )
}

/// Gives the size in characters of the result of an envelope with the text size `size`.
///
/// The result is the same as [`result_chars`], but it needs no copy of the envelope. The
/// function writes the result of `null` and puts the size of the envelope in its place.
#[must_use]
pub fn sized_result_chars(size: TextSize, is_error: bool, mode: ContentMode) -> u64 {
    let shell = chars(&ghidorah_json::write(&tool_result(
        &Value::Null,
        is_error,
        mode,
    )));
    let (whole, text) = match mode {
        ContentMode::Plain | ContentMode::Structured => (1, 0),
        ContentMode::Text => (0, 1),
        ContentMode::Both => (1, 1),
    };
    let nulls = TextSize::NULL.chars.saturating_mul(whole + text);
    shell
        .saturating_sub(nulls)
        .saturating_add(size.chars.saturating_mul(whole))
        .saturating_add(size.escaped().saturating_mul(text))
}
