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

/// Gives the text block of an envelope: `{ type: "text", text }`.
fn text_block(envelope: &Value) -> Value {
    Value::object([
        ("type", Value::from("text")),
        ("text", Value::from(ghidorah_json::write(envelope))),
    ])
}

/// Gives the result of one tool call in `mode` for the envelope `envelope`.
///
/// `is_error` sets the MCP `isError` member. [`ContentMode::Plain`] gives the envelope itself.
#[must_use]
pub fn tool_result(envelope: &Value, is_error: bool, mode: ContentMode) -> Value {
    let content = match mode {
        ContentMode::Plain => return envelope.clone(),
        ContentMode::Structured => Vec::new(),
        ContentMode::Text | ContentMode::Both => vec![text_block(envelope)],
    };
    let mut out = Object::new();
    out.push("content", Value::Array(content));
    if mode != ContentMode::Text {
        out.push("structuredContent", envelope.clone());
    }
    out.push("isError", Value::Bool(is_error));
    Value::Object(out)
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
