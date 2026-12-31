//! Content modes and exact result sizes.

use ghidorah_base::WarningCode;
use ghidorah_json::Value;
use ghidorah_tools::content::{
    TextSize, chars, cost, escaped_chars, into_sized_result, result_chars, sized_result_chars,
    tool_result,
};
use ghidorah_tools::envelope::{Body, Mutation};
use ghidorah_tools::{
    AnalysisInfo, AnalysisState, Call, ContentMode, Envelope, Frame, Page, Warning,
};

use crate::common::{json, text};

#[test]
fn modes_and_copies() {
    assert_eq!(ContentMode::parse("both"), Some(ContentMode::Both));
    assert_eq!(
        ContentMode::parse("structured"),
        Some(ContentMode::Structured)
    );
    assert_eq!(ContentMode::parse("text"), Some(ContentMode::Text));
    assert_eq!(ContentMode::parse("plain"), None);
    assert_eq!(ContentMode::Both.copies(), 2);
    assert_eq!(ContentMode::Text.copies(), 1);
    assert_eq!(ContentMode::default(), ContentMode::Plain);
}

#[test]
fn escaped_sizes_are_exact() {
    for sample in [
        r#"{"a":"b\"c","d":"\\n","e":"ä\u2028"}"#,
        "[]",
        r#""x\ty""#,
        "{\"k\":\"\\u0001\"}",
    ] {
        let value = json(sample);
        let compact = text(&value);
        let as_string = text(&Value::from(compact.clone()));
        assert_eq!(escaped_chars(&compact), chars(&as_string) - 2, "{sample}");
        assert_eq!(cost(&compact, ContentMode::Plain), chars(&compact));
        assert_eq!(cost(&compact, ContentMode::Structured), chars(&compact));
        assert_eq!(cost(&compact, ContentMode::Text), escaped_chars(&compact));
        assert_eq!(
            cost(&compact, ContentMode::Both),
            chars(&compact) + escaped_chars(&compact)
        );
    }
    assert_eq!(chars("äb"), 2);
}

#[test]
fn results_per_mode() {
    let envelope = json(r#"{"ok":true,"data":{"s":"a\"b"}}"#);
    assert_eq!(tool_result(&envelope, false, ContentMode::Plain), envelope);
    let structured = tool_result(&envelope, false, ContentMode::Structured);
    assert_eq!(structured.get("content"), Some(&json("[]")));
    assert_eq!(structured.get("structuredContent"), Some(&envelope));
    assert_eq!(structured.get("isError"), Some(&Value::Bool(false)));
    let text_mode = tool_result(&envelope, true, ContentMode::Text);
    assert!(text_mode.get("structuredContent").is_none());
    assert_eq!(
        text_mode.pointer("/content/0/type").and_then(Value::as_str),
        Some("text")
    );
    assert_eq!(
        text_mode.pointer("/content/0/text").and_then(Value::as_str),
        Some(text(&envelope).as_str())
    );
    assert_eq!(text_mode.get("isError"), Some(&Value::Bool(true)));
    let both = tool_result(&envelope, false, ContentMode::Both);
    assert!(both.get("structuredContent").is_some() && both.pointer("/content/0/text").is_some());
    for mode in ContentMode::ALL {
        let result = tool_result(&envelope, false, mode);
        assert_eq!(
            result_chars(&envelope, false, mode),
            chars(&text(&result)),
            "{mode:?}"
        );
    }
}

/// Gives envelopes of each body form: a success with each optional member, and a failure.
fn sample_envelopes() -> Vec<Envelope> {
    let frame = Frame {
        binary_id: Some("bin:\"q\"\\x".to_owned()),
        rev: 7,
        session: "s".to_owned(),
        analysis: Some(AnalysisInfo {
            state: AnalysisState::BudgetStopped,
            rev: 3,
        }),
    };
    let data = json(r#"{"c":"int f(void) {\n  return \"ä\\\\\";\n}","n":[1,-2.5e3,null]}"#);
    let mut warning = Warning::new(WarningCode::LiftUnsupported);
    warning.at = Some("0x401000".to_owned());
    let next = vec![Call::new("func_get", json(r#"{"target":"a\"b"}"#), "why")];
    let full = Envelope {
        frame: frame.clone(),
        body: Body::Ok {
            data,
            page: Some(Page {
                returned: 1,
                total: 9,
                lower_bound: true,
                truncated: true,
                next_cursor: Some("c\\1".to_owned()),
                hint: None,
            }),
            warnings: vec![warning],
            mutation: Some(Mutation {
                tx: Some("tx:12".to_owned()),
                noop: false,
                diff: Some(json(r#"[{"op":"set","old":"\"","new":"\\"}]"#)),
            }),
        },
        next: next.clone(),
    };
    let bare = Envelope {
        frame: Frame::default(),
        body: Body::Ok {
            data: Value::Null,
            page: None,
            warnings: Vec::new(),
            mutation: Some(Mutation::default()),
        },
        next: Vec::new(),
    };
    let failed = Envelope {
        frame,
        body: Body::Err(json(r#"{"code":"X","message":"a \"b\" \\ c"}"#)),
        next,
    };
    vec![full, bare, failed]
}

#[test]
fn envelope_into_json_matches_to_json() {
    for envelope in sample_envelopes() {
        let expected = envelope.to_json();
        assert_eq!(envelope.into_json(), expected);
    }
}

#[test]
fn envelope_sizes_match_written_results() {
    for envelope in sample_envelopes() {
        let json = envelope.to_json();
        let size = envelope.text_size();
        assert_eq!(size, TextSize::of(&text(&json)));
        for mode in ContentMode::ALL {
            for is_error in [false, true] {
                let result = tool_result(&json, is_error, mode);
                assert_eq!(
                    sized_result_chars(size, is_error, mode),
                    chars(&text(&result)),
                    "{mode:?} {is_error}"
                );
            }
        }
    }
}

#[test]
fn into_sized_result_matches_result_and_size() {
    for envelope in sample_envelopes() {
        let json = envelope.to_json();
        for mode in ContentMode::ALL {
            for is_error in [false, true] {
                assert_eq!(
                    into_sized_result(json.clone(), is_error, mode),
                    (
                        tool_result(&json, is_error, mode),
                        result_chars(&json, is_error, mode),
                    ),
                    "{mode:?} {is_error}"
                );
            }
        }
    }
}

#[test]
fn text_size_of_value_matches_written_text() {
    let deep = (0..2_000).fold(Value::Null, |v, _| Value::Array(vec![v]));
    let samples = [
        json("null"),
        json("true"),
        json("false"),
        json("-12.5e-3"),
        json("[]"),
        json("{}"),
        json("[[],{},[{}],\"\"]"),
        json(r#"{"a\"b":"\\","":{"x":[1,2,3]},"k\u0001":"\b\f\n\r\t\u001f\u007f"}"#),
        json(r#"["ä€😀","\u00e9\u0000",{"ü":"ok"}]"#),
        deep,
    ];
    for value in samples {
        assert_eq!(TextSize::of_value(&value), TextSize::of(&text(&value)));
    }
}
