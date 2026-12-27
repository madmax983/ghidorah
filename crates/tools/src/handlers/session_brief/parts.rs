//! The parts of a brief: the facts of one binary and their render with a row cap.
//!
//! | Part | Order |
//! |---|---|
//! | open notes, findings | newest rev first, then the higher note ID |
//! | recent edits | newest last rev first, then the fact key |
//! | weak names | the frozen priority order of design Section 7.11 |
//! | orphans | address, then kind, then ID |
//!
//! The orphans come from [`ghidorah_analysis::orphans::find`], so the brief lists the same facts
//! that get `W_FACT_ORPHANED`. The brief reads them only on a complete analysis. A stale
//! analysis can lack a new agent function, and then that function looks like an orphan.

use ghidorah_analysis::analyzers::metrics;
use ghidorah_base::Rev;
use ghidorah_db::{ChangeKind, History, Note, NoteKind, NoteStatus, Program, Row, RowQuery};
use ghidorah_json::{Object, Value};

use super::{MAX_ROWS, TEXT_CHARS};
use crate::envelope::AnalysisState;
use crate::handlers::func_sections::{addr, safe};
use crate::session::OpenBinary;

/// The largest number of rows that a brief makes for one list. A list shows at most
/// [`MAX_ROWS`] rows. The row after them tells [`Facts::cuts`] that the list is longer.
const MADE_ROWS: usize = MAX_ROWS + 1;

/// One orphaned fact.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Orphan {
    /// The address where the fact stays.
    pub at: ghidorah_base::Address,
    /// The kind: `function`, `variable`, `name` or `reference`.
    pub kind: &'static str,
    /// The ID of the fact: a `fn:`, `var:` or `ref:` ID, or the address of a name.
    pub id: String,
    /// `true` when the fact lost its function, so `func_edit create` at `at` puts it back.
    pub lost_function: bool,
}

/// The facts of one brief. The counts cover all facts. The lists of notes, findings, edits and
/// weak names hold at most [`MADE_ROWS`] rows.
#[derive(Debug, Clone)]
pub(super) struct Facts {
    /// The binary of the brief.
    pub binary_id: String,
    /// The rows of the open binaries.
    pub binaries: Vec<Value>,
    /// The progress object.
    pub progress: Value,
    /// The counts of the open todos, the open hypotheses and all open notes.
    pub open_counts: (u64, u64, u64),
    /// The rows of the open notes, newest first.
    pub open_notes: Vec<Value>,
    /// The rows of the findings, newest first.
    pub findings: Vec<Value>,
    /// The rows of the changed facts, newest first.
    pub edits: Vec<Value>,
    /// The changes after the last brief: the rev of the mark and the counts by kind.
    pub changed: (u64, Vec<(ChangeKind, u64)>),
    /// The functions with default names in priority order.
    pub weak: Vec<Value>,
    /// The orphaned facts.
    pub orphans: Vec<Orphan>,
}

/// Gives a count as a `u64`.
fn number(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// Gives a count as a JSON integer.
fn count(n: usize) -> Value {
    Value::from(number(n))
}

/// Gives the first [`TEXT_CHARS`] characters of `text`, and `true` when the cut drops text.
fn cut(text: &str) -> (String, bool) {
    let shown: String = text.chars().take(TEXT_CHARS).collect();
    let cut = shown.len() < text.len();
    (shown, cut)
}

/// Gives the row of one note: `{ id, kind, text, truncated?, at?, status, evidence?, rev }`.
fn note_row(n: &Note) -> Value {
    let (text, truncated) = cut(&n.text);
    let mut out = Object::new();
    out.push("id", Value::from(n.id.to_string()));
    out.push("kind", Value::from(n.kind.name()));
    out.push("text", Value::from(text));
    if truncated {
        out.push("truncated", Value::Bool(true));
    }
    if let Some(at) = n.at {
        out.push("at", addr(at));
    }
    out.push("status", Value::from(n.status.name()));
    if n.kind == NoteKind::Finding {
        out.push(
            "evidence",
            count(n.evidence.len().saturating_add(n.claims.len())),
        );
    }
    out.push("rev", Value::from(n.rev.0));
    Value::Object(out)
}

/// Gives the notes that `keep` selects, newest rev first, then the higher note ID.
fn newest(p: &Program, keep: impl Fn(&Note) -> bool) -> Vec<&Note> {
    let mut list: Vec<&Note> = p.notes().iter().filter(|n| keep(n)).collect();
    list.sort_by_key(|n| std::cmp::Reverse((n.rev, n.id)));
    list
}

/// Tells if a note is an open note of the brief: open, and not a set or a finding.
fn is_open(n: &Note) -> bool {
    n.status == NoteStatus::Open && !matches!(n.kind, NoteKind::Set | NoteKind::Finding)
}

/// Gives the short value text of a history row: a name, a comment text or a note kind.
fn row_value(row: &Row) -> Option<String> {
    let key = match row.kind {
        ChangeKind::Name => "name",
        ChangeKind::Comment => "text",
        ChangeKind::Note => "kind",
        ChangeKind::Var => "value",
        _ => return None,
    };
    let value = row.fields.get(key)?;
    let text = value
        .as_str()
        .or_else(|| value.get("text").and_then(Value::as_str))?;
    Some(cut(&safe(text)).0)
}

/// Gives the row of one changed fact: `{ kind, id, addr?, value?, rev, session }`.
fn edit_row(row: &Row) -> Value {
    let mut out = Object::new();
    out.push("kind", Value::from(row.kind.name()));
    out.push("id", Value::from(row.id.as_str()));
    if let Some(a) = row.addr {
        out.push("addr", addr(a));
    }
    if let Some(value) = row_value(row) {
        out.push("value", Value::from(value));
    }
    out.push("rev", Value::from(row.rev.0));
    out.push("session", Value::from(row.session.as_str()));
    Value::Object(out)
}

/// Gives the coalesced rows of the facts that changed after `since`, newest first. The rows
/// of analysis runs are not changes of facts.
fn changes(history: &History, p: &Program, since: Rev) -> Vec<Row> {
    let query = RowQuery {
        since_rev: since,
        coalesce: true,
        ..RowQuery::default()
    };
    let mut rows: Vec<Row> = history
        .rows(p, &query)
        .into_iter()
        .filter(|r| r.kind != ChangeKind::Analysis)
        .collect();
    rows.sort_by(|a, b| (b.rev, &a.key).cmp(&(a.rev, &b.key)));
    rows
}

/// Gives `rows` with the rows of the session `label` first. Each part keeps its order, newest
/// first. So after a context reset, the brief shows the own edits before those of a script.
fn own_first(rows: Vec<Row>, label: &str) -> Vec<Row> {
    let (mut own, other): (Vec<Row>, Vec<Row>) = rows.into_iter().partition(|r| r.session == label);
    own.extend(other);
    own
}

/// Gives the orphaned facts of `b` in order: none while the analysis is not complete.
fn orphans(b: &OpenBinary) -> Vec<Orphan> {
    if b.analysis
        .is_none_or(|a| a.state != AnalysisState::Complete)
    {
        return Vec::new();
    }
    let mut out: Vec<Orphan> = ghidorah_analysis::orphans::find(&b.program)
        .iter()
        .map(|o| Orphan {
            at: o.at,
            kind: o.kind.name(),
            id: o.id(),
            lost_function: o.lost_function(),
        })
        .collect();
    out.sort();
    out
}

/// Gives the row of one open binary: `{ binary_id, file_name, rev, read_only, persisted?,
/// persist_reason?, analysis }`. `refusal` is the reason why the binary has no project.
pub(super) fn binary_row(b: &OpenBinary, refusal: Option<&str>) -> Value {
    let mut out = Object::new();
    out.push("binary_id", Value::from(b.id.to_string()));
    out.push("file_name", Value::from(safe(&b.file_name)));
    out.push("rev", Value::from(b.program.rev().0));
    out.push("read_only", Value::Bool(b.read_only));
    if let Some(reason) = refusal {
        out.push("persisted", Value::Bool(false));
        out.push("persist_reason", Value::from(safe(reason)));
    }
    out.push(
        "analysis",
        b.analysis
            .map_or(Value::Null, |a| Value::from(a.state.as_str())),
    );
    Value::Object(out)
}

/// Gives the progress object `{ functions, visited, named, typed, commented, pct }`.
fn progress(p: &Program) -> Value {
    let c = metrics::coverage(p);
    let pct = c
        .visited
        .saturating_mul(100)
        .checked_div(c.functions)
        .unwrap_or(0);
    Value::object([
        ("functions", Value::from(c.functions)),
        ("visited", Value::from(c.visited)),
        ("named", Value::from(c.named)),
        ("typed", Value::from(c.typed)),
        ("commented", Value::from(c.commented)),
        ("pct", Value::from(pct)),
    ])
}

impl Facts {
    /// Gathers the facts of the binary `b` with the history `history`. `since` is the rev of
    /// the last-brief mark of the session.
    pub(super) fn gather(
        b: &OpenBinary,
        binaries: Vec<Value>,
        history: &History,
        since: Rev,
        label: &str,
    ) -> Self {
        let p = &b.program;
        let open = newest(p, is_open);
        let of_kind = |k: NoteKind| number(open.iter().filter(|n| n.kind == k).count());
        let open_counts = (
            of_kind(NoteKind::Todo),
            of_kind(NoteKind::Hypothesis),
            number(open.len()),
        );
        let after = changes(history, p, since);
        let by_kind = ChangeKind::ALL
            .into_iter()
            .map(|k| (k, number(after.iter().filter(|r| r.kind == k).count())))
            .filter(|(_, n)| *n > 0)
            .collect();
        let weak = metrics::priority(p)
            .iter()
            .filter_map(|r| {
                let name = p.name(r.func.0)?;
                name.is_default().then(|| {
                    Value::object([
                        ("id", Value::from(r.func.to_string())),
                        ("name", Value::from(name.text)),
                    ])
                })
            })
            .take(MADE_ROWS)
            .collect();
        Self {
            binary_id: b.id.to_string(),
            binaries,
            progress: progress(p),
            open_counts,
            open_notes: open.iter().take(MADE_ROWS).map(|n| note_row(n)).collect(),
            findings: newest(p, |n| n.kind == NoteKind::Finding)
                .iter()
                .take(MADE_ROWS)
                .map(|n| note_row(n))
                .collect(),
            edits: own_first(changes(history, p, Rev(0)), label)
                .iter()
                .take(MADE_ROWS)
                .map(edit_row)
                .collect(),
            changed: (since.0, by_kind),
            weak,
            orphans: orphans(b),
        }
    }

    /// Tells if a row cap of `cap` cuts a list.
    pub(super) fn cuts(&self, cap: usize) -> bool {
        let cap = cap.min(MAX_ROWS);
        [
            self.binaries.len(),
            self.open_notes.len(),
            self.findings.len(),
            self.edits.len(),
            self.weak.len(),
            self.orphans.len(),
        ]
        .into_iter()
        .any(|n| n > cap)
    }

    /// Gives the number of facts that changed after the last brief.
    pub(super) fn changed_count(&self) -> u64 {
        self.changed
            .1
            .iter()
            .map(|(_, n)| n)
            .fold(0, |a, n| a.saturating_add(*n))
    }

    /// Gives the data of the brief with at most `cap` rows per list. `truncated` tells if the
    /// budget cut a list.
    pub(super) fn render(&self, cap: usize, truncated: bool) -> Object {
        let take = |list: &[Value]| Value::Array(list.iter().take(cap).cloned().collect());
        let mut out = Object::new();
        out.push("binary_id", Value::from(self.binary_id.as_str()));
        out.push("binaries", take(&self.binaries));
        out.push("progress", self.progress.clone());
        let (todo, hypothesis, total) = self.open_counts;
        out.push(
            "open_notes",
            Value::object([
                ("todo", Value::from(todo)),
                ("hypothesis", Value::from(hypothesis)),
                ("total", Value::from(total)),
                ("top", take(&self.open_notes)),
            ]),
        );
        out.push("recent_findings", take(&self.findings));
        out.push("recent_edits", take(&self.edits));
        let by_kind = self
            .changed
            .1
            .iter()
            .map(|(k, n)| {
                Value::object([("kind", Value::from(k.name())), ("count", Value::from(*n))])
            })
            .collect();
        out.push(
            "changed_since_last_brief",
            Value::object([
                ("since_rev", Value::from(self.changed.0)),
                ("count", Value::from(self.changed_count())),
                ("by_kind", Value::Array(by_kind)),
            ]),
        );
        out.push("weak_names", take(&self.weak));
        let orphans = self
            .orphans
            .iter()
            .take(cap)
            .map(|o| {
                Value::object([
                    ("kind", Value::from(o.kind)),
                    ("at", addr(o.at)),
                    ("id", Value::from(o.id.as_str())),
                ])
            })
            .collect();
        out.push("orphans", Value::Array(orphans));
        out.push("truncated", Value::Bool(truncated));
        out
    }
}
