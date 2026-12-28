//! The call graph against the call edges of the truth files.

use std::collections::BTreeSet;

use ghidorah_analysis::{CallEdges, CallGraph, Callee};
use ghidorah_base::Address;
use ghidorah_db::{Edit, Program, Ref, RefKey, RefType, SessionLabel, Source};
use ghidorah_json::Value;

use crate::blobs::{BASE, Blob};
use crate::support::{all_t1, analyze, analyzed, fid, truth};

/// Gives the name of a callee: the import name or the function name.
fn callee_name(p: &Program, c: &Callee) -> String {
    match c {
        Callee::Import(id) => id.name().unwrap_or_default().to_owned(),
        Callee::Func(f) => p.name(f.0).map(|n| n.text).unwrap_or_default(),
    }
}

#[test]
fn call_edges_match_the_truth() {
    for name in [
        "noreturn_wrappers.gcc-O2",
        "noreturn_wrappers.gcc-O0",
        "hello.gcc-O2",
        "hello.gcc-O2-noplt",
    ] {
        let p = analyzed(&format!("fixtures/bin/{name}"));
        let g = CallGraph::build(&p);
        let ours: BTreeSet<(String, String)> = g
            .edges()
            .into_iter()
            .map(|(f, c)| {
                let caller = p.name(f.0).map(|n| n.text).unwrap_or_default();
                (caller, callee_name(&p, c))
            })
            .collect();
        let t = truth(name);
        let tails: BTreeSet<(String, String)> = pairs(t.get("tail_calls"));
        for edge in pairs(t.get("call_edges")) {
            if tails.contains(&edge) {
                continue;
            }
            assert!(ours.contains(&edge), "{name}: no edge {edge:?} in {ours:?}");
        }
    }
}

fn pairs(v: Option<&Value>) -> BTreeSet<(String, String)> {
    v.and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|e| {
            let e = e.as_array()?;
            Some((
                e.first()?.as_str()?.to_owned(),
                e.get(1)?.as_str()?.to_owned(),
            ))
        })
        .collect()
}

#[test]
fn callers_and_sites() {
    // 0x0: call 0x10; call 0x10; ret.  0x10: ret.
    let mut p = Blob::new()
        .call(0x10)
        .call(0x10)
        .ret()
        .at(0x10)
        .ret()
        .load(Some(0));
    let _ = analyze(&mut p);
    let g = CallGraph::build(&p);
    let main = fid(BASE);
    let callee = Callee::Func(fid(BASE + 0x10));
    assert_eq!(g.callees(main), [&callee]);
    assert_eq!(g.callers(&callee), [main]);
    assert_eq!(
        g.sites(main, &callee),
        [Address::ram(BASE), Address::ram(BASE + 5)]
    );
    assert_eq!(g.len(), 1);
    assert!(!g.is_empty());
    assert!(g.callees(callee_id()).is_empty());
    assert!(CallGraph::default().is_empty());
}

const fn callee_id() -> ghidorah_base::FuncId {
    fid(BASE + 0x10)
}

/// Asserts that the edges on demand are the edges of the full graph, for each function and
/// each import.
fn assert_edges(name: &str, p: &Program, full: &CallGraph) {
    let edges = CallEdges::new(p);
    for f in p.funcs() {
        let func = f.id();
        let out = edges.callees(func);
        assert!(
            out.iter().eq(full.callees(func)),
            "{name}: callees of {func}"
        );
        assert_eq!(
            edges.callers(&Callee::Func(func)),
            full.callers_of_func(func),
            "{name}: callers of {func}"
        );
    }
    for id in p.imports().keys() {
        let node = Callee::Import(id.clone());
        assert_eq!(
            edges.callers(&node),
            full.callers(&node),
            "{name}: callers of {id}"
        );
    }
}

/// Asserts that the graph around each function gives the edges of the full graph. The edges
/// on demand must be the same too.
fn assert_around(name: &str, p: &Program) {
    let full = CallGraph::build(p);
    assert_edges(name, p, &full);
    for f in p.funcs() {
        let func = f.id();
        let near = CallGraph::around(p, func);
        let out = near.callees(func);
        assert_eq!(out, full.callees(func), "{name}: callees of {func}");
        for callee in out {
            assert_eq!(
                near.sites(func, callee),
                full.sites(func, callee),
                "{name}: sites of {func}"
            );
        }
        let into = near.callers_of_func(func);
        assert_eq!(
            into,
            full.callers_of_func(func),
            "{name}: callers of {func}"
        );
        for caller in into {
            assert_eq!(
                near.sites_of_func(caller, func),
                full.sites_of_func(caller, func),
                "{name}: sites in {caller} of {func}"
            );
        }
    }
}

#[test]
fn around_gives_the_edges_of_the_full_graph() {
    for (name, p) in all_t1() {
        assert_around(name, p);
    }
}

/// An agent reference adds an edge in the base layer. A second one has the key of an analysis
/// reference, so both layers hold it.
#[test]
fn around_reads_the_references_of_both_layers() {
    // 0x0: call 0x10; ret.  0x10: ret.
    let mut p = Blob::new().call(0x10).ret().at(0x10).ret().load(Some(0));
    let _ = analyze(&mut p);
    let label = SessionLabel::new("test").expect("a label");
    let mut tx = p
        .begin("func_edit", Source::Agent, label)
        .expect("a transaction");
    let origin = tx.origin().clone();
    let (main, leaf) = (Address::ram(BASE), Address::ram(BASE + 0x10));
    for (from, to) in [(main, leaf), (leaf, main)] {
        let key = RefKey {
            from,
            op_index: 0,
            to,
            kind: RefType::UnconditionalCall,
        };
        let fact = origin.fact(Ref {
            key,
            primary: false,
        });
        tx.apply(Edit::AddRef { fact }).expect("the edit applies");
    }
    tx.commit().expect("the commit");
    let near = CallGraph::around(&p, fid(BASE));
    assert_eq!(near.callees(fid(BASE)).len(), 1, "one callee");
    assert_eq!(near.callers_of_func(fid(BASE)), [fid(BASE + 0x10)]);
    assert_around("the blob with agent references", &p);
}
