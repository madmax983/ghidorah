use std::path::PathBuf;
use std::sync::Arc;

use ghidorah_base::{Address, FuncId, JumpTableId, Limits, Range, Rev, Storage, TxId, VarId};
use ghidorah_kernel::RangeSet;
use ghidorah_loader::{LoadOpts, load};
use ghidorah_types::TypeId;

use super::{AnalysisSet, Program};
use crate::comments::CommentKind;
use crate::fact::{Invalid, Origin, SessionLabel};
use crate::funcs::{Function, StartReason};
use crate::jumptables::{JtMethod, JumpTable};
use crate::listing::{CodeUnit, DataDef, FlowKind};
use crate::overrides::FlowOverride;
use crate::refs::{Ref, RefKey, RefType};
use crate::source::Source;
use crate::strings::{Encoding, StrInfo};
use crate::symbols::SymKind;
use crate::why::{FactKey, RuleCode, Why};

fn program(name: &str) -> Program {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/bin")
        .join(name);
    let bytes = std::fs::read(&path).unwrap();
    let (binary, mem) = load(&bytes, &LoadOpts::AUTO, &Limits::DEFAULT).unwrap();
    Program::from_binary(binary, mem, &Limits::DEFAULT).unwrap()
}

fn agent() -> Origin {
    Origin::new(
        Source::Agent,
        TxId(1),
        SessionLabel::new("cli").unwrap(),
        false,
    )
}

fn ram(off: u64) -> Address {
    Address::ram(off)
}

fn func(entry: u64, last: u64, source: Source) -> Function {
    let mut f = Function::new(ram(entry), StartReason::Call, 95, source);
    let mut body = RangeSet::new();
    body.insert(Range { first: entry, last });
    f.body = body;
    f
}

fn text(p: &Program, addr: Address) -> Option<(String, Source)> {
    p.name(addr).map(|n| (n.text, n.source))
}

#[test]
fn default_names_computed_on_read() {
    let mut p = program("hello.gcc-O2.stripped");
    let symbols_before = p.base().symbols().len();
    let analysis = p.layer_mut(Source::Analysis).unwrap();
    analysis
        .funcs
        .insert(func(0x1080, 0x1088, Source::Analysis))
        .unwrap();
    analysis
        .listing
        .insert_unit(
            0x2004,
            CodeUnit::Insn {
                len: 1,
                flow: FlowKind::Trap,
                flags: 0,
            },
        )
        .unwrap();
    analysis
        .listing
        .set_data(
            0x10a0,
            Some(DataDef {
                ty: TypeId::from_index(1),
                len: 4,
            }),
            &Origin::analysis(),
        )
        .unwrap();

    assert_eq!(
        text(&p, ram(0x1080)),
        Some(("FUN_00001080".to_string(), Source::Default))
    );
    assert_eq!(
        text(&p, ram(0x1085)),
        Some(("LAB_00001085".to_string(), Source::Default))
    );
    assert_eq!(
        text(&p, ram(0x2000)),
        Some(("DAT_00002000".to_string(), Source::Default))
    );
    assert_eq!(
        text(&p, ram(0x2004)),
        Some(("LAB_00002004".to_string(), Source::Default))
    );
    assert_eq!(
        text(&p, ram(0x10a0)),
        Some(("DAT_000010a0".to_string(), Source::Default))
    );
    assert_eq!(
        text(&p, ram(0x4010)),
        Some(("DAT_00004010".to_string(), Source::Default)),
        ".bss"
    );
    assert_eq!(
        text(&p, Address::external(0x99)),
        Some(("EXT_00000099".to_string(), Source::Default))
    );
    assert_eq!(
        text(&p, ram(0x10_0000)),
        None,
        "an unmapped address has no name"
    );
    assert!(p.name(ram(0x1080)).unwrap().is_default());

    assert_eq!(
        p.base().symbols().len(),
        symbols_before,
        "a read stores no name"
    );
    assert!(p.analysis().symbols().is_empty());
    assert!(p.addrs_named("FUN_00001080").is_empty());

    p.layer_mut(Source::Agent)
        .unwrap()
        .symbols
        .set_name(
            ram(0x1080),
            Some("parse_cfg".to_string()),
            SymKind::Function,
            &agent(),
        )
        .unwrap();
    assert_eq!(
        text(&p, ram(0x1080)),
        Some(("parse_cfg".to_string(), Source::Agent))
    );
    assert!(!p.name(ram(0x1080)).unwrap().is_default());
    assert_eq!(p.addrs_named("parse_cfg"), [ram(0x1080)]);
    p.layer_mut(Source::Agent)
        .unwrap()
        .symbols
        .set_name(ram(0x1080), None, SymKind::Function, &agent())
        .unwrap();
    assert_eq!(
        text(&p, ram(0x1080)),
        Some(("FUN_00001080".to_string(), Source::Default))
    );
}

#[test]
fn from_binary_gives_imported_symbols_and_imports() {
    let p = program("hello.gcc-O2");
    let main = p.primary_symbol(ram(0x1080)).unwrap();
    assert_eq!(main.name.value, "main");
    assert_eq!(main.name.source, Source::Imported);
    assert_eq!(main.name.session.as_str(), SessionLabel::LOAD);
    assert_eq!(main.kind, SymKind::Function);
    assert_eq!(p.addrs_named("main"), [ram(0x1080)]);
    assert_eq!(
        text(&p, ram(0x1090)),
        Some(("_start".to_string(), Source::Imported))
    );
    assert!(
        p.addrs_named("hello.c").is_empty(),
        "file symbols do not map"
    );
    assert!(
        p.addrs_named("puts@GLIBC_2.2.5").is_empty(),
        "undefined symbols are imports"
    );

    let puts = p
        .imports()
        .values()
        .find(|i| i.id.name() == Some("puts"))
        .unwrap();
    assert_eq!(puts.slot, Some(ram(0x3fc8)));
    assert_eq!(puts.stub, Some(ram(0x1060)));
    let rank = p.imports().keys().position(|id| *id == puts.id).unwrap();
    assert_eq!(
        puts.ext,
        Address::external(u64::try_from(rank).unwrap() + 1)
    );
    assert_eq!(p.addrs_named("puts@plt"), [ram(0x1060)]);
    assert_eq!(p.addrs_named("puts@got"), [ram(0x3fc8)]);
    assert_eq!(p.addrs_named("puts"), [puts.ext]);
    assert_eq!(
        text(&p, puts.ext),
        Some(("puts".to_string(), Source::Imported))
    );
    assert_eq!(
        p.primary_symbol(ram(0x1060)).unwrap().kind,
        SymKind::Function
    );
    assert_eq!(
        p.primary_symbol(ram(0x3fc8)).unwrap().kind,
        SymKind::GlobalVar
    );
    assert_eq!(p.imports().len(), p.binary().imports.len());

    let scan = ghidorah_loader::stubs::find(p.binary(), p.mem(), &Limits::DEFAULT);
    for stub in &scan.stubs {
        let label = ghidorah_loader::stubs::label(p.binary(), stub);
        let label = label.as_str().unwrap();
        assert!(p.addrs_named(label).contains(&ram(stub.addr)), "{label}");
    }
    assert_eq!(p.addrs_named(".plt0"), [ram(0x1020)]);

    let meta = p.meta();
    assert_eq!(meta.binary_id, p.binary().identity.binary_id());
    assert_eq!(meta.file_size, u64::try_from(p.mem().file().len()).unwrap());
    assert_eq!(meta.bits, 64);
    assert_eq!(p.rev(), Rev(0));
    assert!(p.analysis().funcs().is_empty());
    assert!(p.notes().is_empty());
    assert!(p.progress().iter().next().is_none());
    assert!(p.types().store().lookup_typedef("size_t").is_some());
    assert!(p.exports().len() <= p.binary().exports.len());
}

#[test]
fn regress_clone_shares_the_binary_model() {
    let p = program("hello.gcc-O2.stripped");
    let copy = p.clone();
    assert_eq!(copy.binary(), p.binary());
    assert!(
        std::ptr::eq(copy.binary(), p.binary()),
        "a clone of a program copies no binary model"
    );
}

#[test]
fn layers_route_writes_by_source() {
    let mut p = program("hello.gcc-O2.stripped");
    assert_eq!(
        p.layer_mut(Source::Default).unwrap_err(),
        Invalid::DefaultSource
    );
    for s in [Source::Agent, Source::Imported, Source::User] {
        p.layer_mut(s).unwrap().strings.insert(0x2000, info());
        assert_eq!(p.base().strings().len(), 1, "{s}");
    }
    p.layer_mut(Source::Analysis)
        .unwrap()
        .strings
        .insert(0x2001, info());
    assert_eq!(p.analysis().strings().len(), 1);

    let mut fresh = AnalysisSet::default();
    fresh.strings.insert(0x2002, info());
    let old = p.swap_analysis(Arc::new(fresh));
    assert_eq!(old.strings().get(0x2001), Some(&info()));
    assert_eq!(p.analysis().strings().get(0x2002), Some(&info()));
    assert!(p.analysis().strings().get(0x2001).is_none());

    p.set_rev(Rev(5));
    assert_eq!(p.rev(), Rev(5));
    assert!(p.notes_mut().is_empty());
    assert_eq!(p.progress_mut().iter().count(), 0);
    assert!(p.types_mut().store_mut().len() > 19);
}

fn info() -> StrInfo {
    StrInfo {
        encoding: Encoding::Ascii,
        len: 4,
        referenced: false,
    }
}

#[test]
fn merged_functions_take_the_body_from_analysis_and_the_source_from_base() {
    let mut p = program("hello.gcc-O2.stripped");
    let id = FuncId(ram(0x1080));
    let base = p.layer_mut(Source::Agent).unwrap();
    base.funcs
        .insert(func(0x1080, 0x1080, Source::Agent))
        .unwrap();
    base.funcs.set_noreturn(id, Some(true), &agent()).unwrap();
    base.funcs
        .insert(func(0x11c0, 0x11c0, Source::Agent))
        .unwrap();
    let analysis = p.layer_mut(Source::Analysis).unwrap();
    analysis
        .funcs
        .insert(func(0x1080, 0x1088, Source::Analysis))
        .unwrap();
    analysis
        .funcs
        .set_noreturn(id, Some(false), &Origin::analysis())
        .unwrap();
    analysis
        .funcs
        .set_sig(id, Some(TypeId::from_index(4)), &Origin::analysis())
        .unwrap();
    analysis
        .funcs
        .insert(func(0x1090, 0x10b5, Source::Analysis))
        .unwrap();

    let v = p.func(id).unwrap();
    assert_eq!(v.id(), id);
    assert_eq!(
        v.func.body.ranges(),
        [Range {
            first: 0x1080,
            last: 0x1088
        }]
    );
    assert_eq!(v.source, Source::Agent);
    assert_eq!(
        v.noreturn.map(|f| f.value),
        Some(true),
        "the agent flag wins"
    );
    assert_eq!(v.sig.map(|f| f.value), Some(TypeId::from_index(4)));
    assert_eq!(
        p.func(FuncId(ram(0x1090))).unwrap().source,
        Source::Analysis
    );
    let only_base = p.func(FuncId(ram(0x11c0))).unwrap();
    assert_eq!(only_base.func.body.ranges(), [Range::single(0x11c0)]);
    assert!(p.func(FuncId(ram(0x9999))).is_none());
    let entries: Vec<FuncId> = p.funcs().iter().map(super::FuncView::id).collect();
    assert_eq!(entries, [id, FuncId(ram(0x1090)), FuncId(ram(0x11c0))]);

    assert_eq!(p.owner_of(ram(0x1084)), Some(id));
    assert_eq!(p.owner_of(ram(0x11c0)), Some(FuncId(ram(0x11c0))));
    assert_eq!(p.owner_of(ram(0x11c1)), None);
    assert_eq!(p.owner_of(Address::external(0x1084)), None);
}

/// The keys of the analysis facts of [`seeded`].
struct Seed {
    a: Address,
    k: RefKey,
    k2: RefKey,
    jt: JumpTableId,
    table: JumpTable,
    v: VarId,
    why: Why,
}

fn insn(len: u8, flow: FlowKind) -> CodeUnit {
    CodeUnit::Insn {
        len,
        flow,
        flags: 0,
    }
}

/// Gives a program with one analysis fact in each table.
fn seeded() -> (Program, Seed) {
    let mut p = program("hello.gcc-O2.stripped");
    let a = ram(0x1080);
    let k = RefKey {
        from: a,
        op_index: 0,
        to: ram(0x2004),
        kind: RefType::Read,
    };
    let k2 = RefKey {
        from: a,
        op_index: 1,
        to: ram(0x2004),
        kind: RefType::Data,
    };
    let table = JumpTable {
        base: None,
        entry_size: 4,
        count: 0,
        targets: Vec::new(),
        method: JtMethod::A,
        resolved: false,
    };
    let seed = Seed {
        a,
        k,
        k2,
        jt: JumpTableId(ram(0x1088)),
        table,
        v: VarId {
            func: FuncId(a),
            storage: Storage::Ret,
        },
        why: Why {
            rule: RuleCode::new("R_CALL_TARGET").unwrap(),
            premises: Vec::new(),
        },
    };
    let origin = Origin::analysis();
    let layer = p.layer_mut(Source::Analysis).unwrap();
    layer
        .symbols
        .add(a, "main".to_string(), SymKind::Function, &origin)
        .unwrap();
    layer
        .refs
        .add(
            Ref {
                key: k,
                primary: true,
            },
            &origin,
        )
        .unwrap();
    layer
        .refs
        .add(
            Ref {
                key: k2,
                primary: false,
            },
            &origin,
        )
        .unwrap();
    layer
        .comments
        .set(a, CommentKind::Eol, Some("auto".to_string()), &origin)
        .unwrap();
    layer
        .jumptables
        .set(seed.jt, Some(seed.table.clone()), &origin)
        .unwrap();
    layer
        .listing
        .insert_unit(0x1080, insn(4, FlowKind::Seq))
        .unwrap();
    layer.strings.insert(0x2004, info());
    layer
        .vars
        .set_name(&seed.v, Some("rv".to_string()), &origin)
        .unwrap();
    layer
        .vars
        .set_type(&seed.v, Some(TypeId::from_index(2)), &origin)
        .unwrap();
    layer
        .why
        .insert(FactKey::Func(FuncId(a)), seed.why.clone())
        .unwrap();
    (p, seed)
}

#[test]
fn merged_reads_see_analysis_facts() {
    let (p, s) = seeded();
    let a = s.a;
    assert_eq!(text(&p, a), Some(("main".to_string(), Source::Analysis)));
    assert_eq!(p.symbols_at(a).len(), 1);
    assert_eq!(p.addrs_named("main"), [a]);
    assert_eq!(p.refs_from(a).len(), 2);
    assert_eq!(p.refs_to(ram(0x2004)).len(), 2);
    assert_eq!(p.comment(a, CommentKind::Eol).unwrap().value, "auto");
    assert_eq!(p.jump_table(s.jt).unwrap().value, s.table);
    assert_eq!(p.code_unit(0x1080).map(CodeUnit::len), Some(4));
    assert_eq!(p.string(0x2004), Some(&info()));
    assert_eq!(p.var(&s.v).name.unwrap().value, "rv");
    assert_eq!(p.why(&FactKey::Func(FuncId(a))), Some(s.why));
    assert!(p.data_def(0x10a0).is_none());
    assert!(p.flow_override(a).is_none());
    assert!(p.why(&FactKey::Entry(1)).is_none());
}

#[test]
fn merged_reads_prefer_the_base_layer() {
    let (mut p, s) = seeded();
    let a = s.a;
    let mut agent_table = s.table.clone();
    agent_table.method = JtMethod::Agent;
    agent_table.targets = vec![ram(0x1084)];
    let origin = agent();
    let layer = p.layer_mut(Source::Agent).unwrap();
    layer
        .symbols
        .set_name(a, Some("parse_cfg".to_string()), SymKind::Function, &origin)
        .unwrap();
    layer
        .refs
        .add(
            Ref {
                key: s.k,
                primary: false,
            },
            &origin,
        )
        .unwrap();
    layer
        .comments
        .set(a, CommentKind::Eol, Some("mine".to_string()), &origin)
        .unwrap();
    layer
        .jumptables
        .set(s.jt, Some(agent_table.clone()), &origin)
        .unwrap();
    layer
        .overrides
        .set(a, Some(FlowOverride::CallAsJump), &origin)
        .unwrap();
    let def = DataDef {
        ty: TypeId::from_index(1),
        len: 1,
    };
    layer.listing.set_data(0x10a0, Some(def), &origin).unwrap();
    layer
        .vars
        .set_name(&s.v, Some("result".to_string()), &origin)
        .unwrap();
    layer
        .listing
        .insert_unit(0x10a0, insn(1, FlowKind::Ret))
        .unwrap();
    layer.strings.insert(0x2010, info());

    assert_eq!(text(&p, a), Some(("parse_cfg".to_string(), Source::Agent)));
    assert_eq!(
        p.symbols_at(a).len(),
        2,
        "the analysis name stays as a second label"
    );
    assert_eq!(p.primary_symbol(a).unwrap().name.source, Source::Agent);
    assert_eq!(p.addrs_named("main"), [a]);
    let pairs = |refs: Vec<&crate::fact::Fact<Ref>>| -> Vec<(RefKey, Source)> {
        refs.iter().map(|f| (f.value.key, f.source)).collect()
    };
    let want = [(s.k, Source::Agent), (s.k2, Source::Analysis)];
    assert_eq!(pairs(p.refs_from(a)), want);
    assert_eq!(pairs(p.refs_to(ram(0x2004))), want);
    assert_eq!(p.comment(a, CommentKind::Eol).unwrap().value, "mine");
    assert_eq!(p.jump_table(s.jt).unwrap().value, agent_table);
    assert_eq!(p.flow_override(a).unwrap().value, FlowOverride::CallAsJump);
    assert_eq!(p.data_def(0x10a0).unwrap().source, Source::Agent);
    let view = p.var(&s.v);
    assert_eq!(view.name.unwrap().value, "result");
    assert_eq!(view.ty.unwrap().source, Source::Analysis);
    assert_eq!(p.code_unit(0x10a0).map(CodeUnit::len), Some(1));
    assert_eq!(p.string(0x2010), Some(&info()));
}

#[test]
fn regress_refs_from_merge_keeps_key_order() {
    let mut p = program("hello.gcc-O2.stripped");
    let from = ram(0x1080);
    let first = RefKey {
        from,
        op_index: 0,
        to: ram(0x3000),
        kind: RefType::Read,
    };
    let second = RefKey {
        from,
        op_index: 1,
        to: ram(0x2000),
        kind: RefType::Read,
    };
    let analysis = p.layer_mut(Source::Analysis).unwrap();
    let r = Ref {
        key: first,
        primary: true,
    };
    analysis.refs.add(r, &Origin::analysis()).unwrap();
    let base = p.layer_mut(Source::Agent).unwrap();
    let r = Ref {
        key: second,
        primary: true,
    };
    base.refs.add(r, &agent()).unwrap();
    let keys: Vec<RefKey> = p.refs_from(from).iter().map(|f| f.value.key).collect();
    assert_eq!(keys, [first, second], "refs_from keeps the RefKey order");
}

#[test]
fn refs_in_reads_the_refs_of_a_range_in_key_order() {
    let mut p = program("hello.gcc-O2.stripped");
    let key = |from: u64, to: u64| RefKey {
        from: ram(from),
        op_index: 0,
        to: ram(to),
        kind: RefType::Read,
    };
    let (before, low, high, after) = (
        key(0x9_0fff, 0x3000),
        key(0x9_1000, 0x3008),
        key(0x9_1010, 0x3010),
        key(0x9_1011, 0x3018),
    );
    let analysis = p.layer_mut(Source::Analysis).unwrap();
    for k in [before, high, after] {
        let r = Ref {
            key: k,
            primary: true,
        };
        analysis.refs.add(r, &Origin::analysis()).unwrap();
    }
    let base = p.layer_mut(Source::Agent).unwrap();
    for k in [low, high] {
        let r = Ref {
            key: k,
            primary: true,
        };
        base.refs.add(r, &agent()).unwrap();
    }
    let range = ghidorah_kernel::Range {
        first: 0x9_1000,
        last: 0x9_1010,
    };
    let got: Vec<(RefKey, Source)> = p
        .refs_in(range)
        .iter()
        .map(|f| (f.value.key, f.source))
        .collect();
    assert_eq!(got, [(low, Source::Agent), (high, Source::Agent)]);
    for k in [low, high] {
        let one: Vec<RefKey> = p.refs_from(k.from).iter().map(|f| f.value.key).collect();
        assert_eq!(one, [k], "refs_in agrees with refs_from");
    }
}

#[test]
fn load_names_escape_bad_utf8_and_drop_long_names() {
    use ghidorah_base::BinText;
    assert_eq!(
        super::load::text(&BinText::new(b"ok".to_vec())),
        Some("ok".to_string())
    );
    assert_eq!(
        super::load::text(&BinText::new(b"a\xffb".to_vec())),
        Some("a\\xffb".to_string())
    );
    assert_eq!(super::load::text(&BinText::new(Vec::new())), None);
    let long = vec![b'x'; ghidorah_base::id::MAX_NAME_LEN + 1];
    assert_eq!(super::load::text(&BinText::new(long)), None);
}

/// Loads the fixture `name` and gives its program and the program of its binary model with
/// the import list in reverse order.
fn program_and_reversed(name: &str) -> (Program, Program) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/bin")
        .join(name);
    let bytes = std::fs::read(&path).unwrap();
    let (binary, mem) = load(&bytes, &LoadOpts::AUTO, &Limits::DEFAULT).unwrap();
    let mut reversed = binary.clone();
    reversed.imports.reverse();
    let p = Program::from_binary(binary, mem.clone(), &Limits::DEFAULT).unwrap();
    let q = Program::from_binary(reversed, mem, &Limits::DEFAULT).unwrap();
    (p, q)
}

/// The place of an import in the list of the binary model gave its `ext:` address. So a
/// loader with another import order gave other addresses and another state hash. Now the
/// address is 1 plus the rank of the import ID, with no gap. The version 1 map gives the old
/// address of each import.
#[test]
fn regress_ext_follows_import_ids() {
    for name in ["hello.gcc-O2", "crackme.gcc-O2", "pe/pe_main.exe"] {
        let (p, q) = program_and_reversed(name);
        let ext = |p: &Program| -> Vec<(String, Address)> {
            p.imports()
                .values()
                .map(|r| (r.id.to_string(), r.ext))
                .collect()
        };
        assert!(p.imports().len() >= 2, "{name}");
        assert_eq!(ext(&p), ext(&q), "{name}: the import order sets no address");
        for (k, row) in p.imports().values().enumerate() {
            let want = Address::external(u64::try_from(k).unwrap() + 1);
            assert_eq!(row.ext, want, "{name}: {}", row.id);
        }
        assert_eq!(p.state_hash(), q.state_hash(), "{name}");
        let old = p.v1_ext_map();
        assert_eq!(old.len(), p.imports().len(), "{name}");
        // An ELF import name is unique, so its first place gives its version 1 address.
        let elf = !name.starts_with("pe/");
        for row in p.imports().values().filter(|_| elf) {
            let first = p
                .binary()
                .imports
                .iter()
                .position(|i| i.name.as_ref().and_then(|n| n.as_str()) == row.id.name())
                .unwrap();
            let v1 = Address::external(u64::try_from(first).unwrap() + 1);
            assert_eq!(old.get(&v1), Some(&row.ext), "{name}: {}", row.id);
        }
    }
}

/// Version 1 gave a list index to an import with no valid ID and to a later import of one
/// ID. An agent fact can sit at such an address. The new addresses of the import IDs used
/// it again. Now the version 1 map is a permutation of `ext:0x1` to the list length: such
/// an address moves above the import IDs.
#[test]
fn regress_v1_ext_map_is_a_permutation() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/bin/hello.gcc-O2");
    let bytes = std::fs::read(&path).unwrap();
    let (mut binary, mem) = load(&bytes, &LoadOpts::AUTO, &Limits::DEFAULT).unwrap();
    // A second import of the first ID, then an import with no name.
    let first = binary.imports[0].clone();
    binary.imports.insert(1, first.clone());
    binary.imports.insert(
        0,
        ghidorah_loader::Import {
            name: None,
            ..first
        },
    );
    let p = Program::from_binary(binary, mem, &Limits::DEFAULT).unwrap();
    let len = u64::try_from(p.binary().imports.len()).unwrap();
    assert_eq!(p.imports().len() + 2, p.binary().imports.len());
    let map = p.v1_ext_map();
    let all: Vec<Address> = (1..=len).map(Address::external).collect();
    assert_eq!(map.keys().copied().collect::<Vec<_>>(), all);
    let mut new: Vec<Address> = map.values().copied().collect();
    new.sort();
    assert_eq!(new, all, "the map is a permutation");
    for row in p.imports().values() {
        assert!(map.values().any(|a| *a == row.ext), "{}", row.id);
    }
}
