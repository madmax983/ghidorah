use ghidorah_base::Limits;
use ghidorah_db::{FactKey, Program};
use ghidorah_loader::{LoadOpts, load};
use ghidorah_testkit::elf::{ElfBuilder, Loc, Section};

use super::whys::Whys;
use super::{Finder, order};
use crate::why::{Rule, Why};

fn program() -> Program {
    let elf = ElfBuilder::exec()
        .section(Section::code(".text", &[0xc3]))
        .entry(Loc::section(".text", 0))
        .build();
    let (binary, mem) = load(&elf, &LoadOpts::AUTO, &Limits::DEFAULT).unwrap();
    Program::from_binary(binary, mem, &Limits::DEFAULT).unwrap()
}

fn unit(at: u64) -> FactKey {
    FactKey::CodeUnit(at)
}

/// The walk visits the premises of a fact first. It cuts the premise that closes a cycle,
/// a premise of a fact on itself and a premise outside the set and the inputs.
#[test]
fn order_cuts_cycles_and_unknown_premises() {
    let rule = Rule::DisasmFlow;
    let mut whys = Whys::default();
    for (key, why) in [
        (unit(1), Why::new(rule, vec![unit(2)])),
        (unit(2), Why::new(rule, vec![unit(1), unit(3)])),
        (unit(3), Why::new(rule, vec![unit(99)])),
        (unit(4), Why::new(rule, vec![unit(4)])),
    ] {
        whys.insert(key, why);
    }
    // Unit 3 has no premise left and comes first. Unit 2 loses unit 1, which closes the
    // cycle. Unit 1 keeps unit 2. Unit 4 loses itself.
    assert_eq!(
        order(&program(), &whys.records()),
        vec![(2, 0b1), (1, 0b10), (0, 0), (3, 0)]
    );
}

/// Compact records take part in the walk as general records do. A code unit names its owner
/// function, and a reference names the code unit of its source.
#[test]
fn order_walks_compact_records() {
    use ghidorah_base::{Address, FuncId};
    use ghidorah_db::{RefKey, RefType};

    let call = |from: u64| RefKey {
        from: Address::ram(from),
        op_index: -1,
        to: Address::ram(0x10),
        kind: RefType::UnconditionalCall,
    };
    let func = FactKey::Func(FuncId(Address::ram(0x10)));
    let mut whys = Whys::default();
    whys.insert(unit(0x10), Why::new(Rule::DisasmFlow, vec![func.clone()]));
    whys.insert(
        func.clone(),
        Why::new(Rule::CallTarget, vec![FactKey::Ref(call(0x10))]),
    );
    whys.insert(
        FactKey::Ref(call(0x10)),
        Why::new(Rule::FlowRef, vec![unit(0x10)]),
    );
    whys.insert(
        FactKey::Ref(call(0x99)),
        Why::new(Rule::FlowRef, vec![unit(0x99)]),
    );
    let records = whys.records();
    let keys: Vec<FactKey> = records.iter().map(super::whys::Rec::key).collect();
    assert_eq!(
        keys,
        [
            unit(0x10),
            func,
            FactKey::Ref(call(0x10)),
            FactKey::Ref(call(0x99))
        ]
    );
    // The reference from 0x10 closes the cycle unit, function, reference. The reference from
    // 0x99 names a unit outside the set.
    assert_eq!(
        order(&program(), &records),
        vec![(2, 0b1), (1, 0b1), (0, 0), (3, 0)]
    );
}

/// The finder gives the position of a binary search after each other search, for keys in and
/// out of the records.
#[test]
fn finder_agrees_with_a_binary_search() {
    use ghidorah_base::{Address, FuncId};

    let func = |at: u64| FactKey::Func(FuncId(Address::ram(at)));
    let mut whys = Whys::default();
    for at in [0x10, 0x12, 0x20, 0x22] {
        whys.insert_unit(at, at & 0xf0);
    }
    for at in [0x10, 0x20] {
        whys.insert(func(at), Why::new(Rule::CallTarget, vec![]));
    }
    let records = whys.records();
    let keys = [0x0, 0x10, 0x12, 0x20, 0x22, 0x30]
        .into_iter()
        .flat_map(|at| [unit(at), func(at)])
        .collect::<Vec<_>>();
    let search = |key: &FactKey| records.binary_search_by(|r| r.cmp_key(key)).ok();
    assert_eq!(keys.iter().filter_map(search).count(), records.len());
    for first in &keys {
        for second in &keys {
            let mut finder = Finder::new(&records);
            assert_eq!(finder.position(first), search(first));
            assert_eq!(finder.position(second), search(second));
        }
    }
    assert_eq!(Finder::new(&[]).position(&unit(0x10)), None);
}
