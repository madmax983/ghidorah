use ghidorah_base::Range;
use ghidorah_db::FlowKind;

use super::{WFunc, WUnit, Work};

/// A work state with the function 0x10 and units of three owners. The units of 0x10 are
/// not adjacent: units of 0x20 and 0x30 come between them.
fn work() -> Work {
    let mut w = Work::default();
    for (at, len, owner) in [
        (0x08, 2, 0x30),
        (0x10, 1, 0x10),
        (0x11, 2, 0x10),
        (0x13, 1, 0x20),
        (0x14, 3, 0x10),
        (0x17, 1, 0x20),
        (0x18, 1, 0x20),
        (0x19, 4, 0x10),
        (0x40, 1, 0x10),
        (0x50, 1, 0x30),
    ] {
        let unit = WUnit {
            len,
            flow: FlowKind::Seq,
            flags: 0,
            owner,
        };
        w.units.insert(at, unit);
    }
    // 0x12 and 0x45 have no unit. 0x60 is after the last unit.
    let starts = [0x10, 0x11, 0x12, 0x14, 0x19, 0x40, 0x45, 0x60];
    let f = WFunc {
        units: starts.into_iter().collect(),
        ..WFunc::default()
    };
    w.funcs.insert(0x10, f);
    w
}

/// The body holds the units of the function only. A start with no unit adds nothing.
#[test]
fn body_skips_other_owners_and_missing_units() {
    let w = work();
    let body = w.body(0x10);
    let want = [
        Range::new(0x10, 0x12).unwrap(),
        Range::new(0x14, 0x16).unwrap(),
        Range::new(0x19, 0x1c).unwrap(),
        Range::single(0x40),
    ];
    assert_eq!(body.ranges(), want.as_slice());
}

/// A function with no units has its entry byte as its body.
#[test]
fn body_of_empty_function_is_its_entry() {
    let mut w = work();
    w.funcs.insert(0x70, WFunc::default());
    assert_eq!(w.body(0x70).ranges(), [Range::single(0x70)].as_slice());
}

/// The cursor walk gives the same units as one map search for each start.
#[test]
fn units_at_matches_one_search_per_start() {
    let w = work();
    let mut sets: Vec<Vec<u64>> = vec![
        vec![],
        vec![0x08],
        vec![0x60],
        vec![0x00, 0x08, 0x50],
        vec![0x10, 0x11, 0x12, 0x14, 0x19, 0x40, 0x45, 0x60],
    ];
    sets.push(w.units.keys().copied().collect());
    sets.push((0..0x70).collect());
    sets.push((0..0x70).step_by(3).collect());
    for set in sets {
        let starts: std::collections::BTreeSet<u64> = set.into_iter().collect();
        let want: Vec<(u64, &WUnit)> = starts
            .iter()
            .filter_map(|at| w.units.get(at).map(|u| (*at, u)))
            .collect();
        let got: Vec<(u64, &WUnit)> = w.units_at(&starts).collect();
        assert_eq!(got, want, "starts {starts:x?}");
    }
}

/// The units that overlap `range`, with one search for the unit at its first address and one
/// search for the later starts. The test compares `Work::overlapping` with it.
fn overlapping_by_two_searches(w: &Work, range: Range) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    if let Some((start, unit)) = w.unit_at(range.first) {
        out.push((start, unit.owner));
    }
    if let Some(next) = range.first.checked_add(1)
        && next <= range.last
    {
        out.extend(w.units.range(next..=range.last).map(|(a, u)| (*a, u.owner)));
    }
    out
}

/// `Work::overlapping` gives the unit that holds the first address, then the later starts
/// in start order. A unit of length 0 holds no address. The last address of the space works.
#[test]
fn overlapping_matches_two_searches() {
    let mut w = work();
    for (at, len) in [(0x30, 0), (0x31, 0x10), (u64::MAX - 1, 2), (u64::MAX, 1)] {
        let unit = WUnit {
            len,
            flow: FlowKind::Seq,
            flags: 0,
            owner: 0x30,
        };
        w.units.insert(at, unit);
    }
    let mut ranges = Vec::new();
    for first in 0..0x70 {
        for last in first..0x70 {
            ranges.push(Range::new(first, last).unwrap());
        }
    }
    for first in [u64::MAX - 3, u64::MAX - 1, u64::MAX] {
        ranges.push(Range::new(first, u64::MAX).unwrap());
        ranges.push(Range::single(first));
    }
    for range in ranges {
        assert_eq!(
            w.overlapping(range),
            overlapping_by_two_searches(&w, range),
            "{range:x?}"
        );
    }
}
