//! The varargs flag of a body in the work state, with no function IR for most bodies.
//!
//! [`super::varargs`] reads only the ops of the entry block. Its two rules need one of these
//! instructions there:
//!
//! | Rule | Instruction |
//! |---|---|
//! | the save area | a store of the last integer argument register, `r9` |
//! | the `al` test | an instruction with the operand `al` |
//!
//! [`can_be_varargs`] looks for these operands in the decoded entry block. Without them the
//! flag is `false`, and the step builds no IR.

use std::collections::BTreeMap;

use ghidorah_base::Fuel;
use ghidorah_db::{FlowKind, Program};
use ghidorah_types::CallConv;
use ghidorah_x86::{Operand, Reg};

use crate::code::decode_at;
use crate::ctx::AnalysisCtx;
use crate::fir::Unit;
use crate::irfacts::work_ir;

/// The fuel of one function IR of the analyzer.
const IR_FUEL: u64 = 1_000_000;

/// The varargs flag of a body and the work units of its recovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) struct Found {
    /// The flag of [`super::varargs`]. A body whose IR does not build has no flag.
    pub(super) varargs: bool,
    /// The number of code units of the body, or 0 when its IR does not build.
    pub(super) units: u64,
}

/// Gives the varargs flag of the body of `entry` in the work state.
pub(super) fn recovered(ctx: &AnalysisCtx<'_>, entry: u64, conv: &CallConv) -> Found {
    let units = ctx.units_of(entry);
    if units.contains_key(&entry) && !can_be_varargs(ctx.program(), entry, &units, conv) {
        return Found {
            varargs: false,
            units: u64::try_from(units.len()).unwrap_or(0),
        };
    }
    work_ir(ctx, entry, &mut Fuel::new(IR_FUEL))
        .map(|ir| Found {
            varargs: super::varargs(&ir, conv),
            units: u64::try_from(ir.units.len()).unwrap_or(0),
        })
        .unwrap_or_default()
}

/// Tells if the function `entry` with the code units `units` can have the varargs flag.
///
/// `false` means that [`super::varargs`] gives `false` for its IR. The walk goes from the
/// entry to the first unit that is not sequential, or to a gap. So it reads each unit of the
/// entry block. A unit that does not decode, or that has an opaque operand, gives `true`.
#[must_use]
pub fn can_be_varargs(
    program: &Program,
    entry: u64,
    units: &BTreeMap<u64, Unit>,
    conv: &CallConv,
) -> bool {
    if conv.positional {
        return false;
    }
    let mut next = Some(entry);
    for (at, u) in units.range(entry..) {
        if next != Some(*at) {
            return false;
        }
        let Some(insn) = decode_at(program, *at) else {
            return true;
        };
        if insn.ops().any(|op| is_varargs_operand(op, conv)) {
            return true;
        }
        if u.flow != FlowKind::Seq {
            return false;
        }
        next = at.checked_add(u64::from(u.len));
    }
    false
}

/// Tells if `op` is `al` or a part of the last integer argument register of `conv`.
fn is_varargs_operand(op: Operand, conv: &CallConv) -> bool {
    match op {
        Operand::Reg { reg, .. } => {
            reg == Reg::gpr(0, 8) || conv.int_args.last() == Some(&reg.full().name())
        }
        Operand::Opaque => true,
        Operand::Imm { .. } | Operand::Mem(_) | Operand::Target { .. } => false,
    }
}
