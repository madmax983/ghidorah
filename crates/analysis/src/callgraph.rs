//! The call graph of the published facts (design Section 7.11).
//!
//! [`CallGraph::build`] reads the call references of both layers. The caller is the function
//! whose body holds the call site. The callee is one of these:
//!
//! | Target | Callee |
//! |---|---|
//! | the PLT stub of an import | the import |
//! | the EXTERNAL address of an import | the import |
//! | a function entry | the function |
//!
//! A call site outside every body and a target that is none of these give no edge.
//!
//! A call to a PLT stub is an edge to the import, not to the stub function. So
//! [`CallGraph::callers_of_func`] merges the callers of the import into the callers of its
//! stub or thunk function ([`import_entry`]).
//!
//! [`CallGraph::around`] gives only the edges of one function. Its cost depends on the
//! references of the function and on the imports, not on the references of the program.
//!
//! [`CallEdges`] reads the edges of each node on demand, for a walk that starts at a few nodes.

use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet};

use ghidorah_base::{Address, FuncId, ImportId};
use ghidorah_db::{ImportRow, Program, RefKey};

/// Gives the entry of the stub or thunk of an import. A PLT stub of the loader comes first.
/// Else the entry is the lowest function with the `thunk` flag that jumps through the slot.
#[must_use]
pub fn import_entry(program: &Program, row: &ImportRow) -> Option<Address> {
    if row.stub.is_some() {
        return row.stub;
    }
    program
        .refs_to(row.ext)
        .iter()
        .map(|r| r.value.key.from)
        .filter(|from| {
            program
                .func(FuncId(*from))
                .is_some_and(|f| f.func.flags.thunk)
        })
        .min()
}

/// The callee of a call edge.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Callee {
    /// A function of the program.
    Func(FuncId),
    /// An import.
    Import(ImportId),
}

/// Gives the imports by the addresses that name them: the stub and the EXTERNAL address.
fn imports_by_addr(program: &Program) -> BTreeMap<Address, &ImportId> {
    let mut out = BTreeMap::new();
    for row in program.imports().values() {
        out.insert(row.ext, &row.id);
        if let Some(stub) = row.stub {
            out.insert(stub, &row.id);
        }
    }
    out
}

/// Gives the edge of the reference `key`: a call from a body to an import or a function.
fn edge(
    program: &Program,
    imports: &BTreeMap<Address, &ImportId>,
    key: RefKey,
) -> Option<(FuncId, Callee)> {
    if !key.kind.is_call() {
        return None;
    }
    let from = program.owner_of(key.from)?;
    let callee = if let Some(id) = imports.get(&key.to) {
        Callee::Import((*id).clone())
    } else {
        Callee::Func(program.func(FuncId(key.to))?.id())
    };
    Some((from, callee))
}

/// The call graph of a program, or its part around one function.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CallGraph {
    calls: BTreeMap<FuncId, BTreeMap<Callee, BTreeSet<Address>>>,
    callers: BTreeMap<Callee, BTreeSet<FuncId>>,
    entries: BTreeMap<FuncId, BTreeSet<ImportId>>,
}

impl CallGraph {
    /// Builds the call graph of `program`.
    #[must_use]
    pub fn build(program: &Program) -> Self {
        let imports = imports_by_addr(program);
        let mut out = Self::default();
        for row in program.imports().values() {
            let entry = import_entry(program, row).map(FuncId);
            if let Some(func) = entry.filter(|f| program.func(*f).is_some()) {
                out.entries.entry(func).or_default().insert(row.id.clone());
            }
        }
        for layer in [program.base(), program.analysis()] {
            for r in layer.refs().iter() {
                out.add(program, &imports, r.value.key);
            }
        }
        out
    }

    /// Builds the edges from and to the function `func` only. The edges to `func` include the
    /// edges to each import whose stub or thunk it is.
    ///
    /// [`Self::callees`] and [`Self::callers_of_func`] of `func` give the same result as in the
    /// graph of [`Self::build`]. So do the call sites of these edges. Other functions can lack
    /// edges.
    #[must_use]
    pub fn around(program: &Program, func: FuncId) -> Self {
        let imports = imports_by_addr(program);
        let mut out = Self::default();
        let mut entries = vec![func.0];
        let thunk = program.func(func).map(|f| f.func.flags.thunk);
        for row in program.imports().values() {
            // An import with no stub can only have a function with the `thunk` flag as entry.
            let entry = match thunk {
                Some(true) => import_entry(program, row),
                Some(false) => row.stub,
                None => None,
            };
            if entry == Some(func.0) {
                out.entries.entry(func).or_default().insert(row.id.clone());
                entries.push(row.ext);
            }
        }
        for to in entries {
            for r in program.refs_to(to) {
                out.add(program, &imports, r.value.key);
            }
        }
        for layer in [program.base(), program.analysis()] {
            let ranges = layer.funcs().get(func).map(|f| f.body.ranges());
            for range in ranges.unwrap_or_default() {
                for r in program.refs_in(*range) {
                    out.add(program, &imports, r.value.key);
                }
            }
        }
        out
    }

    /// Adds the edge of the reference `key`, if it has one.
    fn add(&mut self, program: &Program, imports: &BTreeMap<Address, &ImportId>, key: RefKey) {
        let Some((from, callee)) = edge(program, imports, key) else {
            return;
        };
        self.callers.entry(callee.clone()).or_default().insert(from);
        self.calls
            .entry(from)
            .or_default()
            .entry(callee)
            .or_default()
            .insert(key.from);
    }

    /// Gives the callees of `func` in callee order.
    #[must_use]
    pub fn callees(&self, func: FuncId) -> Vec<&Callee> {
        self.calls
            .get(&func)
            .map(|m| m.keys().collect())
            .unwrap_or_default()
    }

    /// Gives the callers of `callee` in entry order.
    #[must_use]
    pub fn callers(&self, callee: &Callee) -> Vec<FuncId> {
        self.callers
            .get(callee)
            .map(|s| s.iter().copied().collect())
            .unwrap_or_default()
    }

    /// Gives the nodes that stand for the function `func`: the function, then each import
    /// whose stub or thunk it is.
    fn nodes_of(&self, func: FuncId) -> Vec<Callee> {
        let imports = self.entries.get(&func).into_iter().flatten();
        std::iter::once(Callee::Func(func))
            .chain(imports.cloned().map(Callee::Import))
            .collect()
    }

    /// Gives the callers of the function `func` in entry order. The callers of a stub or
    /// thunk include the callers of its import.
    #[must_use]
    pub fn callers_of_func(&self, func: FuncId) -> Vec<FuncId> {
        let mut out = BTreeSet::new();
        for node in self.nodes_of(func) {
            out.extend(self.callers.get(&node).into_iter().flatten().copied());
        }
        out.into_iter().collect()
    }

    /// Gives the call sites in `caller` that call the function `func` or the import of a
    /// stub or thunk `func`, in address order.
    #[must_use]
    pub fn sites_of_func(&self, caller: FuncId, func: FuncId) -> Vec<Address> {
        let mut out = BTreeSet::new();
        for node in self.nodes_of(func) {
            out.extend(self.sites(caller, &node));
        }
        out.into_iter().collect()
    }

    /// Gives the call sites in `func` that call `callee`, in address order.
    #[must_use]
    pub fn sites(&self, func: FuncId, callee: &Callee) -> Vec<Address> {
        self.calls
            .get(&func)
            .and_then(|m| m.get(callee))
            .map(|s| s.iter().copied().collect())
            .unwrap_or_default()
    }

    /// Gives every edge in caller order, then in callee order.
    #[must_use]
    pub fn edges(&self) -> Vec<(FuncId, &Callee)> {
        self.calls
            .iter()
            .flat_map(|(f, m)| m.keys().map(move |c| (*f, c)))
            .collect()
    }

    /// Gives the number of edges.
    #[must_use]
    pub fn len(&self) -> usize {
        self.calls.values().map(BTreeMap::len).sum()
    }

    /// Tells if the graph has no edge.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// The call edges of a program, read on demand.
///
/// Each query gives the same result as the graph of [`CallGraph::build`]. Its cost depends on
/// the references of the node, not on the references of the program.
#[derive(Debug)]
pub struct CallEdges<'p> {
    program: &'p Program,
    imports: BTreeMap<Address, &'p ImportId>,
    entries: OnceCell<BTreeMap<Address, Vec<&'p ImportId>>>,
}

impl<'p> CallEdges<'p> {
    /// Makes the reader of the call edges of `program`.
    #[must_use]
    pub fn new(program: &'p Program) -> Self {
        Self {
            program,
            imports: imports_by_addr(program),
            entries: OnceCell::new(),
        }
    }

    /// Adds the callers of `callee` that call through the address `to`.
    fn callers_at(&self, to: Address, callee: &Callee, out: &mut BTreeSet<FuncId>) {
        for r in self.program.refs_to(to) {
            if let Some((from, node)) = edge(self.program, &self.imports, r.value.key)
                && node == *callee
            {
                out.insert(from);
            }
        }
    }

    /// Adds the callers of the import `id`: the callers of each address that names it.
    fn import_callers(&self, id: &ImportId, out: &mut BTreeSet<FuncId>) {
        let node = Callee::Import(id.clone());
        for (to, _) in self.imports.iter().filter(|(_, i)| **i == id) {
            self.callers_at(*to, &node, out);
        }
    }

    /// Gives the callers of `callee` in entry order. The callers of a stub or thunk function
    /// include the callers of its import.
    #[must_use]
    pub fn callers(&self, callee: &Callee) -> Vec<FuncId> {
        let mut out = BTreeSet::new();
        match callee {
            Callee::Import(id) => self.import_callers(id, &mut out),
            Callee::Func(f) => {
                self.callers_at(f.0, callee, &mut out);
                for id in self.entries().get(&f.0).into_iter().flatten() {
                    self.import_callers(id, &mut out);
                }
            }
        }
        out.into_iter().collect()
    }

    /// Gives the imports by the entry of their stub or thunk.
    fn entries(&self) -> &BTreeMap<Address, Vec<&'p ImportId>> {
        self.entries.get_or_init(|| {
            let mut out: BTreeMap<Address, Vec<&ImportId>> = BTreeMap::new();
            for row in self.program.imports().values() {
                if let Some(at) = import_entry(self.program, row) {
                    out.entry(at).or_default().push(&row.id);
                }
            }
            out
        })
    }

    /// Gives the callees of `func` in callee order.
    #[must_use]
    pub fn callees(&self, func: FuncId) -> Vec<Callee> {
        let mut out = BTreeSet::new();
        for layer in [self.program.base(), self.program.analysis()] {
            let ranges = layer.funcs().get(func).map(|f| f.body.ranges());
            for range in ranges.unwrap_or_default() {
                for r in self.program.refs_in(*range) {
                    if let Some((from, node)) = edge(self.program, &self.imports, r.value.key)
                        && from == func
                    {
                        out.insert(node);
                    }
                }
            }
        }
        out.into_iter().collect()
    }
}
