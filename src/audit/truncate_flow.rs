use std::collections::{BTreeMap, BTreeSet};

use syn::visit::{self, Visit};
use syn::{Block, Expr, Item, Pat, Stmt};

const COLLECTION_MUT_METHODS: &[&str] = &[
    "push",
    "pop",
    "insert",
    "remove",
    "swap_remove",
    "extend",
    "extend_from_slice",
    "append",
    "clear",
    "retain",
    "retain_mut",
    "drain",
    "sort",
    "sort_by",
    "sort_by_key",
    "sort_unstable",
    "sort_unstable_by",
    "sort_unstable_by_key",
    "dedup",
    "dedup_by",
    "dedup_by_key",
    "reverse",
    "resize",
    "resize_with",
    "reserve",
    "shrink_to_fit",
    "truncate",
    "splice",
    "split_off",
    "as_mut_slice",
    "iter_mut",
    "get_mut",
    "first_mut",
    "last_mut",
];

pub(super) fn collect_non_mut_read_vars(expr: &Expr, out: &mut BTreeSet<String>) {
    struct ReadVarVisitor<'a>(&'a mut BTreeSet<String>);
    impl<'ast> Visit<'ast> for ReadVarVisitor<'_> {
        fn visit_expr_reference(&mut self, node: &'ast syn::ExprReference) {
            if node.mutability.is_none() {
                visit::visit_expr_reference(self, node);
            }
        }
        fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
            if COLLECTION_MUT_METHODS.contains(&node.method.to_string().as_str()) {
                for arg in &node.args {
                    self.visit_expr(arg);
                }
                return;
            }
            visit::visit_expr_method_call(self, node);
        }
        fn visit_expr_path(&mut self, node: &'ast syn::ExprPath) {
            if let Some(id) = node.path.get_ident() {
                self.0.insert(id.to_string());
            }
        }
        fn visit_expr_field(&mut self, node: &'ast syn::ExprField) {
            if let Some(key) = field_key(node) {
                self.0.insert(key);
            }
            visit::visit_expr_field(self, node);
        }
    }
    ReadVarVisitor(out).visit_expr(expr);
}

pub(super) fn var_in_later_branch_cond(var: &str, after_blocks: &[&[Stmt]]) -> bool {
    struct CondVarVisitor<'a> {
        target: &'a str,
        in_cond: bool,
        found: bool,
    }
    impl CondVarVisitor<'_> {
        fn visit_cond(&mut self, expr: &Expr) {
            let prev = self.in_cond;
            self.in_cond = true;
            self.visit_expr(expr);
            self.in_cond = prev;
        }
    }
    impl<'ast> Visit<'ast> for CondVarVisitor<'_> {
        fn visit_expr_path(&mut self, node: &'ast syn::ExprPath) {
            if self.in_cond && node.path.is_ident(self.target) {
                self.found = true;
            }
        }
        fn visit_expr_field(&mut self, node: &'ast syn::ExprField) {
            if self.in_cond && field_key(node).as_deref() == Some(self.target) {
                self.found = true;
            }
            visit::visit_expr_field(self, node);
        }
        fn visit_expr_if(&mut self, node: &'ast syn::ExprIf) {
            self.visit_cond(&node.cond);
            visit::visit_expr_if(self, node);
        }
        fn visit_expr_while(&mut self, node: &'ast syn::ExprWhile) {
            self.visit_cond(&node.cond);
            visit::visit_expr_while(self, node);
        }
        fn visit_expr_match(&mut self, node: &'ast syn::ExprMatch) {
            self.visit_cond(&node.expr);
            visit::visit_expr_match(self, node);
        }
    }
    let mut visitor = CondVarVisitor {
        target: var,
        in_cond: false,
        found: false,
    };
    after_blocks.iter().flat_map(|b| b.iter()).any(|stmt| {
        visitor.visit_stmt(stmt);
        visitor.found
    })
}

fn field_key(ef: &syn::ExprField) -> Option<String> {
    let syn::Member::Named(id) = &ef.member else {
        return None;
    };
    let Expr::Path(p) = unwrap_expr(&ef.base) else {
        return None;
    };
    p.path.get_ident().map(|base| format!("{base}.{id}"))
}

pub(super) fn receiver_key(raw: &Expr) -> Option<String> {
    match unwrap_expr(raw) {
        Expr::Path(ep) => ep.path.get_ident().map(ToString::to_string),
        Expr::Field(ef) => field_key(ef),
        _ => None,
    }
}

type DirectCheckpointMap = BTreeMap<String, BTreeSet<String>>;
type StackSlotMap = BTreeMap<String, BTreeSet<(Option<usize>, String)>>;

pub(super) struct CheckpointTracker {
    direct: DirectCheckpointMap,
}

impl CheckpointTracker {
    pub(super) fn collect_from_block(block: &Block) -> Self {
        let mut direct = BTreeMap::new();
        let mut stack_slots = BTreeMap::new();
        for _ in 0..2 {
            let mut visitor = CheckpointVisitor {
                direct: &mut direct,
                stack_slots: &mut stack_slots,
            };
            visitor.visit_block(block);
        }
        Self { direct }
    }

    pub(super) fn is_checkpoint_arg(&self, recv_key: &str, arg: &Expr) -> bool {
        let Expr::Path(ep) = unwrap_expr(arg) else {
            return false;
        };
        let Some(id) = ep.path.get_ident() else {
            return false;
        };
        self.direct
            .get(recv_key)
            .is_some_and(|idents| idents.contains(&id.to_string()))
    }
}

fn extract_len_receiver_unwrapped(unwrapped: &Expr) -> Option<String> {
    let Expr::MethodCall(mc) = unwrapped else {
        return None;
    };
    (mc.method == "len" && mc.args.is_empty())
        .then(|| receiver_key(&mc.receiver))
        .flatten()
}

fn record_len_binding(direct: &mut DirectCheckpointMap, pat: &Pat, expr: &Expr) {
    if let Some(ident) = extract_pat_ident(pat)
        && let Some(recv) = extract_len_receiver_unwrapped(unwrap_expr(expr))
    {
        direct.entry(recv).or_default().insert(ident);
    }
}

fn insert_slot_if_checkpoint(
    direct: &DirectCheckpointMap,
    stack_slots: &mut StackSlotMap,
    stack_key: &str,
    slot_idx: Option<usize>,
    expr: &Expr,
) {
    let unwrapped = unwrap_expr(expr);
    if let Some(recv) = extract_len_receiver_unwrapped(unwrapped) {
        stack_slots
            .entry(stack_key.to_owned())
            .or_default()
            .insert((slot_idx, recv));
        return;
    }
    let Expr::Path(ep) = unwrapped else {
        return;
    };
    let Some(id) = ep.path.get_ident() else {
        return;
    };
    let name = id.to_string();
    for (recv, idents) in direct {
        if idents.contains(&name) {
            stack_slots
                .entry(stack_key.to_owned())
                .or_default()
                .insert((slot_idx, recv.clone()));
        }
    }
}

fn record_stack_push(
    direct: &DirectCheckpointMap,
    stack_slots: &mut StackSlotMap,
    stack_key: &str,
    pushed: &Expr,
) {
    if let Expr::Tuple(t) = unwrap_expr(pushed) {
        for (idx, elem) in t.elems.iter().enumerate() {
            insert_slot_if_checkpoint(direct, stack_slots, stack_key, Some(idx), elem);
        }
    } else {
        insert_slot_if_checkpoint(direct, stack_slots, stack_key, None, pushed);
    }
}

fn record_stack_pop(
    direct: &mut DirectCheckpointMap,
    stack_slots: &StackSlotMap,
    pat: &Pat,
    rhs: &Expr,
) {
    let Expr::MethodCall(mc) = unwrap_expr(rhs) else {
        return;
    };
    if !matches!(mc.method.to_string().as_str(), "pop" | "last" | "first") || !mc.args.is_empty() {
        return;
    }
    let Some(stack_key) = receiver_key(&mc.receiver) else {
        return;
    };
    let Some(slots) = stack_slots.get(&stack_key) else {
        return;
    };
    let inner = unwrap_option_some_pat(pat);
    match unwrap_pat_type(inner) {
        Pat::Ident(pi) => {
            let bound = pi.ident.to_string();
            for (slot_idx, recv) in slots {
                if slot_idx.is_none() {
                    direct
                        .entry(recv.clone())
                        .or_default()
                        .insert(bound.clone());
                }
            }
        }
        Pat::Tuple(pt) => {
            for (slot_idx, recv) in slots {
                if let Some(idx) = *slot_idx
                    && let Some(elem_pat) = pt.elems.get(idx)
                    && let Some(bound) = extract_pat_ident(elem_pat)
                {
                    direct.entry(recv.clone()).or_default().insert(bound);
                }
            }
        }
        _ => {}
    }
}

struct CheckpointVisitor<'a> {
    direct: &'a mut DirectCheckpointMap,
    stack_slots: &'a mut StackSlotMap,
}

impl<'ast> Visit<'ast> for CheckpointVisitor<'_> {
    fn visit_item(&mut self, _: &'ast Item) {}

    fn visit_local(&mut self, node: &'ast syn::Local) {
        if let Some(init) = &node.init {
            record_len_binding(self.direct, &node.pat, &init.expr);
            record_stack_pop(self.direct, self.stack_slots, &node.pat, &init.expr);
        }
        visit::visit_local(self, node);
    }

    fn visit_expr_let(&mut self, node: &'ast syn::ExprLet) {
        record_stack_pop(self.direct, self.stack_slots, &node.pat, &node.expr);
        visit::visit_expr_let(self, node);
    }

    fn visit_expr_match(&mut self, node: &'ast syn::ExprMatch) {
        for arm in &node.arms {
            record_stack_pop(self.direct, self.stack_slots, &arm.pat, &node.expr);
        }
        visit::visit_expr_match(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        if node.method == "push"
            && node.args.len() == 1
            && let Some(stack_key) = receiver_key(&node.receiver)
            && let Some(arg) = node.args.first()
        {
            record_stack_push(self.direct, self.stack_slots, &stack_key, arg);
        }
        visit::visit_expr_method_call(self, node);
    }
}

fn unwrap_pat_type(mut pat: &Pat) -> &Pat {
    loop {
        match pat {
            Pat::Type(pt) => pat = &pt.pat,
            Pat::Paren(pp) => pat = &pp.pat,
            _ => return pat,
        }
    }
}

fn unwrap_option_some_pat(pat: &Pat) -> &Pat {
    if let Pat::TupleStruct(pts) = unwrap_pat_type(pat)
        && pts.path.segments.last().is_some_and(|s| s.ident == "Some")
        && pts.elems.len() == 1
        && let Some(first) = pts.elems.first()
    {
        return first;
    }
    pat
}

fn extract_pat_ident(pat: &Pat) -> Option<String> {
    match unwrap_pat_type(pat) {
        Pat::Ident(pi) => Some(pi.ident.to_string()),
        _ => None,
    }
}

pub(super) fn unwrap_expr(mut expr: &Expr) -> &Expr {
    loop {
        match expr {
            Expr::Paren(p) => expr = &p.expr,
            Expr::Group(g) => expr = &g.expr,
            Expr::Reference(r) => expr = &r.expr,
            _ => return expr,
        }
    }
}
