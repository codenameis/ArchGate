//! Single-pass algebraic program-property IR (`WorkspaceAlgebraIr`) for Tier 3 proof obligations.
//! Pure leaf module: depends only on `syn`, `WorkspaceGraph`, `slice_facts`, `FileRole`, and `WorkspacePaths`.

use std::collections::{BTreeMap, BTreeSet};

use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{
    BinOp, Block, Expr, ExprAssign, ExprBinary, ExprCall, ExprForLoop, ExprIf, ExprLoop, ExprMatch,
    ExprMethodCall, ExprStruct, ExprWhile, FnArg, ImplItem, Item, Local, Member, Pat, ReturnType,
    Signature, Stmt,
};

use crate::graph::WorkspaceGraph;
use crate::graph::rules::{attrs_have_cfg_test, is_test_fn_attr};
use crate::graph::slice_facts::{
    call_leaf_name, expr_ident, expr_is_simple_literal, extract_len_backing,
    first_self_field_in_text, first_sync_call_in_text, fnv1a_hash, is_empty_collection_text,
    is_hash_producing_expr, is_int_lit, is_sync_or_set_name, pat_first_ident, positive_num_literal,
    scan_linear_loop, self_field_leaf, self_field_path, span_text, text_has_ident, type_last_ident,
    unwrap_expr,
};
use crate::policy::FileRole;
use crate::workspace::WorkspacePaths;

const MIN_PREDICATE_TOKENS: usize = 4;
const MIN_FLOOR_LITERAL: f64 = 16.0;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum FnRetKind {
    DomainEnum(String),
    Result,
    Bool,
    Other,
}

#[derive(Debug, Clone, Default)]
pub(super) struct MethodAlgebraFact {
    pub(super) file: String,
    pub(super) owner: Option<String>,
    pub(super) name: String,
    pub(super) start_line: usize,
    pub(super) end_line: usize,
    pub(super) discarded_calls: Vec<(usize, Option<String>, String)>,
    pub(super) early_enum_drops: Vec<(usize, String, String, String)>,
    pub(super) hash_writes: BTreeSet<String>,
    pub(super) zero_checks: Vec<(usize, String)>,
    pub(super) interval_floors: Vec<(usize, String, f64, f64)>,
    pub(super) cardinality_deltas: Vec<(usize, String, String)>,
    pub(super) linear_search_loops: Vec<(usize, String, String)>,
    pub(super) guarded_reads: Vec<(String, String)>,
    pub(super) unguarded_out_reads: Vec<(usize, String, String)>,
    pub(super) written_fields: BTreeSet<String>,
    pub(super) compared_field_pairs: Vec<(usize, String, String)>,
    pub(super) empty_fallback_fields: Vec<(usize, String, String)>,
    pub(super) iterated_collection_fields: Vec<(usize, String)>,
    pub(super) sync_early_skips: Vec<(usize, String, String)>,
    pub(super) hetero_loop_broadcasts: Vec<(usize, String, String, String)>,
    pub(super) self_callees: Vec<(usize, String)>,
    pub(super) decision_predicates: Vec<(usize, u64, String)>,
}

#[derive(Debug, Default)]
pub(super) struct WorkspaceAlgebraIr {
    enums: BTreeMap<String, BTreeSet<String>>,
    pub(super) fn_returns: BTreeMap<(Option<String>, String), FnRetKind>,
    pub(super) struct_methods: BTreeMap<String, Vec<MethodAlgebraFact>>,
    free_fns: Vec<MethodAlgebraFact>,
    pub(super) collection_muts: BTreeMap<String, (bool, bool)>,
    pub(super) method_reads_len: BTreeMap<String, String>,
    file_lines: BTreeMap<String, Vec<String>>,
}

struct AnalyzeCtx<'a> {
    enums: &'a BTreeMap<String, BTreeSet<String>>,
    method_reads_len: &'a BTreeMap<String, String>,
    lines: &'a [String],
}

impl WorkspaceAlgebraIr {
    pub(super) fn build(paths: &WorkspacePaths, graph: &WorkspaceGraph) -> Self {
        let mut ir = Self::default();
        let mut parsed = Vec::new();
        for (rel, analyzed) in &graph.files {
            if analyzed.role != FileRole::Prod {
                continue;
            }
            let Ok(src) = std::fs::read_to_string(paths.root.join(rel)) else {
                continue;
            };
            let Ok(ast) = syn::parse_file(&src) else {
                continue;
            };
            ir.file_lines
                .insert(rel.clone(), src.lines().map(str::to_owned).collect());
            walk_prod_items(&ast.items, &mut |item| {
                if let Item::Enum(en) = item
                    && !attrs_have_cfg_test(&en.attrs)
                    && en.variants.len() >= 2
                {
                    ir.enums.insert(
                        en.ident.to_string(),
                        en.variants.iter().map(|v| v.ident.to_string()).collect(),
                    );
                }
            });
            parsed.push((rel.clone(), ast));
        }
        for (rel, ast) in &parsed {
            let lines = ir.file_lines.get(rel).map_or(&[][..], Vec::as_slice);
            walk_prod_fns(&ast.items, &mut |owner, sig, block| {
                let name = sig.ident.to_string();
                ir.fn_returns.insert(
                    (owner.map(str::to_owned), name.clone()),
                    classify_ret(&sig.output, &ir.enums),
                );
                if owner.is_some() {
                    if let Some(b) = extract_len_backing(sig, block, lines) {
                        ir.method_reads_len.insert(name, b);
                    }
                    CollVis(&mut ir.collection_muts).visit_block(block);
                }
            });
        }
        for (rel, ast) in &parsed {
            let lines = ir.file_lines.get(rel).map_or(&[][..], Vec::as_slice);
            let ctx = AnalyzeCtx {
                enums: &ir.enums,
                method_reads_len: &ir.method_reads_len,
                lines,
            };
            walk_prod_fns(&ast.items, &mut |owner, sig, block| {
                let fact = analyze_fn(rel, owner, (sig, block), &ctx);
                match owner {
                    Some(ty) => ir
                        .struct_methods
                        .entry(ty.to_owned())
                        .or_default()
                        .push(fact),
                    None => ir.free_fns.push(fact),
                }
            });
        }
        ir
    }

    pub(super) fn method_fact(
        &self,
        rel: &str,
        owner: Option<&str>,
        name: &str,
    ) -> Option<&MethodAlgebraFact> {
        let list = match owner {
            Some(ty) => self.struct_methods.get(ty)?.as_slice(),
            None => self.free_fns.as_slice(),
        };
        list.iter().find(|m| m.file == rel && m.name == name)
    }

    pub(super) fn snippet_lines(
        &self,
        rel: &str,
        start: usize,
        end: usize,
        cap: usize,
    ) -> Option<String> {
        let lines = self.file_lines.get(rel)?;
        let s = start.max(1);
        let e = end.min(lines.len()).max(s).min(s + cap.saturating_sub(1));
        let rendered: Vec<String> = lines
            .get(s.saturating_sub(1)..e)
            .unwrap_or(&[])
            .iter()
            .enumerate()
            .map(|(i, text)| format!("{:>4}  | {text}", s + i))
            .collect();
        (!rendered.is_empty()).then(|| rendered.join("\n"))
    }
}

fn walk_prod_items<'a>(items: &'a [Item], f: &mut impl FnMut(&'a Item)) {
    for item in items {
        if let Item::Mod(m) = item {
            if !attrs_have_cfg_test(&m.attrs)
                && let Some((_, inner)) = &m.content
            {
                walk_prod_items(inner, f);
            }
        } else {
            f(item);
        }
    }
}

fn walk_prod_fns<'a>(
    items: &'a [Item],
    f: &mut impl FnMut(Option<&str>, &'a Signature, &'a Block),
) {
    let ok = |a: &[syn::Attribute]| !attrs_have_cfg_test(a) && !a.iter().any(is_test_fn_attr);
    walk_prod_items(items, &mut |item| match item {
        Item::Fn(fi) if ok(&fi.attrs) => f(None, &fi.sig, &fi.block),
        Item::Impl(imp) if !attrs_have_cfg_test(&imp.attrs) => {
            if let Some(owner) = type_last_ident(&imp.self_ty) {
                for ii in &imp.items {
                    if let ImplItem::Fn(m) = ii
                        && ok(&m.attrs)
                    {
                        f(Some(&owner), &m.sig, &m.block);
                    }
                }
            }
        }
        _ => {}
    });
}

fn analyze_fn(
    rel: &str,
    owner: Option<&str>,
    fn_item: (&Signature, &Block),
    ctx: &AnalyzeCtx<'_>,
) -> MethodAlgebraFact {
    let (sig, block) = fn_item;
    let name = sig.ident.to_string();
    let start_line = sig.span().start().line.max(1);
    let enum_params = sig
        .inputs
        .iter()
        .filter_map(|arg| match arg {
            FnArg::Typed(pt) => {
                let (id, ty) = (pat_first_ident(&pt.pat)?, type_last_ident(&pt.ty)?);
                ctx.enums.contains_key(&ty).then_some((id, ty))
            }
            FnArg::Receiver(_) => None,
        })
        .collect();
    let mut fact = MethodAlgebraFact {
        file: rel.to_owned(),
        owner: owner.map(str::to_owned),
        start_line,
        end_line: block.span().end().line.max(start_line),
        name: name.clone(),
        ..MethodAlgebraFact::default()
    };
    let in_fallback_ctx =
        name.contains("_or_") || name.contains("fallback") || name.contains("recover");
    let is_sync_fn = ["sync_", "apply_", "update_", "refresh_", "reconcile_"]
        .iter()
        .any(|p| name.starts_with(p));
    let mut v = MethodAlgebraVisitor {
        enums: ctx.enums,
        enum_params,
        method_reads_len: ctx.method_reads_len,
        lines: ctx.lines,
        owner,
        local_enum_flags: BTreeMap::new(),
        hash_locals: BTreeSet::new(),
        count_locals: BTreeMap::new(),
        if_depth: 0,
        min_depth: 0,
        pred_depth: 0,
        in_fallback_ctx,
        is_sync_fn,
        fact: &mut fact,
    };
    v.visit_block(block);
    fact
}

struct MethodAlgebraVisitor<'a> {
    enums: &'a BTreeMap<String, BTreeSet<String>>,
    enum_params: BTreeMap<String, String>,
    method_reads_len: &'a BTreeMap<String, String>,
    lines: &'a [String],
    owner: Option<&'a str>,
    local_enum_flags: BTreeMap<String, (String, String, usize)>,
    hash_locals: BTreeSet<String>,
    count_locals: BTreeMap<String, String>,
    if_depth: usize,
    min_depth: usize,
    pred_depth: usize,
    in_fallback_ctx: bool,
    is_sync_fn: bool,
    fact: &'a mut MethodAlgebraFact,
}

impl MethodAlgebraVisitor<'_> {
    fn inspect_interval_floor(&mut self, mc: &ExprMethodCall) {
        if self.min_depth > 0 || mc.method != "max" || mc.args.len() != 1 {
            return;
        }
        let Some(floor_k) = mc.args.first().and_then(positive_num_literal) else {
            return;
        };
        if floor_k < MIN_FLOOR_LITERAL {
            return;
        }
        let sub_pair = match unwrap_expr(&mc.receiver) {
            Expr::Binary(b) if matches!(b.op, BinOp::Sub(_)) => {
                positive_num_literal(&b.right).map(|c| (span_text(self.lines, b.left.span()), c))
            }
            Expr::MethodCall(in_mc)
                if in_mc.method == "saturating_sub" && in_mc.args.len() == 1 =>
            {
                in_mc
                    .args
                    .first()
                    .and_then(positive_num_literal)
                    .map(|c| (span_text(self.lines, in_mc.receiver.span()), c))
            }
            _ => None,
        };
        if let Some((base_s, sub_c)) = sub_pair
            && floor_k > sub_c
        {
            self.fact
                .interval_floors
                .push((mc.method.span().start().line, base_s, sub_c, floor_k));
        }
    }

    fn inspect_binary_facts(&mut self, n: &ExprBinary) {
        let line = n.op.span().start().line;
        if matches!(n.op, BinOp::Eq(_) | BinOp::Ne(_)) {
            let zfield = is_int_lit(&n.right, "0")
                .then(|| self_field_leaf(&n.left))
                .or_else(|| is_int_lit(&n.left, "0").then(|| self_field_leaf(&n.right)))
                .flatten();
            if let Some(f) = zfield {
                self.fact.zero_checks.push((line, f));
            }
            let (lt, rt) = (
                span_text(self.lines, n.left.span()),
                span_text(self.lines, n.right.span()),
            );
            if let (Some(fa), Some(fb)) =
                (first_self_field_in_text(&lt), first_self_field_in_text(&rt))
                && fa != fb
            {
                self.fact.compared_field_pairs.push((line, fa, fb));
            }
        }
        if matches!(
            n.op,
            BinOp::Gt(_) | BinOp::Lt(_) | BinOp::Ge(_) | BinOp::Le(_) | BinOp::Ne(_)
        ) {
            self.check_delta_edge(line, &n.left, &n.right);
            self.check_delta_edge(line, &n.right, &n.left);
        }
        if self.pred_depth == 0 && matches!(n.op, BinOp::And(_) | BinOp::Or(_)) {
            let txt = span_text(self.lines, n.span());
            if txt
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .filter(|t| !t.is_empty())
                .count()
                >= MIN_PREDICATE_TOKENS
            {
                self.fact
                    .decision_predicates
                    .push((line, fnv1a_hash(&txt), txt));
            }
        }
    }

    fn check_delta_edge(&mut self, line: usize, count_side: &Expr, cache_side: &Expr) {
        let Some(cached) = self_field_leaf(cache_side) else {
            return;
        };
        if !cached.starts_with("last_") && !cached.starts_with("prev_") {
            return;
        }
        let src = match unwrap_expr(count_side) {
            Expr::Path(ep) => ep
                .path
                .get_ident()
                .and_then(|id| self.count_locals.get(&id.to_string()).cloned()),
            other => count_expr_source(other, self.method_reads_len),
        };
        if let Some(source_name) = src {
            self.fact
                .cardinality_deltas
                .push((line, cached, source_name));
        }
    }
}

fn iter_source(expr: &Expr) -> Option<String> {
    self_field_leaf(expr).or_else(|| match unwrap_expr(expr) {
        Expr::MethodCall(mc) => Some(mc.method.to_string()),
        _ => None,
    })
}

impl<'ast> Visit<'ast> for MethodAlgebraVisitor<'_> {
    fn visit_item(&mut self, _: &'ast Item) {}

    fn visit_block(&mut self, node: &'ast Block) {
        if self.is_sync_fn {
            for (idx, stmt) in node.stmts.iter().enumerate() {
                let Stmt::Expr(Expr::If(e), _) = stmt else {
                    continue;
                };
                if e.else_branch.is_some()
                    || !text_has_ident(&span_text(self.lines, e.then_branch.span()), "return")
                {
                    continue;
                }
                let guard = span_text(self.lines, e.cond.span());
                if guard.contains("is_none")
                    || guard.contains("is_empty")
                    || guard.contains("dirty")
                {
                    continue;
                }
                if let Some(skipped) = node.stmts.get(idx + 1..).and_then(|r| {
                    r.iter()
                        .find_map(|st| first_sync_call_in_text(&span_text(self.lines, st.span())))
                }) {
                    self.fact
                        .sync_early_skips
                        .push((e.if_token.span.start().line, guard, skipped));
                }
            }
        }
        visit::visit_block(self, node);
    }

    fn visit_local(&mut self, loc: &'ast Local) {
        if let Some(init) = &loc.init {
            let rhs = unwrap_expr(&init.expr);
            if matches!(&loc.pat, Pat::Wild(_)) {
                if let Some((own, callee)) = extract_call_target(rhs, self.owner) {
                    self.fact
                        .discarded_calls
                        .push((loc.let_token.span.start().line, own, callee));
                }
            } else if let Some(var) = pat_first_ident(&loc.pat) {
                if let Some(info) = match_enum_subset_guard(rhs, &self.enum_params, self.enums) {
                    self.local_enum_flags.insert(var.clone(), info);
                }
                if is_hash_producing_expr(rhs) {
                    self.hash_locals.insert(var.clone());
                }
                if let Some(src) = count_expr_source(rhs, self.method_reads_len) {
                    self.count_locals.insert(var, src);
                }
            }
        }
        visit::visit_local(self, loc);
    }

    fn visit_expr_assign(&mut self, node: &'ast ExprAssign) {
        if let Some(full) = self_field_path(&node.left) {
            let leaf = full.rsplit('.').next().unwrap_or(&full).to_owned();
            self.fact.written_fields.insert(full);
            let rhs = unwrap_expr(&node.right);
            let local_hash = matches!(rhs, Expr::Path(ep) if ep.path.get_ident().is_some_and(|id| self.hash_locals.contains(&id.to_string())));
            if is_hash_producing_expr(rhs) || local_hash {
                self.fact.hash_writes.insert(leaf);
            }
        }
        visit::visit_expr_assign(self, node);
    }

    fn visit_expr_call(&mut self, node: &'ast ExprCall) {
        if let Expr::Path(ep) = unwrap_expr(&node.func)
            && ep.path.is_ident("drop")
            && let Some(arg) = node.args.first()
            && let Some((own, callee)) = extract_call_target(unwrap_expr(arg), self.owner)
        {
            self.fact
                .discarded_calls
                .push((ep.span().start().line, own, callee));
        }
        visit::visit_expr_call(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        if matches!(unwrap_expr(&node.receiver), Expr::Path(ep) if ep.path.is_ident("self")) {
            self.fact
                .self_callees
                .push((node.method.span().start().line, node.method.to_string()));
        }
        if node.method == "iter"
            && let Some(src) = iter_source(&node.receiver)
        {
            self.fact
                .iterated_collection_fields
                .push((node.method.span().start().line, src));
        }
        self.inspect_interval_floor(node);
        let is_min = node.method == "min";
        self.min_depth += usize::from(is_min);
        visit::visit_expr_method_call(self, node);
        self.min_depth -= usize::from(is_min);
    }

    fn visit_expr_if(&mut self, e: &'ast ExprIf) {
        let cond_txt = span_text(self.lines, e.cond.span());
        let then_txt = span_text(self.lines, e.then_branch.span());
        if text_has_ident(&then_txt, "return") {
            let hit =
                match_enum_subset_guard(&e.cond, &self.enum_params, self.enums).or_else(|| {
                    self.local_enum_flags
                        .iter()
                        .find(|(fl, _)| text_has_ident(&cond_txt, fl))
                        .map(|(_, info)| info.clone())
                });
            if let Some((param, en_name, _)) = hit
                && !text_has_ident(&then_txt, &param)
            {
                self.fact.early_enum_drops.push((
                    e.if_token.span.start().line,
                    param,
                    en_name,
                    cond_txt.clone(),
                ));
            }
        }
        if let Some((_, else_expr)) = &e.else_branch {
            let tl = e.then_branch.stmts.len() == 1
                && matches!(e.then_branch.stmts.first(), Some(Stmt::Expr(ex, None)) if expr_is_simple_literal(ex));
            let el = expr_is_simple_literal(else_expr);
            let field = if tl && !el {
                first_self_field_in_text(&span_text(self.lines, else_expr.span()))
            } else if el && !tl {
                first_self_field_in_text(&then_txt)
            } else {
                None
            };
            if let Some(f) = field {
                self.fact.guarded_reads.push((f, cond_txt));
            }
        }
        self.if_depth += 1;
        visit::visit_expr_if(self, e);
        self.if_depth -= 1;
    }

    fn visit_expr_binary(&mut self, node: &'ast ExprBinary) {
        self.inspect_binary_facts(node);
        let is_log = matches!(node.op, BinOp::And(_) | BinOp::Or(_));
        self.pred_depth += usize::from(is_log);
        visit::visit_expr_binary(self, node);
        self.pred_depth -= usize::from(is_log);
    }

    fn visit_expr_while(&mut self, node: &'ast ExprWhile) {
        if let Some((step, callee)) = scan_linear_loop(&node.body, self.lines) {
            self.fact
                .linear_search_loops
                .push((node.while_token.span.start().line, step, callee));
        }
        visit::visit_expr_while(self, node);
    }

    fn visit_expr_loop(&mut self, node: &'ast ExprLoop) {
        if let Some((step, callee)) = scan_linear_loop(&node.body, self.lines) {
            self.fact
                .linear_search_loops
                .push((node.loop_token.span.start().line, step, callee));
        }
        visit::visit_expr_loop(self, node);
    }

    fn visit_expr_for_loop(&mut self, node: &'ast ExprForLoop) {
        if let Some(src) = iter_source(&node.expr) {
            self.fact
                .iterated_collection_fields
                .push((node.for_token.span.start().line, src));
        }
        if let Pat::Tuple(pt) = &*node.pat {
            let flags: Vec<String> = pt
                .elems
                .iter()
                .filter_map(pat_first_ident)
                .filter(|s| !s.starts_with('_'))
                .collect();
            if flags.len() >= 2 {
                let mut scan = HeteroLoopScan {
                    lines: self.lines,
                    flags: &flags,
                    guard_uses_flag: 0,
                    broadcasts: Vec::new(),
                };
                scan.visit_block(&node.body);
                self.fact.hetero_loop_broadcasts.extend(scan.broadcasts);
            }
        }
        visit::visit_expr_for_loop(self, node);
    }

    fn visit_expr_match(&mut self, node: &'ast ExprMatch) {
        let is_err = |p: &Pat| matches!(p, Pat::TupleStruct(ts) if ts.path.segments.last().is_some_and(|s| s.ident == "Err"));
        for arm in &node.arms {
            let prev = self.in_fallback_ctx;
            self.in_fallback_ctx |=
                is_err(&arm.pat) || matches!(&arm.pat, Pat::Or(po) if po.cases.iter().any(is_err));
            visit::visit_arm(self, arm);
            self.in_fallback_ctx = prev;
        }
    }

    fn visit_expr_struct(&mut self, node: &'ast ExprStruct) {
        let (mut empties, mut first_pop) = (Vec::new(), None);
        for fv in &node.fields {
            let Member::Named(id) = &fv.member else {
                continue;
            };
            if self.if_depth == 0
                && let Some(p) = self_field_path(&fv.expr)
            {
                self.fact
                    .unguarded_out_reads
                    .push((id.span().start().line, p, id.to_string()));
            }
            if self.in_fallback_ctx {
                if is_empty_collection_text(&span_text(self.lines, fv.expr.span())) {
                    empties.push((id.span().start().line, id.to_string()));
                } else if first_pop.is_none() && !expr_is_simple_literal(&fv.expr) {
                    first_pop = Some(id.to_string());
                }
            }
        }
        if let Some(pop) = first_pop {
            self.fact
                .empty_fallback_fields
                .extend(empties.into_iter().map(|(ln, emp)| (ln, emp, pop.clone())));
        }
        visit::visit_expr_struct(self, node);
    }

    fn visit_expr_return(&mut self, node: &'ast syn::ExprReturn) {
        if self.if_depth == 0
            && let Some(expr) = &node.expr
            && let Some(path) = self_field_path(expr)
        {
            self.fact.unguarded_out_reads.push((
                node.return_token.span.start().line,
                path,
                "return".to_owned(),
            ));
        }
        visit::visit_expr_return(self, node);
    }
}

struct HeteroLoopScan<'a> {
    lines: &'a [String],
    flags: &'a [String],
    guard_uses_flag: usize,
    broadcasts: Vec<(usize, String, String, String)>,
}

impl HeteroLoopScan<'_> {
    fn check_args(
        &mut self,
        line: usize,
        callee: &str,
        args: &syn::punctuated::Punctuated<Expr, syn::Token![,]>,
    ) {
        if args.iter().any(|a| {
            let t = span_text(self.lines, a.span());
            self.flags.iter().any(|f| text_has_ident(&t, f))
        }) {
            return;
        }
        for arg in args {
            if let Some(path) = self_field_path(unwrap_expr(arg))
                && let Some(flag) = self.flags.last()
            {
                self.broadcasts
                    .push((line, flag.clone(), path, callee.to_owned()));
            }
        }
    }
}

impl<'ast> Visit<'ast> for HeteroLoopScan<'_> {
    fn visit_item(&mut self, _: &'ast Item) {}

    fn visit_expr_if(&mut self, node: &'ast ExprIf) {
        let cond = span_text(self.lines, node.cond.span());
        let hit = usize::from(self.flags.iter().any(|f| text_has_ident(&cond, f)));
        self.guard_uses_flag += hit;
        visit::visit_expr_if(self, node);
        self.guard_uses_flag -= hit;
    }

    fn visit_expr_call(&mut self, node: &'ast ExprCall) {
        if self.guard_uses_flag == 0
            && let Some(callee) = call_leaf_name(&node.func)
            && is_sync_or_set_name(&callee)
        {
            self.check_args(node.span().start().line, &callee, &node.args);
        }
        visit::visit_expr_call(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        let m = node.method.to_string();
        if self.guard_uses_flag == 0 && is_sync_or_set_name(&m) {
            self.check_args(node.method.span().start().line, &m, &node.args);
        }
        visit::visit_expr_method_call(self, node);
    }
}

struct CollVis<'a>(&'a mut BTreeMap<String, (bool, bool)>);
impl<'ast> Visit<'ast> for CollVis<'_> {
    fn visit_expr_method_call(&mut self, n: &'ast ExprMethodCall) {
        if let Some(leaf) = self_field_leaf(&n.receiver) {
            let m = n.method.to_string();
            let add = "push insert accept push_back extend"
                .split(' ')
                .any(|t| t == m);
            let rem = "retain retain_mut remove swap_remove pop drain clear"
                .split(' ')
                .any(|t| t == m);
            if add || rem {
                let e = self.0.entry(leaf).or_insert((false, false));
                e.0 |= add;
                e.1 |= rem;
            }
        }
        visit::visit_expr_method_call(self, n);
    }
}

fn classify_ret(ret: &ReturnType, enums: &BTreeMap<String, BTreeSet<String>>) -> FnRetKind {
    let ReturnType::Type(_, ty) = ret else {
        return FnRetKind::Other;
    };
    match type_last_ident(ty).as_deref() {
        Some("Result" | "IOResult") => FnRetKind::Result,
        Some("bool") => FnRetKind::Bool,
        Some(n) if enums.contains_key(n) => FnRetKind::DomainEnum(n.to_owned()),
        _ => FnRetKind::Other,
    }
}

fn extract_call_target(expr: &Expr, owner: Option<&str>) -> Option<(Option<String>, String)> {
    match unwrap_expr(expr) {
        Expr::MethodCall(mc) => {
            let own =
                matches!(unwrap_expr(&mc.receiver), Expr::Path(ep) if ep.path.is_ident("self"))
                    .then(|| owner.map(str::to_owned))
                    .flatten();
            Some((own, mc.method.to_string()))
        }
        Expr::Call(c) => Some((None, call_leaf_name(&c.func)?)),
        _ => None,
    }
}

fn match_enum_subset_guard(
    cond: &Expr,
    params: &BTreeMap<String, String>,
    enums: &BTreeMap<String, BTreeSet<String>>,
) -> Option<(String, String, usize)> {
    match unwrap_expr(cond) {
        Expr::Macro(m) if m.mac.path.is_ident("matches") => {
            let toks = m.mac.tokens.to_string();
            let (lhs, rhs) = toks.split_once(',')?;
            let param = lhs.trim();
            let en = params.get(param)?;
            let all = enums.get(en)?;
            let hit = all.iter().filter(|v| rhs.contains(v.as_str())).count();
            (hit > 0 && hit < all.len()).then(|| (param.to_owned(), en.clone(), hit))
        }
        Expr::Binary(b) if matches!(b.op, BinOp::Eq(_) | BinOp::Ne(_)) => {
            let lhs = expr_ident(&b.left)?;
            let en = params.get(&lhs)?;
            let rhs = call_leaf_name(&b.right)?;
            let all = enums.get(en)?;
            (all.contains(&rhs) && all.len() >= 2).then(|| (lhs, en.clone(), 1))
        }
        _ => None,
    }
}

fn count_expr_source(expr: &Expr, reads_len: &BTreeMap<String, String>) -> Option<String> {
    let Expr::MethodCall(mc) = unwrap_expr(expr) else {
        return None;
    };
    let m = mc.method.to_string();
    if m == "len" {
        return self_field_leaf(&mc.receiver)
            .or_else(|| call_leaf_name(&mc.receiver))
            .or_else(|| Some("len".to_owned()));
    }
    reads_len
        .get(&m)
        .cloned()
        .or_else(|| (m.ends_with("_count") || m.ends_with("_len")).then_some(m))
}
