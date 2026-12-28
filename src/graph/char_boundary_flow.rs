use std::collections::BTreeSet;

use syn::visit::{self, Visit};
use syn::{
    BinOp, Block, Expr, FnArg, GenericArgument, Item, Lit, Pat, PathArguments, ReturnType,
    Signature, Type,
};

use super::fn_mutation::{unwrap_expr, unwrap_type_refs};

const STRING_MUT_METHODS: [&str; 11] = [
    "clear",
    "truncate",
    "insert",
    "insert_str",
    "remove",
    "pop",
    "replace_range",
    "drain",
    "retain",
    "push",
    "push_str",
];

pub(super) fn extract_char_boundary_param_idx(sig: &Signature, block: &Block) -> Option<usize> {
    if sig.receiver().is_some() || !returns_usize_or_opt_usize(&sig.output) {
        return None;
    }
    let mut found = None;
    let mut typed_idx = 0_usize;
    for arg in &sig.inputs {
        let FnArg::Typed(pt) = arg else {
            continue;
        };
        let idx = typed_idx;
        typed_idx += 1;
        let Pat::Ident(pi) = &*pt.pat else {
            continue;
        };
        if !ty_is_str_like(&pt.ty) {
            continue;
        }
        let mut st = BoundaryFlow {
            param: pi.ident.to_string(),
            vars: BTreeSet::new(),
            opts: BTreeSet::new(),
            mut_log: MutLog::default(),
            saw_op: false,
            all_safe: true,
        };
        if check_bf_block(block, &mut st, true)
            && st.all_safe
            && st.saw_op
            && !st.mut_log.param_rebound
        {
            if found.is_some() {
                return None;
            }
            found = Some(idx);
        }
    }
    found
}

#[derive(Default)]
struct MutLog {
    vars: BTreeSet<String>,
    str_invalidated: bool,
    param_rebound: bool,
}

impl MutLog {
    fn merge(&mut self, other: Self) {
        self.vars.extend(other.vars);
        self.str_invalidated |= other.str_invalidated;
        self.param_rebound |= other.param_rebound;
    }

    fn is_str_invalidated(&self) -> bool {
        self.str_invalidated
    }
}

struct BoundaryFlow {
    param: String,
    vars: BTreeSet<String>,
    opts: BTreeSet<String>,
    mut_log: MutLog,
    saw_op: bool,
    all_safe: bool,
}

fn apply_bf_muts(st: &mut BoundaryFlow, log: &MutLog) {
    if log.is_str_invalidated() {
        st.vars.clear();
        st.opts.clear();
    } else {
        for m in &log.vars {
            st.vars.remove(m);
            st.opts.remove(m);
        }
    }
}

fn is_zero_lit(e: &Expr) -> bool {
    matches!(unwrap_expr(e), Expr::Lit(l) if matches!(&l.lit, Lit::Int(i) if i.base10_parse::<u64>().ok() == Some(0)))
}

fn receiver_ident(expr: &Expr) -> Option<String> {
    match unwrap_expr(expr) {
        Expr::Path(ep) => ep.path.get_ident().map(ToString::to_string),
        _ => None,
    }
}

fn returns_usize_or_opt_usize(output: &ReturnType) -> bool {
    let ReturnType::Type(_, ty) = output else {
        return false;
    };
    let Type::Path(tp) = unwrap_type_refs(ty) else {
        return false;
    };
    let Some(last) = tp.path.segments.last() else {
        return false;
    };
    if last.ident == "usize" {
        return true;
    }
    if last.ident == "Option"
        && let PathArguments::AngleBracketed(ab) = &last.arguments
    {
        return ab.args.first().is_some_and(|a| {
            matches!(a, GenericArgument::Type(inner) if matches!(unwrap_type_refs(inner), Type::Path(itp) if itp.path.is_ident("usize")))
        });
    }
    false
}

fn ty_is_str_like(ty: &Type) -> bool {
    matches!(
        unwrap_type_refs(ty),
        Type::Path(tp)
            if tp.path.segments.last().is_some_and(|s| matches!(s.ident.to_string().as_str(), "str" | "String"))
    )
}

fn is_param_id(e: &Expr, p: &str) -> bool {
    matches!(unwrap_expr(e), Expr::Path(ep) if ep.path.is_ident(p))
}

fn is_zero_or_param_len(e: &Expr, p: &str) -> bool {
    match unwrap_expr(e) {
        Expr::Lit(l) => matches!(&l.lit, Lit::Int(i) if i.base10_parse::<u64>().ok() == Some(0)),
        Expr::MethodCall(m) => {
            m.method == "len" && m.args.is_empty() && is_param_id(&m.receiver, p)
        }
        _ => false,
    }
}

fn is_trivial_boundary_cmp(e: &Expr, id: &str, p: &str) -> bool {
    let Expr::Binary(b) = unwrap_expr(e) else {
        return false;
    };
    match b.op {
        BinOp::Gt(_) => is_param_id(&b.left, id) && is_zero_lit(&b.right),
        BinOp::Lt(_) => is_zero_lit(&b.left) && is_param_id(&b.right, id),
        BinOp::Ne(_) => {
            (is_param_id(&b.left, id) && is_zero_or_param_len(&b.right, p))
                || (is_zero_or_param_len(&b.left, p) && is_param_id(&b.right, id))
        }
        _ => false,
    }
}

fn bf_guards(e: &Expr, p: &str, pos: &mut BTreeSet<String>, neg: &mut BTreeSet<String>) {
    match unwrap_expr(e) {
        Expr::Unary(u) if matches!(u.op, syn::UnOp::Not(_)) => bf_guards(&u.expr, p, neg, pos),
        Expr::Binary(b) if matches!(b.op, BinOp::And(_)) => {
            let (mut np, mut nn) = (BTreeSet::new(), BTreeSet::new());
            let (mut rp, mut rn) = (BTreeSet::new(), BTreeSet::new());
            bf_guards(&b.left, p, &mut np, &mut nn);
            bf_guards(&b.right, p, &mut rp, &mut rn);
            pos.extend(np);
            pos.extend(rp);
            neg.extend(
                nn.into_iter()
                    .filter(|id| is_trivial_boundary_cmp(&b.right, id, p)),
            );
            neg.extend(
                rn.into_iter()
                    .filter(|id| is_trivial_boundary_cmp(&b.left, id, p)),
            );
        }
        Expr::Binary(b) if matches!(b.op, BinOp::Or(_)) => {
            let mut d = BTreeSet::new();
            bf_guards(&b.left, p, &mut d, neg);
            bf_guards(&b.right, p, &mut d, neg);
        }
        Expr::MethodCall(m)
            if m.method == "is_char_boundary"
                && m.args.len() == 1
                && is_param_id(&m.receiver, p) =>
        {
            if let Some(id) = m.args.first().and_then(receiver_ident) {
                pos.insert(id);
            }
        }
        Expr::Binary(b) if matches!(b.op, BinOp::Eq(_)) => {
            if let Some(id) = receiver_ident(&b.left)
                .filter(|_| is_zero_or_param_len(&b.right, p))
                .or_else(|| receiver_ident(&b.right).filter(|_| is_zero_or_param_len(&b.left, p)))
            {
                pos.insert(id);
            }
        }
        _ => {}
    }
}

fn bf_safe_expr(expr: &Expr, st: &mut BoundaryFlow, allow_opt: bool) -> bool {
    let e = unwrap_expr(expr);
    if is_zero_or_param_len(e, &st.param)
        || (allow_opt
            && matches!(
                e,
                Expr::Path(ep) if ep.path.segments.last().is_some_and(|s| s.ident == "None")
            ))
    {
        return true;
    }
    if let Expr::Path(ep) = e
        && let Some(id) = ep.path.get_ident()
    {
        let name = id.to_string();
        return st.vars.contains(&name) || (allow_opt && st.opts.contains(&name));
    }
    match e {
        Expr::Try(t) => bf_safe_expr(&t.expr, st, true),
        Expr::Call(c)
            if allow_opt
                && c.args.len() == 1
                && matches!(
                    &*c.func,
                    Expr::Path(ep) if ep.path.segments.last().is_some_and(|s| s.ident == "Some")
                ) =>
        {
            c.args.first().is_some_and(|a| bf_safe_expr(a, st, false))
        }
        Expr::MethodCall(m) => bf_safe_method(m, st, allow_opt),
        Expr::If(ei) => check_bf_if(ei, st, true),
        Expr::Block(b) => check_bf_block(&b.block, st, true),
        Expr::Match(m) => check_bf_match(m, st, true),
        _ => false,
    }
}

fn bf_safe_method(m: &syn::ExprMethodCall, st: &mut BoundaryFlow, allow_opt: bool) -> bool {
    let nm = m.method.to_string();
    if is_param_id(&m.receiver, &st.param) && STRING_MUT_METHODS.contains(&nm.as_str()) {
        st.mut_log.str_invalidated = true;
        st.vars.clear();
        st.opts.clear();
        return false;
    }
    if is_param_id(&m.receiver, &st.param)
        && (matches!(nm.as_str(), "floor_char_boundary" | "ceil_char_boundary")
            || (allow_opt && matches!(nm.as_str(), "find" | "rfind")))
    {
        st.saw_op = true;
        return true;
    }
    if nm == "unwrap_or_default" && m.args.is_empty() {
        return bf_safe_expr(&m.receiver, st, true);
    }
    nm == "unwrap_or"
        && m.args
            .first()
            .is_some_and(|fb| bf_safe_expr(&m.receiver, st, true) && bf_safe_expr(fb, st, false))
}

fn check_bf_block(block: &Block, st: &mut BoundaryFlow, is_ret: bool) -> bool {
    let (sv, so) = (st.vars.clone(), st.opts.clone());
    let mut prev_log = std::mem::take(&mut st.mut_log);
    let (mut last_ok, len) = (false, block.stmts.len());
    for (idx, stmt) in block.stmts.iter().enumerate() {
        let is_last = idx + 1 == len;
        match stmt {
            syn::Stmt::Local(l) => track_bf_local(l, st),
            syn::Stmt::Expr(e, semi) if is_ret && is_last && semi.is_none() => {
                last_ok = bf_safe_expr(e, st, true) || bf_diverges(e, st);
            }
            syn::Stmt::Expr(e, _) => handle_bf_stmt(e, st),
            syn::Stmt::Macro(m) if is_ret && is_last => {
                last_ok = m.mac.path.segments.last().is_some_and(|s| {
                    matches!(s.ident.to_string().as_str(), "panic" | "unreachable")
                });
            }
            _ => {}
        }
    }
    let block_log = std::mem::take(&mut st.mut_log);
    (st.vars, st.opts) = (sv, so);
    apply_bf_muts(st, &block_log);
    prev_log.merge(block_log);
    st.mut_log = prev_log;
    last_ok
}

fn is_compound_assign(op: &BinOp) -> bool {
    matches!(
        op,
        BinOp::AddAssign(_)
            | BinOp::SubAssign(_)
            | BinOp::MulAssign(_)
            | BinOp::DivAssign(_)
            | BinOp::RemAssign(_)
            | BinOp::BitAndAssign(_)
            | BinOp::BitOrAssign(_)
            | BinOp::BitXorAssign(_)
            | BinOp::ShlAssign(_)
            | BinOp::ShrAssign(_)
    )
}

fn record_bf_assign_lhs(lhs: &Expr, st: &mut BoundaryFlow) {
    let mut cur = lhs;
    loop {
        match cur {
            Expr::Paren(p) => cur = &p.expr,
            Expr::Group(g) => cur = &g.expr,
            Expr::Reference(r) => cur = &r.expr,
            Expr::Unary(u) if matches!(u.op, syn::UnOp::Deref(_)) => cur = &u.expr,
            _ => break,
        }
    }
    match cur {
        Expr::Tuple(t) => t.elems.iter().for_each(|e| record_bf_assign_lhs(e, st)),
        Expr::Array(a) => a.elems.iter().for_each(|e| record_bf_assign_lhs(e, st)),
        Expr::Struct(s) => s
            .fields
            .iter()
            .for_each(|f| record_bf_assign_lhs(&f.expr, st)),
        Expr::Path(ep) => {
            if let Some(id) = ep.path.get_ident() {
                let name = id.to_string();
                st.vars.remove(&name);
                st.opts.remove(&name);
                if name == st.param {
                    st.mut_log.param_rebound = true;
                    st.mut_log.str_invalidated = true;
                    st.vars.clear();
                    st.opts.clear();
                } else {
                    st.mut_log.vars.insert(name);
                }
            }
        }
        _ => {}
    }
}

fn clear_bf_pat(pat: &Pat, st: &mut BoundaryFlow) {
    match pat {
        Pat::Ident(pi) => {
            let name = pi.ident.to_string();
            st.vars.remove(&name);
            st.opts.remove(&name);
            if name == st.param {
                st.all_safe = false;
            }
            if let Some((_, sub)) = &pi.subpat {
                clear_bf_pat(sub, st);
            }
        }
        Pat::Type(pt) => clear_bf_pat(&pt.pat, st),
        Pat::Reference(pr) => clear_bf_pat(&pr.pat, st),
        Pat::Paren(pp) => clear_bf_pat(&pp.pat, st),
        Pat::Tuple(pt) => pt.elems.iter().for_each(|p| clear_bf_pat(p, st)),
        Pat::TupleStruct(pt) => pt.elems.iter().for_each(|p| clear_bf_pat(p, st)),
        Pat::Struct(ps) => ps.fields.iter().for_each(|f| clear_bf_pat(&f.pat, st)),
        Pat::Slice(ps) => ps.elems.iter().for_each(|p| clear_bf_pat(p, st)),
        Pat::Or(po) => po.cases.iter().for_each(|p| clear_bf_pat(p, st)),
        _ => {}
    }
}

fn clear_bf_cond_lets(cond: &Expr, st: &mut BoundaryFlow) {
    match unwrap_expr(cond) {
        Expr::Let(el) => clear_bf_pat(&el.pat, st),
        Expr::Binary(b) if matches!(b.op, BinOp::And(_)) => {
            clear_bf_cond_lets(&b.left, st);
            clear_bf_cond_lets(&b.right, st);
        }
        _ => {}
    }
}

fn track_bf_local(l: &syn::Local, st: &mut BoundaryFlow) {
    let Some(init) = &l.init else {
        clear_bf_pat(&l.pat, st);
        return;
    };
    scan_bf_returns(&init.expr, st);
    if let Some((_, div)) = &init.diverge {
        scan_bf_returns(div, st);
    }
    clear_bf_pat(&l.pat, st);
    if let Pat::Ident(pi) = &l.pat {
        let nm = pi.ident.to_string();
        if bf_safe_expr(&init.expr, st, false) {
            st.vars.insert(nm);
        } else if bf_safe_expr(&init.expr, st, true) {
            st.opts.insert(nm);
        }
    } else if init.diverge.is_some()
        && let Some(nm) = some_pat_id(&l.pat)
        && bf_safe_expr(&init.expr, st, true)
    {
        st.vars.insert(nm);
    }
}

fn handle_bf_stmt(expr: &Expr, st: &mut BoundaryFlow) {
    match unwrap_expr(expr) {
        Expr::If(ei)
            if ei.else_branch.is_none()
                && ei.then_branch.stmts.last().is_some_and(|s| {
                    matches!(
                        s,
                        syn::Stmt::Expr(e, _)
                            if matches!(unwrap_expr(e), Expr::Return(_) | Expr::Break(_) | Expr::Continue(_))
                    )
                }) =>
        {
            let (mut pos, mut neg) = (BTreeSet::new(), BTreeSet::new());
            bf_guards(&ei.cond, &st.param, &mut pos, &mut neg);
            let mut prev_log = std::mem::take(&mut st.mut_log);
            scan_bf_returns(&ei.cond, st);
            let cond_log = std::mem::take(&mut st.mut_log);
            let cond_invalid = cond_log.is_str_invalidated();
            prev_log.merge(cond_log);
            let (sv, so) = (st.vars.clone(), st.opts.clone());
            if !cond_invalid {
                st.vars.extend(pos);
            }
            clear_bf_cond_lets(&ei.cond, st);
            let _ = check_bf_block(&ei.then_branch, st, false);
            prev_log.param_rebound |= st.mut_log.param_rebound;
            (st.vars, st.opts) = (sv, so);
            st.mut_log = prev_log;
            if !cond_invalid && !neg.is_empty() {
                st.saw_op = true;
                st.vars.extend(neg);
            }
        }
        Expr::While(w) => {
            let mut prev_log = std::mem::take(&mut st.mut_log);
            scan_bf_returns(&w.cond, st);
            let cond_log = std::mem::take(&mut st.mut_log);
            let cond_invalid = cond_log.is_str_invalidated();
            prev_log.merge(cond_log);
            let (mut pos, mut neg) = (BTreeSet::new(), BTreeSet::new());
            bf_guards(&w.cond, &st.param, &mut pos, &mut neg);
            let (sv, so) = (st.vars.clone(), st.opts.clone());
            if !cond_invalid {
                st.vars.extend(pos);
            }
            clear_bf_cond_lets(&w.cond, st);
            let _ = check_bf_block(&w.body, st, false);
            let body_log = std::mem::take(&mut st.mut_log);
            let body_invalid = body_log.is_str_invalidated();
            (st.vars, st.opts) = (sv, so);
            apply_bf_muts(st, &body_log);
            prev_log.merge(body_log);
            st.mut_log = prev_log;
            if !cond_invalid && !body_invalid && !neg.is_empty() && !bf_has_break(&w.body) {
                st.saw_op = true;
                st.vars.extend(neg);
            }
        }
        Expr::ForLoop(fl) => {
            scan_bf_returns(&fl.expr, st);
            let is_ci = matches!(
                unwrap_expr(&fl.expr),
                Expr::MethodCall(m)
                    if matches!(m.method.to_string().as_str(), "char_indices" | "match_indices")
                        && is_param_id(&m.receiver, &st.param)
            );
            let (sv, so) = (st.vars.clone(), st.opts.clone());
            let mut prev_log = std::mem::take(&mut st.mut_log);
            clear_bf_pat(&fl.pat, st);
            if is_ci
                && let Pat::Tuple(pt) = &*fl.pat
                && let Some(Pat::Ident(pi)) = pt.elems.first()
            {
                st.saw_op = true;
                st.vars.insert(pi.ident.to_string());
            }
            let _ = check_bf_block(&fl.body, st, false);
            let body_log = std::mem::take(&mut st.mut_log);
            (st.vars, st.opts) = (sv, so);
            apply_bf_muts(st, &body_log);
            prev_log.merge(body_log);
            st.mut_log = prev_log;
        }
        Expr::Assign(a) => {
            scan_bf_returns(&a.right, st);
            record_bf_assign_lhs(&a.left, st);
        }
        Expr::Binary(b) if is_compound_assign(&b.op) => {
            scan_bf_returns(&b.right, st);
            record_bf_assign_lhs(&b.left, st);
        }
        other => scan_bf_returns(other, st),
    }
}

fn check_bf_if(ei: &syn::ExprIf, st: &mut BoundaryFlow, is_ret: bool) -> bool {
    let mut prev_log = std::mem::take(&mut st.mut_log);
    scan_bf_returns(&ei.cond, st);
    let cond_log = std::mem::take(&mut st.mut_log);
    let cond_invalid = cond_log.is_str_invalidated();
    prev_log.merge(cond_log);
    let (mut pos, mut neg) = (BTreeSet::new(), BTreeSet::new());
    bf_guards(&ei.cond, &st.param, &mut pos, &mut neg);
    if !cond_invalid && (!pos.is_empty() || !neg.is_empty()) {
        st.saw_op = true;
    }
    let (sv, so) = (st.vars.clone(), st.opts.clone());
    if !cond_invalid {
        st.vars.extend(pos);
    }
    clear_bf_cond_lets(&ei.cond, st);
    let ok_t = check_bf_block(&ei.then_branch, st, is_ret);
    let mut branch_log = std::mem::take(&mut st.mut_log);
    (st.vars, st.opts) = (sv.clone(), so.clone());
    let Some((_, el)) = &ei.else_branch else {
        apply_bf_muts(st, &branch_log);
        prev_log.merge(branch_log);
        st.mut_log = prev_log;
        return false;
    };
    if !cond_invalid {
        st.vars.extend(neg);
    }
    let ok_e = match unwrap_expr(el) {
        Expr::If(n) => check_bf_if(n, st, is_ret),
        Expr::Block(b) => check_bf_block(&b.block, st, is_ret),
        other => is_ret && bf_safe_expr(other, st, true),
    };
    branch_log.merge(std::mem::take(&mut st.mut_log));
    (st.vars, st.opts) = (sv, so);
    apply_bf_muts(st, &branch_log);
    prev_log.merge(branch_log);
    st.mut_log = prev_log;
    ok_t && ok_e
}

fn check_bf_match(m: &syn::ExprMatch, st: &mut BoundaryFlow, is_ret: bool) -> bool {
    scan_bf_returns(&m.expr, st);
    let opt_ok = bf_safe_expr(&m.expr, st, true);
    let (sv, so) = (st.vars.clone(), st.opts.clone());
    let mut prev_log = std::mem::take(&mut st.mut_log);
    let mut arm_log = MutLog::default();
    let mut all_ok = !m.arms.is_empty();
    for arm in &m.arms {
        (st.vars, st.opts) = (sv.clone(), so.clone());
        st.mut_log = MutLog::default();
        clear_bf_pat(&arm.pat, st);
        if opt_ok && let Some(id) = some_pat_id(&arm.pat) {
            st.vars.insert(id);
        }
        if let Some((_, g)) = &arm.guard {
            scan_bf_returns(g, st);
        }
        all_ok &= if is_ret {
            bf_safe_expr(&arm.body, st, true) || bf_diverges(&arm.body, st)
        } else {
            scan_bf_returns(&arm.body, st);
            true
        };
        arm_log.merge(std::mem::take(&mut st.mut_log));
    }
    (st.vars, st.opts) = (sv, so);
    apply_bf_muts(st, &arm_log);
    prev_log.merge(arm_log);
    st.mut_log = prev_log;
    all_ok
}

fn scan_bf_returns(expr: &Expr, st: &mut BoundaryFlow) {
    match unwrap_expr(expr) {
        Expr::Return(r) if !r.expr.as_deref().is_some_and(|e| bf_safe_expr(e, st, true)) => {
            st.all_safe = false;
        }
        Expr::Return(_) | Expr::Closure(_) | Expr::Async(_) => {}
        Expr::If(ei) => {
            let mut prev_log = std::mem::take(&mut st.mut_log);
            scan_bf_returns(&ei.cond, st);
            let cond_log = std::mem::take(&mut st.mut_log);
            let cond_invalid = cond_log.is_str_invalidated();
            prev_log.merge(cond_log);
            let (mut pos, mut neg) = (BTreeSet::new(), BTreeSet::new());
            bf_guards(&ei.cond, &st.param, &mut pos, &mut neg);
            if !cond_invalid && (!pos.is_empty() || !neg.is_empty()) {
                st.saw_op = true;
            }
            let (sv, so) = (st.vars.clone(), st.opts.clone());
            if !cond_invalid {
                st.vars.extend(pos);
            }
            clear_bf_cond_lets(&ei.cond, st);
            let _ = check_bf_block(&ei.then_branch, st, false);
            let mut branch_log = std::mem::take(&mut st.mut_log);
            (st.vars, st.opts) = (sv.clone(), so.clone());
            if let Some((_, el)) = &ei.else_branch {
                if !cond_invalid {
                    st.vars.extend(neg);
                }
                scan_bf_returns(el, st);
                branch_log.merge(std::mem::take(&mut st.mut_log));
            }
            (st.vars, st.opts) = (sv, so);
            apply_bf_muts(st, &branch_log);
            prev_log.merge(branch_log);
            st.mut_log = prev_log;
        }
        Expr::Block(b) => {
            let _ = check_bf_block(&b.block, st, false);
        }
        Expr::Match(m) => {
            let _ = check_bf_match(m, st, false);
        }
        Expr::Loop(l) => {
            let _ = check_bf_block(&l.body, st, false);
        }
        Expr::While(_) | Expr::ForLoop(_) => handle_bf_stmt(expr, st),
        other => {
            struct Sub<'a>(&'a mut BoundaryFlow);
            impl<'ast> Visit<'ast> for Sub<'_> {
                fn visit_item(&mut self, _: &'ast Item) {}
                fn visit_expr_closure(&mut self, _: &'ast syn::ExprClosure) {}
                fn visit_expr_async(&mut self, _: &'ast syn::ExprAsync) {}
                fn visit_expr_assign(&mut self, a: &'ast syn::ExprAssign) {
                    self.visit_expr(&a.right);
                    record_bf_assign_lhs(&a.left, self.0);
                }
                fn visit_expr_binary(&mut self, b: &'ast syn::ExprBinary) {
                    if is_compound_assign(&b.op) {
                        self.visit_expr(&b.right);
                        record_bf_assign_lhs(&b.left, self.0);
                    } else {
                        visit::visit_expr_binary(self, b);
                    }
                }
                fn visit_expr_method_call(&mut self, mc: &'ast syn::ExprMethodCall) {
                    let nm = mc.method.to_string();
                    if is_param_id(&mc.receiver, &self.0.param)
                        && STRING_MUT_METHODS.contains(&nm.as_str())
                    {
                        self.0.mut_log.str_invalidated = true;
                        self.0.vars.clear();
                        self.0.opts.clear();
                    }
                    visit::visit_expr_method_call(self, mc);
                }
                fn visit_expr(&mut self, n: &'ast Expr) {
                    if matches!(
                        n,
                        Expr::Return(_)
                            | Expr::If(_)
                            | Expr::Match(_)
                            | Expr::ForLoop(_)
                            | Expr::While(_)
                            | Expr::Loop(_)
                    ) {
                        scan_bf_returns(n, self.0);
                    } else {
                        visit::visit_expr(self, n);
                    }
                }
            }
            visit::visit_expr(&mut Sub(st), other);
        }
    }
}

fn bf_diverges(e: &Expr, st: &mut BoundaryFlow) -> bool {
    match unwrap_expr(e) {
        Expr::Return(r) => {
            if !r.expr.as_deref().is_some_and(|x| bf_safe_expr(x, st, true)) {
                st.all_safe = false;
            }
            true
        }
        Expr::Macro(m) => m
            .mac
            .path
            .segments
            .last()
            .is_some_and(|s| matches!(s.ident.to_string().as_str(), "panic" | "unreachable")),
        _ => false,
    }
}

fn some_pat_id(pat: &Pat) -> Option<String> {
    match pat {
        Pat::TupleStruct(ts) if ts.path.segments.last().is_some_and(|s| s.ident == "Some") => {
            match ts.elems.first() {
                Some(Pat::Ident(pi)) => Some(pi.ident.to_string()),
                _ => None,
            }
        }
        _ => None,
    }
}

fn bf_has_break(block: &Block) -> bool {
    struct BreakFinder(bool);
    impl<'ast> Visit<'ast> for BreakFinder {
        fn visit_item(&mut self, _: &'ast Item) {}
        fn visit_expr_closure(&mut self, _: &'ast syn::ExprClosure) {}
        fn visit_expr_loop(&mut self, _: &'ast syn::ExprLoop) {}
        fn visit_expr_while(&mut self, _: &'ast syn::ExprWhile) {}
        fn visit_expr_for_loop(&mut self, _: &'ast syn::ExprForLoop) {}
        fn visit_expr_break(&mut self, _: &'ast syn::ExprBreak) {
            self.0 = true;
        }
    }
    let mut f = BreakFinder(false);
    f.visit_block(block);
    f.0
}
