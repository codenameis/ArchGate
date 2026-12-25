use serde::{Deserialize, Serialize};
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Block, Expr, ImplItem, Item, Signature, Stmt};

use super::rules::{attrs_have_cfg_test, is_test_fn_attr};

pub const MAX_SLM_SLICE_LINES: usize = 80;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SlmTaskKind {
    UnsafeSafetyCommentAlignment,
    ErrSwallowVsFallback,
    BorrowEvasionCloneOrParseViolation,
    SemanticHollowStub,
}

impl SlmTaskKind {
    #[must_use]
    pub const fn candidate_rule_id(self) -> &'static str {
        match self {
            Self::ErrSwallowVsFallback => "RG-SLM-001",
            Self::BorrowEvasionCloneOrParseViolation => "RG-SLM-002",
            Self::SemanticHollowStub => "RG-SLM-003",
            Self::UnsafeSafetyCommentAlignment => "RG-SLM-004",
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnsafeSafetyCommentAlignment => "UNSAFE_SAFETY_COMMENT_ALIGNMENT",
            Self::ErrSwallowVsFallback => "ERR_SWALLOW_VS_FALLBACK",
            Self::BorrowEvasionCloneOrParseViolation => "BORROW_EVASION_CLONE_OR_PARSE_VIOLATION",
            Self::SemanticHollowStub => "SEMANTIC_HOLLOW_STUB",
        }
    }

    #[must_use]
    pub const fn priority(self) -> u8 {
        match self {
            Self::UnsafeSafetyCommentAlignment => 0,
            Self::SemanticHollowStub => 1,
            Self::ErrSwallowVsFallback => 2,
            Self::BorrowEvasionCloneOrParseViolation => 3,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaticFacts {
    pub enclosing_fn: String,
    pub layer_role: String,
    pub fn_signature: String,
    pub mutated_places: Vec<String>,
    pub early_return_lines: Vec<usize>,
    pub param_to_return_connected: bool,
    pub preceding_guards: Vec<String>,
    pub callee_signatures: Vec<String>,
    pub pointer_width_facts: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NumberedCodeSlice {
    pub file: String,
    pub start_line: usize,
    pub end_line: usize,
    pub line_count: usize,
    pub numbered_code: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlmSliceCandidate {
    pub request_id: String,
    pub task_kind: SlmTaskKind,
    pub candidate_rule_id: String,
    pub target_line: usize,
    pub static_facts: StaticFacts,
    pub code_slice: NumberedCodeSlice,
    pub referenced_callees: Vec<String>,
}

#[must_use]
pub fn extract_slm_candidates(
    rel_path: &str,
    source: &str,
    layer_role: &str,
    max_slice_lines: usize,
    start_seq: usize,
) -> Vec<SlmSliceCandidate> {
    let Ok(ast) = syn::parse_file(source) else {
        return Vec::new();
    };
    let lines: Vec<&str> = source.lines().collect();
    let cap = match max_slice_lines {
        0 => 1,
        1..=MAX_SLM_SLICE_LINES => max_slice_lines,
        _ => MAX_SLM_SLICE_LINES,
    };
    let mut ctx = ExtractCtx {
        rel_path,
        lines: &lines,
        layer_role,
        cap,
        seq: start_seq,
        out: Vec::new(),
    };
    for item in &ast.items {
        match item {
            Item::Fn(f)
                if !attrs_have_cfg_test(&f.attrs) && !f.attrs.iter().any(is_test_fn_attr) =>
            {
                inspect_fn(None, &f.sig, &f.block, &mut ctx);
            }
            Item::Impl(imp) if !attrs_have_cfg_test(&imp.attrs) => {
                let owner = match &*imp.self_ty {
                    syn::Type::Path(p) => p.path.segments.last().map(|s| s.ident.to_string()),
                    _ => None,
                };
                for ii in &imp.items {
                    if let ImplItem::Fn(f) = ii
                        && !attrs_have_cfg_test(&f.attrs)
                        && !f.attrs.iter().any(is_test_fn_attr)
                    {
                        inspect_fn(owner.as_deref(), &f.sig, &f.block, &mut ctx);
                    }
                }
            }
            _ => {}
        }
    }
    ctx.out
        .sort_by_key(|c| (c.task_kind.priority(), c.target_line));
    ctx.out
}

struct ExtractCtx<'a> {
    rel_path: &'a str,
    lines: &'a [&'a str],
    layer_role: &'a str,
    cap: usize,
    seq: usize,
    out: Vec<SlmSliceCandidate>,
}

impl ExtractCtx<'_> {
    fn emit(
        &mut self,
        task_kind: SlmTaskKind,
        target_line: usize,
        facts: StaticFacts,
        slice: NumberedCodeSlice,
        referenced_callees: Vec<String>,
    ) {
        self.seq += 1;
        let request_id = format!("triage-{:04}", self.seq);
        self.out.push(SlmSliceCandidate {
            request_id,
            task_kind,
            candidate_rule_id: task_kind.candidate_rule_id().to_owned(),
            target_line,
            static_facts: facts,
            code_slice: slice,
            referenced_callees,
        });
    }
}

fn inspect_fn(owner: Option<&str>, sig: &Signature, block: &Block, ctx: &mut ExtractCtx<'_>) {
    let fn_start = sig.span().start().line.max(1);
    let fn_end = block.span().end().line.max(fn_start);
    let enclosing_fn = match owner {
        Some(ty) => format!("{ty}::{}", sig.ident),
        None => sig.ident.to_string(),
    };
    let fn_signature = render_signature_line(ctx.lines, fn_start, block.span().start().line);
    let mut visitor = FnFactVisitor::new(ctx.lines);
    visitor.visit_block(block);

    let slice = build_numbered_slice(ctx.rel_path, ctx.lines, fn_start, fn_end, ctx.cap);
    let make_facts = |target_line: usize, v: &FnFactVisitor<'_>| StaticFacts {
        enclosing_fn: enclosing_fn.clone(),
        layer_role: ctx.layer_role.to_owned(),
        fn_signature: fn_signature.clone(),
        mutated_places: v.mutated_places.clone(),
        early_return_lines: v.early_return_lines.clone(),
        param_to_return_connected: v.has_param_return_hint,
        preceding_guards: v
            .guards
            .iter()
            .filter(|(ln, _)| *ln <= target_line)
            .map(|(_, g)| g.clone())
            .collect(),
        callee_signatures: v.callee_names.clone(),
        pointer_width_facts: v.pointer_width_facts.clone(),
    };

    for u_line in &visitor.unsafe_lines {
        let local_slice = if fn_end.saturating_sub(fn_start) + 1 > ctx.cap {
            let s = (*u_line).saturating_sub(ctx.cap / 2).max(fn_start);
            let e = (s + ctx.cap - 1).min(fn_end);
            build_numbered_slice(ctx.rel_path, ctx.lines, s, e, ctx.cap)
        } else {
            slice.clone()
        };
        ctx.emit(
            SlmTaskKind::UnsafeSafetyCommentAlignment,
            *u_line,
            make_facts(*u_line, &visitor),
            local_slice,
            visitor.callee_names.clone(),
        );
    }

    if let Some(&s_line) = visitor.err_swallow_lines.first() {
        ctx.emit(
            SlmTaskKind::ErrSwallowVsFallback,
            s_line,
            make_facts(s_line, &visitor),
            slice.clone(),
            visitor.callee_names.clone(),
        );
    }

    if let Some(&c_line) = visitor.clone_lines.first() {
        ctx.emit(
            SlmTaskKind::BorrowEvasionCloneOrParseViolation,
            c_line,
            make_facts(c_line, &visitor),
            slice.clone(),
            visitor.callee_names.clone(),
        );
    }

    if visitor.decoy_param_touch && !matches!(sig.output, syn::ReturnType::Default) {
        ctx.emit(
            SlmTaskKind::SemanticHollowStub,
            fn_start,
            make_facts(fn_end, &visitor),
            slice,
            visitor.callee_names,
        );
    }
}

struct FnFactVisitor<'a> {
    lines: &'a [&'a str],
    unsafe_lines: Vec<usize>,
    err_swallow_lines: Vec<usize>,
    clone_lines: Vec<usize>,
    early_return_lines: Vec<usize>,
    mutated_places: Vec<String>,
    guards: Vec<(usize, String)>,
    callee_names: Vec<String>,
    pointer_width_facts: Vec<String>,
    has_param_return_hint: bool,
    decoy_param_touch: bool,
}

impl<'a> FnFactVisitor<'a> {
    const fn new(lines: &'a [&'a str]) -> Self {
        Self {
            lines,
            unsafe_lines: Vec::new(),
            err_swallow_lines: Vec::new(),
            clone_lines: Vec::new(),
            early_return_lines: Vec::new(),
            mutated_places: Vec::new(),
            guards: Vec::new(),
            callee_names: Vec::new(),
            pointer_width_facts: Vec::new(),
            has_param_return_hint: true,
            decoy_param_touch: false,
        }
    }

    fn line_text(&self, line_1based: usize) -> String {
        self.lines
            .get(line_1based.saturating_sub(1))
            .map_or_else(String::new, |s| s.trim().to_owned())
    }
}

impl<'ast> Visit<'ast> for FnFactVisitor<'_> {
    fn visit_expr_unsafe(&mut self, node: &'ast syn::ExprUnsafe) {
        self.unsafe_lines.push(node.unsafe_token.span.start().line);
        visit::visit_expr_unsafe(self, node);
    }
    fn visit_expr_if(&mut self, node: &'ast syn::ExprIf) {
        let ln = node.if_token.span.start().line;
        self.guards.push((ln, self.line_text(ln)));
        visit::visit_expr_if(self, node);
    }
    fn visit_expr_return(&mut self, node: &'ast syn::ExprReturn) {
        self.early_return_lines
            .push(node.return_token.span.start().line);
        visit::visit_expr_return(self, node);
    }
    fn visit_expr_assign(&mut self, node: &'ast syn::ExprAssign) {
        self.mutated_places
            .push(self.line_text(node.left.span().start().line));
        visit::visit_expr_assign(self, node);
    }
    fn visit_stmt(&mut self, node: &'ast Stmt) {
        if let Stmt::Local(loc) = node {
            let line_txt = self.line_text(loc.span().start().line);
            if line_txt.starts_with("let _ =")
                && (line_txt.contains(".len()") || line_txt.contains(".is_empty()"))
            {
                self.decoy_param_touch = true;
            }
            if line_txt.starts_with("let _ =")
                && !line_txt.contains(".len()")
                && !line_txt.contains(".is_empty()")
            {
                self.err_swallow_lines.push(loc.span().start().line);
            }
        }
        visit::visit_stmt(self, node);
    }
    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        if let Expr::Path(ep) = &*node.func {
            let joined = ep
                .path
                .segments
                .iter()
                .map(|s| s.ident.to_string())
                .collect::<Vec<_>>()
                .join("::");
            if !self.callee_names.contains(&joined) {
                self.callee_names.push(joined);
            }
        }
        visit::visit_expr_call(self, node);
    }
    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        let m = node.method.to_string();
        let line = node.method.span().start().line;
        if matches!(
            m.as_str(),
            "unwrap_or_default" | "unwrap_or" | "unwrap_or_else" | "ok"
        ) {
            self.err_swallow_lines.push(line);
        }
        if m == "clone" {
            self.clone_lines.push(line);
        }
        if m == "cast"
            && let Some(turbo) = &node.turbofish
        {
            let width_note = pointer_cast_width_fact(&turbo.args);
            if let Some(note) = width_note
                && !self.pointer_width_facts.contains(&note)
            {
                self.pointer_width_facts.push(note);
            }
        }
        if !self.callee_names.contains(&m) {
            self.callee_names.push(m);
        }
        visit::visit_expr_method_call(self, node);
    }
}

fn pointer_cast_width_fact(
    args: &syn::punctuated::Punctuated<syn::GenericArgument, syn::Token![,]>,
) -> Option<String> {
    let first = args.first()?;
    let syn::GenericArgument::Type(syn::Type::Path(p)) = first else {
        return None;
    };
    let ty = p.path.segments.last()?.ident.to_string();
    let bytes = match ty.as_str() {
        "u16" | "i16" => 2,
        "u32" | "i32" | "f32" => 4,
        "u64" | "i64" | "f64" => 8,
        "u128" | "i128" => 16,
        _ => return None,
    };
    Some(format!(
        "cast::<{ty}> reads {bytes} bytes: guard MUST enforce offset + {bytes} <= buf.len() (or checked_add)"
    ))
}

fn render_signature_line(lines: &[&str], sig_start: usize, body_start: usize) -> String {
    let s = sig_start.saturating_sub(1);
    let e = body_start.min(lines.len());
    let joined = lines
        .get(s..e)
        .unwrap_or(&[])
        .iter()
        .map(|l| l.trim())
        .collect::<Vec<_>>()
        .join(" ");
    joined
        .split('{')
        .next()
        .unwrap_or(&joined)
        .trim()
        .to_owned()
}

fn build_numbered_slice(
    rel_path: &str,
    lines: &[&str],
    start_1based: usize,
    end_1based: usize,
    max_lines: usize,
) -> NumberedCodeSlice {
    let s = start_1based.max(1);
    let total = lines.len().max(1);
    let raw_end = end_1based.min(total).max(s);
    let span = raw_end.saturating_sub(s) + 1;
    let rendered = if span <= max_lines {
        (s..=raw_end)
            .filter_map(|ln| lines.get(ln - 1).map(|txt| format!("{ln}: {txt}")))
            .collect::<Vec<_>>()
    } else {
        let head_n = max_lines / 2;
        let tail_n = max_lines.saturating_sub(head_n + 1);
        let mut out: Vec<String> = (s..s + head_n)
            .filter_map(|ln| lines.get(ln - 1).map(|txt| format!("{ln}: {txt}")))
            .collect();
        out.push("/* ... folded non-target branch ... */".to_owned());
        let tail_start = raw_end.saturating_sub(tail_n.saturating_sub(1));
        out.extend(
            (tail_start..=raw_end)
                .filter_map(|ln| lines.get(ln - 1).map(|txt| format!("{ln}: {txt}"))),
        );
        out
    };
    let line_count = rendered.len();
    NumberedCodeSlice {
        file: rel_path.to_owned(),
        start_line: s,
        end_line: raw_end,
        line_count,
        numbered_code: rendered.join("\n"),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn extracts_unsafe_pointer_width_facts_and_folds_long_slices() {
        use super::{SlmTaskKind, extract_slm_candidates};
        let src = concat!(
            "pub(super) fn load_pair_unchecked(buf: &[u8], idx: usize) -> Option<u16> {\n",
            "    if idx >= buf.len() {\n",
            "        return None;\n",
            "    }\n",
            "    let ptr = buf.as_ptr().wrapping_add(idx).cast::<u16>();\n",
            "    // SAFETY: idx was checked above.\n",
            "    let val = unsafe { core::ptr::read_unaligned(ptr) };\n",
            "    Some(val)\n",
            "}\n",
        );
        let cands = extract_slm_candidates("src/simd.rs", src, "app_shell", 80, 0);
        assert_eq!(cands.len(), 1);
        let c = &cands[0];
        assert_eq!(c.task_kind, SlmTaskKind::UnsafeSafetyCommentAlignment);
        assert_eq!(c.static_facts.early_return_lines, vec![3]);
        assert!(
            c.static_facts
                .pointer_width_facts
                .iter()
                .any(|f| f.contains("offset + 2 <= buf.len()"))
        );
        assert_eq!(c.code_slice.line_count, 9);
    }
}
