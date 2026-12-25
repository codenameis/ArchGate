use std::collections::BTreeSet;

use crate::graph::{DirectCallFact, ProdFnFact};

pub(super) struct TriangleCheckCtx<'a> {
    pub(super) a_fact: &'a ProdFnFact,
    pub(super) b_fact: &'a ProdFnFact,
    pub(super) h_fact: &'a ProdFnFact,
    pub(super) a_calls: &'a [(usize, &'a DirectCallFact)],
    pub(super) b_calls: &'a [(usize, &'a DirectCallFact)],
    pub(super) c_ab: &'a DirectCallFact,
    pub(super) c_ah: &'a DirectCallFact,
    pub(super) c_bh: &'a DirectCallFact,
}

pub(super) fn is_mutated_state_transition<'a, F>(ctx: &TriangleCheckCtx<'a>, lookup_fn: F) -> bool
where
    F: Fn(usize) -> Option<&'a ProdFnFact>,
{
    if ctx.h_fact.mut_profile.has_mut_self || !ctx.h_fact.mut_profile.mut_param_indices.is_empty() {
        return true;
    }

    let a_read_targets = call_read_targets(ctx.c_ah);
    let ab_typed_args = typed_call_args(ctx.b_fact, ctx.c_ab);

    if ctx.c_ab.line <= ctx.c_ah.line
        && callee_mutates_targets(ctx.b_fact, ctx.c_ab, ab_typed_args, &a_read_targets)
    {
        return true;
    }

    if ctx.c_ah.line < ctx.c_ab.line {
        if has_mut_in_window(
            &MutWindowQuery {
                caller: ctx.a_fact,
                caller_calls: ctx.a_calls,
                after_line: ctx.c_ah.line,
                before_line: ctx.c_ab.line,
                read_targets: &a_read_targets,
            },
            &lookup_fn,
        ) {
            return true;
        }
        let b_read_targets = call_read_targets(ctx.c_bh);
        if has_mut_in_window(
            &MutWindowQuery {
                caller: ctx.b_fact,
                caller_calls: ctx.b_calls,
                after_line: 0,
                before_line: ctx.c_bh.line,
                read_targets: &b_read_targets,
            },
            &lookup_fn,
        ) {
            return true;
        }
    }

    false
}

fn call_read_targets(call: &DirectCallFact) -> BTreeSet<String> {
    let mut targets = BTreeSet::new();
    if call.is_self_method {
        targets.insert("self".to_owned());
    }
    for arg in &call.args {
        if !arg.starts_with('#') && arg != "<complex>" {
            targets.insert(arg.clone());
        }
    }
    targets
}

fn typed_call_args<'a>(callee: &ProdFnFact, call: &'a DirectCallFact) -> &'a [String] {
    if callee.owner_type.is_some()
        && !call.is_self_method
        && call.args.len() == callee.params.len() + 1
    {
        call.args.get(1..).unwrap_or(&[])
    } else {
        &call.args
    }
}

fn callee_mutates_targets(
    callee: &ProdFnFact,
    call: &DirectCallFact,
    typed_args: &[String],
    read_targets: &BTreeSet<String>,
) -> bool {
    if callee.mut_profile.has_mut_self {
        if call.is_self_method {
            if any_target_overlaps("self", read_targets) {
                return true;
            }
        } else if let Some(recv) = call.args.first()
            && call.args.len() == callee.params.len() + 1
            && any_target_overlaps(recv, read_targets)
        {
            return true;
        }
    }
    callee.mut_profile.mut_param_indices.iter().any(|&idx| {
        typed_args
            .get(idx)
            .is_some_and(|arg| any_target_overlaps(arg, read_targets))
    })
}

struct MutWindowQuery<'a> {
    caller: &'a ProdFnFact,
    caller_calls: &'a [(usize, &'a DirectCallFact)],
    after_line: usize,
    before_line: usize,
    read_targets: &'a BTreeSet<String>,
}

fn has_mut_in_window<'a, F>(q: &MutWindowQuery<'_>, lookup_fn: &F) -> bool
where
    F: Fn(usize) -> Option<&'a ProdFnFact>,
{
    let MutWindowQuery {
        caller,
        caller_calls,
        after_line,
        before_line,
        read_targets,
    } = *q;
    let direct_hit = caller.mut_profile.mut_events.iter().any(|ev| {
        ev.line > after_line
            && ev.line < before_line
            && any_target_overlaps(&ev.target, read_targets)
    });
    if direct_hit {
        return true;
    }

    caller_calls.iter().any(|&(callee_id, call)| {
        call.line > after_line
            && call.line < before_line
            && lookup_fn(callee_id).is_some_and(|callee| {
                let typed = typed_call_args(callee, call);
                callee_mutates_targets(callee, call, typed, read_targets)
            })
    })
}

fn any_target_overlaps(mut_target: &str, read_targets: &BTreeSet<String>) -> bool {
    read_targets
        .iter()
        .any(|rt| targets_overlap(mut_target, rt))
}

fn targets_overlap(lhs: &str, rhs: &str) -> bool {
    lhs == rhs
        || rhs
            .strip_prefix(lhs)
            .is_some_and(|tail| tail.starts_with('.'))
        || lhs
            .strip_prefix(rhs)
            .is_some_and(|tail| tail.starts_with('.'))
}
