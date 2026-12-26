use std::collections::{BTreeMap, BTreeSet};

use syn::{FnArg, GenericArgument, Item, PathArguments, ReturnType, Type, Visibility};

use super::super::rules::{attrs_have_cfg_test, is_test_fn_attr};
use super::super::summary::PubTemporalChainFact;

const PHASE0_PREFIXES: [&str; 7] = [
    "init", "begin", "start", "open", "create", "parse", "decode",
];
const PHASE1_PREFIXES: [&str; 11] = [
    "validate",
    "verify",
    "check",
    "prepare",
    "stage",
    "sort",
    "normalize",
    "resolve",
    "compile",
    "transform",
    "enrich",
];
const PHASE2_PREFIXES: [&str; 10] = [
    "commit", "apply", "execute", "register", "finalize", "finish", "flush", "publish", "dispatch",
    "submit",
];

const WRAPPER_TYPES: [&str; 6] = ["Option", "Vec", "Box", "Arc", "Rc", "Cow"];

const EXCLUDED_CARRIERS: [&str; 39] = [
    "Self", "bool", "char", "str", "String", "usize", "isize", "u8", "u16", "u32", "u64", "u128",
    "i8", "i16", "i32", "i64", "i128", "f32", "f64", "Path", "PathBuf", "OsStr", "OsString",
    "Option", "Result", "Vec", "Box", "Arc", "Rc", "Cow", "Mutex", "RwLock", "RefCell", "Cell",
    "BTreeMap", "BTreeSet", "HashMap", "HashSet", "VecDeque",
];

const EXCLUDED_COMMON_TYPES: [&str; 10] = [
    "Duration",
    "Instant",
    "SystemTime",
    "Error",
    "IoError",
    "Diagnostic",
    "Value",
    "Bytes",
    "Uuid",
    "Url",
];

#[derive(Default)]
struct PhaseHits {
    p0: Vec<(usize, String)>,
    p1: Vec<(usize, String)>,
    p2: Vec<(usize, String)>,
}

pub(super) fn collect_temporal_chains(items: &[Item], out: &mut Vec<PubTemporalChainFact>) {
    let mut by_carrier: BTreeMap<String, PhaseHits> = BTreeMap::new();
    for item in items {
        let Item::Fn(f) = item else {
            continue;
        };
        if !matches!(f.vis, Visibility::Public(_))
            || attrs_have_cfg_test(&f.attrs)
            || f.attrs.iter().any(is_test_fn_attr)
        {
            continue;
        }
        let fn_name = f.sig.ident.to_string();
        let Some(prefix) = fn_name.split('_').next() else {
            continue;
        };
        let line = f.sig.ident.span().start().line.max(1);
        let type_params: BTreeSet<String> = f
            .sig
            .generics
            .type_params()
            .map(|tp| tp.ident.to_string())
            .collect();
        if PHASE0_PREFIXES.contains(&prefix) {
            if let ReturnType::Type(_, ret_ty) = &f.sig.output {
                let mut carriers = BTreeSet::new();
                extract_carrier_types(ret_ty, &type_params, &mut carriers);
                for carrier in carriers {
                    by_carrier
                        .entry(carrier)
                        .or_default()
                        .p0
                        .push((line, fn_name.clone()));
                }
            }
        } else if PHASE1_PREFIXES.contains(&prefix) || PHASE2_PREFIXES.contains(&prefix) {
            let mut carriers = BTreeSet::new();
            for input in &f.sig.inputs {
                if let FnArg::Typed(pt) = input {
                    extract_carrier_types(&pt.ty, &type_params, &mut carriers);
                }
            }
            let is_phase1 = PHASE1_PREFIXES.contains(&prefix);
            for carrier in carriers {
                let entry = by_carrier.entry(carrier).or_default();
                if is_phase1 {
                    entry.p1.push((line, fn_name.clone()));
                } else {
                    entry.p2.push((line, fn_name.clone()));
                }
            }
        }
    }
    for (carrier_type, mut hits) in by_carrier {
        hits.p0.sort();
        hits.p1.sort();
        hits.p2.sort();
        let (Some(first_p0), Some(first_p1), Some(first_p2)) =
            (hits.p0.first(), hits.p1.first(), hits.p2.first())
        else {
            continue;
        };
        let line = first_p0.0.min(first_p1.0).min(first_p2.0).max(1);
        out.push(PubTemporalChainFact {
            carrier_type,
            stage_fns: vec![first_p0.1.clone(), first_p1.1.clone(), first_p2.1.clone()],
            line,
        });
    }
}

fn extract_carrier_types(ty: &Type, fn_type_params: &BTreeSet<String>, out: &mut BTreeSet<String>) {
    match ty {
        Type::Reference(r) => extract_carrier_types(&r.elem, fn_type_params, out),
        Type::Paren(p) => extract_carrier_types(&p.elem, fn_type_params, out),
        Type::Group(g) => extract_carrier_types(&g.elem, fn_type_params, out),
        Type::Slice(s) => extract_carrier_types(&s.elem, fn_type_params, out),
        Type::Array(a) => extract_carrier_types(&a.elem, fn_type_params, out),
        Type::Tuple(t) => {
            for elem in &t.elems {
                extract_carrier_types(elem, fn_type_params, out);
            }
        }
        Type::Path(tp) => {
            let Some(last) = tp.path.segments.last() else {
                return;
            };
            let ident = last.ident.to_string();
            // [Domain Why]: For `Result<T, E>`, unwrap only the Ok payload `T` so shared error
            // types never trigger false temporal-chain warnings across unrelated APIs.
            if ident == "Result" {
                if let PathArguments::AngleBracketed(ab) = &last.arguments
                    && let Some(ok_ty) = ab.args.iter().find_map(|arg| match arg {
                        GenericArgument::Type(inner) => Some(inner),
                        _ => None,
                    })
                {
                    extract_carrier_types(ok_ty, fn_type_params, out);
                }
                return;
            }
            if WRAPPER_TYPES.contains(&ident.as_str()) {
                if let PathArguments::AngleBracketed(ab) = &last.arguments {
                    for arg in &ab.args {
                        if let GenericArgument::Type(inner) = arg {
                            extract_carrier_types(inner, fn_type_params, out);
                        }
                    }
                }
                return;
            }
            if ident == "DateTime"
                || fn_type_params.contains(&ident)
                || EXCLUDED_CARRIERS.contains(&ident.as_str())
                || EXCLUDED_COMMON_TYPES.contains(&ident.as_str())
            {
                return;
            }
            out.insert(ident);
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn detects_direct_and_result_ok_temporal_chains() {
        use super::collect_temporal_chains;
        let src = r"
pub struct Tx;
pub fn init_tx() -> Tx { Tx }
pub fn validate_tx(tx: &mut Tx) -> bool { let _ = tx; true }
pub fn commit_tx(tx: Tx) { let _ = tx; }

pub struct Order;
pub struct MyErr;
pub fn parse_order(raw: &str) -> Result<Order, MyErr> { let _ = raw; Ok(Order) }
pub fn sort_order(order: &mut Order) { let _ = order; }
pub fn register_order(order: Order) { let _ = order; }
";
        let ast = syn::parse_file(src).unwrap();
        let mut out = Vec::new();
        collect_temporal_chains(&ast.items, &mut out);
        let got: Vec<(String, Vec<String>)> = out
            .into_iter()
            .map(|c| (c.carrier_type, c.stage_fns))
            .collect();
        assert_eq!(
            got,
            vec![
                (
                    "Order".to_owned(),
                    vec![
                        "parse_order".to_owned(),
                        "sort_order".to_owned(),
                        "register_order".to_owned(),
                    ],
                ),
                (
                    "Tx".to_owned(),
                    vec![
                        "init_tx".to_owned(),
                        "validate_tx".to_owned(),
                        "commit_tx".to_owned(),
                    ],
                ),
            ]
        );
    }

    #[test]
    fn ignores_typestate_shared_context_error_types_impls_generics_and_tests() {
        use super::collect_temporal_chains;
        let src = r"
pub struct DraftTx;
pub struct ValidatedTx;
pub struct AppCtx;
pub struct AppError;
pub struct ImplState;

pub fn init_tx() -> DraftTx { DraftTx }
pub fn validate_tx(tx: DraftTx) -> Result<ValidatedTx, AppError> { let _ = tx; Ok(ValidatedTx) }
pub fn commit_tx(tx: ValidatedTx) { let _ = tx; }

pub fn init_env(ctx: &AppCtx) -> usize { let _ = ctx; 1 }
pub fn check_env(ctx: &AppCtx) -> bool { let _ = ctx; true }
pub fn apply_env(ctx: &AppCtx) { let _ = ctx; }

pub fn create_unit() -> Result<(), AppError> { Ok(()) }
pub fn check_err(err: &AppError) -> bool { let _ = err; true }
pub fn publish_err(err: AppError) { let _ = err; }

pub fn init_item<Item>(x: Item) -> Item { x }
pub fn validate_item<Item>(x: &Item) -> bool { let _ = x; true }
pub fn commit_item<Item>(x: Item) { let _ = x; }

impl ImplState {
    pub fn init_s() -> Self { Self }
    pub fn validate_s(&self) -> bool { true }
    pub fn commit_s(self) {}
}

pub struct PrivState;
fn init_priv() -> PrivState { PrivState }
fn validate_priv(s: &PrivState) -> bool { let _ = s; true }
fn commit_priv(s: PrivState) { let _ = s; }

pub struct TestState;
#[cfg(test)]
pub fn init_test() -> TestState { TestState }
#[test]
pub fn validate_test(s: &TestState) { let _ = s; }
pub fn commit_test(s: TestState) { let _ = s; }
";
        let ast = syn::parse_file(src).unwrap();
        let mut out = Vec::new();
        collect_temporal_chains(&ast.items, &mut out);
        assert_eq!(out, Vec::new());
    }
}
