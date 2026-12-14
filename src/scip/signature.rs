use syn::visit::{self, Visit};
use syn::{FnArg, ImplItemFn, Type, TypePath, TypeReference};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiverAccess {
    Write,
    Read,
    ConsumingWrite,
}

const FLAG_MUT_REF: u8 = 0b001;
const FLAG_SHARED_REF: u8 = 0b010;
const FLAG_SHARED_PTR: u8 = 0b100;

struct ReceiverTypeVisitor {
    flags: u8,
}

impl<'ast> Visit<'ast> for ReceiverTypeVisitor {
    fn visit_type_reference(&mut self, node: &'ast TypeReference) {
        if node.mutability.is_some() {
            self.flags |= FLAG_MUT_REF;
        } else {
            self.flags |= FLAG_SHARED_REF;
        }
        visit::visit_type_reference(self, node);
    }

    fn visit_type_path(&mut self, node: &'ast TypePath) {
        if let Some(last) = node.path.segments.last() {
            let ident = last.ident.to_string();
            if matches!(ident.as_str(), "Arc" | "Rc" | "Weak") {
                self.flags |= FLAG_SHARED_PTR;
            }
        }
        visit::visit_type_path(self, node);
    }
}

#[must_use]
pub fn parse_receiver_access(signature_text: &str) -> Option<ReceiverAccess> {
    let fn_header = strip_leading_context_lines(signature_text);
    let trimmed = fn_header.trim_end().trim_end_matches(';').trim_end();
    if trimmed.is_empty() {
        return None;
    }

    let synthetic = if trimmed.ends_with('}') {
        trimmed.to_owned()
    } else {
        format!("{trimmed} {{}}")
    };
    let parsed: ImplItemFn = syn::parse_str(&synthetic).ok()?;
    let first_arg = parsed.sig.inputs.first()?;
    let FnArg::Receiver(receiver) = first_arg else {
        return None;
    };

    Some(classify_receiver_type(&receiver.ty))
}

fn classify_receiver_type(ty: &Type) -> ReceiverAccess {
    let mut visitor = ReceiverTypeVisitor { flags: 0 };
    visitor.visit_type(ty);
    if visitor.flags & FLAG_MUT_REF != 0 {
        ReceiverAccess::Write
    } else if visitor.flags & FLAG_SHARED_REF != 0 || visitor.flags & FLAG_SHARED_PTR != 0 {
        ReceiverAccess::Read
    } else {
        ReceiverAccess::ConsumingWrite
    }
}

fn strip_leading_context_lines(raw: &str) -> String {
    let lines: Vec<&str> = raw.lines().collect();
    let mut start_idx = 0usize;

    while let Some(line) = lines.get(start_idx) {
        let trimmed = line.trim();
        if trimmed.is_empty() || is_leading_container_line(trimmed) {
            start_idx += 1;
        } else {
            break;
        }
    }

    lines.get(start_idx..).unwrap_or(&[]).join("\n")
}

fn is_leading_container_line(trimmed: &str) -> bool {
    const CONTAINER_PREFIXES: [&str; 14] = [
        "impl ",
        "impl<",
        "unsafe impl ",
        "unsafe impl<",
        "trait ",
        "pub trait ",
        "unsafe trait ",
        "mod ",
        "pub mod ",
        "struct ",
        "pub struct ",
        "enum ",
        "pub enum ",
        "type ",
    ];
    if trimmed.starts_with("#[") || has_fn_signature_start(trimmed) {
        return false;
    }
    if CONTAINER_PREFIXES.iter().any(|p| trimmed.starts_with(p)) {
        return true;
    }
    !contains_word_fn(trimmed)
}

fn has_fn_signature_start(trimmed: &str) -> bool {
    trimmed.starts_with("fn ")
        || (trimmed.starts_with("pub")
            || trimmed.starts_with("async ")
            || trimmed.starts_with("unsafe ")
            || trimmed.starts_with("const ")
            || trimmed.starts_with("extern "))
            && contains_word_fn(trimmed)
}

fn contains_word_fn(text: &str) -> bool {
    text.split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .any(|tok| tok == "fn")
}
