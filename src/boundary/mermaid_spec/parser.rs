use crate::policy::RattleDiagnostic;

use super::edge_lexer::{extract_node_id, is_valid_node_id, parse_mermaid_edges, toggle_quotes};
use super::graph_checks::mmd_diag;
use super::{MermaidKind, MermaidSpec};

pub fn parse_mermaid_spec_entry(
    rel_path: &str,
    raw: &str,
) -> Result<MermaidSpec, RattleDiagnostic> {
    let mut spec = MermaidSpec {
        rel_path: rel_path.to_owned(),
        ..MermaidSpec::default()
    };
    let mut started = false;
    let mut subgraph_stack: Vec<String> = Vec::new();
    let logical_lines = join_multiline_quoted_lines(raw);

    for (line_no, line_raw) in logical_lines {
        let line = line_raw.trim();
        if line.is_empty() {
            continue;
        }
        if !started {
            started = parse_mermaid_header(rel_path, line, line_no, &mut spec)?;
            continue;
        }
        parse_mermaid_body_line(line, line_no, &mut subgraph_stack, &mut spec)?;
    }
    if spec.kind.is_none() {
        return Err(mmd_diag(
            "RG-MMD-001",
            rel_path,
            1,
            "empty Mermaid specification".to_owned(),
            "declare flowchart TD|LR or stateDiagram-v2",
        ));
    }
    Ok(spec)
}

fn join_multiline_quoted_lines(raw: &str) -> Vec<(usize, String)> {
    let mut out: Vec<(usize, String)> = Vec::new();
    let mut acc = String::new();
    let mut start_line = 0usize;
    let mut in_quotes = false;
    for (idx, line) in raw.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim();
        if !in_quotes && trimmed.starts_with("%%") {
            out.push((line_no, line.to_owned()));
            continue;
        }
        if in_quotes {
            acc.push(' ');
            acc.push_str(trimmed);
        } else {
            start_line = line_no;
            acc.clear();
            acc.push_str(line);
        }
        let bytes = line.as_bytes();
        for idx in 0..bytes.len() {
            let _ = toggle_quotes(bytes, idx, &mut in_quotes);
        }
        if !in_quotes {
            out.push((start_line, acc.clone()));
            acc.clear();
        }
    }
    if !acc.is_empty() {
        out.push((start_line, acc));
    }
    out
}

fn parse_mermaid_header(
    rel_path: &str,
    line: &str,
    line_no: usize,
    spec: &mut MermaidSpec,
) -> Result<bool, RattleDiagnostic> {
    if line.starts_with("flowchart TD")
        || line.starts_with("flowchart LR")
        || line.starts_with("flowchart TB")
        || line.starts_with("flowchart RL")
    {
        spec.kind = Some(MermaidKind::Flowchart);
        return Ok(true);
    }
    if line.starts_with("stateDiagram-v2") {
        spec.kind = Some(MermaidKind::StateDiagramV2);
        return Ok(true);
    }
    Err(mmd_diag(
        "RG-MMD-001",
        rel_path,
        line_no,
        format!("unsupported Mermaid header '{line}'"),
        "use 'flowchart TD', 'flowchart LR', or 'stateDiagram-v2'",
    ))
}

fn parse_mermaid_body_line(
    line: &str,
    line_no: usize,
    subgraph_stack: &mut Vec<String>,
    spec: &mut MermaidSpec,
) -> Result<(), RattleDiagnostic> {
    if let Some(comment) = line.strip_prefix("%%") {
        return parse_directive(comment.trim(), line_no, spec);
    }
    if let Some(rest) = line.strip_prefix("subgraph ") {
        let sg_id = rest
            .trim()
            .split(['[', '(', '{', ' '])
            .next()
            .unwrap_or("")
            .trim();
        if !sg_id.is_empty() {
            subgraph_stack.push(sg_id.to_owned());
        }
        return Ok(());
    }
    if line == "end" {
        subgraph_stack.pop();
        return Ok(());
    }
    if line.starts_with("classDef ")
        || line.starts_with("class ")
        || line.starts_with("style ")
        || line.starts_with("direction ")
        || line.starts_with("linkStyle ")
    {
        return Ok(());
    }
    if spec.kind == Some(MermaidKind::StateDiagramV2)
        && let Some(alias_id) = parse_state_alias(line)
    {
        register_node(&alias_id, subgraph_stack.last(), spec);
        return Ok(());
    }
    let edges = parse_mermaid_edges(line);
    if !edges.is_empty() {
        let cur_sg = subgraph_stack.last();
        for (src, dst) in edges {
            register_node(&src, cur_sg, spec);
            register_node(&dst, cur_sg, spec);
            spec.edges.push((src, dst, line_no));
        }
        return Ok(());
    }
    let bare = extract_node_id(line);
    if is_valid_node_id(&bare) {
        register_node(&bare, subgraph_stack.last(), spec);
    }
    Ok(())
}

fn register_node(node: &str, cur_sg: Option<&String>, spec: &mut MermaidSpec) {
    if node == "[*]" || node.is_empty() {
        return;
    }
    spec.nodes.insert(node.to_owned());
    if let Some(sg) = cur_sg {
        spec.node_subgraphs
            .entry(node.to_owned())
            .or_insert_with(|| sg.clone());
    }
}

fn parse_state_alias(line: &str) -> Option<String> {
    let rest = line.strip_prefix("state ")?;
    let (_, alias_raw) = rest.rsplit_once(" as ")?;
    let alias = alias_raw.trim();
    is_valid_node_id(alias).then(|| alias.to_owned())
}

fn parse_directive(
    comment: &str,
    line: usize,
    spec: &mut MermaidSpec,
) -> Result<(), RattleDiagnostic> {
    let Some((key, rest)) = comment.split_once(':') else {
        return Ok(());
    };
    let val = rest.trim();
    match key.trim() {
        "rust_layer" => {
            let (id, target) = split_directive_kv(val, "rust_layer", line, &spec.rel_path)?;
            insert_checked(
                &mut spec.layer_map,
                id,
                target,
                "rust_layer",
                line,
                &spec.rel_path,
            )?;
        }
        "rust_mod" => {
            let (id, target) = split_directive_kv(val, "rust_mod", line, &spec.rel_path)?;
            insert_checked(
                &mut spec.mod_map,
                id.clone(),
                target,
                "rust_mod",
                line,
                &spec.rel_path,
            )?;
            spec.nodes.insert(id);
        }
        "rust_trait" => {
            let (id, target) = split_directive_kv(val, "rust_trait", line, &spec.rel_path)?;
            insert_checked(
                &mut spec.trait_map,
                id.clone(),
                target,
                "rust_trait",
                line,
                &spec.rel_path,
            )?;
            spec.nodes.insert(id);
        }
        "rust_enum" => {
            let (id, target) = split_directive_kv(val, "rust_enum", line, &spec.rel_path)?;
            insert_checked(
                &mut spec.enum_map,
                id,
                target,
                "rust_enum",
                line,
                &spec.rel_path,
            )?;
        }
        "rust_state" => {
            let (id, target) = split_directive_kv(val, "rust_state", line, &spec.rel_path)?;
            insert_checked(
                &mut spec.state_map,
                id.clone(),
                target,
                "rust_state",
                line,
                &spec.rel_path,
            )?;
            spec.nodes.insert(id);
        }
        "rust_terminal" => {
            if val.is_empty() {
                return Err(mmd_diag(
                    "RG-MMD-001",
                    &spec.rel_path,
                    line,
                    "empty rust_terminal directive".to_owned(),
                    "use '%% rust_terminal: StateId'",
                ));
            }
            spec.terminals.insert(val.to_owned());
        }
        "rust_fn" => parse_fn_directive(val, line, spec)?,
        _ => {}
    }
    Ok(())
}

fn parse_fn_directive(
    val: &str,
    line: usize,
    spec: &mut MermaidSpec,
) -> Result<(), RattleDiagnostic> {
    let (edge_part, target) = split_directive_kv(val, "rust_fn", line, &spec.rel_path)?;
    let edges = parse_mermaid_edges(&edge_part);
    let [(src, dst)] = edges.as_slice() else {
        return Err(mmd_diag(
            "RG-MMD-001",
            &spec.rel_path,
            line,
            "malformed edge in rust_fn directive".to_owned(),
            "use 'Src --> Dst'",
        ));
    };
    let key = (src.clone(), dst.clone());
    if let Some(prev) = spec.fn_map.get(&key)
        && prev != &target
    {
        return Err(mmd_diag(
            "RG-MMD-001",
            &spec.rel_path,
            line,
            format!(
                "conflicting duplicate rust_fn binding for '{src} -> {dst}': '{prev}' vs '{target}'"
            ),
            "keep one unambiguous transition function per edge",
        ));
    }
    spec.fn_map.insert(key, target);
    Ok(())
}

fn split_directive_kv(
    val: &str,
    name: &str,
    line: usize,
    rel_path: &str,
) -> Result<(String, String), RattleDiagnostic> {
    let Some((id, target)) = val.split_once('=') else {
        return Err(mmd_diag(
            "RG-MMD-001",
            rel_path,
            line,
            format!("malformed {name} directive"),
            &format!("use '%% {name}: Id = path::symbol'"),
        ));
    };
    let k = id.trim();
    let v = target.trim();
    if k.is_empty() || v.is_empty() {
        return Err(mmd_diag(
            "RG-MMD-001",
            rel_path,
            line,
            format!("empty key or target in {name} directive"),
            &format!("use '%% {name}: Id = path::symbol'"),
        ));
    }
    Ok((k.to_owned(), v.to_owned()))
}

fn insert_checked(
    map: &mut std::collections::BTreeMap<String, String>,
    key: String,
    val: String,
    kind: &str,
    line: usize,
    rel_path: &str,
) -> Result<(), RattleDiagnostic> {
    if let Some(prev) = map.get(&key)
        && prev != &val
    {
        return Err(mmd_diag(
            "RG-MMD-001",
            rel_path,
            line,
            format!("conflicting duplicate {kind} binding for '{key}': '{prev}' vs '{val}'"),
            "keep one unambiguous Rust symbol binding per node",
        ));
    }
    map.insert(key, val);
    Ok(())
}
