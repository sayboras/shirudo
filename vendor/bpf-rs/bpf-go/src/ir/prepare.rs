// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The first pass, on TinyGo's IR before the shim is linked in: retarget
//! the module to BPF, keep the sectioned symbols and fix the names llc
//! turns into BTF.

use super::lex::{Edit, Kind, Token, apply};
use super::{GlobalVar, Module, at, fn_header, global_var};
use std::collections::{HashMap, HashSet};

pub const TRIPLE: &str = "bpfel";
pub const DATALAYOUT: &str = "e-m:e-p:64:64-i64:64-i128:128-n32:64-S128";

/// TinyGo's IR ready to link, and the symbols the link must keep.
pub struct Prepared {
    pub ir: String,
    /// Every function and global that carries a section, which
    /// `opt -internalize-public-api-list` keeps external.
    pub public: Vec<String>,
}

/// The sectioned symbols of the shim's IR.
#[derive(Debug, Default, PartialEq)]
pub struct ShimSymbols {
    /// Functions and globals in a section other than `.ksyms`.
    pub public: Vec<String>,
    /// Kernel functions and variables the shim declares with `__ksym`,
    /// which stay undefined in the object for libbpf to resolve.
    pub ksyms: Vec<String>,
}

/// The characters the kernel takes in the name of a program or a map.
fn bpf_object_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
}

fn kept(name: &str) -> bool {
    !name.starts_with("llvm.")
}

/// Remove token `t` and the space after it.
fn drop_token(line: &str, t: &Token) -> Edit {
    let end = t.end + (line.len() - t.end - line[t.end..].trim_start().len());
    Edit {
        start: t.start,
        end,
        text: String::new(),
    }
}

/// The start code of TinyGo's runtime, `@main` and what it calls, never
/// runs in a BPF program. A package initializer TinyGo could not run at
/// build time stays there, and so does the body of `func main`: refuse a
/// module whose start code calls into the program's package or the
/// library's helpers.
fn refuse_unrun_init(m: &Module) -> Result<(), String> {
    let mut bodies: HashMap<&str, Vec<usize>> = HashMap::new();
    let mut current = None;
    for (i, line) in m.lines.iter().enumerate() {
        if line.starts_with("define ") {
            let h = fn_header(&m.tokens[i]).map_err(|e| at(i, e, line))?;
            current = Some(h.name.name());
            bodies.insert(h.name.name(), Vec::new());
        } else if *line == "}" {
            current = None;
        } else if let Some(f) = current {
            bodies.entry(f).or_default().push(i);
        }
    }
    // Without it nothing is searched: fail closed when TinyGo's output
    // changes.
    if !bodies.contains_key("main") {
        return Err("TinyGo wrote no start code @main to check for package initializers".into());
    }
    let mut seen = HashSet::from(["main"]);
    let mut queue = vec!["main"];
    while let Some(f) = queue.pop() {
        for &i in bodies.get(f).into_iter().flatten() {
            for t in m.tokens[i].iter().filter(|t| t.kind == Kind::Global) {
                let name = t.name();
                if name.starts_with("main.") || name.starts_with("__shirudo_go_") {
                    return Err(at(
                        i,
                        "the start code, which a BPF program never runs, calls into the program: keep func main empty, and compute in the program a package-level value TinyGo could not set at build time",
                        m.lines[i],
                    ));
                }
                if bodies.contains_key(name) && seen.insert(name) {
                    queue.push(name);
                }
            }
        }
    }
    Ok(())
}

/// The tokens of the operand `n` (from 0) of an instruction: the
/// tokens between its commas at depth 0, from `from` on.
fn operand<'t, 'a>(t: &'t [Token<'a>], from: usize, n: usize) -> &'t [Token<'a>] {
    let (mut depth, mut index, mut start) = (0i32, 0, from);
    for (k, tok) in t.iter().enumerate().skip(from) {
        if ["(", "[", "{", "<"].iter().any(|c| tok.is(Kind::Punct, c)) {
            depth += 1;
        } else if [")", "]", "}", ">"].iter().any(|c| tok.is(Kind::Punct, c)) {
            depth -= 1;
        } else if depth == 0 && tok.punct(',') {
            if index == n {
                return &t[start..k];
            }
            index += 1;
            start = k + 1;
        }
    }
    if index == n { &t[start..] } else { &[] }
}

/// The pointer an instruction writes through, when it writes memory:
/// a store, an atomic, or the destination of llvm.memset, memcpy or
/// memmove.
fn written_pointer<'t, 'a>(t: &'t [Token<'a>]) -> &'t [Token<'a>] {
    let op = if t.len() > 2 && t[0].kind == Kind::Local && t[1].punct('=') {
        2
    } else {
        0
    };
    match t.get(op) {
        Some(w) if w.is(Kind::Word, "store") => operand(t, op + 1, 1),
        Some(w) if w.is(Kind::Word, "atomicrmw") || w.is(Kind::Word, "cmpxchg") => {
            operand(t, op + 1, 0)
        }
        _ => {
            let callee = t.iter().position(|t| {
                t.kind == Kind::Global
                    && ["llvm.memset.", "llvm.memcpy.", "llvm.memmove."]
                        .iter()
                        .any(|p| t.name().starts_with(p))
            });
            match callee {
                Some(c) if t.get(c + 1).is_some_and(|t| t.punct('(')) => operand(&t[c + 2..], 0, 0),
                _ => &[],
            }
        }
    }
}

/// A `.rodata` setting is a constant the loader fills in before the
/// program runs: refuse a write to one, which opt would drop from a
/// constant global and the verifier refuses when it stays.
fn refuse_rodata_writes(m: &Module, settings: &HashSet<&str>) -> Result<(), String> {
    for (i, line) in m.lines.iter().enumerate() {
        if !line.starts_with("  ") {
            continue;
        }
        let written = written_pointer(&m.tokens[i]);
        if let Some(g) = written
            .iter()
            .find(|t| t.kind == Kind::Global && settings.contains(t.name()))
        {
            return Err(at(
                i,
                format!(
                    "the program writes the .rodata setting {}, which the loader fills in and the program may only read",
                    g.name()
                ),
                line,
            ));
        }
    }
    Ok(())
}

/// Run the first pass on TinyGo's text IR.
pub fn prepare(ir: &str) -> Result<Prepared, String> {
    let m = Module::parse(ir)?;
    refuse_unrun_init(&m)?;
    let mut edits: Vec<Vec<Edit>> = m.lines.iter().map(|_| Vec::new()).collect();
    retarget(&m, &mut edits)?;

    let mut names = HashSet::new();
    let mut defined = Vec::new();
    let mut define_groups = HashSet::new();
    let mut fn_groups = HashSet::new();
    let mut sectioned = Vec::new();
    let mut maps = Vec::new();
    for (i, line) in m.lines.iter().enumerate() {
        let t = &m.tokens[i];
        if line.starts_with("define ") || line.starts_with("declare ") {
            let h = fn_header(t).map_err(|e| at(i, e, line))?;
            names.insert(h.name.name());
            fn_groups.extend(h.attrs.iter().copied());
            if !h.define {
                continue;
            }
            if h.attrs.is_empty() {
                return Err(at(i, "the function has no attribute group", line));
            }
            define_groups.extend(h.attrs.iter().copied());
            defined.push(h.name);
            if let Some(section) = h.section.filter(|_| kept(h.name.name())) {
                sectioned.push((i, h.name, h.linkage, section));
            }
        } else if line.starts_with('@') {
            let g = global_var(t).map_err(|e| at(i, e, line))?;
            names.insert(g.name.name());
            if !g.declaration {
                defined.push(g.name);
            }
            if let Some(section) = g.section.filter(|_| kept(g.name.name())) {
                sectioned.push((i, g.name, g.linkage, section));
                rodata(&g, section, &mut edits[i]);
                if section == ".maps" {
                    maps.push((i, g));
                }
            }
        }
    }
    for (i, name, _, _) in &sectioned {
        if !bpf_object_name(name.name()) {
            return Err(at(
                *i,
                "the name of a program, map or setting may hold only ASCII letters, digits, '_' and '.', as the kernel's object names do",
                m.lines[*i],
            ));
        }
    }
    let settings: HashSet<&str> = sectioned
        .iter()
        .filter(|(_, _, _, section)| *section == ".rodata")
        .map(|(_, name, _, _)| name.name())
        .collect();
    refuse_rodata_writes(&m, &settings)?;
    attributes(&m, &fn_groups, &define_groups, &mut edits)?;
    let renames = renames(&defined, &names)?;
    for (i, t) in m.tokens.iter().enumerate() {
        for t in t.iter().filter(|t| t.kind == Kind::Global) {
            if let Some(new) = renames.get(t.name()) {
                let text = if t.text.starts_with("@\"") {
                    format!("@\"{new}\"")
                } else {
                    format!("@{new}")
                };
                edits[i].push(Edit {
                    start: t.start,
                    end: t.end,
                    text,
                });
            }
        }
    }

    let mut public = Vec::new();
    for (i, name, linkage, _) in &sectioned {
        if let Some(l) = linkage {
            edits[*i].push(drop_token(m.lines[*i], l));
        }
        let name = renames
            .get(name.name())
            .cloned()
            .unwrap_or_else(|| name.name().to_owned());
        public.push(name);
    }
    if public.is_empty() {
        return Err(
            "no function or global carries a section, so the object would hold no program".into(),
        );
    }
    let mut members = HashSet::new();
    for (i, g) in &maps {
        map_type_field(&m, *i, g, &mut members, &mut edits)?;
    }

    let mut out = String::with_capacity(ir.len() + 4096);
    for (line, e) in m.lines.iter().zip(edits) {
        out.push_str(&apply(line, e));
        out.push('\n');
    }
    Ok(Prepared { ir: out, public })
}

/// Give the module BPF's triple. TinyGo's riscv64 data layout is BPF's,
/// and the IR's sizes, alignments and offsets follow it, so a module
/// with another layout is refused rather than given BPF's.
fn retarget(m: &Module, edits: &mut [Vec<Edit>]) -> Result<(), String> {
    let mut found = (false, false);
    for (i, line) in m.lines.iter().enumerate() {
        let new = if line.starts_with("target triple = ") {
            found.0 = true;
            format!("target triple = \"{TRIPLE}\"")
        } else if line.starts_with("target datalayout = ") {
            found.1 = true;
            let t = &m.tokens[i];
            let layout = match t.get(3) {
                Some(v) if t.len() == 4 && v.kind == Kind::Str => v.name(),
                _ => return Err(at(i, "cannot read the data layout", line)),
            };
            if layout != DATALAYOUT {
                return Err(at(
                    i,
                    format!("the data layout is not BPF's, {DATALAYOUT}"),
                    line,
                ));
            }
            format!("target datalayout = \"{DATALAYOUT}\"")
        } else {
            continue;
        };
        edits[i].push(Edit {
            start: 0,
            end: line.len(),
            text: new,
        });
    }
    match found {
        (true, true) => Ok(()),
        (false, _) => Err("the IR has no target triple line".into()),
        (_, false) => Err("the IR has no target datalayout line".into()),
    }
}

/// A Go variable in `.rodata` is writable in TinyGo's IR; llc would put
/// it in a second, writable `.rodata` section beside TinyGo's constants,
/// and the kernel refuses that BTF with "Invalid offset".
fn rodata(g: &GlobalVar, section: &str, edits: &mut Vec<Edit>) {
    if section == ".rodata"
        && let Some(k) = g.kind.filter(|k| k.text == "global")
    {
        edits.push(Edit {
            start: k.start,
            end: k.end,
            text: "constant".into(),
        });
    }
}

/// The value token of `"key"="value"` in an attribute group.
fn attr_value(t: &[Token], key: &str) -> Result<Option<(usize, usize)>, String> {
    let quoted = format!("\"{key}\"");
    let mut found = None;
    for i in 0..t.len().saturating_sub(2) {
        if t[i].kind == Kind::Str
            && t[i].text == quoted
            && t[i + 1].punct('=')
            && t[i + 2].kind == Kind::Str
        {
            if found.is_some() {
                return Err(format!("attribute {key} given twice"));
            }
            found = Some((i, i + 2));
        }
    }
    Ok(found)
}

/// Set the CPU of every attribute group a function uses to v4, the CPU
/// clang gives the shim, in place of riscv64's; drop riscv64's target
/// features; turn off jump tables in every defined function.
fn attributes(
    m: &Module,
    fn_groups: &HashSet<u32>,
    define_groups: &HashSet<u32>,
    edits: &mut [Vec<Edit>],
) -> Result<(), String> {
    let mut seen = HashSet::new();
    for (i, line) in m.lines.iter().enumerate() {
        if !line.starts_with("attributes ") {
            continue;
        }
        let t = &m.tokens[i];
        let n = t.len();
        let shape = n >= 5
            && t[1].kind == Kind::Attr
            && t[2].punct('=')
            && t[3].punct('{')
            && t[n - 1].punct('}');
        let id: u32 = match t.get(1).map(|t| t.name().parse()) {
            Some(Ok(id)) if shape => id,
            _ => return Err(at(i, "cannot read the attribute group", line)),
        };
        if !fn_groups.contains(&id) {
            continue;
        }
        seen.insert(id);
        let define = define_groups.contains(&id);
        let mut add = String::new();
        match attr_value(t, "target-cpu").map_err(|e| at(i, e, line))? {
            Some((_, v)) => edits[i].push(Edit {
                start: t[v].start,
                end: t[v].end,
                text: "\"v4\"".into(),
            }),
            None if define => add.push_str("\"target-cpu\"=\"v4\" "),
            None => {}
        }
        if let Some((k, v)) = attr_value(t, "target-features").map_err(|e| at(i, e, line))? {
            edits[i].push(Edit {
                start: t[k - 1].end,
                end: t[v].end,
                text: String::new(),
            });
        }
        if define {
            match attr_value(t, "no-jump-tables").map_err(|e| at(i, e, line))? {
                Some((_, v)) => edits[i].push(Edit {
                    start: t[v].start,
                    end: t[v].end,
                    text: "\"true\"".into(),
                }),
                None => add.push_str("\"no-jump-tables\"=\"true\" "),
            }
        }
        if !add.is_empty() {
            edits[i].push(Edit {
                start: t[n - 1].start,
                end: t[n - 1].start,
                text: add,
            });
        }
    }
    if let Some(id) = fn_groups.iter().find(|id| !seen.contains(id)) {
        return Err(format!(
            "attribute group #{id} is used by a function but not defined"
        ));
    }
    Ok(())
}

/// TinyGo names some globals with a `$` ("main$string"); llc names a BTF
/// VAR after the global, and kernels before 7.4 refuse the `$`.
fn renames<'a>(
    defined: &[Token<'a>],
    names: &HashSet<&str>,
) -> Result<HashMap<&'a str, String>, String> {
    let mut renames = HashMap::new();
    let mut taken = HashSet::new();
    for t in defined {
        let old = t.name();
        if !old.contains('$') || !kept(old) {
            continue;
        }
        let new = old.replace('$', "_");
        if names.contains(new.as_str()) || !taken.insert(new.clone()) {
            return Err(format!(
                "renaming @{old} to @{new} collides with another symbol of that name"
            ));
        }
        renames.insert(old, new);
    }
    Ok(renames)
}

/// Go cannot name a struct field `type`, so a map's is `type_`; libbpf
/// reads the BTF member names of a `.maps` variable and wants `type`.
fn map_type_field(
    m: &Module,
    line: usize,
    g: &GlobalVar,
    members: &mut HashSet<usize>,
    edits: &mut [Vec<Edit>],
) -> Result<(), String> {
    let name = g.name.name();
    if g.dbg.is_empty() {
        return Err(at(
            line,
            format!("map {name} has no debug information, so it would have no BTF"),
            m.lines[line],
        ));
    }
    for &expr in &g.dbg {
        let (e, _) = m.node(expr, "DIGlobalVariableExpression", line)?;
        let (v, _) = m.node(m.field_ref(e, "var")?, "DIGlobalVariable", e)?;
        let mut ty = m.field_ref(v, "type")?;
        let mut from = v;
        let mut depth = 0;
        let structure = loop {
            depth += 1;
            if depth > 16 {
                return Err(at(
                    from,
                    "the type chain of a map is too deep",
                    m.lines[from],
                ));
            }
            if let Ok((d, t)) = m.node(ty, "DIDerivedType", from) {
                let tag = super::lex::field(t, "tag").map(|(_, t)| t.text);
                if !matches!(
                    tag,
                    Some("DW_TAG_typedef" | "DW_TAG_const_type" | "DW_TAG_volatile_type")
                ) {
                    return Err(at(d, format!("map {name} is not a struct"), m.lines[d]));
                }
                from = d;
                ty = m.field_ref(d, "baseType")?;
                continue;
            }
            let (c, t) = m.node(ty, "DICompositeType", from)?;
            if super::lex::field(t, "tag").map(|(_, t)| t.text) != Some("DW_TAG_structure_type") {
                return Err(at(c, format!("map {name} is not a struct"), m.lines[c]));
            }
            break c;
        };
        let (els, _) = m.node(m.field_ref(structure, "elements")?, "{", structure)?;
        let mut found = false;
        for id in m.tokens[els].iter().skip(2).filter_map(Token::meta_id) {
            let (d, t) = m.node(id, "DIDerivedType", els)?;
            let Some((k, n)) = super::lex::field(t, "name") else {
                continue;
            };
            if n.kind == Kind::Str && n.name() == "type_" {
                found = true;
                if members.insert(d) {
                    edits[d].push(Edit {
                        start: t[k].start,
                        end: t[k].end,
                        text: "\"type\"".into(),
                    });
                }
            }
        }
        if !found {
            return Err(at(
                structure,
                format!("map {name} has no field type_"),
                m.lines[structure],
            ));
        }
    }
    Ok(())
}

/// Read the sectioned symbols of the shim, compiled to text IR by clang.
pub fn shim_symbols(ir: &str) -> Result<ShimSymbols, String> {
    let m = Module::parse(ir)?;
    let mut s = ShimSymbols::default();
    for (i, line) in m.lines.iter().enumerate() {
        let t = &m.tokens[i];
        let (name, section) = if line.starts_with("define ") || line.starts_with("declare ") {
            let h = fn_header(t).map_err(|e| at(i, e, line))?;
            (h.name.name(), h.section)
        } else if line.starts_with('@') {
            let g = global_var(t).map_err(|e| at(i, e, line))?;
            (g.name.name(), g.section)
        } else {
            continue;
        };
        match section {
            Some(".ksyms") => s.ksyms.push(name.to_owned()),
            Some(_) if kept(name) => s.public.push(name.to_owned()),
            _ => {}
        }
    }
    Ok(s)
}
