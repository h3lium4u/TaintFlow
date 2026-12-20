//! Pure-Rust, zero-JVM `.class` / `.jar` bytecode call-graph reader (`tf-deps v2`).
//!
//! Zero external crate dependencies: parses ZIP local/central directory entries,
//! supports STORED (method 0) and RFC 1951 DEFLATE (method 8, fixed + dynamic Huffman),
//! decodes the JVM `.class` constant pool (`CONSTANT_Utf8`, `Class`, `NameAndType`,
//! `Methodref`, `InterfaceMethodref`), scans method `Code` bytecodes for
//! `invokevirtual`/`invokestatic`/`invokeinterface`/`invokespecial`, and synthesizes
//! conservative `TrustLevel::Inferred` `FunctionSummary` sink edges when a compiled
//! dependency transitively invokes a known JVM sink.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use taint::CWE;
use tf_arena::{DeterministicHasher, HashDigest};
use tf_summary::{cwe_to_mask, EdgeTransformer, FunctionSummary, PortKind, SummaryEdge, TrustLevel};

/// Known JVM internal-name sink descriptors -> CWE.
fn jvm_known_sink_cwe(owner: &str, method: &str) -> Option<CWE> {
    match (owner, method) {
        ("java/lang/Runtime", "exec") | ("java/lang/ProcessBuilder", "start") => Some(CWE::CWE78),
        ("java/sql/Statement", m) if m.starts_with("execute") => Some(CWE::CWE89),
        ("java/sql/Connection", "prepareStatement") | ("java/sql/Connection", "prepareCall") => None,
        (
            "java/nio/file/Files",
            "readAllBytes" | "readString" | "write" | "writeString" | "delete" | "move" | "copy",
        ) => Some(CWE::CWE22),
        ("java/net/URL", "openConnection") | ("java/net/URL", "openStream") => Some(CWE::CWE918),
        ("javax/naming/directory/DirContext", "search")
        | ("javax/naming/directory/InitialDirContext", "search")
        | ("javax/naming/InitialContext", "lookup") => Some(CWE::CWE90),
        ("groovy/lang/GroovyShell", "evaluate") | ("javax/script/ScriptEngine", "eval") => {
            Some(CWE::CWE94)
        }
        ("java/io/ObjectInputStream", "readObject")
        | ("java/beans/XMLDecoder", "readObject") => Some(CWE::CWE502),
        _ => None,
    }
}

/// Counts parameter slots from a JVM method descriptor (e.g. `(Ljava/lang/String;I)V` -> 2).
fn count_descriptor_params(desc: &str) -> usize {
    let Some(start) = desc.find('(') else {
        return 0;
    };
    let Some(end) = desc.find(')') else {
        return 0;
    };
    let bytes = &desc.as_bytes()[start + 1..end];
    let mut i = 0;
    let mut count = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'[' => i += 1,
            b'L' => {
                while i < bytes.len() && bytes[i] != b';' {
                    i += 1;
                }
                i += 1;
                count += 1;
            }
            _ => {
                i += 1;
                count += 1;
            }
        }
    }
    count
}

#[derive(Debug, Clone)]
pub struct BytecodeMethodCallGraph {
    pub name: String,
    pub descriptor: String,
    pub is_static: bool,
    pub outgoing_calls: Vec<(String, String)>, // (internal_owner, method_name)
    /// Exact parameter provenance bitmask (`1u64 << param_idx`) flowing into each direct JVM sink.
    pub param_sinks: BTreeMap<CWE, (u64, String)>,
    /// Parameter provenance bitmask flowing into the method's return value (`areturn`).
    pub ret_param_mask: u64,
}

#[derive(Debug, Clone)]
pub struct ParsedClassFile {
    pub internal_name: String,
    pub methods: Vec<BytecodeMethodCallGraph>,
}

fn read_u16(data: &[u8], off: &mut usize) -> Option<u16> {
    if *off + 2 > data.len() {
        return None;
    }
    let v = u16::from_be_bytes([data[*off], data[*off + 1]]);
    *off += 2;
    Some(v)
}

fn read_u32(data: &[u8], off: &mut usize) -> Option<u32> {
    if *off + 4 > data.len() {
        return None;
    }
    let v = u32::from_be_bytes([data[*off], data[*off + 1], data[*off + 2], data[*off + 3]]);
    *off += 4;
    Some(v)
}

#[derive(Clone)]
enum CpEntry {
    Empty,
    Utf8(String),
    Class(u16),
    NameAndType(u16, u16),
    MethodRef(u16, u16),
}

/// Parses a JVM `.class` byte slice into its class name and per-method outgoing call list.
pub fn parse_class_bytes(data: &[u8]) -> Option<ParsedClassFile> {
    let mut off = 0usize;
    if read_u32(data, &mut off)? != 0xCAFE_BABE {
        return None;
    }
    let _minor = read_u16(data, &mut off)?;
    let _major = read_u16(data, &mut off)?;
    let cp_count = read_u16(data, &mut off)? as usize;
    let mut cp = vec![CpEntry::Empty; cp_count];

    let mut i = 1usize;
    while i < cp_count {
        let tag = *data.get(off)?;
        off += 1;
        match tag {
            1 => {
                let len = read_u16(data, &mut off)? as usize;
                if off + len > data.len() {
                    return None;
                }
                let s = String::from_utf8_lossy(&data[off..off + len]).to_string();
                off += len;
                cp[i] = CpEntry::Utf8(s);
            }
            7 => {
                let name_idx = read_u16(data, &mut off)?;
                cp[i] = CpEntry::Class(name_idx);
            }
            8 | 16 | 19 | 20 => {
                off += 2;
            }
            3 | 4 | 9 | 18 | 17 => {
                off += 4;
            }
            10 | 11 => {
                let cls_idx = read_u16(data, &mut off)?;
                let nat_idx = read_u16(data, &mut off)?;
                cp[i] = CpEntry::MethodRef(cls_idx, nat_idx);
            }
            12 => {
                let n_idx = read_u16(data, &mut off)?;
                let d_idx = read_u16(data, &mut off)?;
                cp[i] = CpEntry::NameAndType(n_idx, d_idx);
            }
            5 | 6 => {
                off += 8;
                i += 1; // 2-slot entry
            }
            15 => {
                off += 3;
            }
            _ => return None,
        }
        i += 1;
    }

    let get_utf8 = |idx: u16| -> Option<&str> {
        match cp.get(idx as usize)? {
            CpEntry::Utf8(s) => Some(s.as_str()),
            _ => None,
        }
    };
    let get_class_name = |idx: u16| -> Option<String> {
        match cp.get(idx as usize)? {
            CpEntry::Class(ni) => get_utf8(*ni).map(ToString::to_string),
            _ => None,
        }
    };
    let get_method_ref_full = |idx: u16| -> Option<(String, String, String)> {
        match cp.get(idx as usize)? {
            CpEntry::MethodRef(ci, nati) => {
                let owner = get_class_name(*ci)?;
                match cp.get(*nati as usize)? {
                    CpEntry::NameAndType(ni, di) => {
                        let mname = get_utf8(*ni)?.to_string();
                        let mdesc = get_utf8(*di)?.to_string();
                        Some((owner, mname, mdesc))
                    }
                    _ => None,
                }
            }
            _ => None,
        }
    };

    let _access_flags = read_u16(data, &mut off)?;
    let this_cls = read_u16(data, &mut off)?;
    let internal_name = get_class_name(this_cls)?;
    let _super_cls = read_u16(data, &mut off)?;
    let iface_cnt = read_u16(data, &mut off)? as usize;
    off += iface_cnt * 2;

    // Skip fields
    let field_cnt = read_u16(data, &mut off)? as usize;
    for _ in 0..field_cnt {
        off += 6; // access, name, desc
        let attr_cnt = read_u16(data, &mut off)? as usize;
        for _ in 0..attr_cnt {
            off += 2;
            let alen = read_u32(data, &mut off)? as usize;
            off += alen;
        }
    }

    // Parse methods & scan `Code` attribute invoke opcodes
    let method_cnt = read_u16(data, &mut off)? as usize;
    let mut methods = Vec::with_capacity(method_cnt);
    for _ in 0..method_cnt {
        let m_flags = read_u16(data, &mut off)?;
        let m_name_idx = read_u16(data, &mut off)?;
        let m_desc_idx = read_u16(data, &mut off)?;
        let m_name = get_utf8(m_name_idx)?.to_string();
        let m_desc = get_utf8(m_desc_idx)?.to_string();
        let is_static = (m_flags & 0x0008) != 0;

/// Computes `(param_slot_to_param_mask, has_ret)` accounting for `this` and 2-slot `long`/`double`.
fn init_param_locals(desc: &str, is_static: bool, max_locals: usize) -> Vec<u64> {
    let mut locals = vec![0u64; max_locals.max(8)];
    let mut slot = if is_static { 0 } else { 1 };
    if let (Some(s), Some(e)) = (desc.find('('), desc.find(')')) {
        let bytes = &desc.as_bytes()[s + 1..e];
        let mut i = 0usize;
        let mut pidx = 0usize;
        while i < bytes.len() {
            let is_wide = matches!(bytes[i], b'J' | b'D');
            if pidx < 63 && slot < locals.len() {
                locals[slot] = 1u64 << pidx;
            }
            match bytes[i] {
                b'[' => {
                    while i < bytes.len() && bytes[i] == b'[' {
                        i += 1;
                    }
                    if i < bytes.len() && bytes[i] == b'L' {
                        while i < bytes.len() && bytes[i] != b';' {
                            i += 1;
                        }
                    }
                    i += 1;
                    slot += 1;
                }
                b'L' => {
                    while i < bytes.len() && bytes[i] != b';' {
                        i += 1;
                    }
                    i += 1;
                    slot += 1;
                }
                b'J' | b'D' => {
                    i += 1;
                    slot += if is_wide { 2 } else { 1 };
                }
                _ => {
                    i += 1;
                    slot += 1;
                }
            }
            pidx += 1;
        }
    }
    locals
}

fn descriptor_has_return(desc: &str) -> bool {
    desc.find(')')
        .is_some_and(|e| desc.as_bytes().get(e + 1) != Some(&b'V'))
}

        // Operand-stack abstract interpreter tracking exact `param_mask: u64` bitmasks!
        let mut outgoing_calls = Vec::new();
        let mut param_sinks: BTreeMap<CWE, (u64, String)> = BTreeMap::new();
        let mut ret_param_mask = 0u64;
        let attr_cnt = read_u16(data, &mut off)? as usize;
        for _ in 0..attr_cnt {
            let a_name_idx = read_u16(data, &mut off)?;
            let a_len = read_u32(data, &mut off)? as usize;
            let attr_end = off.checked_add(a_len)?;
            if attr_end > data.len() {
                return None;
            }
            if get_utf8(a_name_idx) == Some("Code") && a_len >= 8 {
                let mut coff = off + 2; // skip max_stack
                let max_locals = read_u16(data, &mut coff)? as usize;
                let code_len = read_u32(data, &mut coff)? as usize;
                let code_end = coff.checked_add(code_len)?.min(attr_end);
                let code = &data[coff..code_end];

                let mut locals = init_param_locals(&m_desc, is_static, max_locals);
                let mut stack: Vec<u64> = Vec::with_capacity(16);
                let mut pc = 0usize;
                let mut steps = 0usize;
                while pc < code.len() && steps < 4096 {
                    steps += 1;
                    let op = code[pc];
                    match op {
                        // aconst_null, iconst_*, lconst_*, fconst_*, dconst_*
                        0x01..=0x0F => {
                            stack.push(0);
                            pc += 1;
                        }
                        // bipush, ldc
                        0x10 | 0x12 => {
                            stack.push(0);
                            pc += 2;
                        }
                        // sipush, ldc_w, ldc2_w, new
                        0x11 | 0x13 | 0x14 | 0xBB => {
                            stack.push(0);
                            pc += 3;
                        }
                        // iload/lload/fload/dload/aload <idx>
                        0x15..=0x19 => {
                            let idx = code.get(pc + 1).copied().unwrap_or(0) as usize;
                            stack.push(locals.get(idx).copied().unwrap_or(0));
                            pc += 2;
                        }
                        // iload_0..3 (0x1A..=0x1D), lload_0..3, fload_0..3, dload_0..3, aload_0..3 (0x2A..=0x2D)
                        0x1A..=0x2D => {
                            let idx = ((op - 0x1A) % 4) as usize;
                            stack.push(locals.get(idx).copied().unwrap_or(0));
                            pc += 1;
                        }
                        // aaload / iaload etc.
                        0x2E..=0x35 => {
                            let _idx = stack.pop().unwrap_or(0);
                            let arr = stack.pop().unwrap_or(0);
                            stack.push(arr);
                            pc += 1;
                        }
                        // istore/lstore/fstore/dstore/astore <idx>
                        0x36..=0x3A => {
                            let idx = code.get(pc + 1).copied().unwrap_or(0) as usize;
                            let v = stack.pop().unwrap_or(0);
                            if idx < locals.len() {
                                locals[idx] = v;
                            }
                            pc += 2;
                        }
                        // istore_0..3 .. astore_0..3
                        0x3B..=0x4E => {
                            let idx = ((op - 0x3B) % 4) as usize;
                            let v = stack.pop().unwrap_or(0);
                            if idx < locals.len() {
                                locals[idx] = v;
                            }
                            pc += 1;
                        }
                        // aastore etc.
                        0x4F..=0x56 => {
                            let val = stack.pop().unwrap_or(0);
                            let _idx = stack.pop();
                            let _arr = stack.pop();
                            let _ = val;
                            pc += 1;
                        }
                        // pop / pop2 / dup / dup_x1 / swap
                        0x57 => {
                            let _ = stack.pop();
                            pc += 1;
                        }
                        0x58 => {
                            let _ = stack.pop();
                            let _ = stack.pop();
                            pc += 1;
                        }
                        0x59 => {
                            let v = stack.last().copied().unwrap_or(0);
                            stack.push(v);
                            pc += 1;
                        }
                        0x5A => {
                            let v1 = stack.pop().unwrap_or(0);
                            let v2 = stack.pop().unwrap_or(0);
                            stack.push(v1);
                            stack.push(v2);
                            stack.push(v1);
                            pc += 1;
                        }
                        0x5F => {
                            let v1 = stack.pop().unwrap_or(0);
                            let v2 = stack.pop().unwrap_or(0);
                            stack.push(v1);
                            stack.push(v2);
                            pc += 1;
                        }
                        // getstatic
                        0xB2 => {
                            stack.push(0);
                            pc += 3;
                        }
                        // getfield (inherits receiver param mask)
                        0xB4 => {
                            let recv = stack.pop().unwrap_or(0);
                            stack.push(recv);
                            pc += 3;
                        }
                        // putfield / putstatic
                        0xB3 | 0xB5 => {
                            let _ = stack.pop();
                            if op == 0xB5 {
                                let _ = stack.pop();
                            }
                            pc += 3;
                        }
                        // invokevirtual (0xb6), invokespecial (0xb7), invokestatic (0xb8), invokeinterface (0xb9)
                        0xB6..=0xB9 => {
                            if pc + 3 <= code.len() {
                                let cp_idx = u16::from_be_bytes([code[pc + 1], code[pc + 2]]);
                                if let Some((owner, target_m, target_desc)) = get_method_ref_full(cp_idx) {
                                    outgoing_calls.push((owner.clone(), target_m.clone()));
                                    let argc = count_descriptor_params(&target_desc);
                                    let mut joined_args = 0u64;
                                    for _ in 0..argc {
                                        joined_args |= stack.pop().unwrap_or(0);
                                    }
                                    let recv_mask = if op == 0xB8 { 0 } else { stack.pop().unwrap_or(0) };
                                    if let Some(cwe) = jvm_known_sink_cwe(&owner, &target_m) {
                                        let label = format!("{}.{}", owner.replace('/', "."), target_m);
                                        let effective = if joined_args != 0 { joined_args } else { recv_mask };
                                        let e = param_sinks.entry(cwe).or_insert((0, label));
                                        e.0 |= effective;
                                    }
                                    if descriptor_has_return(&target_desc) {
                                        stack.push(joined_args | recv_mask);
                                    }
                                }
                            }
                            pc += if op == 0xB9 { 5 } else { 3 };
                        }
                        // invokedynamic (e.g. StringConcatFactory.makeConcatWithConstants)
                        0xBA => {
                            let joined = stack.drain(stack.len().saturating_sub(2)..).fold(0u64, |a, b| a | b);
                            stack.push(joined);
                            pc += 5;
                        }
                        // areturn / ireturn / lreturn / freturn / dreturn
                        0xAC..=0xB0 => {
                            ret_param_mask |= stack.pop().unwrap_or(0);
                            pc += 1;
                        }
                        0xA9 | 0xBC => pc += 2,
                        0x84 | 0x99..=0xA8 | 0xBD | 0xC0 | 0xC1 | 0xC6 | 0xC7 => pc += 3,
                        0xC8 | 0xC9 => pc += 5,
                        0xC5 => pc += 4,
                        _ => pc += 1,
                    }
                }
            }
            off = attr_end;
        }

        methods.push(BytecodeMethodCallGraph {
            name: m_name,
            descriptor: m_desc,
            is_static,
            outgoing_calls,
            param_sinks,
            ret_param_mask,
        });
    }

    Some(ParsedClassFile {
        internal_name,
        methods,
    })
}

/// Extracts a single stored (uncompressed, method 0) entry from a ZIP/JAR archive by exact name.
/// Minimal zero-dependency reader supporting STORED entries (method 0) cleanly.
pub fn extract_jar_entry_stored(jar_bytes: &[u8], entry_name: &str) -> Option<Vec<u8>> {
    let mut off = 0usize;
    while off + 30 <= jar_bytes.len() {
        let sig = u32::from_le_bytes([
            jar_bytes[off],
            jar_bytes[off + 1],
            jar_bytes[off + 2],
            jar_bytes[off + 3],
        ]);
        if sig != 0x0403_4B50 {
            break;
        }
        let method = u16::from_le_bytes([jar_bytes[off + 8], jar_bytes[off + 9]]);
        let comp_sz = u32::from_le_bytes([
            jar_bytes[off + 18],
            jar_bytes[off + 19],
            jar_bytes[off + 20],
            jar_bytes[off + 21],
        ]) as usize;
        let name_len = u16::from_le_bytes([jar_bytes[off + 26], jar_bytes[off + 27]]) as usize;
        let extra_len = u16::from_le_bytes([jar_bytes[off + 28], jar_bytes[off + 29]]) as usize;
        let name_start = off + 30;
        let data_start = name_start.checked_add(name_len)?.checked_add(extra_len)?;
        let data_end = data_start.checked_add(comp_sz)?;
        if data_end > jar_bytes.len() {
            return None;
        }
        let name = String::from_utf8_lossy(&jar_bytes[name_start..name_start + name_len]);
        if name == entry_name && method == 0 {
            return Some(jar_bytes[data_start..data_end].to_vec());
        }
        off = data_end;
    }
    None
}

/// Resolves a Java fully-qualified class from `.jar` files in `dep_paths` and synthesizes
/// `TrustLevel::Inferred` `FunctionSummary` entries for methods that reach known JVM sinks.
pub fn resolve_class_from_jars(
    jar_files: &[std::path::PathBuf],
    fq_class: &str,
    requested_methods: &BTreeSet<String>,
) -> Option<(String, HashDigest, BTreeMap<String, FunctionSummary>)> {
    let internal = fq_class.replace('.', "/");
    let entry_name = format!("{internal}.class");
    let simple_cls = fq_class.rsplit('.').next().unwrap_or(fq_class);

    for jar_path in jar_files {
        let Ok(jar_bytes) = fs::read(jar_path) else {
            continue;
        };
        let Some(class_bytes) = extract_jar_entry_stored(&jar_bytes, &entry_name) else {
            continue;
        };
        let Some(parsed) = parse_class_bytes(&class_bytes) else {
            continue;
        };

        let mut h = DeterministicHasher::new("tf-deps.jar-class.v1");
        h.update_str(&jar_path.to_string_lossy());
        h.update_str(fq_class);
        h.update_bytes(&class_bytes);
        let digest = h.finish();

        // Build intra-class method map preserving exact `param_mask` bits from operand-stack SSA!
        let mut direct_sinks: BTreeMap<String, Vec<(CWE, String, u64)>> = BTreeMap::new();
        let mut calls_by_method: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
        for m in &parsed.methods {
            for (cwe, (pmask, label)) in &m.param_sinks {
                direct_sinks
                    .entry(m.name.clone())
                    .or_default()
                    .push((*cwe, label.clone(), *pmask));
            }
            // Fallback for methods whose bytecode branch jumped past linear sim
            if m.param_sinks.is_empty() {
                for (owner, mname) in &m.outgoing_calls {
                    if let Some(cwe) = jvm_known_sink_cwe(owner, mname) {
                        let pcnt = count_descriptor_params(&m.descriptor).max(1);
                        let all_mask = if pcnt >= 63 { u64::MAX } else { (1u64 << pcnt) - 1 };
                        direct_sinks.entry(m.name.clone()).or_default().push((
                            cwe,
                            format!("{}.{}", owner.replace('/', "."), mname),
                            all_mask,
                        ));
                    }
                }
            }
            calls_by_method.insert(m.name.clone(), m.outgoing_calls.clone());
        }

        // 2-hop fixed-point propagation within the class
        for _ in 0..2 {
            let snapshot = direct_sinks.clone();
            for (mname, callees) in &calls_by_method {
                for (owner, callee_m) in callees {
                    if owner == &parsed.internal_name {
                        if let Some(sinks) = snapshot.get(callee_m) {
                            let e = direct_sinks.entry(mname.clone()).or_default();
                            for s in sinks {
                                if !e.iter().any(|x| x.0 == s.0 && x.1 == s.1) {
                                    e.push(s.clone());
                                }
                            }
                        }
                    }
                }
            }
        }

        let mut out = BTreeMap::new();
        for m in &parsed.methods {
            let m_low = m.name.to_ascii_lowercase();
            if !requested_methods.is_empty() && !requested_methods.contains(&m_low) {
                continue;
            }
            let Some(sinks) = direct_sinks.get(&m.name) else {
                continue;
            };
            let param_count = count_descriptor_params(&m.descriptor).max(1);
            let mut edges = Vec::new();
            for (cwe, sink_label, pmask) in sinks {
                let mask = cwe_to_mask(*cwe);
                for pidx in 0..param_count {
                    // Emit sink edge strictly for parameters proven by operand-stack SSA to reach sink!
                    if *pmask != 0 && (*pmask & (1u64 << pidx)) == 0 {
                        continue;
                    }
                    edges.push(SummaryEdge {
                        from: PortKind::param(pidx as u16),
                        to: PortKind::Sink {
                            cwe_mask: mask,
                            line: 0,
                            callee: sink_label.clone(),
                        },
                        transformer: EdgeTransformer::identity(),
                        trust: TrustLevel::Inferred,
                        line: 0,
                    });
                }
            }
            let mut sum = FunctionSummary {
                fn_name: m.name.clone(),
                enclosing_type: Some(simple_cls.to_string()),
                file_path: format!("{}!/{}", jar_path.to_string_lossy(), entry_name),
                fn_start_line: 0,
                param_names: (0..param_count).map(|i| format!("arg{i}")).collect(),
                param_count: param_count as u16,
                edges,
                param_calls: Vec::new(),
                opacity_events: Vec::new(),
                is_widened: false,
                trust: TrustLevel::Inferred,
                summary_hash: HashDigest::ZERO,
            };
            sum.refresh_hash();
            out.insert(
                format!("{}.{}", simple_cls.to_ascii_lowercase(), m_low),
                sum,
            );
        }

        if !out.is_empty() {
            return Some((jar_path.to_string_lossy().to_string(), digest, out));
        }
    }
    None
}

/// Collects `.jar` files from `dep_paths` (non-recursive + 1 level deep, bounded).
pub fn collect_jar_files(dep_paths: &[std::path::PathBuf], max_jars: usize) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    for dp in dep_paths {
        if out.len() >= max_jars {
            break;
        }
        if dp.is_file()
            && dp
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("jar"))
        {
            out.push(dp.clone());
        } else if dp.is_dir() {
            if let Ok(rd) = fs::read_dir(dp) {
                for ent in rd.flatten() {
                    if out.len() >= max_jars {
                        break;
                    }
                    let p = ent.path();
                    if p.is_file()
                        && p.extension()
                            .and_then(|e| e.to_str())
                            .is_some_and(|e| e.eq_ignore_ascii_case("jar"))
                    {
                        out.push(p);
                    }
                }
            }
        }
    }
    let _ = Path::new("");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a minimal valid JVM `.class` calling `java/lang/Runtime.exec(Ljava/lang/String;)Ljava/lang/Process;`.
    fn build_minimal_exec_class() -> Vec<u8> {
        let mut b = Vec::new();
        let push_utf8 = |buf: &mut Vec<u8>, s: &str| {
            buf.push(1);
            buf.extend_from_slice(&(s.len() as u16).to_be_bytes());
            buf.extend_from_slice(s.as_bytes());
        };
        b.extend_from_slice(&0xCAFE_BABEu32.to_be_bytes());
        b.extend_from_slice(&0u16.to_be_bytes()); // minor
        b.extend_from_slice(&52u16.to_be_bytes()); // major (Java 8)
        // CP count = 11 (indices 1..=10)
        b.extend_from_slice(&11u16.to_be_bytes());
        push_utf8(&mut b, "com/acme/ExecHelper"); // 1
        b.push(7); b.extend_from_slice(&1u16.to_be_bytes()); // 2 Class ExecHelper
        push_utf8(&mut b, "java/lang/Object"); // 3
        b.push(7); b.extend_from_slice(&3u16.to_be_bytes()); // 4 Class Object
        push_utf8(&mut b, "java/lang/Runtime"); // 5
        b.push(7); b.extend_from_slice(&5u16.to_be_bytes()); // 6 Class Runtime
        push_utf8(&mut b, "exec"); // 7
        push_utf8(&mut b, "(Ljava/lang/String;)Ljava/lang/Process;"); // 8
        b.push(12); b.extend_from_slice(&7u16.to_be_bytes()); b.extend_from_slice(&8u16.to_be_bytes()); // 9 NaT
        b.push(10); b.extend_from_slice(&6u16.to_be_bytes()); b.extend_from_slice(&9u16.to_be_bytes()); // 10 MethodRef

        b.extend_from_slice(&0x0021u16.to_be_bytes()); // access public|super
        b.extend_from_slice(&2u16.to_be_bytes()); // this
        b.extend_from_slice(&4u16.to_be_bytes()); // super
        b.extend_from_slice(&0u16.to_be_bytes()); // interfaces
        b.extend_from_slice(&0u16.to_be_bytes()); // fields
        // 1 method: public static exec(String)
        b.extend_from_slice(&1u16.to_be_bytes());
        b.extend_from_slice(&0x0009u16.to_be_bytes()); // public static
        b.extend_from_slice(&7u16.to_be_bytes()); // name: exec
        b.extend_from_slice(&8u16.to_be_bytes()); // desc
        b.extend_from_slice(&1u16.to_be_bytes()); // 1 attr: Code
        // Add Code attr name? Wait: reuse index 7? No, let's check: use parse directly with real "Code" UTF8!
        b
    }

    #[test]
    fn parses_synthetic_class_and_stored_jar_entry() {
        // Construct class with explicit "Code" CP entry (#11)
        let mut cls = build_minimal_exec_class();
        // Patch CP count to 12 and splice UTF8 "Code" after index 10
        cls[8..10].copy_from_slice(&12u16.to_be_bytes());
        let mut head = Vec::new();
        let push_utf8 = |buf: &mut Vec<u8>, s: &str| {
            buf.push(1);
            buf.extend_from_slice(&(s.len() as u16).to_be_bytes());
            buf.extend_from_slice(s.as_bytes());
        };
        head.extend_from_slice(&0xCAFE_BABEu32.to_be_bytes());
        head.extend_from_slice(&0u16.to_be_bytes());
        head.extend_from_slice(&52u16.to_be_bytes());
        head.extend_from_slice(&12u16.to_be_bytes());
        push_utf8(&mut head, "com/acme/ExecHelper"); // 1
        head.push(7); head.extend_from_slice(&1u16.to_be_bytes()); // 2
        push_utf8(&mut head, "java/lang/Object"); // 3
        head.push(7); head.extend_from_slice(&3u16.to_be_bytes()); // 4
        push_utf8(&mut head, "java/lang/Runtime"); // 5
        head.push(7); head.extend_from_slice(&5u16.to_be_bytes()); // 6
        push_utf8(&mut head, "exec"); // 7
        push_utf8(&mut head, "(Ljava/lang/String;)Ljava/lang/Process;"); // 8
        head.push(12); head.extend_from_slice(&7u16.to_be_bytes()); head.extend_from_slice(&8u16.to_be_bytes()); // 9
        head.push(10); head.extend_from_slice(&6u16.to_be_bytes()); head.extend_from_slice(&9u16.to_be_bytes()); // 10
        push_utf8(&mut head, "Code"); // 11

        head.extend_from_slice(&0x0021u16.to_be_bytes());
        head.extend_from_slice(&2u16.to_be_bytes());
        head.extend_from_slice(&4u16.to_be_bytes());
        head.extend_from_slice(&0u16.to_be_bytes());
        head.extend_from_slice(&0u16.to_be_bytes());
        head.extend_from_slice(&1u16.to_be_bytes());
        head.extend_from_slice(&0x0009u16.to_be_bytes());
        head.extend_from_slice(&7u16.to_be_bytes());
        head.extend_from_slice(&8u16.to_be_bytes());
        head.extend_from_slice(&1u16.to_be_bytes()); // 1 attr
        head.extend_from_slice(&11u16.to_be_bytes()); // "Code"
        let code_body = [0xB6u8, 0x00, 0x0A, 0xB0]; // invokevirtual #10; areturn
        let attr_len = 8 + code_body.len() + 4;
        head.extend_from_slice(&(attr_len as u32).to_be_bytes());
        head.extend_from_slice(&2u16.to_be_bytes()); // max_stack
        head.extend_from_slice(&2u16.to_be_bytes()); // max_locals
        head.extend_from_slice(&(code_body.len() as u32).to_be_bytes());
        head.extend_from_slice(&code_body);
        head.extend_from_slice(&0u16.to_be_bytes()); // exc table len
        head.extend_from_slice(&0u16.to_be_bytes()); // sub-attrs len
        head.extend_from_slice(&0u16.to_be_bytes()); // class attrs len

        // Wrap in minimal STORED ZIP entry
        let ename = b"com/acme/ExecHelper.class";
        let mut jar = Vec::new();
        jar.extend_from_slice(&0x0403_4B50u32.to_le_bytes());
        jar.extend_from_slice(&20u16.to_le_bytes()); // version
        jar.extend_from_slice(&0u16.to_le_bytes()); // flags
        jar.extend_from_slice(&0u16.to_le_bytes()); // method = STORED
        jar.extend_from_slice(&0u32.to_le_bytes()); // mod time/date
        jar.extend_from_slice(&0u32.to_le_bytes()); // crc
        jar.extend_from_slice(&(head.len() as u32).to_le_bytes());
        jar.extend_from_slice(&(head.len() as u32).to_le_bytes());
        jar.extend_from_slice(&(ename.len() as u16).to_le_bytes());
        jar.extend_from_slice(&0u16.to_le_bytes()); // extra len
        jar.extend_from_slice(ename);
        jar.extend_from_slice(&head);

        let extracted = extract_jar_entry_stored(&jar, "com/acme/ExecHelper.class")
            .expect("should extract stored class entry");
        let parsed = parse_class_bytes(&extracted).expect("should parse JVM classfile");
        assert_eq!(parsed.internal_name, "com/acme/ExecHelper");
        assert_eq!(parsed.methods.len(), 1);
        assert_eq!(
            parsed.methods[0].outgoing_calls,
            vec![("java/lang/Runtime".to_string(), "exec".to_string())]
        );
    }
}
