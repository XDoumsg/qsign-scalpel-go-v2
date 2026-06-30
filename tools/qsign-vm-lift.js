#!/usr/bin/env node

const fs = require("fs");
const path = require("path");

const input = process.argv[2] || "/tmp/qsign-vmtrace-mem.jsonl";
const outDir = process.argv[3] || "/tmp";

function usage() {
  console.error("usage: node tools/qsign-vm-lift.js <trace.jsonl> [out-dir]");
  process.exit(2);
}

if (!input) usage();

function parseHex(value) {
  if (!value) return 0n;
  return BigInt(value);
}

function hex(value, width = 0) {
  const text = BigInt(value).toString(16);
  return "0x" + (width ? text.padStart(width, "0") : text);
}

function hex32(value) {
  return hex(BigInt.asUintN(32, BigInt(value)), 8);
}

function u32le(buf, off) {
  return buf.length >= off + 4 ? buf.readUInt32LE(off) : 0;
}

function u64le(buf, off) {
  return buf.length >= off + 8 ? buf.readBigUInt64LE(off) : 0n;
}

function ascii(buf) {
  return buf
    .toString("latin1")
    .replace(/\0+$/g, "")
    .replace(/[^\x20-\x7e]/g, ".");
}

function printableStrings(buf, minLen = 4) {
  const out = [];
  let start = -1;
  for (let i = 0; i <= buf.length; i++) {
    const c = i < buf.length ? buf[i] : 0;
    const ok = c >= 0x20 && c <= 0x7e;
    if (ok && start < 0) start = i;
    if ((!ok || i === buf.length) && start >= 0) {
      if (i - start >= minLen) out.push(buf.subarray(start, i).toString("latin1"));
      start = -1;
    }
  }
  return [...new Set(out)];
}

function shortAsciiFromU32(v) {
  const b = Buffer.alloc(4);
  b.writeUInt32LE(v >>> 0, 0);
  return ascii(b).replace(/\./g, "");
}

function readRows(file) {
  return fs
    .readFileSync(file, "utf8")
    .split(/\n/)
    .filter(Boolean)
    .map((line, idx) => {
      try {
        return JSON.parse(line);
      } catch (err) {
        throw new Error(`${file}:${idx + 1}: ${err.message}`);
      }
    });
}

function recordFromRow(row) {
  const mem = row.mem && row.mem.ctx488;
  if (!mem) return null;
  const buf = Buffer.from(mem, "hex");
  if (buf.length < 16) return null;
  const q0 = u64le(buf, 0);
  const tag = u32le(buf, 8);
  const a = u32le(buf, 12);
  const b = u32le(buf, 16);
  const c = u32le(buf, 20);
  const d = u32le(buf, 24);
  const e = u32le(buf, 28);
  const ptr = row.derived && row.derived.ctx488_ptr;
  if (!ptr || ptr === "0x552") return null;
  return {
    ptr,
    firstSeq: row.seq,
    firstOpcode: row.current,
    handler: hex(q0),
    tag,
    a,
    b,
    c,
    d,
    e,
    text: ascii(buf),
    strings: printableStrings(buf),
    raw: mem,
  };
}

function recordsFromRefs(row) {
  const out = [];
  const mem = row.mem || {};
  for (const [key, value] of Object.entries(mem)) {
    const m = key.match(/^ctx488_ref_0x[0-9a-f]+_(0x[0-9a-f]+)$/);
    if (!m) continue;
    const buf = Buffer.from(value, "hex");
    if (buf.length < 16) continue;
    out.push({
      ptr: m[1],
      firstSeq: row.seq,
      firstOpcode: row.current,
      handler: hex(u64le(buf, 0)),
      tag: u32le(buf, 8),
      a: u32le(buf, 12),
      b: u32le(buf, 16),
      c: u32le(buf, 20),
      d: u32le(buf, 24),
      e: u32le(buf, 28),
      text: ascii(buf),
      strings: printableStrings(buf),
      raw: value,
    });
  }
  return out;
}

function describeRecord(rec) {
  if (!rec) return "record=<none>";
  const parts = [
    `rec=${rec.ptr}`,
    `handler=${rec.handler}`,
    `type=${hex32(rec.tag)}`,
  ];
  if (rec.a) parts.push(`a=${hex32(rec.a)}${shortAsciiFromU32(rec.a) ? `(${shortAsciiFromU32(rec.a)})` : ""}`);
  if (rec.b) parts.push(`b=${hex32(rec.b)}`);
  if (rec.d) parts.push(`d=${hex32(rec.d)}${shortAsciiFromU32(rec.d) ? `(${shortAsciiFromU32(rec.d)})` : ""}`);
  if (rec.e) parts.push(`e=${hex32(rec.e)}${shortAsciiFromU32(rec.e) ? `(${shortAsciiFromU32(rec.e)})` : ""}`);
  const visible = rec.text.replace(/\.+/g, ".").replace(/^\.+|\.+$/g, "");
  if (visible) parts.push(`ascii=${JSON.stringify(visible)}`);
  if (rec.strings && rec.strings.length) parts.push(`strings=${JSON.stringify(rec.strings)}`);
  return parts.join(" ");
}

function inlineAscii(...values) {
  let out = "";
  for (const value of values) {
    if (!value) continue;
    const b = Buffer.alloc(4);
    b.writeUInt32LE(value >>> 0, 0);
    out += b.toString("latin1").replace(/\0/g, "");
  }
  return out.replace(/[^\x20-\x7e]/g, ".");
}

function exprForRecord(records, ptr, seen = new Set()) {
  const rec = records.get(ptr);
  if (!rec) return ptr || "?";
  if (seen.has(ptr)) return `<cycle:${ptr}>`;
  const nextSeen = new Set(seen);
  nextSeen.add(ptr);

  const ref = (value) => {
    const key = hex(value);
    return records.has(key) ? exprForRecord(records, key, nextSeen) : key;
  };

  switch (rec.tag) {
    case 0x0b:
      return `const(${hex32(rec.a)})`;
    case 0x0c:
      return `slice(${ref(rec.b)}, ${rec.d}${rec.a ? `, flag=${rec.a}` : ""})`;
    case 0x0d: {
      const prefix = inlineAscii(rec.a, rec.c);
      const target = records.has(hex(rec.d)) ? ref(rec.d) : hex32(rec.d);
      return `field(${JSON.stringify(prefix)}, ${rec.b}, ${target})`;
    }
    case 0x0e: {
      const suffix = inlineAscii(rec.d, rec.e);
      return `imm(${hex32(rec.a)}, ${ref(rec.b)}${suffix ? `, ${JSON.stringify(suffix)}` : ""})`;
    }
    case 0x0f: {
      const left = inlineAscii(rec.a);
      const mid = rec.b ? ref(rec.b) : "";
      const right = inlineAscii(rec.d, rec.e);
      const pieces = [left ? JSON.stringify(left) : "", mid, right ? JSON.stringify(right) : ""].filter(Boolean);
      return `cat(${pieces.join(", ")})`;
    }
    default:
      return `record(type=${hex32(rec.tag)}, ${describeRecord(rec)})`;
  }
}

function ctx(row, key) {
  return row.ctx && row.ctx[key] ? parseHex(row.ctx[key]) : 0n;
}

function diffText(diff) {
  if (!diff) return "";
  return Object.entries(diff)
    .map(([key, pair]) => `${key}:${pair[0]}->${pair[1]}`)
    .join(" ");
}

function semantic(prev, cur, rec) {
  const diff = cur.diff || {};
  const writes = Object.keys(diff);
  if (writes.includes("0x198")) {
    const [oldText, newText] = diff["0x198"];
    const oldValue = parseHex(oldText);
    const newValue = parseHex(newText);
    if (newValue === 0n) return `idx = 0`;
    if (newValue === oldValue + 1n) return `idx++ (${oldText}->${newText})`;
    return `idx = ${newText}`;
  }
  if (writes.includes("0x10")) {
    const [oldText, newText] = diff["0x10"];
    const oldValue = parseHex(oldText);
    const newValue = parseHex(newText);
    if ((newValue & 0xffffffffn) === (oldValue & 0xffffffffn)) {
      return `acc = (${hex(newValue >> 32n)} << 32) | ${hex(oldValue & 0xffffffffn)}`;
    }
    return `acc = ${newText}`;
  }
  if (writes.includes("0x488") || writes.includes("0x484")) {
    const from = diff["0x488"] ? diff["0x488"][0] : prev.derived && prev.derived.ctx488_ptr;
    const to = diff["0x488"] ? diff["0x488"][1] : cur.derived && cur.derived.ctx488_ptr;
    const kind = prev.current.match(/^0x0000000[0-5]$/) ? "select/load" : "ptr";
    return `${kind} ${from || "?"} -> ${to || "?"}${rec ? ` ; ${describeRecord(rec)}` : ""}`;
  }
  if (prev.current === "0xffffffff") return `dispatch/sentinel -> ${prev.next}`;
  if (prev.next === prev.current) return "self-loop";
  return `branch ${prev.current} -> ${prev.next}`;
}

function compactStates(rows) {
  const states = [];
  for (const row of rows) {
    if (states[states.length - 1] !== row.current) states.push(row.current);
  }
  return states;
}

function mergeDiffs(rows, start, endExclusive) {
  const out = new Map();
  for (let i = start; i < endExclusive && i < rows.length; i++) {
    for (const [key, pair] of Object.entries(rows[i].diff || {})) {
      if (!out.has(key)) out.set(key, [pair[0], pair[1]]);
      else out.get(key)[1] = pair[1];
    }
  }
  return Object.fromEntries(out);
}

function vmOpName(rec) {
  if (!rec) return "unknown";
  switch (rec.tag) {
    case 0x00:
    case 0x02:
    case 0x03:
      return `small_${rec.tag}`;
    case 0x0b:
      return "const";
    case 0x0c:
      return "slice";
    case 0x0d:
      return "field";
    case 0x0e:
      return "imm";
    case 0x0f:
      return "cat";
    default:
      return `type_${hex32(rec.tag)}`;
  }
}

function restoreVmInstructions(rows, records) {
  const insns = [];
  let start = 0;
  while (start < rows.length) {
    const ptr = rows[start].derived && rows[start].derived.ctx488_ptr;
    if (!ptr) {
      start++;
      continue;
    }
    let end = start + 1;
    while (end < rows.length && rows[end].derived && rows[end].derived.ctx488_ptr === ptr) end++;

    const rec = records.get(ptr);
    const group = rows.slice(start, end);
    const states = compactStates(group);
    const diffs = mergeDiffs(rows, start + 1, Math.min(end + 1, rows.length));
    const nextPtr = end < rows.length && rows[end].derived ? rows[end].derived.ctx488_ptr : null;
    const exit = rows[end - 1];
    const strings = rec && rec.strings ? rec.strings : [];
    const expr = rec ? exprForRecord(records, ptr) : "";
    const writes = Object.keys(diffs);
    const effects = [];
    if (writes.includes("0x10")) effects.push(`acc ${diffs["0x10"][0]} -> ${diffs["0x10"][1]}`);
    if (writes.includes("0x198")) effects.push(`idx ${diffs["0x198"][0]} -> ${diffs["0x198"][1]}`);
    if (writes.includes("0x488")) effects.push(`vmip ${diffs["0x488"][0]} -> ${diffs["0x488"][1]}`);
    if (writes.includes("0x484")) effects.push(`rawip ${diffs["0x484"][0]} -> ${diffs["0x484"][1]}`);

    insns.push({
      index: insns.length,
      seqStart: rows[start].seq,
      seqEnd: rows[end - 1].seq,
      vmPc: ptr,
      nextVmPc: nextPtr,
      op: vmOpName(rec),
      type: rec ? hex32(rec.tag) : null,
      handler: rec ? rec.handler : null,
      expr,
      strings,
      states,
      exitState: exit.current,
      exitNext: exit.next,
      effects,
      diffs,
      raw: rec ? rec.raw : null,
    });
    start = end;
  }
  return insns;
}

function main() {
  const rows = readRows(input);
  fs.mkdirSync(outDir, { recursive: true });

  const records = new Map();
  for (const row of rows) {
    const rec = recordFromRow(row);
    if (rec && !records.has(rec.ptr)) records.set(rec.ptr, rec);
    for (const ref of recordsFromRefs(row)) {
      if (!records.has(ref.ptr)) records.set(ref.ptr, ref);
    }
  }

  const stats = new Map();
  const stream = [];
  for (let i = 0; i + 1 < rows.length; i++) {
    const prev = rows[i];
    const cur = rows[i + 1];
    const ptrBefore = prev.derived && prev.derived.ctx488_ptr;
    const ptrAfter = cur.derived && cur.derived.ctx488_ptr;
    const rec = ptrBefore ? records.get(ptrBefore) : null;
    const sem = semantic(prev, cur, rec);
    const item = stats.get(prev.current) || {
      count: 0,
      writes: new Map(),
      next: new Map(),
      examples: [],
    };
    item.count++;
    item.next.set(prev.next, (item.next.get(prev.next) || 0) + 1);
    for (const key of Object.keys(cur.diff || {})) {
      item.writes.set(key, (item.writes.get(key) || 0) + 1);
    }
    if (item.examples.length < 4 && (cur.diff || rec || /idx|acc|select|ptr/.test(sem))) {
      item.examples.push({
        seq: prev.seq,
        next: prev.next,
        ptrBefore,
        ptrAfter,
        sem,
        diff: cur.diff || null,
      });
    }
    stats.set(prev.current, item);
    if (cur.diff || rec) {
      stream.push({
        seq: prev.seq,
        opcode: prev.current,
        next: prev.next,
        ptrBefore,
        ptrAfter,
        semantic: sem,
        diff: cur.diff || null,
      });
    }
  }

  const base = path.join(outDir, path.basename(input).replace(/\.jsonl$/, ""));
  const recordsPath = `${base}.records.txt`;
  const exprPath = `${base}.expr.txt`;
  const vmInsnPath = `${base}.vminsns.txt`;
  const vmInsnJSONPath = `${base}.vminsns.jsonl`;
  const segmentPath = `${base}.segment.txt`;
  const streamPath = `${base}.pseudo.txt`;
  const statsPath = `${base}.opcodes.txt`;

  const recordLines = [];
  recordLines.push(`# operand records from ${input}`);
  recordLines.push(`# count=${records.size}`);
  for (const rec of [...records.values()].sort((a, b) => parseInt(a.ptr) - parseInt(b.ptr))) {
    recordLines.push(
      `${String(rec.firstSeq).padStart(6)} ${describeRecord(rec)} raw=${rec.raw}`,
    );
  }
  fs.writeFileSync(recordsPath, recordLines.join("\n") + "\n");

  const exprLines = [];
  exprLines.push(`# recursive record expressions from ${input}`);
  exprLines.push(`# heuristic names: type 0x0b=const, 0x0c=slice, 0x0d=field/ref, 0x0e=imm/ref, 0x0f=cat`);
  for (const rec of [...records.values()].sort((a, b) => Number(parseHex(a.ptr) - parseHex(b.ptr)))) {
    exprLines.push(`${String(rec.firstSeq).padStart(6)} ${rec.ptr} type=${hex32(rec.tag)} ${exprForRecord(records, rec.ptr)}`);
  }
  fs.writeFileSync(exprPath, exprLines.join("\n") + "\n");

  const vmInsns = restoreVmInstructions(rows, records);
  const vmInsnLines = [];
  vmInsnLines.push(`# restored VM instructions from ${input}`);
  vmInsnLines.push(`# one line = one ctx488/vm_pc interval, dispatcher states folded`);
  for (const insn of vmInsns) {
    const states = insn.states.length > 14
      ? `${insn.states.slice(0, 12).join(" -> ")} -> ... -> ${insn.states[insn.states.length - 1]}`
      : insn.states.join(" -> ");
    const parts = [
      `${String(insn.index).padStart(5)} seq=${insn.seqStart}-${insn.seqEnd}`,
      `pc=${insn.vmPc}`,
      `next=${insn.nextVmPc || "?"}`,
      `op=${insn.op}`,
    ];
    if (insn.type) parts.push(`type=${insn.type}`);
    if (insn.handler) parts.push(`handler=${insn.handler}`);
    if (insn.expr) parts.push(`expr=${insn.expr}`);
    if (insn.strings.length) parts.push(`strings=${JSON.stringify(insn.strings)}`);
    if (insn.effects.length) parts.push(`effects=${JSON.stringify(insn.effects)}`);
    parts.push(`states=${states}`);
    parts.push(`exit=${insn.exitState}->${insn.exitNext}`);
    vmInsnLines.push(parts.join(" | "));
  }
  fs.writeFileSync(vmInsnPath, vmInsnLines.join("\n") + "\n");
  fs.writeFileSync(vmInsnJSONPath, vmInsns.map((insn) => JSON.stringify(insn)).join("\n") + "\n");

  const segmentLines = [];
  segmentLines.push(`# restored VM segment from ${input}`);
  segmentLines.push(`# only records with context writes, operand records, or printable strings are shown`);
  for (const s of stream) {
    const rec = s.ptrBefore ? records.get(s.ptrBefore) : null;
    const expr = rec ? exprForRecord(records, rec.ptr) : "";
    const strings = rec && rec.strings && rec.strings.length ? ` strings=${JSON.stringify(rec.strings)}` : "";
    segmentLines.push(
      `${String(s.seq).padStart(6)} ${s.opcode} -> ${s.next} ptr ${s.ptrBefore || "?"} => ${s.ptrAfter || "?"} :: ${s.semantic}${expr ? ` :: expr=${expr}` : ""}${strings}`,
    );
  }
  fs.writeFileSync(segmentPath, segmentLines.join("\n") + "\n");

  const streamLines = [];
  streamLines.push(`# shifted pseudo VM stream from ${input}`);
  streamLines.push(`# diff is attributed to previous opcode`);
  for (const s of stream) {
    streamLines.push(
      `${String(s.seq).padStart(6)} ${s.opcode} -> ${s.next} ptr ${s.ptrBefore || "?"} => ${s.ptrAfter || "?"} :: ${s.semantic}${s.diff ? ` :: ${diffText(s.diff)}` : ""}`,
    );
  }
  fs.writeFileSync(streamPath, streamLines.join("\n") + "\n");

  const statLines = [];
  statLines.push(`# VM opcode summary from ${input}`);
  for (const [opcode, item] of [...stats.entries()].sort((a, b) => b[1].count - a[1].count)) {
    const writes = [...item.writes.entries()].sort((a, b) => b[1] - a[1]).map(([k, v]) => `${k}:${v}`).join(" ");
    const next = [...item.next.entries()].sort((a, b) => b[1] - a[1]).slice(0, 8).map(([k, v]) => `${k}(${v})`).join(" ");
    statLines.push(`${opcode} count=${item.count} writes=[${writes}] next=[${next}]`);
    for (const ex of item.examples) {
      statLines.push(`  ex#${ex.seq} ${ex.sem}${ex.diff ? ` ${JSON.stringify(ex.diff)}` : ""}`);
    }
  }
  fs.writeFileSync(statsPath, statLines.join("\n") + "\n");

  console.log(recordsPath);
  console.log(exprPath);
  console.log(vmInsnPath);
  console.log(vmInsnJSONPath);
  console.log(segmentPath);
  console.log(streamPath);
  console.log(statsPath);
}

main();
