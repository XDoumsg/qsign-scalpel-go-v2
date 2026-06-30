#!/usr/bin/env node

const fs = require("fs");

const insnPath = process.argv[2] || "/tmp/qsign-vmmerged-full.vminsns.jsonl";
const recordPath = process.argv[3] || "/tmp/qsign-vmrecord-merge.jsonl";
const execPath = process.argv[4] || "/tmp/qsign-vm-exec.json";
const outPath = process.argv[5] || "/tmp/qsign-vm-deeprefs.txt";

function readJSONL(file) {
  return fs.readFileSync(file, "utf8").split(/\n/).filter(Boolean).map(JSON.parse);
}

function load(file) {
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

function hex(v) {
  return `0x${(v >>> 0).toString(16)}`;
}

function hex32(v) {
  return `0x${(v >>> 0).toString(16).padStart(8, "0")}`;
}

function u32(buf, off) {
  return off + 4 <= buf.length ? buf.readUInt32LE(off) : 0;
}

function u64(buf, off) {
  return off + 8 <= buf.length ? buf.readBigUInt64LE(off) : 0n;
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

function u32Ascii(value) {
  if (!value) return "";
  const b = Buffer.alloc(4);
  b.writeUInt32LE(value >>> 0, 0);
  const s = b.toString("latin1").replace(/\0/g, "");
  return /^[\x20-\x7e]+$/.test(s) ? s : "";
}

function opName(tag) {
  switch (tag) {
    case 0x00:
    case 0x02:
    case 0x03:
      return `small_${tag}`;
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
      return `type_${hex32(tag)}`;
  }
}

function parseRecord(row) {
  const buf = Buffer.from(row.raw || "", "hex");
  if (buf.length < 0x20) return null;
  return {
    seq: row.seq,
    event: row.event || row.seq || 0,
    ptr: row.base,
    handler: `0x${u64(buf, 0).toString(16)}`,
    tag: u32(buf, 8),
    a: u32(buf, 12),
    b: u32(buf, 16),
    c: u32(buf, 20),
    d: u32(buf, 24),
    e: u32(buf, 28),
    raw: row.raw,
  };
}

function buildHistory(rows) {
  const history = new Map();
  for (const row of rows) {
    const rec = parseRecord(row);
    if (!rec || !rec.ptr) continue;
    if (!history.has(rec.ptr)) history.set(rec.ptr, []);
    history.get(rec.ptr).push(rec);
  }
  for (const versions of history.values()) versions.sort((a, b) => a.event - b.event || a.seq - b.seq);
  return history;
}

function recordAt(history, ptr, event) {
  const versions = history.get(ptr);
  if (!versions) return null;
  let best = null;
  for (const rec of versions) {
    if (rec.event > event) break;
    best = rec;
  }
  return best;
}

function expr(rec, history, event, seen = new Set()) {
  if (!rec) return "<missing>";
  if (seen.has(rec.ptr)) return `<cycle:${rec.ptr}>`;
  const nextSeen = new Set(seen);
  nextSeen.add(rec.ptr);
  const deref = (value) => {
    const ptr = hex(value);
    const ref = recordAt(history, ptr, event);
    const text = u32Ascii(value);
    return ref ? expr(ref, history, event, nextSeen) : (text ? JSON.stringify(text) : hex32(value));
  };
  switch (rec.tag) {
    case 0x00:
    case 0x02:
    case 0x03: {
      const ptr = rec.handler && rec.handler.startsWith("0x") ? Number.parseInt(rec.handler, 16) : 0;
      if (ptr >= 0x20000000 && ptr < 0x20400000) return `${opName(rec.tag)}(${deref(ptr)})`;
      return `record(${opName(rec.tag)})`;
    }
    case 0x0b:
      return `const(${hex32(rec.a)})`;
    case 0x0c:
      return `slice(${deref(rec.b)}, ${rec.d}${rec.a ? `, flag=${rec.a}` : ""})`;
    case 0x0d:
      return `field(${JSON.stringify(inlineAscii(rec.a, rec.c))}, ${rec.b}, ${deref(rec.d)})`;
    case 0x0e: {
      const suffix = inlineAscii(rec.d, rec.e);
      return `imm(${hex32(rec.a)}, ${deref(rec.b)}${suffix ? `, ${JSON.stringify(suffix)}` : ""})`;
    }
    case 0x0f: {
      const left = inlineAscii(rec.a);
      const mid = rec.b ? deref(rec.b) : "";
      const right = inlineAscii(rec.d, rec.e);
      return `cat(${[left && JSON.stringify(left), mid, right && JSON.stringify(right)].filter(Boolean).join(", ")})`;
    }
    default:
      return `record(${opName(rec.tag)})`;
  }
}

function directRefs(rec) {
  if (!rec || !rec.raw) return [];
  const buf = Buffer.from(rec.raw, "hex");
  const refs = [];
  for (let off = 0; off + 4 <= Math.min(buf.length, 0x80); off += 4) {
    const value = u32(buf, off);
    if (value >= 0x20000000 && value < 0x20400000) refs.push({ off, ptr: hex(value) });
  }
  return refs;
}

function main() {
  const insns = readJSONL(insnPath);
  const records = readJSONL(recordPath);
  const exec = load(execPath);
  const history = buildHistory(records);
  const unresolvedIds = new Set((exec.unresolved || []).map((u) => u.id));
  const lines = [];
  const json = [];
  lines.push("# qsign VM deep refs");
  lines.push(`# insns=${insnPath}`);
  lines.push(`# records=${recordPath}`);
  lines.push("");

  for (const insn of insns) {
    const id = `v${String(insn.index).padStart(3, "0")}`;
    if (!unresolvedIds.has(id) && !["field", "cat"].includes(insn.op)) continue;
    const rec = recordAt(history, insn.vmPc, insn.event);
    if (!rec) continue;
    const refs = directRefs(rec)
      .map((r) => {
        const rr = recordAt(history, r.ptr, insn.event);
        return {
          off: r.off,
          ptr: r.ptr,
          op: rr ? opName(rr.tag) : "",
          expr: rr ? expr(rr, history, insn.event) : "",
          seq: rr ? rr.seq : null,
          event: rr ? rr.event : null,
        };
      })
      .filter((r) => r.op || r.expr);
    if (!refs.length && !unresolvedIds.has(id)) continue;
    lines.push(`## ${id} @${insn.vmPc} op=${insn.op} expr=${insn.expr || ""} event=${insn.event}`);
    lines.push(`self ${opName(rec.tag)} ${expr(rec, history, insn.event)} seq=${rec.seq}`);
    for (const r of refs) lines.push(`  +${r.off.toString(16).padStart(2, "0")} ${r.ptr} ${r.op} ${r.expr} seq=${r.seq}`);
    lines.push("");
    json.push({ id, pc: insn.vmPc, op: insn.op, expr: insn.expr, event: insn.event, self: expr(rec, history, insn.event), refs });
  }

  fs.writeFileSync(outPath, lines.join("\n"));
  fs.writeFileSync(outPath.replace(/\.txt$/, ".json"), JSON.stringify(json, null, 2));
  console.log(outPath);
  console.log(outPath.replace(/\.txt$/, ".json"));
}

main();
