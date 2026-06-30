#!/usr/bin/env node

const fs = require("fs");

const vmTracePath = process.argv[2];
const recordTracePath = process.argv[3];
const outPrefix = process.argv[4] || "/tmp/qsign-vm-merged";

if (!vmTracePath || !recordTracePath) {
  console.error("usage: node tools/qsign-vm-merge.js <vm-trace.jsonl> <record-trace.jsonl> [out-prefix]");
  process.exit(2);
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

function valueExpr(value, records, seen) {
  const key = hex(value);
  if (records.has(key)) return exprForRecord(records, key, seen);
  const text = u32Ascii(value);
  return text ? JSON.stringify(text) : hex32(value);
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
  const extraOffsets = [0x20, 0x30, 0x38, 0x40];
  for (const off of extraOffsets) {
    if (off >= buf.length) continue;
    const end = buf.indexOf(0, off);
    const sliceEnd = end >= off ? end : buf.length;
    const s = buf.subarray(off, sliceEnd).toString("latin1");
    if (s.length >= minLen && /^[\x20-\x7e]+$/.test(s)) out.push(s);
  }
  return [...new Set(out)];
}

function readJSONL(file) {
  return fs.readFileSync(file, "utf8").split(/\n/).filter(Boolean).map(JSON.parse);
}

function parseRecord(row) {
  const buf = Buffer.from(row.raw || row.Raw || "", "hex");
  if (buf.length < 0x20) return null;
  return {
    seq: row.seq,
    event: row.event || row.seq || 0,
    ptr: row.base,
    writePc: row.pc,
    handler: hex(u64le(buf, 0)),
    tag: u32le(buf, 8),
    a: u32le(buf, 12),
    b: u32le(buf, 16),
    c: u32le(buf, 20),
    d: u32le(buf, 24),
    e: u32le(buf, 28),
    raw: row.raw || row.Raw,
    strings: printableStrings(buf),
  };
}

function opName(rec) {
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

function buildRecordHistory(rows) {
  const history = new Map();
  for (const row of rows) {
    const rec = parseRecord(row);
    if (!rec || !rec.ptr) continue;
    if (!history.has(rec.ptr)) history.set(rec.ptr, []);
    history.get(rec.ptr).push(rec);
  }
  for (const versions of history.values()) {
    versions.sort((a, b) => a.event - b.event || a.seq - b.seq);
  }
  return history;
}

function recordAt(history, ptr, event) {
  const versions = history.get(ptr);
  if (!versions || versions.length === 0) return null;
  let lo = 0;
  let hi = versions.length - 1;
  let best = null;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (versions[mid].event <= event) {
      best = versions[mid];
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  return best;
}

function scopedRecords(history, event) {
  const records = new Map();
  for (const ptr of history.keys()) {
    const rec = recordAt(history, ptr, event);
    if (rec) records.set(ptr, rec);
  }
  return records;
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
      return `slice(${valueExpr(rec.b, records, nextSeen)}, ${rec.d}${rec.a ? `, flag=${rec.a}` : ""})`;
    case 0x0d: {
      const prefix = inlineAscii(rec.a, rec.c);
      const target = records.has(hex(rec.d)) ? ref(rec.d) : hex32(rec.d);
      return `field(${JSON.stringify(prefix)}, ${rec.b}, ${target})`;
    }
    case 0x0e: {
      const suffix = inlineAscii(rec.d, rec.e);
      return `imm(${hex32(rec.a)}, ${valueExpr(rec.b, records, nextSeen)}${suffix ? `, ${JSON.stringify(suffix)}` : ""})`;
    }
    case 0x0f: {
      const left = inlineAscii(rec.a);
      const mid = rec.b ? valueExpr(rec.b, records, nextSeen) : "";
      const right = inlineAscii(rec.d, rec.e);
      const pieces = [left ? JSON.stringify(left) : "", mid, right ? JSON.stringify(right) : ""].filter(Boolean);
      return `cat(${pieces.join(", ")})`;
    }
    default:
      return `record(${opName(rec)})`;
  }
}

function compactStates(rows) {
  const states = [];
  for (const row of rows) {
    if (states[states.length - 1] !== row.current) states.push(row.current);
  }
  return states;
}

function exprPartsForRecord(records, ptr, seen = new Set()) {
  const rec = records.get(ptr);
  if (!rec || seen.has(ptr)) return null;
  const nextSeen = new Set(seen);
  nextSeen.add(ptr);
  const valueParts = (value) => {
    const key = hex(value);
    if (records.has(key)) return exprPartsForRecord(records, key, nextSeen);
    const text = u32Ascii(value);
    return text ? [text] : null;
  };
  switch (rec.tag) {
    case 0x0f: {
      const out = [];
      const left = inlineAscii(rec.a);
      const mid = rec.b ? valueParts(rec.b) : [];
      const right = inlineAscii(rec.d, rec.e);
      if (left) out.push(left);
      if (mid) out.push(...mid);
      else if (rec.b) return null;
      if (right) out.push(right);
      return out;
    }
    case 0x0e: {
      const mid = rec.b ? valueParts(rec.b) : [];
      if (!mid) return null;
      const suffix = inlineAscii(rec.d, rec.e);
      return suffix ? [...mid, suffix] : mid;
    }
    default:
      return null;
  }
}

function normalizedText(records, ptr, rec) {
  const parts = exprPartsForRecord(records, ptr);
  if (parts && parts.length) return parts.join("");
  if (rec && rec.strings && rec.strings.length) return rec.strings[0];
  return "";
}

function bestText(records, ptr, rec) {
  if (!rec || !rec.strings || rec.strings.length === 0) return "";
  if (rec.tag === 0x0d) {
    const rich = rec.strings
      .filter((s) => s.length >= 8)
      .sort((a, b) => (b.includes(".") - a.includes(".")) || b.length - a.length);
    if (rich.length) return rich[0];
  }
  const parts = exprPartsForRecord(records, ptr) || [];
  const scored = rec.strings.map((s, index) => {
    let pos = 0;
    let hits = 0;
    let chars = 0;
    for (const part of parts) {
      if (!part) continue;
      const at = s.indexOf(part, pos);
      if (at >= 0) {
        hits++;
        chars += part.length;
        pos = at + part.length;
      }
    }
    const hasDot = s.includes(".") ? 1 : 0;
    return { s, index, score: hits * 1000 + chars * 10 + hasDot * 5 + Math.min(s.length, 200) / 1000 };
  });
  scored.sort((a, b) => b.score - a.score || a.index - b.index);
  return scored[0].s;
}

function restoreVmInstructions(rows, history) {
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
    const event = rows[start].event || rows[start].seq || 0;
    const records = scopedRecords(history, event);
    const rec = records.get(ptr) || null;
    const group = rows.slice(start, end);
    const nextPtr = end < rows.length && rows[end].derived ? rows[end].derived.ctx488_ptr : null;
    const effects = [];
    for (let i = start + 1; i < Math.min(end + 1, rows.length); i++) {
      for (const [key, pair] of Object.entries(rows[i].diff || {})) {
        if (key === "0x10") effects.push(`acc ${pair[0]} -> ${pair[1]}`);
        if (key === "0x198") effects.push(`idx ${pair[0]} -> ${pair[1]}`);
        if (key === "0x488") effects.push(`vmip ${pair[0]} -> ${pair[1]}`);
      }
    }
    insns.push({
      index: insns.length,
      event,
      seqStart: rows[start].seq,
      seqEnd: rows[end - 1].seq,
      vmPc: ptr,
      nextVmPc: nextPtr,
      op: opName(rec),
      type: rec ? hex32(rec.tag) : null,
      handler: rec ? rec.handler : null,
      expr: rec ? exprForRecord(records, ptr) : "",
      text: rec ? normalizedText(records, ptr, rec) : "",
      best: rec ? bestText(records, ptr, rec) : "",
      recordSeq: rec ? rec.seq : null,
      recordEvent: rec ? rec.event : null,
      strings: rec ? rec.strings : [],
      effects: [...new Set(effects)],
      states: compactStates(group),
    });
    start = end;
  }
  return insns;
}

function main() {
  const vmRows = readJSONL(vmTracePath);
  const recordRows = readJSONL(recordTracePath);
  const history = buildRecordHistory(recordRows);
  const insns = restoreVmInstructions(vmRows, history);
  const txtPath = `${outPrefix}.vminsns.txt`;
  const jsonPath = `${outPrefix}.vminsns.jsonl`;
  fs.writeFileSync(
    txtPath,
    [
      `# merged VM instructions`,
      `# vm_trace=${vmTracePath}`,
      `# record_trace=${recordTracePath}`,
      `# insns=${insns.length} record_ptrs=${history.size}`,
      ...insns.map((insn) => {
        const parts = [
          `${String(insn.index).padStart(5)}`,
          `event=${insn.event}`,
          `seq=${insn.seqStart}-${insn.seqEnd}`,
          `pc=${insn.vmPc}`,
          `next=${insn.nextVmPc || "?"}`,
          `op=${insn.op}`,
        ];
        if (insn.type) parts.push(`type=${insn.type}`);
        if (insn.recordSeq) parts.push(`recseq=${insn.recordSeq}`);
        if (insn.expr) parts.push(`expr=${insn.expr}`);
        if (insn.text) parts.push(`text=${JSON.stringify(insn.text)}`);
        if (insn.best) parts.push(`best=${JSON.stringify(insn.best)}`);
        if (insn.strings.length) parts.push(`strings=${JSON.stringify(insn.strings)}`);
        if (insn.effects.length) parts.push(`effects=${JSON.stringify(insn.effects)}`);
        return parts.join(" | ");
      }),
    ].join("\n") + "\n",
  );
  fs.writeFileSync(jsonPath, insns.map((insn) => JSON.stringify(insn)).join("\n") + "\n");
  console.log(txtPath);
  console.log(jsonPath);
}

main();
