#!/usr/bin/env node

const fs = require("fs");
const path = require("path");

const input = process.argv[2];
const outPrefix = process.argv[3] || (input ? input.replace(/\.jsonl$/, "") : "");

if (!input) {
  console.error("usage: node tools/qsign-vm-recordtrace-lift.js <record-trace.jsonl> [out-prefix]");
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

function ascii(buf) {
  return buf.toString("latin1").replace(/\0+$/g, "").replace(/[^\x20-\x7e]/g, ".");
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
  for (const off of [0x20, 0x30, 0x38, 0x40]) {
    if (off >= buf.length) continue;
    const end = buf.indexOf(0, off);
    const sliceEnd = end >= off ? end : buf.length;
    const s = buf.subarray(off, sliceEnd).toString("latin1");
    if (s.length >= minLen && /^[\x20-\x7e]+$/.test(s)) out.push(s);
  }
  return [...new Set(out)];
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

function shortAsciiFromU32(v) {
  const b = Buffer.alloc(4);
  b.writeUInt32LE(v >>> 0, 0);
  return ascii(b).replace(/\./g, "");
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
    ptr: row.base,
    writeAddr: row.addr,
    writePc: row.pc,
    handler: hex(u64le(buf, 0)),
    tag: u32le(buf, 8),
    a: u32le(buf, 12),
    b: u32le(buf, 16),
    c: u32le(buf, 20),
    d: u32le(buf, 24),
    e: u32le(buf, 28),
    raw: row.raw,
    strings: printableStrings(buf),
    text: ascii(buf),
  };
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
      return `record(${opName(rec.tag)})`;
  }
}

function describeRecord(rec, records) {
  const parts = [
    `${String(rec.seq).padStart(6)}`,
    `pc=${rec.ptr}`,
    `op=${opName(rec.tag)}`,
    `type=${hex32(rec.tag)}`,
    `handler=${rec.handler}`,
  ];
  for (const [name, value] of [["a", rec.a], ["b", rec.b], ["c", rec.c], ["d", rec.d], ["e", rec.e]]) {
    if (!value) continue;
    const text = shortAsciiFromU32(value);
    parts.push(`${name}=${hex32(value)}${text ? `(${text})` : ""}`);
  }
  parts.push(`expr=${exprForRecord(records, rec.ptr)}`);
  if (rec.strings.length) parts.push(`strings=${JSON.stringify(rec.strings)}`);
  parts.push(`write=${rec.writeAddr}@${rec.writePc}`);
  return parts.join(" ");
}

function main() {
  const rows = fs.readFileSync(input, "utf8").split(/\n/).filter(Boolean).map(JSON.parse);
  const records = new Map();
  for (const row of rows) {
    const rec = parseRecord(row);
    if (!rec) continue;
    records.set(rec.ptr, rec);
  }
  const ordered = [...records.values()].sort((a, b) => a.seq - b.seq);
  const textPath = `${outPrefix}.records.txt`;
  const exprPath = `${outPrefix}.expr.txt`;
  const jsonPath = `${outPrefix}.records.jsonl`;
  fs.writeFileSync(
    textPath,
    [
      `# qsign VM records captured from writes: ${input}`,
      `# rows=${rows.length} unique_records=${ordered.length}`,
      ...ordered.map((rec) => describeRecord(rec, records)),
    ].join("\n") + "\n",
  );
  fs.writeFileSync(
    exprPath,
    [
      `# qsign VM record expressions captured from writes: ${input}`,
      `# unique_records=${ordered.length}`,
      ...ordered.map((rec, index) => `${String(index).padStart(5)} seq=${rec.seq} pc=${rec.ptr} op=${opName(rec.tag)} expr=${exprForRecord(records, rec.ptr)}`),
    ].join("\n") + "\n",
  );
  fs.writeFileSync(
    jsonPath,
    ordered.map((rec) => JSON.stringify({ ...rec, op: opName(rec.tag), expr: exprForRecord(records, rec.ptr) })).join("\n") + "\n",
  );
  console.log(textPath);
  console.log(exprPath);
  console.log(jsonPath);
}

main();
