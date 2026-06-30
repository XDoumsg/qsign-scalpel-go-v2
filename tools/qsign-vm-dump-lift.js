#!/usr/bin/env node

const fs = require("fs");
const path = require("path");

const dumpDir = process.argv[2];
const outPrefix = process.argv[3] || (dumpDir ? path.join(dumpDir, "vmbytecode") : "");

if (!dumpDir) {
  console.error("usage: node tools/qsign-vm-dump-lift.js <dump-dir> [out-prefix]");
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

function parseMaps(dir) {
  const mapsPath = path.join(dir, "maps.txt");
  if (!fs.existsSync(mapsPath)) {
    throw new Error(`${mapsPath} not found`);
  }
  const out = [];
  for (const line of fs.readFileSync(mapsPath, "utf8").split(/\n/)) {
    const m = line.match(/^(0x[0-9a-f]+)-(0x[0-9a-f]+).*file=([^ ]+)/);
    if (!m) continue;
    const file = path.join(dir, m[3]);
    if (!fs.existsSync(file)) continue;
    out.push({
      start: BigInt(m[1]),
      end: BigInt(m[2]),
      file,
      data: fs.readFileSync(file),
    });
  }
  return out;
}

function readRecord(region, off) {
  const raw = region.data.subarray(off, Math.min(region.data.length, off + 0x80));
  if (raw.length < 0x20) return null;
  const handler = u64le(raw, 0);
  const tag = u32le(raw, 8);
  const a = u32le(raw, 12);
  const b = u32le(raw, 16);
  const c = u32le(raw, 20);
  const d = u32le(raw, 24);
  const e = u32le(raw, 28);
  const ptr = region.start + BigInt(off);
  return {
    ptr: hex(ptr),
    addr: ptr,
    handler: hex(handler),
    handlerValue: handler,
    tag,
    a,
    b,
    c,
    d,
    e,
    raw: raw.toString("hex"),
    text: ascii(raw),
    strings: printableStrings(raw),
  };
}

function plausibleRecord(rec, regions) {
  if (!rec) return false;
  if (![0x00, 0x02, 0x03, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f].includes(rec.tag)) return false;
  if (rec.handlerValue === 0n) return false;
  const handler = Number(rec.handlerValue & 0xffffffffn);
  const handlerLooksNative = handler >= 0x10000000 && handler <= 0x1fffffff;
  const handlerLooksRecord = regions.some((r) => rec.handlerValue >= r.start && rec.handlerValue < r.end);
  if (!handlerLooksNative && !handlerLooksRecord) return false;
  const ptrFields = [rec.b, rec.d].filter((v) => v >= 0x20000000);
  return ptrFields.every((v) => regions.some((r) => BigInt(v) >= r.start && BigInt(v) < r.end));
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

function describeRecord(rec) {
  const parts = [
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
  if (rec.strings.length) parts.push(`strings=${JSON.stringify(rec.strings)}`);
  return parts.join(" ");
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

function scanRecords(regions) {
  const records = new Map();
  for (const region of regions) {
    for (let off = 0; off + 0x20 <= region.data.length; off += 0x10) {
      const rec = readRecord(region, off);
      if (!plausibleRecord(rec, regions)) continue;
      if (!records.has(rec.ptr)) records.set(rec.ptr, rec);
    }
  }
  return records;
}

function main() {
  const regions = parseMaps(dumpDir);
  const records = scanRecords(regions);
  const ordered = [...records.values()].sort((a, b) => (a.addr < b.addr ? -1 : a.addr > b.addr ? 1 : 0));
  const recordsPath = `${outPrefix}.records.txt`;
  const exprPath = `${outPrefix}.expr.txt`;
  const jsonPath = `${outPrefix}.records.jsonl`;

  fs.writeFileSync(
    recordsPath,
    [
      `# qsign VM bytecode records from ${dumpDir}`,
      `# regions=${regions.length} records=${ordered.length}`,
      ...ordered.map(describeRecord),
    ].join("\n") + "\n",
  );
  fs.writeFileSync(
    exprPath,
    [
      `# qsign VM bytecode expressions from ${dumpDir}`,
      `# records=${ordered.length}`,
      ...ordered.map((rec, index) => `${String(index).padStart(5)} ${rec.ptr} ${opName(rec.tag)} ${exprForRecord(records, rec.ptr)}`),
    ].join("\n") + "\n",
  );
  fs.writeFileSync(
    jsonPath,
    ordered
      .map((rec) => {
        const { addr, handlerValue, ...jsonRec } = rec;
        return JSON.stringify({ ...jsonRec, expr: exprForRecord(records, rec.ptr) });
      })
      .join("\n") + "\n",
  );

  console.log(recordsPath);
  console.log(exprPath);
  console.log(jsonPath);
}

main();
