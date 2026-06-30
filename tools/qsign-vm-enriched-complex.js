#!/usr/bin/env node

const fs = require("fs");

const input = process.argv[2];
const outPrefix = process.argv[3] || "/tmp/qsign-vm-enriched-complex";

if (!input) {
  console.error("usage: node tools/qsign-vm-enriched-complex.js <record-trace-deref.jsonl> [out-prefix]");
  process.exit(2);
}

function readJSONL(file) {
  return fs.readFileSync(file, "utf8").split(/\n/).filter(Boolean).map(JSON.parse);
}

function u32le(buf, off) {
  return buf.length >= off + 4 ? buf.readUInt32LE(off) : 0;
}

function u64le(buf, off) {
  return buf.length >= off + 8 ? buf.readBigUInt64LE(off) : 0n;
}

function hex(value, width = 0) {
  const text = BigInt(value).toString(16);
  return "0x" + (width ? text.padStart(width, "0") : text);
}

function hex32(value) {
  return hex(BigInt.asUintN(32, BigInt(value)), 8);
}

function opName(tag) {
  switch (tag) {
    case 0x0c:
      return "slice";
    case 0x0d:
      return "field";
    case 0x0e:
      return "imm";
    case 0x0f:
      return "cat";
    default:
      return "";
  }
}

function ascii32(value) {
  if (!value) return "";
  const b = Buffer.alloc(4);
  b.writeUInt32LE(value >>> 0, 0);
  const s = b.toString("latin1").replace(/\0/g, "");
  return /^[\x20-\x7e]+$/.test(s) ? s : "";
}

function signed32(value) {
  return value > 0x7fffffff ? value - 0x100000000 : value;
}

function pointerKind(value) {
  if (value >= 0x20000000 && value < 0x20400000) return "vm_heap";
  if (value >= 0x10000000 && value < 0x18000000) return "code_or_rodata";
  if (value >= 0xc0000000 && value < 0xc1000000) return "stack";
  return "";
}

function printableFromHex(hexText) {
  const buf = Buffer.from(hexText || "", "hex");
  const text = buf.toString("latin1").replace(/\0.*$/g, "").replace(/[^\x20-\x7e]/g, ".");
  return /[\x20-\x7e]{4,}/.test(text) ? text.slice(0, 180) : "";
}

function derefFor(row, fieldName, value) {
  const key = `${fieldName}@${hex(value)}`;
  const raw = row.deref && row.deref[key];
  if (!raw) return null;
  return {
    ptr: hex(value),
    hexPrefix: raw.slice(0, 128),
    text: printableFromHex(raw),
  };
}

function parseRow(row) {
  const buf = Buffer.from(row.raw || "", "hex");
  if (buf.length < 0x20) return null;
  const tag = u32le(buf, 8);
  const op = opName(tag);
  if (!op) return null;
  const values = {
    a: u32le(buf, 12),
    b: u32le(buf, 16),
    c: u32le(buf, 20),
    d: u32le(buf, 24),
    e: u32le(buf, 28),
  };
  const fields = {};
  for (const [name, value] of Object.entries(values)) {
    const deref = derefFor(row, name, value);
    fields[name] = {
      value: hex32(value),
      signed: signed32(value),
      ascii32: ascii32(value),
      pointerKind: pointerKind(value),
      deref,
    };
  }
  return {
    seq: row.seq,
    event: row.event || row.seq,
    base: row.base,
    pc: row.pc,
    writeAddr: row.addr,
    handler: hex(u64le(buf, 0)),
    op,
    fields,
    expression: expression(op, fields),
    derefTexts: Object.fromEntries(Object.entries(fields).filter(([, f]) => f.deref && f.deref.text).map(([k, f]) => [k, f.deref.text])),
  };
}

function argText(field) {
  if (field.deref && field.deref.text) return JSON.stringify(field.deref.text);
  if (field.ascii32) return JSON.stringify(field.ascii32);
  if (field.pointerKind) return `${field.pointerKind}(${JSON.stringify(field.value)})`;
  if (field.signed < 0) return String(field.signed);
  return field.value;
}

function expression(op, fields) {
  switch (op) {
    case "cat":
      return `cat(${[argText(fields.a), argText(fields.b), argText(fields.d), argText(fields.e)].filter((x) => x !== "0x00000000" && x !== "\"\"").join(", ")})`;
    case "slice":
      return `slice(${argText(fields.b)}, len=${argText(fields.d)}, flag=${fields.a.signed})`;
    case "imm":
      return `imm(tag=${argText(fields.a)}, source=${argText(fields.b)}, suffix=${[fields.d.ascii32, fields.e.ascii32].filter(Boolean).join("") || argText(fields.d)})`;
    case "field":
      return `field(prefix=${JSON.stringify([fields.a.ascii32, fields.c.ascii32].filter(Boolean).join(""))}, index=${fields.b.signed}, target=${argText(fields.d)})`;
    default:
      return `${op}(...)`;
  }
}

function classOf(item) {
  const text = Object.values(item.derefTexts).join(" ");
  if (/assets\/.*\.MD5/.test(text)) return "asset-md5";
  if (/^assets\//.test(text) || / assets\//.test(text)) return "asset";
  if (/SsoEstablishShareKey|getToken|ecdh_access/.test(text)) return "ecdh";
  if (/Android|Build|Asia\/Shanghai|SoftKeyboard|release-keys|asimd|pmull|crc32|sha|MOLY|V14|Dalvik|cpu|mondrian/.test(text)) return "env";
  if (/\/data\/app|base\.apk|mobileqq|tencent/.test(text)) return "path";
  return text ? "text" : "";
}

function main() {
  const events = readJSONL(input).map(parseRow).filter(Boolean);
  for (const ev of events) ev.class = classOf(ev);
  const unique = [];
  const seen = new Set();
  for (const ev of events) {
    const key = `${ev.base}:${ev.op}:${ev.expression}:${JSON.stringify(ev.derefTexts)}`;
    if (seen.has(key)) continue;
    seen.add(key);
    unique.push(ev);
  }
  const byOp = {};
  const byClass = {};
  for (const ev of unique) {
    byOp[ev.op] = (byOp[ev.op] || 0) + 1;
    if (ev.class) byClass[ev.class] = (byClass[ev.class] || 0) + 1;
  }

  const lines = [];
  lines.push("# qsign sign enriched complex VM records");
  lines.push("");
  lines.push("## summary");
  lines.push(`complexEvents=${events.length}`);
  lines.push(`uniqueComplexEvents=${unique.length}`);
  lines.push(`ops=${JSON.stringify(byOp)}`);
  lines.push(`classes=${JSON.stringify(byClass)}`);
  lines.push("");
  lines.push("## unique complex events");
  for (const ev of unique.slice(0, 260)) {
    lines.push(`${String(ev.seq).padStart(6)} ${ev.class.padEnd(10)} ${ev.base} ${ev.op.padEnd(6)} ${ev.expression} pc=${ev.pc}`);
    for (const [field, text] of Object.entries(ev.derefTexts)) lines.push(`  ${field}=${JSON.stringify(text)}`);
  }

  const skeleton = [];
  skeleton.push("// Generated from qsign VM complex materialization events with live pointer derefs.");
  skeleton.push("function cat(...parts) { return parts.filter((x) => x !== undefined && x !== null && x !== '').join(''); }");
  skeleton.push("function slice(source, opts) { return { type: 'slice', source, ...opts }; }");
  skeleton.push("function imm(opts) { return { type: 'imm', ...opts }; }");
  skeleton.push("function field(opts) { return { type: 'field', ...opts }; }");
  skeleton.push("");
  skeleton.push("const complexEvents = Object.freeze(" + JSON.stringify(unique, null, 2) + ");");
  skeleton.push("");
  skeleton.push("function recoveredComplexPipeline() {");
  skeleton.push("  return { stage: 'sign-complex-materialization-with-deref', count: complexEvents.length, events: complexEvents };");
  skeleton.push("}");
  skeleton.push("");
  skeleton.push("module.exports = { cat, slice, imm, field, complexEvents, recoveredComplexPipeline };");

  fs.writeFileSync(`${outPrefix}.txt`, lines.join("\n") + "\n");
  fs.writeFileSync(`${outPrefix}.json`, JSON.stringify({ input, summary: { complexEvents: events.length, uniqueComplexEvents: unique.length, ops: byOp, classes: byClass }, events: unique }, null, 2));
  fs.writeFileSync(`${outPrefix}.skeleton.js`, skeleton.join("\n") + "\n");
  console.log(`${outPrefix}.txt`);
  console.log(`${outPrefix}.json`);
  console.log(`${outPrefix}.skeleton.js`);
}

main();
