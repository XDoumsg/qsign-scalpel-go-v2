#!/usr/bin/env node

const fs = require("fs");

const input = process.argv[2];
const outPrefix = process.argv[3] || "/tmp/qsign-vm-deref";

if (!input) {
  console.error("usage: node tools/qsign-vm-deref-report.js <record-trace-with-deref.jsonl> [out-prefix]");
  process.exit(2);
}

function readJSONL(file) {
  return fs.readFileSync(file, "utf8").split(/\n/).filter(Boolean).map(JSON.parse);
}

function printable(hex) {
  const buf = Buffer.from(hex, "hex");
  const text = buf.toString("latin1").replace(/\0.*$/g, "").replace(/[^\x20-\x7e]/g, ".");
  const match = text.match(/[\x20-\x7e]{4,}/);
  return match ? text.slice(0, 160) : "";
}

function classify(text) {
  if (!text) return "";
  if (/assets\/.*\.MD5/.test(text)) return "asset-md5";
  if (/^assets\//.test(text)) return "asset";
  if (/SsoEstablishShareKey|getToken|ecdh_access/.test(text)) return "ecdh";
  if (/Android|Build|Asia\/Shanghai|SoftKeyboard|release-keys|asimd|pmull|crc32|sha|MOLY|V14|Dalvik|cpu|mondrian/.test(text)) return "env";
  if (/^\/data\/app|base\.apk|mobileqq|tencent/.test(text)) return "path";
  return "text";
}

function u32le(buf, off) {
  return buf.length >= off + 4 ? buf.readUInt32LE(off) : 0;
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
      return `type_0x${tag.toString(16).padStart(8, "0")}`;
  }
}

function main() {
  const rows = readJSONL(input);
  const items = [];
  for (const row of rows) {
    if (!row.deref) continue;
    const raw = Buffer.from(row.raw || "", "hex");
    const tag = raw.length >= 12 ? u32le(raw, 8) : 0;
    for (const [key, hex] of Object.entries(row.deref)) {
      const text = printable(hex);
      items.push({
        seq: row.seq,
        base: row.base,
        pc: row.pc,
        op: opName(tag),
        field: key,
        class: classify(text),
        text,
        hexPrefix: hex.slice(0, 96),
      });
    }
  }
  const unique = [];
  const seen = new Set();
  for (const item of items) {
    const key = `${item.base}:${item.op}:${item.field}:${item.text || item.hexPrefix}`;
    if (seen.has(key)) continue;
    seen.add(key);
    unique.push(item);
  }
  const printableItems = unique.filter((x) => x.text);
  const byClass = {};
  for (const item of printableItems) byClass[item.class] = (byClass[item.class] || 0) + 1;

  const lines = [];
  lines.push("# qsign sign VM deref report");
  lines.push("");
  lines.push("## summary");
  lines.push(`rows=${rows.length}`);
  lines.push(`derefItems=${items.length}`);
  lines.push(`uniqueDerefItems=${unique.length}`);
  lines.push(`printableDerefItems=${printableItems.length}`);
  lines.push(`classes=${JSON.stringify(byClass)}`);
  lines.push("");
  lines.push("## printable derefs");
  for (const item of printableItems.slice(0, 240)) {
    lines.push(`${String(item.seq).padStart(6)} ${item.class.padEnd(10)} ${item.base} ${item.op.padEnd(7)} ${item.field} ${JSON.stringify(item.text)} pc=${item.pc}`);
  }
  lines.push("");
  lines.push("## complex derefs");
  for (const item of unique.filter((x) => ["cat", "slice", "imm", "field"].includes(x.op)).slice(0, 160)) {
    lines.push(`${String(item.seq).padStart(6)} ${item.base} ${item.op.padEnd(7)} ${item.field} text=${JSON.stringify(item.text)} hex=${item.hexPrefix} pc=${item.pc}`);
  }

  fs.writeFileSync(`${outPrefix}.txt`, lines.join("\n") + "\n");
  fs.writeFileSync(`${outPrefix}.json`, JSON.stringify({ input, summary: { rows: rows.length, derefItems: items.length, uniqueDerefItems: unique.length, printableDerefItems: printableItems.length, classes: byClass }, items: unique }, null, 2));
  console.log(`${outPrefix}.txt`);
  console.log(`${outPrefix}.json`);
}

main();
