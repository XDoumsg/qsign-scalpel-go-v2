#!/usr/bin/env node

const fs = require("fs");

const input = process.argv[2];
const outPath = process.argv[3] || "/tmp/qsign-vm-complex-classify.txt";

if (!input) {
  console.error("usage: node tools/qsign-vm-complex-classify.js <enriched-complex.json> [out.txt]");
  process.exit(2);
}

const data = JSON.parse(fs.readFileSync(input, "utf8"));
const events = data.events || [];

function bucket(ev) {
  const text = JSON.stringify(ev.derefTexts || {}) + " " + ev.expression;
  if (/assets\/.*\.MD5|classes\d+\.dex\.MD5|KingkongPatch|business_theme_config|camera\//.test(text)) return "asset-integrity/noise";
  if (/asimd|pmull|crc32|sha|Android|Build|Dalvik|Asia\/Shanghai|release-keys|MOLY|V14|mondrian/.test(text)) return "env-signal";
  if (/SsoEstablishShareKey|getToken|ecdh_access/.test(text)) return "ecdh-flow";
  if (/0x20a|0x208|stack\(|\.#\.&|P\.\.\.|v\+\.\./.test(text)) return "binary-buffer";
  if (/^field\(prefix=\">|^cat\(\">|source=-|index=-/.test(ev.expression)) return "slot/index";
  return "unknown";
}

const groups = new Map();
for (const ev of events) {
  const b = bucket(ev);
  if (!groups.has(b)) groups.set(b, []);
  groups.get(b).push(ev);
}

const lines = [];
lines.push("# qsign sign complex event classification");
lines.push("");
lines.push("## summary");
for (const [name, items] of [...groups.entries()].sort((a, b) => b[1].length - a[1].length)) {
  lines.push(`${name}: ${items.length}`);
}
lines.push("");
for (const [name, items] of [...groups.entries()].sort((a, b) => b[1].length - a[1].length)) {
  lines.push(`## ${name}`);
  for (const ev of items.slice(0, 80)) {
    lines.push(`${String(ev.seq).padStart(6)} ${ev.base} ${ev.op.padEnd(6)} ${ev.expression} pc=${ev.pc}`);
    for (const [field, text] of Object.entries(ev.derefTexts || {})) lines.push(`  ${field}=${JSON.stringify(text)}`);
  }
  lines.push("");
}

fs.writeFileSync(outPath, lines.join("\n"));
console.log(outPath);
