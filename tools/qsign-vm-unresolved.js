#!/usr/bin/env node

const fs = require("fs");

const mergedPath = process.argv[2] || "/tmp/qsign-vmmerged-full.vminsns.jsonl";
const recordPath = process.argv[3] || "/tmp/qsign-vmrecord-merge.jsonl";
const outPath = process.argv[4] || "/tmp/qsign-vm-unresolved.txt";

function readJSONL(file) {
  return fs.readFileSync(file, "utf8").split(/\n/).filter(Boolean).map(JSON.parse);
}

function hex32(v) {
  return `0x${(v >>> 0).toString(16).padStart(8, "0")}`;
}

function u32Ascii(v) {
  const b = Buffer.alloc(4);
  b.writeUInt32LE(v >>> 0, 0);
  return b.toString("latin1").replace(/\0/g, "").replace(/[^\x20-\x7e]/g, ".");
}

function parseRaw(raw) {
  const b = Buffer.from(raw || "", "hex");
  const words = [];
  for (let i = 0; i + 4 <= Math.min(b.length, 0x80); i += 4) {
    const v = b.readUInt32LE(i);
    words.push({ off: i, v, hex: hex32(v), ascii: u32Ascii(v) });
  }
  return words;
}

function isUnresolved(row) {
  if (row.index <= 1) return false;
  if (row.expr === "cat()") return true;
  if (/record\(small_0\)/.test(row.expr || "")) return true;
  if (!row.best && (row.op === "field" || row.op === "slice" || row.op === "cat")) return true;
  return false;
}

function main() {
  const merged = readJSONL(mergedPath);
  const records = readJSONL(recordPath);
  const byPtr = new Map();
  for (const row of records) {
    if (!byPtr.has(row.base)) byPtr.set(row.base, []);
    byPtr.get(row.base).push(row);
  }
  for (const versions of byPtr.values()) versions.sort((a, b) => a.event - b.event || a.seq - b.seq);

  const lines = [];
  lines.push(`# unresolved VM evidence`);
  lines.push(`# merged=${mergedPath}`);
  lines.push(`# records=${recordPath}`);

  for (const row of merged.filter(isUnresolved)) {
    lines.push("");
    lines.push(`## #${row.index} pc=${row.vmPc} op=${row.op} next=${row.nextVmPc || "?"}`);
    lines.push(`event=${row.event} seq=${row.seqStart}-${row.seqEnd} handler=${row.handler || ""} recseq=${row.recordSeq || ""}`);
    lines.push(`expr=${row.expr || ""}`);
    if (row.effects && row.effects.length) lines.push(`effects=${JSON.stringify(row.effects)}`);
    const prev = merged[row.index - 1];
    const next = merged[row.index + 1];
    if (prev) lines.push(`prev=#${prev.index} pc=${prev.vmPc} op=${prev.op} best=${JSON.stringify(prev.best || prev.text || prev.expr || "")}`);
    if (next) lines.push(`next=#${next.index} pc=${next.vmPc} op=${next.op} best=${JSON.stringify(next.best || next.text || next.expr || "")}`);

    const versions = (byPtr.get(row.vmPc) || []).filter((v) => v.event <= row.event).slice(-3);
    for (const version of versions) {
      lines.push(`record seq=${version.seq} event=${version.event} write=${version.addr}@${version.pc} type=${version.type} handler=${version.handler}`);
      const words = parseRaw(version.raw);
      for (const w of words.slice(0, 24)) {
        if (w.v === 0) continue;
        lines.push(`  +${w.off.toString(16).padStart(2, "0")} ${w.hex} ${JSON.stringify(w.ascii)}`);
      }
    }
  }

  fs.writeFileSync(outPath, lines.join("\n") + "\n");
  console.log(outPath);
}

main();
