#!/usr/bin/env node

const fs = require("fs");

const execPath = process.argv[2] || "/tmp/qsign-vm-exec.json";
const irPath = process.argv[3] || "/tmp/qsign-vm-ir.json";
const recordPath = process.argv[4] || "/tmp/qsign-vmrecord-merge.jsonl";
const outPath = process.argv[5] || "/tmp/qsign-vm-refs.txt";

function readJSONL(file) {
  return fs.readFileSync(file, "utf8").split(/\n/).filter(Boolean).map(JSON.parse);
}

function load(file) {
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

function hex(v) {
  return `0x${(v >>> 0).toString(16)}`;
}

function printable(buf, off) {
  if (off >= buf.length) return "";
  const end = buf.indexOf(0, off);
  const to = end >= off ? end : Math.min(buf.length, off + 48);
  const s = buf.subarray(off, to).toString("latin1");
  return /^[\x20-\x7e]{4,}$/.test(s) ? s : "";
}

function likelyBusinessString(s) {
  if (!s) return false;
  if (/std::|__ndk|basic_string|class\.|tls:main|\[[^\]]*:main\]/.test(s)) return false;
  if (s.length < 8) return false;
  if (/^(Conn|Feed|QChannel|Wallet|friendlist|gcbind|miniapp|trpc\.|eSvc\.|so\.)/.test(s)) return true;
  return s.includes(".") && s.length >= 12 && /^[A-Za-z0-9_.$:-]+$/.test(s);
}

function main() {
  const exec = load(execPath);
  const ir = load(irPath);
  const records = readJSONL(recordPath);
  const irByPc = new Map(ir.map((x) => [x.pc, x]));
  const recordByBase = new Map();
  for (const r of records) recordByBase.set(r.base, r);

  const unresolvedIds = new Set(exec.unresolved.map((u) => u.id));
  const targets = ir.filter((x) => unresolvedIds.has(x.id));
  const lines = [];
  const json = [];
  const suggestions = [];
  lines.push(`# unresolved record refs`);
  lines.push(`# unresolved=${targets.length}`);

  for (const t of targets) {
    const rec = recordByBase.get(t.pc);
    lines.push("");
    lines.push(`## ${t.id} pc=${t.pc} op=${t.op} expr=${t.expr || ""}`);
    if (!rec || !rec.raw) {
      lines.push(`no-record`);
      continue;
    }
    const buf = Buffer.from(rec.raw, "hex");
    const refs = [];
    for (let off = 0; off + 4 <= Math.min(buf.length, 0x80); off += 4) {
      const v = buf.readUInt32LE(off);
      if (!v) continue;
      const ptr = hex(v);
      const refIr = irByPc.get(ptr);
      const refRec = recordByBase.get(ptr);
      const str = printable(buf, off);
      if (refIr || refRec || str) {
        refs.push({
          off,
          value: ptr,
          ir: refIr ? refIr.id : "",
          irValue: refIr ? (refIr.best || refIr.text || refIr.ir || refIr.expr || "") : "",
          hasRecord: !!refRec,
          str,
        });
      }
    }
    for (const ref of refs) {
      const parts = [`+${ref.off.toString(16).padStart(2, "0")}`, ref.value];
      if (ref.ir) parts.push(`-> ${ref.ir} ${JSON.stringify(ref.irValue)}`);
      if (ref.hasRecord && !ref.ir) parts.push(`record`);
      if (ref.str) parts.push(`str=${JSON.stringify(ref.str)}`);
      lines.push(parts.join(" "));
    }
    const strings = refs.map((r) => r.str).filter(likelyBusinessString).sort((a, b) => b.length - a.length);
    const refIds = refs.filter((r) => r.ir).map((r) => r.ir);
    const suggestedValue = strings[0] || "";
    if (suggestedValue || refIds.length) {
      suggestions.push({ id: t.id, pc: t.pc, op: t.op, suggestedValue, refIds: [...new Set(refIds)] });
    }
    json.push({ id: t.id, pc: t.pc, op: t.op, expr: t.expr, refs });
  }

  fs.writeFileSync(outPath, lines.join("\n") + "\n");
  fs.writeFileSync(outPath.replace(/\.txt$/, ".json"), JSON.stringify(json, null, 2));
  fs.writeFileSync(outPath.replace(/\.txt$/, ".suggestions.json"), JSON.stringify(suggestions, null, 2));
  console.log(outPath);
  console.log(outPath.replace(/\.txt$/, ".json"));
  console.log(outPath.replace(/\.txt$/, ".suggestions.json"));
}

main();
