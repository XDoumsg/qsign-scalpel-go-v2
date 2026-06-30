#!/usr/bin/env node

const fs = require("fs");

const input = process.argv[2];
const outPrefix = process.argv[3] || "/tmp/qsign-vm-recordregs";

if (!input) {
  console.error("usage: node tools/qsign-vm-recordregs-report.js <record-trace-with-regs.jsonl> [out-prefix]");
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

function parseRow(row) {
  const buf = Buffer.from(row.raw || "", "hex");
  if (buf.length < 0x20) return null;
  const tag = u32le(buf, 8);
  return {
    seq: row.seq,
    event: row.event || row.seq || 0,
    ptr: row.base,
    addr: row.addr,
    pc: row.pc,
    size: row.size,
    handler: hex(u64le(buf, 0)),
    tag,
    op: opName(tag),
    a: u32le(buf, 12),
    b: u32le(buf, 16),
    c: u32le(buf, 20),
    d: u32le(buf, 24),
    e: u32le(buf, 28),
    strings: printableStrings(buf),
    regs: row.regs || {},
    ctxHits: row.ctxHits || {},
  };
}

function add(map, key, value = 1) {
  map.set(key, (map.get(key) || 0) + value);
}

function top(map, n = 12) {
  return [...map.entries()].sort((a, b) => b[1] - a[1] || String(a[0]).localeCompare(String(b[0]))).slice(0, n);
}

function countRegsMatching(row, value) {
  const out = new Map();
  for (const [name, regValue] of Object.entries(row.regs || {})) {
    if (regValue === value) add(out, name);
  }
  return out;
}

function mergeCounts(target, source) {
  for (const [key, value] of source.entries()) add(target, key, value);
}

function classifyString(s) {
  if (/SsoEstablishShareKey|getToken|ecdh_access/.test(s)) return "ecdh";
  if (/Android|Build|Asia\/Shanghai|SoftKeyboard|release-keys|asimd|pmull|crc32|sha|MOLY|V14|Dalvik|cpu|mondrian/.test(s)) return "env";
  if (/^V1_AND_SQ_|9\.1\.16/.test(s)) return "qua";
  if (/^[0-9a-fA-F]{16,}$/.test(s)) return "hex";
  if (/^\/data\/app|base\.apk|mobileqq|tencent/.test(s)) return "path";
  if (/^(trpc\.|ConnAuthSvr\.|eSvc\.|friendlist\.|QChannelSvr\.|FeedCloudSvr\.)/.test(s)) return "service";
  return "string";
}

function main() {
  const rows = readJSONL(input);
  const records = rows.map(parseRow).filter(Boolean);
  const byPc = new Map();
  const byOp = new Map();
  const byPtr = new Map();
  for (const rec of records) {
    if (!byPc.has(rec.pc)) byPc.set(rec.pc, []);
    byPc.get(rec.pc).push(rec);
    add(byOp, rec.op);
    byPtr.set(rec.ptr, rec);
  }

  const pcSummaries = [];
  for (const [pc, rs] of byPc.entries()) {
    const ops = new Map();
    const baseRegs = new Map();
    const addrRegs = new Map();
    const ctxKeys = new Map();
    for (const rec of rs) {
      add(ops, rec.op);
      mergeCounts(baseRegs, countRegsMatching(rec, rec.ptr));
      mergeCounts(addrRegs, countRegsMatching(rec, rec.addr));
      for (const [key, value] of Object.entries(rec.ctxHits)) add(ctxKeys, `${key}=${value}`);
    }
    pcSummaries.push({
      pc,
      count: rs.length,
      ops: Object.fromEntries(top(ops, 10)),
      baseRegs: Object.fromEntries(top(baseRegs, 8)),
      addrRegs: Object.fromEntries(top(addrRegs, 8)),
      ctxHits: Object.fromEntries(top(ctxKeys, 8)),
    });
  }
  pcSummaries.sort((a, b) => b.count - a.count);

  const strings = [];
  const seenStrings = new Set();
  for (const rec of records) {
    for (const s of rec.strings) {
      if (s.length < 4) continue;
      const key = `${classifyString(s)}:${s}`;
      if (seenStrings.has(key)) continue;
      seenStrings.add(key);
      strings.push({ seq: rec.seq, ptr: rec.ptr, pc: rec.pc, op: rec.op, class: classifyString(s), value: s });
    }
  }

  const json = {
    input,
    rows: rows.length,
    uniqueRecords: byPtr.size,
    countsByOp: Object.fromEntries(top(byOp, 20)),
    topWritePcs: pcSummaries.slice(0, 40),
    strings: strings.filter((s) => s.class !== "string" || s.value.length >= 12),
  };

  const report = [];
  report.push("# qsign sign VM record+regs report");
  report.push("");
  report.push("## status");
  report.push(`recordWriteRows=${rows.length}`);
  report.push(`uniqueRecordPtrs=${byPtr.size}`);
  report.push(`countsByOp=${JSON.stringify(json.countsByOp)}`);
  report.push("");
  report.push("## interpretation");
  report.push("This is an offline materialized VM-record view, not a dispatcher-ordered execution trace yet.");
  report.push("It is enough to recover the VM bytecode objects, handler families, constants, strings, and data-building graph candidates.");
  report.push("It is not enough by itself to prove the exact runtime VM-PC order for repeated or branch-dependent records.");
  report.push("");
  report.push("## top write handlers");
  for (const pc of pcSummaries.slice(0, 30)) {
    report.push(`${pc.pc} count=${pc.count} ops=${JSON.stringify(pc.ops)} baseRegs=${JSON.stringify(pc.baseRegs)} addrRegs=${JSON.stringify(pc.addrRegs)}`);
    const ctx = Object.entries(pc.ctxHits).slice(0, 4);
    for (const [key, count] of ctx) report.push(`  ctx ${count} ${key}`);
  }
  report.push("");
  report.push("## recovered strings");
  for (const s of json.strings.slice(0, 160)) {
    report.push(`${String(s.seq).padStart(6)} ${s.class.padEnd(8)} ${s.ptr} ${s.op.padEnd(7)} ${JSON.stringify(s.value)} pc=${s.pc}`);
  }

  const recordsTxt = [];
  recordsTxt.push("# qsign sign VM records by materialization order");
  recordsTxt.push(`# rows=${records.length} unique=${byPtr.size}`);
  for (const rec of records) {
    const args = [`a=${hex32(rec.a)}`, `b=${hex32(rec.b)}`, `c=${hex32(rec.c)}`, `d=${hex32(rec.d)}`, `e=${hex32(rec.e)}`].join(" ");
    const regs = Object.keys(rec.regs || {}).length ? ` baseRegs=${JSON.stringify(Object.fromEntries(top(countRegsMatching(rec, rec.ptr), 4)))} addrRegs=${JSON.stringify(Object.fromEntries(top(countRegsMatching(rec, rec.addr), 4)))}` : "";
    const str = rec.strings.length ? ` strings=${JSON.stringify(rec.strings.slice(0, 3))}` : "";
    recordsTxt.push(`${String(rec.seq).padStart(6)} event=${rec.event} ptr=${rec.ptr} write=${rec.addr}@${rec.pc} op=${rec.op} handler=${rec.handler} ${args}${regs}${str}`);
  }

  fs.writeFileSync(`${outPrefix}.report.txt`, report.join("\n") + "\n");
  fs.writeFileSync(`${outPrefix}.summary.json`, JSON.stringify(json, null, 2));
  fs.writeFileSync(`${outPrefix}.records.txt`, recordsTxt.join("\n") + "\n");
  console.log(`${outPrefix}.report.txt`);
  console.log(`${outPrefix}.summary.json`);
  console.log(`${outPrefix}.records.txt`);
}

main();
