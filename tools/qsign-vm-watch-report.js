#!/usr/bin/env node

const fs = require("fs");

const watchPath = process.argv[2];
const signOutputPath = process.argv[3];
const outPrefix = process.argv[4] || "/tmp/qsign-vm-watch-report";

if (!watchPath || !signOutputPath) {
  console.error("usage: node tools/qsign-vm-watch-report.js <watch.jsonl> <sign-output.raw.json> [out-prefix]");
  process.exit(2);
}

function readJSONL(file) {
  const text = fs.readFileSync(file, "utf8").trim();
  return text ? text.split(/\n/).filter(Boolean).map(JSON.parse) : [];
}

function readSign(file) {
  const text = fs.readFileSync(file, "utf8");
  const line = text.split(/\n/).find((x) => x.trim().startsWith("{"));
  return line ? JSON.parse(line) : {};
}

function printable(hex) {
  const b = Buffer.from(hex || "", "hex");
  return b.toString("latin1").replace(/\0/g, ".").replace(/[^\x20-\x7e]/g, ".").slice(0, 160);
}

function add(map, key, inc = 1) {
  map.set(key, (map.get(key) || 0) + inc);
}

function top(map, n = 12) {
  return [...map.entries()].sort((a, b) => b[1] - a[1] || String(a[0]).localeCompare(String(b[0]))).slice(0, n);
}

function longestCommonHex(a, b) {
  let best = { bytes: 0, aAt: -1, bAt: -1, hex: "" };
  const maxLen = Math.min(a.length, b.length);
  for (let len = maxLen - (maxLen % 2); len >= 8; len -= 2) {
    for (let i = 0; i + len <= a.length; i += 2) {
      const sub = a.slice(i, i + len);
      const j = b.indexOf(sub);
      if (j >= 0) return { bytes: len / 2, aAt: i / 2, bAt: j / 2, hex: sub };
    }
  }
  return best;
}

function main() {
  const rows = readJSONL(watchPath);
  const sign = readSign(signOutputPath);
  const outputs = {
    sign: sign.result && sign.result.sign || "",
    extra: sign.result && sign.result.extra || "",
    token: sign.result && sign.result.token || "",
    packet0: sign.packets && sign.packets[0] ? sign.packets[0].dataHex || "" : "",
    packet1: sign.packets && sign.packets[1] ? sign.packets[1].dataHex || "" : "",
  };
  const byWatch = new Map();
  const byPc = new Map();
  for (const row of rows) {
    if (!byWatch.has(row.watch)) byWatch.set(row.watch, []);
    byWatch.get(row.watch).push(row);
    add(byPc, row.pc);
  }
  const watchSummaries = [];
  const matches = [];
  for (const [watch, items] of byWatch.entries()) {
    const pcs = new Map();
    for (const row of items) add(pcs, row.pc);
    const last = items[items.length - 1] || {};
    const after = (last.after || "").toLowerCase();
    for (const [name, hex] of Object.entries(outputs)) {
      const m = longestCommonHex(after, (hex || "").toLowerCase());
      if (m.bytes >= 4) matches.push({ watch, output: name, bytes: m.bytes, watchOffset: m.aAt, outputOffset: m.bAt, hex: m.hex });
    }
    watchSummaries.push({
      watch,
      count: items.length,
      firstSeq: items[0] && items[0].seq,
      lastSeq: last.seq,
      topPcs: Object.fromEntries(top(pcs, 12)),
      lastAddr: last.addr,
      lastPc: last.pc,
      lastPrintable: printable(last.after || ""),
      baseOff: last.baseOff,
    });
  }
  watchSummaries.sort((a, b) => b.count - a.count);
  matches.sort((a, b) => b.bytes - a.bytes);

  const lines = [];
  lines.push("# qsign sign watch-flow report");
  lines.push("");
  lines.push("## summary");
  lines.push(`rows=${rows.length}`);
  lines.push(`watches=${watchSummaries.length}`);
  lines.push(`topPcs=${JSON.stringify(Object.fromEntries(top(byPc, 20)))}`);
  lines.push(`outputMatches=${matches.length}`);
  lines.push("");
  lines.push("## output matches from final watch snapshots");
  if (matches.length === 0) {
    lines.push("No >=4 byte direct substring matches from final watch snapshots to sign/extra/token/packet payloads.");
  } else {
    for (const m of matches.slice(0, 80)) lines.push(`${m.bytes}B ${m.watch} -> ${m.output}@${m.outputOffset} watchOff=${m.watchOffset} hex=${m.hex}`);
  }
  lines.push("");
  lines.push("## watches");
  for (const item of watchSummaries) {
    lines.push(`${item.watch} count=${item.count} seq=${item.firstSeq}-${item.lastSeq} last=${item.lastAddr}@${item.lastPc} baseOff=${item.baseOff}`);
    lines.push(`  topPcs=${JSON.stringify(item.topPcs)}`);
    lines.push(`  lastPrintable=${JSON.stringify(item.lastPrintable)}`);
  }

  fs.writeFileSync(`${outPrefix}.txt`, lines.join("\n") + "\n");
  fs.writeFileSync(`${outPrefix}.json`, JSON.stringify({ input: { watchPath, signOutputPath }, summary: { rows: rows.length, watches: watchSummaries.length, outputMatches: matches.length }, matches, watches: watchSummaries }, null, 2));
  console.log(`${outPrefix}.txt`);
  console.log(`${outPrefix}.json`);
}

main();
