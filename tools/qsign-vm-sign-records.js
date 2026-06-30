#!/usr/bin/env node

const fs = require("fs");

const recordsPath = process.argv[2] || "/tmp/qsign-vm-sign-records.records.jsonl";
const signOutputPath = process.argv[3] || "/tmp/qsign-sign-output.json";
const outPath = process.argv[4] || "/tmp/qsign-vm-sign-summary.txt";

function readJSONL(file) {
  return fs.readFileSync(file, "utf8").split(/\n/).filter(Boolean).map(JSON.parse);
}

function readSignJSON(file) {
  const text = fs.readFileSync(file, "utf8");
  const line = text.split(/\n/).find((x) => x.trim().startsWith("{"));
  return line ? JSON.parse(line) : {};
}

function printable(s) {
  return s && /^[\x20-\x7e]{4,}$/.test(s);
}

function classifyString(s, sign) {
  if (!s) return "";
  const input = sign.input || {};
  if (s === input.cmd) return "input.cmd";
  if (s === input.signUin || s === String(input.uin)) return "input.uin";
  if (s === input.qua) return "input.qua";
  if (s === input.guid) return "input.guid";
  if (s === input.androidId) return "input.androidId";
  if (s.includes("SsoEstablishShareKey")) return "ecdh.service";
  if (s.startsWith("V1_AND_SQ_")) return "qua";
  if (s.startsWith("assets/") || s.includes("/lib/")) return "asset.path";
  if (/^(trpc\.|ConnAuthSvr\.|FeedCloudSvr\.|QChannelSvr\.|eSvc\.|friendlist\.|so\.|miniapp\.)/.test(s)) return "service";
  if (/Android|Build|Asia\/Shanghai|SoftKeyboard|release-keys|asimd|MOLY|V14|TKQ|Dalvik|mondrian|cpu|sha|pmull|crc32/.test(s)) return "environment";
  return "string";
}

function add(map, key, value) {
  if (!map.has(key)) map.set(key, []);
  map.get(key).push(value);
}

function main() {
  const records = readJSONL(recordsPath);
  const sign = readSignJSON(signOutputPath);
  const byOp = new Map();
  const byWritePc = new Map();
  const strings = [];
  const consts = [];
  for (const rec of records) {
    add(byOp, rec.op, rec);
    add(byWritePc, rec.writePc, rec);
    if (rec.op === "const") consts.push(rec);
    for (const s of rec.strings || []) {
      if (!printable(s)) continue;
      strings.push({ seq: rec.seq, pc: rec.ptr, op: rec.op, value: s, class: classifyString(s, sign), expr: rec.expr });
    }
  }
  const uniqueStrings = [];
  const seenStrings = new Set();
  for (const item of strings.sort((a, b) => a.seq - b.seq)) {
    const key = `${item.value}:${item.class}`;
    if (seenStrings.has(key)) continue;
    seenStrings.add(key);
    uniqueStrings.push(item);
  }
  const interesting = uniqueStrings.filter((x) => x.class !== "string" || x.value.length >= 12);
  const topWritePc = [...byWritePc.entries()].sort((a, b) => b[1].length - a[1].length).slice(0, 20);

  const json = {
    input: sign.input || {},
    resultLengths: sign.result ? {
      sign: (sign.result.sign || "").length / 2,
      extra: (sign.result.extra || "").length / 2,
      token: (sign.result.token || "").length / 2,
    } : {},
    packets: (sign.packets || []).map((p) => ({ cmd: p.cmd, dataLength: (p.dataHex || "").length / 2, callbackId: p.callbackId })),
    countsByOp: Object.fromEntries([...byOp.entries()].map(([k, v]) => [k, v.length])),
    topWritePc: topWritePc.map(([pc, rows]) => ({ pc, count: rows.length, ops: Object.fromEntries([...new Set(rows.map((r) => r.op))].map((op) => [op, rows.filter((r) => r.op === op).length])) })),
    strings: interesting,
    consts: consts.map((r) => ({ seq: r.seq, pc: r.ptr, expr: r.expr, a: r.a })),
  };

  const lines = [];
  lines.push("# qsign sign VM record-only summary");
  lines.push("");
  lines.push("## sign input");
  lines.push(JSON.stringify(json.input, null, 2));
  lines.push("");
  lines.push("## result");
  lines.push(JSON.stringify(json.resultLengths, null, 2));
  lines.push("");
  lines.push("## packets");
  for (const p of json.packets) lines.push(`${p.cmd} dataLength=${p.dataLength} callbackId=${p.callbackId}`);
  lines.push("");
  lines.push("## record counts");
  lines.push(JSON.stringify(json.countsByOp, null, 2));
  lines.push("");
  lines.push("## top write PCs");
  for (const row of json.topWritePc) lines.push(`${row.pc} count=${row.count} ops=${JSON.stringify(row.ops)}`);
  lines.push("");
  lines.push("## strings / inputs");
  for (const s of interesting) lines.push(`${String(s.seq).padStart(6)} ${s.class.padEnd(16)} ${s.pc} ${s.op} ${JSON.stringify(s.value)} expr=${s.expr}`);
  lines.push("");
  lines.push("## const sample");
  for (const c of json.consts.slice(0, 80)) lines.push(`${String(c.seq).padStart(6)} ${c.pc} ${c.expr}`);

  fs.writeFileSync(outPath, lines.join("\n") + "\n");
  fs.writeFileSync(outPath.replace(/\.txt$/, ".json"), JSON.stringify(json, null, 2));
  console.log(outPath);
  console.log(outPath.replace(/\.txt$/, ".json"));
}

main();
