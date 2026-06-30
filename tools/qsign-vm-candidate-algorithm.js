#!/usr/bin/env node

const fs = require("fs");

const complexPath = process.argv[2];
const signOutputPath = process.argv[3];
const outPrefix = process.argv[4] || "/tmp/qsign-vm-candidate-algorithm";

if (!complexPath || !signOutputPath) {
  console.error("usage: node tools/qsign-vm-candidate-algorithm.js <enriched-complex.json> <sign-output.raw.json> [out-prefix]");
  process.exit(2);
}

function readSign(file) {
  const text = fs.readFileSync(file, "utf8");
  const line = text.split(/\n/).find((x) => x.trim().startsWith("{"));
  if (!line) throw new Error(`no JSON object found in ${file}`);
  return JSON.parse(line);
}

function bucket(ev) {
  const text = JSON.stringify(ev.derefTexts || {}) + " " + ev.expression;
  if (/assets\/.*\.MD5|classes\d+\.dex\.MD5|KingkongPatch|business_theme_config|camera\//.test(text)) return "asset-integrity/noise";
  if (/asimd|pmull|crc32|sha|Android|Build|Dalvik|Asia\/Shanghai|release-keys|MOLY|V14|mondrian/.test(text)) return "env-signal";
  if (/SsoEstablishShareKey|getToken|ecdh_access/.test(text)) return "ecdh-flow";
  if (/0x20a|0x208|stack\(|\.#\.&|P\.\.\.|v\+\.\./.test(text)) return "binary-buffer";
  if (/^field\(prefix=\">|^cat\(\">|source=-|index=-/.test(ev.expression)) return "slot/index";
  return "unknown";
}

function hexBytesFromEvent(ev) {
  const out = [];
  for (const [name, field] of Object.entries(ev.fields || {})) {
    if (!field.deref || !field.deref.hexPrefix) continue;
    out.push({ field: name, ptr: field.deref.ptr, hex: field.deref.hexPrefix, text: field.deref.text || "" });
  }
  return out;
}

function longestCommonHex(a, b) {
  const minBytes = 4;
  let best = { bytes: 0, aAt: -1, bAt: -1, hex: "" };
  const maxLen = Math.min(a.length, b.length);
  for (let len = maxLen - (maxLen % 2); len >= minBytes * 2; len -= 2) {
    for (let i = 0; i + len <= a.length; i += 2) {
      const sub = a.slice(i, i + len);
      const j = b.indexOf(sub);
      if (j >= 0 && len / 2 > best.bytes) {
        return { bytes: len / 2, aAt: i / 2, bAt: j / 2, hex: sub };
      }
    }
  }
  return best;
}

function matchOutputs(ev, outputs) {
  const matches = [];
  for (const part of hexBytesFromEvent(ev)) {
    for (const [name, hex] of Object.entries(outputs)) {
      const m = longestCommonHex(part.hex.toLowerCase(), hex.toLowerCase());
      if (m.bytes >= 4) matches.push({ output: name, field: part.field, ptr: part.ptr, bytes: m.bytes, eventOffset: m.aAt, outputOffset: m.bAt, hex: m.hex, text: part.text });
    }
  }
  return matches.sort((a, b) => b.bytes - a.bytes);
}

function main() {
  const complex = JSON.parse(fs.readFileSync(complexPath, "utf8"));
  const sign = readSign(signOutputPath);
  const outputs = {
    sign: sign.result.sign || "",
    extra: sign.result.extra || "",
    token: sign.result.token || "",
    packet0: sign.packets && sign.packets[0] ? sign.packets[0].dataHex || "" : "",
    packet1: sign.packets && sign.packets[1] ? sign.packets[1].dataHex || "" : "",
  };
  const events = (complex.events || []).map((ev) => ({ ...ev, bucket: bucket(ev) }));
  const candidates = events
    .filter((ev) => ev.bucket !== "asset-integrity/noise")
    .map((ev) => ({ ...ev, outputMatches: matchOutputs(ev, outputs) }));
  const focused = candidates.filter((ev) => ev.bucket === "binary-buffer" || ev.bucket === "slot/index" || ev.outputMatches.length > 0);
  const byBucket = {};
  for (const ev of candidates) byBucket[ev.bucket] = (byBucket[ev.bucket] || 0) + 1;
  const matches = focused.flatMap((ev) => ev.outputMatches.map((m) => ({ seq: ev.seq, base: ev.base, op: ev.op, expression: ev.expression, bucket: ev.bucket, ...m }))).sort((a, b) => b.bytes - a.bytes);

  const lines = [];
  lines.push("# qsign sign candidate recovered algorithm");
  lines.push("");
  lines.push("## summary");
  lines.push(`complexEvents=${events.length}`);
  lines.push(`nonAssetCandidates=${candidates.length}`);
  lines.push(`focusedCandidates=${focused.length}`);
  lines.push(`buckets=${JSON.stringify(byBucket)}`);
  lines.push(`outputMatches=${matches.length}`);
  lines.push(`resultLengths=${JSON.stringify({ sign: outputs.sign.length / 2, extra: outputs.extra.length / 2, token: outputs.token.length / 2 })}`);
  lines.push("");
  lines.push("## output byte matches");
  if (matches.length === 0) {
    lines.push("No >=4 byte direct substring matches between event deref prefixes and sign/extra/token/packet payloads.");
  } else {
    for (const m of matches.slice(0, 80)) {
      lines.push(`${m.bytes}B ${m.output}@${m.outputOffset} seq=${m.seq} ${m.bucket} ${m.base} ${m.op} field=${m.field}@${m.ptr} eventOff=${m.eventOffset} hex=${m.hex}`);
      lines.push(`  ${m.expression}`);
      if (m.text) lines.push(`  text=${JSON.stringify(m.text)}`);
    }
  }
  lines.push("");
  lines.push("## focused candidate events");
  for (const ev of focused.slice(0, 140)) {
    lines.push(`${String(ev.seq).padStart(6)} ${ev.bucket.padEnd(14)} ${ev.base} ${ev.op.padEnd(6)} ${ev.expression} pc=${ev.pc}`);
    for (const [field, text] of Object.entries(ev.derefTexts || {})) lines.push(`  ${field}=${JSON.stringify(text)}`);
    for (const m of ev.outputMatches.slice(0, 4)) lines.push(`  match ${m.output}@${m.outputOffset} ${m.bytes}B field=${m.field}@${m.ptr}`);
  }

  const skeleton = [];
  skeleton.push("// Candidate qsign sign algorithm skeleton from VMP complex events.");
  skeleton.push("// Asset-integrity/resource events are filtered out. Remaining events need byte-level validation.");
  skeleton.push("");
  skeleton.push("const resultShape = Object.freeze(" + JSON.stringify({ sign: outputs.sign.length / 2, extra: outputs.extra.length / 2, token: outputs.token.length / 2 }, null, 2) + ");");
  skeleton.push("");
  skeleton.push("const candidateEvents = Object.freeze(" + JSON.stringify(focused, null, 2) + ");");
  skeleton.push("");
  skeleton.push("function recoveredSignAlgorithm(input) {");
  skeleton.push("  return {");
  skeleton.push("    stage: 'candidate-sign-algorithm',");
  skeleton.push("    input,");
  skeleton.push("    resultShape,");
  skeleton.push("    candidates: candidateEvents,");
  skeleton.push("    notes: [");
  skeleton.push("      'binary-buffer and slot/index events are preserved',");
  skeleton.push("      'asset-integrity/resource events are filtered out',");
  skeleton.push("      'direct output substring matches are recorded per event when present',");
  skeleton.push("    ],");
  skeleton.push("  };");
  skeleton.push("}");
  skeleton.push("");
  skeleton.push("module.exports = { resultShape, candidateEvents, recoveredSignAlgorithm };");

  fs.writeFileSync(`${outPrefix}.txt`, lines.join("\n") + "\n");
  fs.writeFileSync(`${outPrefix}.json`, JSON.stringify({ input: { complexPath, signOutputPath }, summary: { complexEvents: events.length, nonAssetCandidates: candidates.length, focusedCandidates: focused.length, buckets: byBucket, outputMatches: matches.length }, matches, candidates: focused }, null, 2));
  fs.writeFileSync(`${outPrefix}.skeleton.js`, skeleton.join("\n") + "\n");
  console.log(`${outPrefix}.txt`);
  console.log(`${outPrefix}.json`);
  console.log(`${outPrefix}.skeleton.js`);
}

main();
