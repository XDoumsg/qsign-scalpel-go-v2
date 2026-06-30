#!/usr/bin/env node

const fs = require("fs");

const input = process.argv[2];
const outPrefix = process.argv[3] || "/tmp/qsign-vm-dataflow";

if (!input) {
  console.error("usage: node tools/qsign-vm-dataflow.js <lifted-records.jsonl> [out-prefix]");
  process.exit(2);
}

function readJSONL(file) {
  return fs.readFileSync(file, "utf8").split(/\n/).filter(Boolean).map(JSON.parse);
}

function hex(value, width = 0) {
  const text = BigInt(value).toString(16);
  return "0x" + (width ? text.padStart(width, "0") : text);
}

function hex32(value) {
  return hex(BigInt.asUintN(32, BigInt(value)), 8);
}

function u32Ascii(value) {
  if (!value) return "";
  const b = Buffer.alloc(4);
  b.writeUInt32LE(value >>> 0, 0);
  const s = b.toString("latin1").replace(/\0/g, "");
  return /^[\x20-\x7e]+$/.test(s) ? s : "";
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

function fullText(rec) {
  if (!rec || !Array.isArray(rec.strings) || rec.strings.length === 0) return "";
  const scored = rec.strings
    .filter((s) => /^[\x20-\x7e]{4,}$/.test(s))
    .map((s, index) => ({
      s,
      index,
      score: (s.includes(".") ? 100 : 0) + (s.includes("/") ? 40 : 0) + Math.min(s.length, 240),
    }))
    .sort((a, b) => b.score - a.score || a.index - b.index);
  return scored[0] ? scored[0].s : "";
}

function classifyText(s) {
  if (!s) return "";
  if (/SsoEstablishShareKey|getToken|ecdh_access/.test(s)) return "ecdh";
  if (/Android|Build|Asia\/Shanghai|SoftKeyboard|release-keys|asimd|pmull|crc32|sha|MOLY|V14|Dalvik|cpu|mondrian/.test(s)) return "env";
  if (/^V1_AND_SQ_|9\.1\.16/.test(s)) return "qua";
  if (/^[0-9a-fA-F]{32,}$/.test(s)) return "hex";
  if (/^\/data\/app|base\.apk|mobileqq|tencent/.test(s)) return "path";
  if (/^(trpc\.|ConnAuthSvr\.|eSvc\.|friendlist\.|QChannelSvr\.|FeedCloudSvr\.)/.test(s)) return "service";
  return "text";
}

function normalizeRecord(raw) {
  return {
    seq: raw.seq,
    ptr: raw.ptr || raw.pc,
    writePc: raw.writePc,
    handler: raw.handler,
    op: raw.op,
    tag: raw.tag,
    a: raw.a >>> 0,
    b: raw.b >>> 0,
    c: raw.c >>> 0,
    d: raw.d >>> 0,
    e: raw.e >>> 0,
    strings: raw.strings || [],
    expr: raw.expr || "",
  };
}

function buildNode(rec, records) {
  const hasPtr = (value) => records.has(hex(value));
  const ref = (value) => {
    const ptr = hex(value);
    return hasPtr(value) ? ptr : null;
  };
  const literal = (value) => {
    const text = u32Ascii(value);
    return text ? { kind: "ascii32", value: text, raw: hex32(value) } : { kind: "u32", value: hex32(value) };
  };
  const deps = [];
  const args = {};
  let pseudo = "";
  switch (rec.op) {
    case "const":
      args.value = hex32(rec.a);
      pseudo = `const_u32(${hex32(rec.a)})`;
      break;
    case "slice": {
      const src = ref(rec.b);
      if (src) deps.push(src);
      args.source = src || literal(rec.b);
      args.length = rec.d >>> 0;
      args.flag = rec.a >>> 0;
      pseudo = `slice(${src || JSON.stringify(args.source.value)}, ${args.length}${args.flag ? `, flag=${args.flag}` : ""})`;
      break;
    }
    case "field": {
      const target = ref(rec.d);
      if (target) deps.push(target);
      args.prefix = inlineAscii(rec.a, rec.c);
      args.index = rec.b >>> 0;
      args.target = target || literal(rec.d);
      pseudo = `field(${JSON.stringify(args.prefix)}, ${args.index}, ${target || JSON.stringify(args.target.value)})`;
      break;
    }
    case "imm": {
      const mid = ref(rec.b);
      if (mid) deps.push(mid);
      args.tag = hex32(rec.a);
      args.source = mid || literal(rec.b);
      args.suffix = inlineAscii(rec.d, rec.e);
      pseudo = `imm(${args.tag}, ${mid || JSON.stringify(args.source.value)}${args.suffix ? `, ${JSON.stringify(args.suffix)}` : ""})`;
      break;
    }
    case "cat": {
      const mid = ref(rec.b);
      if (mid) deps.push(mid);
      args.left = inlineAscii(rec.a);
      args.middle = mid || (rec.b ? literal(rec.b) : null);
      args.right = inlineAscii(rec.d, rec.e);
      pseudo = `cat(${[args.left ? JSON.stringify(args.left) : "", mid || (args.middle ? JSON.stringify(args.middle.value) : ""), args.right ? JSON.stringify(args.right) : ""].filter(Boolean).join(", ")})`;
      break;
    }
    default:
      pseudo = `${rec.op}(${hex32(rec.a)}, ${hex32(rec.b)}, ${hex32(rec.c)}, ${hex32(rec.d)}, ${hex32(rec.e)})`;
      break;
  }
  return {
    id: rec.ptr,
    seq: rec.seq,
    op: rec.op,
    handler: rec.handler,
    writePc: rec.writePc,
    args,
    deps: [...new Set(deps)],
    pseudo,
    text: fullText(rec),
    textClass: classifyText(fullText(rec)),
    expr: rec.expr,
    pointerFields: pointerFields(rec),
    signedFields: signedFields(rec),
  };
}

function asSigned32(value) {
  return value > 0x7fffffff ? value - 0x100000000 : value;
}

function pointerKind(value) {
  if (value >= 0x20000000 && value < 0x20400000) return "vm_heap";
  if (value >= 0x10000000 && value < 0x18000000) return "code_or_rodata";
  if (value >= 0xc0000000 && value < 0xc1000000) return "stack";
  return "";
}

function pointerFields(rec) {
  const out = {};
  for (const [name, value] of [["a", rec.a], ["b", rec.b], ["c", rec.c], ["d", rec.d], ["e", rec.e]]) {
    const kind = pointerKind(value >>> 0);
    if (kind) out[name] = { value: hex32(value), kind };
  }
  return out;
}

function signedFields(rec) {
  const out = {};
  for (const [name, value] of [["a", rec.a], ["b", rec.b], ["c", rec.c], ["d", rec.d], ["e", rec.e]]) {
    const signed = asSigned32(value >>> 0);
    if (signed < 0) out[name] = signed;
  }
  return out;
}

function exprFor(node, nodes, seen = new Set()) {
  if (!node) return "?";
  if (seen.has(node.id)) return `<cycle:${node.id}>`;
  const nextSeen = new Set(seen);
  nextSeen.add(node.id);
  const child = (id) => exprFor(nodes.get(id), nodes, nextSeen);
  switch (node.op) {
    case "const":
      return node.pseudo;
    case "slice":
      return `slice(${node.deps[0] ? child(node.deps[0]) : JSON.stringify(node.args.source.value)}, ${node.args.length}${node.args.flag ? `, flag=${node.args.flag}` : ""})`;
    case "field":
      return `field(${JSON.stringify(node.args.prefix)}, ${node.args.index}, ${node.deps[0] ? child(node.deps[0]) : JSON.stringify(node.args.target.value)})`;
    case "imm":
      return `imm(${node.args.tag}, ${node.deps[0] ? child(node.deps[0]) : JSON.stringify(node.args.source.value)}${node.args.suffix ? `, ${JSON.stringify(node.args.suffix)}` : ""})`;
    case "cat":
      return `cat(${[node.args.left ? JSON.stringify(node.args.left) : "", node.deps[0] ? child(node.deps[0]) : node.args.middle ? JSON.stringify(node.args.middle.value) : "", node.args.right ? JSON.stringify(node.args.right) : ""].filter(Boolean).join(", ")})`;
    default:
      return node.text ? JSON.stringify(node.text) : node.pseudo;
  }
}

function main() {
  const records = new Map();
  for (const raw of readJSONL(input).map(normalizeRecord)) records.set(raw.ptr, raw);
  const nodes = new Map();
  for (const rec of records.values()) nodes.set(rec.ptr, buildNode(rec, records));

  const incoming = new Map();
  const outgoing = new Map();
  for (const node of nodes.values()) {
    outgoing.set(node.id, node.deps.length);
    for (const dep of node.deps) incoming.set(dep, (incoming.get(dep) || 0) + 1);
  }
  const roots = [...nodes.values()]
    .filter((node) => (incoming.get(node.id) || 0) === 0 && node.deps.length > 0)
    .sort((a, b) => b.seq - a.seq);
  const leaves = [...nodes.values()]
    .filter((node) => node.deps.length === 0 && (incoming.get(node.id) || 0) > 0)
    .sort((a, b) => (incoming.get(b.id) || 0) - (incoming.get(a.id) || 0));
  const interestingRoots = roots.filter((node) => node.textClass !== "" || /cat|slice|imm|field/.test(node.op)).slice(0, 80);
  const textNodes = [...nodes.values()]
    .filter((node) => node.text)
    .sort((a, b) => a.seq - b.seq);
  const complexNodes = [...nodes.values()]
    .filter((node) => ["cat", "slice", "imm", "field"].includes(node.op))
    .sort((a, b) => a.seq - b.seq);
  const pointerNodes = [...nodes.values()]
    .filter((node) => Object.keys(node.pointerFields).length > 0)
    .sort((a, b) => a.seq - b.seq);
  const negativeNodes = [...nodes.values()]
    .filter((node) => Object.keys(node.signedFields).length > 0)
    .sort((a, b) => a.seq - b.seq);

  const graph = {
    input,
    nodeCount: nodes.size,
    edgeCount: [...nodes.values()].reduce((sum, node) => sum + node.deps.length, 0),
    opCounts: [...nodes.values()].reduce((acc, node) => {
      acc[node.op] = (acc[node.op] || 0) + 1;
      return acc;
    }, {}),
    roots: roots.map((node) => node.id),
    leaves: leaves.map((node) => node.id),
    complexNodes: complexNodes.map((node) => node.id),
    pointerNodes: pointerNodes.map((node) => node.id),
    negativeNodes: negativeNodes.map((node) => node.id),
    nodes: Object.fromEntries([...nodes.entries()]),
  };

  const report = [];
  report.push("# qsign sign VM dataflow");
  report.push("");
  report.push("## summary");
  report.push(`nodes=${graph.nodeCount}`);
  report.push(`edges=${graph.edgeCount}`);
  report.push(`ops=${JSON.stringify(graph.opCounts)}`);
  report.push(`roots=${roots.length}`);
  report.push(`leaves=${leaves.length}`);
  report.push(`complex=${complexNodes.length}`);
  report.push(`pointerArgNodes=${pointerNodes.length}`);
  report.push(`negativeArgNodes=${negativeNodes.length}`);
  report.push("");
  report.push("## root candidates");
  for (const node of interestingRoots) {
    report.push(`${node.id} seq=${node.seq} op=${node.op} class=${node.textClass || "-"} deps=${JSON.stringify(node.deps)} pseudo=${exprFor(node, nodes)}`);
    if (node.text) report.push(`  text=${JSON.stringify(node.text)}`);
  }
  report.push("");
  report.push("## complex materialized records");
  for (const node of complexNodes) {
    const ptrs = Object.keys(node.pointerFields).length ? ` pointers=${JSON.stringify(node.pointerFields)}` : "";
    const neg = Object.keys(node.signedFields).length ? ` signed=${JSON.stringify(node.signedFields)}` : "";
    report.push(`${node.id} seq=${node.seq} op=${node.op} pseudo=${node.pseudo}${ptrs}${neg}`);
    if (node.text) report.push(`  text=${JSON.stringify(node.text)} class=${node.textClass || "-"}`);
  }
  report.push("");
  report.push("## pointer argument records");
  for (const node of pointerNodes.slice(0, 120)) {
    report.push(`${node.id} seq=${node.seq} op=${node.op} pointers=${JSON.stringify(node.pointerFields)} text=${JSON.stringify(node.text || "")}`);
  }
  report.push("");
  report.push("## negative argument records");
  for (const node of negativeNodes.slice(0, 120)) {
    report.push(`${node.id} seq=${node.seq} op=${node.op} signed=${JSON.stringify(node.signedFields)} pseudo=${node.pseudo}`);
  }
  report.push("");
  report.push("## hot leaves");
  for (const node of leaves.slice(0, 60)) {
    report.push(`${node.id} incoming=${incoming.get(node.id) || 0} seq=${node.seq} op=${node.op} class=${node.textClass || "-"} text=${JSON.stringify(node.text || "")}`);
  }
  report.push("");
  report.push("## text nodes");
  for (const node of textNodes.slice(0, 180)) {
    report.push(`${node.id} seq=${node.seq} op=${node.op} class=${node.textClass || "-"} text=${JSON.stringify(node.text)}`);
  }

  const skeleton = [];
  skeleton.push("// Generated from qsign VM materialized record dataflow.");
  skeleton.push("// This models data dependencies between recovered VM record objects.");
  skeleton.push("");
  skeleton.push("function const_u32(value) { return { type: 'const_u32', value }; }");
  skeleton.push("function cat(...parts) { return parts.filter((x) => x !== '' && x != null).join(''); }");
  skeleton.push("function slice(source, length, flag = 0) { return { type: 'slice', source, length, flag }; }");
  skeleton.push("function field(prefix, index, target) { return { type: 'field', prefix, index, target }; }");
  skeleton.push("function imm(tag, source, suffix = '') { return { type: 'imm', tag, source, suffix }; }");
  skeleton.push("");
  skeleton.push("const recoveredRoots = Object.freeze([");
  for (const node of interestingRoots.slice(0, 40)) {
    skeleton.push(`  { id: ${JSON.stringify(node.id)}, seq: ${node.seq}, op: ${JSON.stringify(node.op)}, textClass: ${JSON.stringify(node.textClass)}, text: ${JSON.stringify(node.text)}, expr: ${JSON.stringify(exprFor(node, nodes))} },`);
  }
  skeleton.push("]);");
  skeleton.push("");
  skeleton.push("const recoveredComplexRecords = Object.freeze([");
  for (const node of complexNodes) {
    skeleton.push(`  { id: ${JSON.stringify(node.id)}, seq: ${node.seq}, op: ${JSON.stringify(node.op)}, pseudo: ${JSON.stringify(node.pseudo)}, textClass: ${JSON.stringify(node.textClass)}, text: ${JSON.stringify(node.text)}, pointerFields: ${JSON.stringify(node.pointerFields)}, signedFields: ${JSON.stringify(node.signedFields)} },`);
  }
  skeleton.push("]);");
  skeleton.push("");
  skeleton.push("const recoveredTexts = Object.freeze([");
  for (const node of textNodes.slice(0, 120)) {
    skeleton.push(`  { id: ${JSON.stringify(node.id)}, seq: ${node.seq}, op: ${JSON.stringify(node.op)}, textClass: ${JSON.stringify(node.textClass)}, text: ${JSON.stringify(node.text)} },`);
  }
  skeleton.push("]);");
  skeleton.push("");
  skeleton.push("function recoveredSignDataflow() {");
  skeleton.push("  return {");
  skeleton.push("    stage: 'sign-materialized-dataflow',");
  skeleton.push("    rootCount: recoveredRoots.length,");
  skeleton.push("    complexCount: recoveredComplexRecords.length,");
  skeleton.push("    roots: recoveredRoots,");
  skeleton.push("    complexRecords: recoveredComplexRecords,");
  skeleton.push("    texts: recoveredTexts,");
  skeleton.push("  };");
  skeleton.push("}");
  skeleton.push("");
  skeleton.push("module.exports = { const_u32, cat, slice, field, imm, recoveredRoots, recoveredComplexRecords, recoveredTexts, recoveredSignDataflow };");

  fs.writeFileSync(`${outPrefix}.json`, JSON.stringify(graph, null, 2));
  fs.writeFileSync(`${outPrefix}.txt`, report.join("\n") + "\n");
  fs.writeFileSync(`${outPrefix}.skeleton.js`, skeleton.join("\n") + "\n");
  console.log(`${outPrefix}.json`);
  console.log(`${outPrefix}.txt`);
  console.log(`${outPrefix}.skeleton.js`);
}

main();
