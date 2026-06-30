#!/usr/bin/env node

const fs = require("fs");

const slotsPath = process.argv[2] || "/tmp/qsign-vm-tail-slots.json";
const execPath = process.argv[3] || "/tmp/qsign-vm-tail-exec.json";
const outPath = process.argv[4] || "/tmp/qsign-vm-tail-hostmap.txt";

function load(file) {
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

function unique(values) {
  return [...new Set(values.filter(Boolean))];
}

function classifyService(s) {
  if (s.startsWith("/data/")) return "path";
  if (s.startsWith("FeedCloudSvr.")) return "feedcloud";
  if (s.startsWith("QChannelSvr.")) return "qchannel";
  if (s.startsWith("trpc.")) return "trpc";
  if (s.startsWith("friendlist.")) return "friendlist";
  if (s.startsWith("ConnAuthSvr.")) return "auth";
  if (s.startsWith("eSvc.")) return "wallet";
  if (s.startsWith("so.") || s.startsWith("gcbind")) return "group";
  if (s.startsWith("cp.") || s.startsWith("x") || s.startsWith("t_") || s.startsWith("c_")) return "token";
  return "other";
}

function main() {
  const slots = load(slotsPath);
  const exec = load(execPath);
  const inputTable = slots.find((s) => s.op === "small_0");
  const slot2 = slots.find((s) => s.op === "small_2");
  const services = unique([
    ...(exec.strings || []).map((s) => s.value),
    ...((inputTable && inputTable.direct) || []).map((x) => x.best),
  ]).filter((s) => s && (s.includes(".") || s.startsWith("/data/")));
  const byClass = new Map();
  for (const s of services) {
    const key = classifyService(s);
    if (!byClass.has(key)) byClass.set(key, []);
    byClass.get(key).push(s);
  }

  const lines = [];
  const json = {
    traceMode: "init",
    hostCalls: {
      init: [
        "QSec.doSomething(context, 1)",
        "Dtn.initUin(\"0\")",
        "ChannelManager.setChannelProxy(proxy)",
        "ChannelManager.setCmdWhiteListChangeCallback(proxy)",
        "ChannelManager.initReport(qua, reportVersion, androidOS, device, qimei36, guid)",
      ],
      sign: [
        "QQSecuritySign.getSign(qsec, qua, cmd, buffer, seqBytes, uin)",
      ],
    },
    interpretation: {
      inputTable: "init-time command/service table source, not the sign request object in this trace",
      slot2: slot2 ? "secondary slot referencing eSvc.GetSignV2 in this trace" : "",
    },
    servicesByClass: Object.fromEntries([...byClass.entries()].map(([k, v]) => [k, unique(v).sort()])),
  };

  lines.push("# qsign VM host-input map");
  lines.push("");
  lines.push("## trace mode");
  lines.push("current recovered VM trace is from `qsign-smoke init`, so input_table maps to init-time service/command table materialization.");
  lines.push("Sign request arguments are not the source of this VM table in the current dataset.");
  lines.push("");
  lines.push("## host calls");
  lines.push("init:");
  for (const call of json.hostCalls.init) lines.push(`  ${call}`);
  lines.push("sign:");
  for (const call of json.hostCalls.sign) lines.push(`  ${call}`);
  lines.push("");
  lines.push("## slot interpretation");
  lines.push(`input_table: ${json.interpretation.inputTable}`);
  lines.push(`slot_2: ${json.interpretation.slot2 || "<not observed>"}`);
  lines.push("slot_3: observed definition, no direct consumer in recovered VM-PC flow");
  lines.push("");
  lines.push("## service table by class");
  for (const [kind, values] of [...byClass.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    lines.push(`### ${kind}`);
    for (const value of unique(values).sort()) lines.push(`  ${value}`);
  }
  lines.push("");
  lines.push("## executable skeleton hint");
  lines.push("Treat `input_table` as a generated whitelist/service table. `field(prefix, index, input_table(...))` selects or reconstructs entries from that table; `slice(record(small_0), 0)` extracts list elements used by following list_build/list_get blocks.");

  fs.writeFileSync(outPath, lines.join("\n") + "\n");
  fs.writeFileSync(outPath.replace(/\.txt$/, ".json"), JSON.stringify(json, null, 2));
  console.log(outPath);
  console.log(outPath.replace(/\.txt$/, ".json"));
}

main();
