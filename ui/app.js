"use strict";
const $ = s => document.querySelector(s);
const texts = [...document.querySelectorAll("[data-en]")];
texts.forEach(el => el.dataset.zh = el.textContent);
let en = !navigator.language.toLowerCase().startsWith("zh");
let data = SAMPLE.bundle, filter = "", page = 0, busy = false;
let note = ["正在读取目录…", "Loading folders…"];
const tr = (zh, english) => en ? english : zh;
const app = location.pathname.split("/").find(x => /^restoreledger(-arm64)?$/.test(x));
const names = key => data.report.labels[key].split(" / ")[Number(en)];

async function request(route, body) {
  const token = document.cookie.split(/;\s*/).find(c => c.startsWith("X-Csrf-Token="));
  if (!app || !token) throw Error();
  const options = {credentials: "same-origin", redirect: "error", cache: "no-store", headers: {"X-Csrf-Token": token.slice("X-Csrf-Token=".length)}};
  if (body) {
    options.method = "POST";
    options.headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(body);
  }
  const response = await fetch("/v2/proxy/" + app + "/api/" + route, options);
  if (!response.ok) throw Error();
  return response.json();
}

function status() {
  $("#info").textContent = tr(...note);
  $("#run").disabled = busy || !$("#roots").value || !$("#file").files.length;
  $("#roots").disabled = busy || !$("#roots").value;
  $("#file").disabled = $("#demo").disabled = busy;
}

function render() {
  document.documentElement.lang = en ? "en" : "zh-CN";
  texts.forEach(el => el.textContent = en ? el.dataset.en : el.dataset.zh);
  $("#lang").textContent = en ? "简体中文" : "English";
  status();
  const r = data.report;
  $("#title").textContent = (data === SAMPLE.bundle ? tr("示例对账", "Sample audit") : r.root)
    + "  ·  " + r.rows.length;
  $("#counts").replaceChildren();
  for (const [key, count] of Object.entries(r.counts)) {
    const button = document.createElement("button");
    button.className = key;
    button.setAttribute("aria-pressed", key === filter);
    const number = document.createElement("strong");
    number.textContent = count;
    button.append(number, names(key));
    button.onclick = () => { filter = key === filter ? "" : key; page = 0; render(); };
    $("#counts").append(button);
  }
  const q = $("#search").value.toLowerCase();
  const rows = r.rows.filter(row => (!filter || row.status === filter)
    && row.object_key.toLowerCase().includes(q));
  $("#total").textContent = rows.length + tr(" 项 · 跳过 ", " results · Skipped ") + r.skipped;
  const body = $("tbody");
  body.replaceChildren();
  for (const row of rows.slice(page * 100, page * 100 + 100)) {
    const line = body.insertRow();
    line.className = row.status;
    const details = [row.expected_sha256, row.actual_sha256, row.etag];
    for (const value of [row.object_key, names(row.status), row.expected_bytes, row.actual_bytes]) {
      line.insertCell().textContent = value ?? "—";
    }
    const cell = line.insertCell();
    if (details.some(Boolean)) {
      const box = document.createElement("details");
      const summary = document.createElement("summary");
      summary.textContent = (details.find(Boolean)).slice(0, 10) + "…";
      box.append(summary);
      details.forEach((v, i) => {
        if (v) box.append([tr("清单 ", "Expected "), tr("实际 ", "Actual "), "ETag "][i] + v,
          document.createElement("br"));
      });
      cell.append(box);
    } else cell.textContent = "—";
  }
  $("#pages").hidden = rows.length <= 100;
  $("#page").textContent = (page + 1) + " / " + Math.ceil(rows.length / 100);
  $("#prev").disabled = !page;
  $("#next").disabled = (page + 1) * 100 >= rows.length;
}

function show(result) {
  data = result;
  filter = $("#search").value = "";
  page = 0;
  render();
}

function save(name, content, type) {
  const a = document.createElement("a");
  a.download = name;
  a.href = URL.createObjectURL(new Blob([content], {type: type + ";charset=utf-8"}));
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 30000);
}
$("#template").onclick = () => save("sample-manifest.csv", SAMPLE.manifest, "text/csv");
for (const button of document.querySelectorAll("#exports button")) {
  button.onclick = () => {
    const ext = button.textContent.toLowerCase();
    const name = data === SAMPLE.bundle ? "sample-audit." : "restoreledger.";
    if (ext === "json") save(name + ext, JSON.stringify(data.report, null, 2), "application/json");
    else save(name + ext, data[ext], "text/" + ext);
  };
}
$("#privacy").onclick = () => $("dialog").showModal();
$("#lang").onclick = () => { en = !en; render(); };
$("#demo").onclick = () => show(SAMPLE.bundle);
$("#search").oninput = () => { page = 0; render(); };
$("#all").onclick = () => show(data);
$("#prev").onclick = () => { page--; render(); };
$("#next").onclick = () => { page++; render(); };
$("#file").onchange = status;
$("#run").onclick = async () => {
  busy = true;
  note = ["正在只读对账…", "Auditing read-only…"];
  status();
  try {
    const file = $("#file").files[0];
    if (file.size > 8388608) throw Error();
    const manifest = new TextDecoder("utf-8", {fatal: true}).decode(await file.arrayBuffer());
    const result = await request("audit", {root: $("#roots").value, manifest});
    show(result);
    note = ["对账完成", "Audit complete"];
  } catch {
    note = ["对账失败，仍显示上次结果。检查 CSV、目录权限和会话。", "Audit failed. Previous results shown. Check CSV, permissions and session."];
  } finally { busy = false; status(); }
};
render();
request("roots").then(({roots}) => {
  for (const id of roots) $("#roots").add(new Option(id, id));
  note = roots.length ? ["UTF-8 CSV · 请求上限 8 MiB", "UTF-8 CSV · 8 MiB request limit"]
    : ["管理员需配置 roots.json，详见帮助", "Admin setup required. See Help for roots.json."];
}).catch(() => {
  note = ["示例模式 · 请从 TOS 打开应用并登录", "Sample mode · Open from a signed-in TOS session"];
}).finally(status);
