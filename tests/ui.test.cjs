// Local UI logic smoke tests. No installed browser or npm modules required.
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const test = require("node:test");
const assert = require("node:assert/strict");
const source = name => fs.readFileSync(path.join(__dirname, "../ui", name), "utf8");
const html = source("index.html");

for (const app of ["restoreledger", "restoreledger-arm64"]) {
  test(app + " sample, filters, language, privacy, exports and proxy request", async () => {
    const downloads = [], requests = [];
    class Element {
      constructor(text = "") {
        this.textContent = text;
        this.value = "";
        this.dataset = {};
        this.files = [];
        this.children = [];
      }
      append(...items) { this.children.push(...items); }
      replaceChildren() { this.children = []; }
      insertRow() { const child = new Element(); this.append(child); return child; }
      insertCell() { return this.insertRow(); }
      setAttribute(key, value) { this[key] = value; }
      click() { if (this.onclick) return this.onclick(); downloads.push(this.href); }
      add(option) { this.value = option.textContent; }
      showModal() { this.open = true; }
    }
    const nodes = { dialog: new Element(), tbody: new Element() };
    for (const [, id] of html.matchAll(/ id="([^"]+)"/g)) nodes["#" + id] = new Element();
    const translated = [...html.matchAll(/data-en="([^"]+)">([^<]+)/g)].map(([, en, zh]) => {
      const item = new Element(zh);
      item.dataset.en = en;
      return item;
    });
    const buttons = ["HTML", "CSV", "JSON"].map(text => new Element(text));
    const document = {
      cookie: "x=1; X-Csrf-Token=token", documentElement: {},
      querySelector: s => nodes[s],
      querySelectorAll: s => s === "[data-en]" ? translated : buttons,
      createElement: () => new Element()
    };
    const context = vm.createContext({
      navigator: {language: "zh-CN"}, location: {pathname: "/" + app + "/"},
      document, Option: Element, Blob, TextDecoder, setTimeout() {},
      URL: {createObjectURL: b => b},
      async fetch(url, options) {
        requests.push([url, options]);
        return {ok: true, json: async () => options.method === "POST"
          ? vm.runInContext("SAMPLE.bundle", context) : {roots: ["Photos"]}};
      }
    });
    vm.runInContext(source("sample.js") + "\n" + source("app.js"), context);
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(nodes.tbody.children.length, 6);
    nodes["#counts"].children.find(el => el.className === "HASH_MISMATCH").click();
    assert.equal(nodes.tbody.children.length, 1);
    assert.equal(nodes.tbody.children[0].children[0].textContent, "silent.bin");
    nodes["#all"].click();
    assert.equal(document.documentElement.lang, "zh-CN");
    nodes["#lang"].click();
    assert.equal(document.documentElement.lang, "en");
    assert.ok(translated.some(el => el.textContent === "Restore reconciliation"));
    nodes["#privacy"].click();
    assert.ok(nodes.dialog.open);
    nodes["#template"].click();
    buttons.forEach(el => el.click());
    assert.equal(downloads.length, 4);
    for (const item of downloads) assert.match(await item.text(), /照片\/春 日.jpg/);
    assert.equal(JSON.parse(await downloads[3].text()).rows.length, 6);
    nodes["#file"].files = [downloads[0]];
    nodes["#file"].onchange();
    assert.equal(nodes["#run"].disabled, false);
    await nodes["#run"].click();
    assert.equal(requests[0][0], "/v2/proxy/" + app + "/api/roots");
    const [url, options] = requests[1];
    assert.equal(url, "/v2/proxy/" + app + "/api/audit");
    assert.equal(options.headers["X-Csrf-Token"], "token");
    assert.deepEqual(JSON.parse(options.body), {root:"Photos", manifest:await downloads[0].text()});
    assert.equal(nodes["#info"].textContent, "Audit complete");
  });
}
