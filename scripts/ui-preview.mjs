// Development-only fixture server. Never forwards requests to a real runtime.
import http from "node:http";
import { readFileSync, statSync } from "node:fs";
import { resolve, extname, sep } from "node:path";
import { fileURLToPath } from "node:url";
const root = fileURLToPath(new URL("..", import.meta.url));
const [deck, luci, hostTheme] = process.argv
  .slice(2)
  .map((value) => resolve(value));
const fixture = JSON.parse(
  readFileSync(resolve(root, "ui/design/fixture.json")),
);
const members = fixture.members.map((member) => ({
  ...member,
  last_test_at_unix_ms: Date.now(),
}));
const groups = fixture.groups.map((group) => ({
  ...group,
  members: members.map((m) => m.name),
  member_info: members,
}));
const port = 8768;
const types = {
  ".html": "text/html",
  ".js": "text/javascript",
  ".css": "text/css",
  ".json": "application/json",
  ".png": "image/png",
  ".svg": "image/svg+xml",
};
const chromeMock = `
const event={addListener(){},removeListener(){}};
const data={instances:[{id:'fixture',name:'Fixture',baseUrl:location.origin,secret:''}],activeInstanceId:'fixture',enableProxyMode:false,uiLanguage:'en'};
window.chrome={storage:{local:{async get(keys){if(typeof keys==='string')keys=[keys];return keys?Object.fromEntries(keys.map(k=>[k,data[k]])):data},async set(values){Object.assign(data,values)},async remove(key){delete data[key]}},onChanged:event},
runtime:{getURL:p=>'/deck/'+p,getManifest:()=>({version:'fixture'}),onMessage:event,connect:()=>({postMessage(){},disconnect(){},onMessage:event,onDisconnect:event}),sendMessage:async()=>({ok:true}),openOptionsPage:()=>window.open('/deck/options.html')},
i18n:{getUILanguage:()=> 'en'},permissions:{contains:async()=>true},tabs:{query:async()=>[]},commands:{getAll:async()=>[]},proxy:{settings:{get:async()=>({levelOfControl:'controllable_by_this_extension',value:{mode:'direct'}})}}};
`;
const report = `addEventListener('load',()=>{const report=()=>parent.postMessage({overflow:document.documentElement.scrollWidth>innerWidth, width:innerWidth, theme:document.documentElement.dataset.spikeTheme||document.documentElement.dataset.darkmode, outside:[...document.querySelectorAll('main,section,select,input,strong')].filter(e=>e.getBoundingClientRect().right>innerWidth+1).slice(0,6).map(e=>e.className||e.tagName)},'*');new ResizeObserver(report).observe(document.body);new MutationObserver(report).observe(document.documentElement,{attributes:true});report()});`;
const index = `<!doctype html><meta name="viewport" content="width=device-width"><title>Spike UI comparison</title>
<style>body{margin:0;font:14px system-ui;background:#e9edef;color:#202427}nav{display:flex;flex-wrap:wrap;align-items:center;gap:12px;padding:12px}select{font:inherit;padding:4px}iframe{display:block;width:calc(100% - 24px);max-width:100%;height:calc(100vh - 110px);margin:auto;border:1px solid #a6afb7}output{display:block;padding:8px 12px}</style>
<nav>Fixture preview <label>App <select id="app"><option value="/eui">EUI</option><option value="/deck/popup.html">Deck popup</option><option value="/deck/options.html">Deck settings</option><option value="/deck/tools.html">Deck tools</option><option value="/luci/scripts/preview/frame.html?view=groups">LuCI groups</option><option value="/luci/scripts/preview/frame.html?view=status">LuCI status</option><option value="/luci/scripts/preview/frame.html?view=connections">LuCI connections</option><option value="/luci/scripts/preview/frame.html?view=form">LuCI form</option></select></label>
<label>Width <select id="width"><option value="desktop">Desktop</option><option>768</option><option>410</option><option>390</option><option>320</option></select></label>
<label>LuCI theme <select id="theme"><option value="false">Light</option><option value="true">Dark</option></select></label></nav>
<iframe id="frame" title="Fixture client" src="/eui"></iframe><output id="result"></output>
<script>const frame=document.querySelector('iframe');app.onchange=()=>frame.src=app.value;width.onchange=()=>frame.style.width=width.value==='desktop'?'calc(100% - 24px)':width.value+'px';theme.onchange=()=>frame.contentDocument.documentElement.dataset.darkmode=theme.value;frame.onload=()=>{if(app.value.startsWith('/luci'))frame.contentDocument.documentElement.dataset.darkmode=theme.value};addEventListener('message',e=>{if(e.source===frame.contentWindow)result.textContent=typeof e.data==='string'?e.data:JSON.stringify(e.data)})</script>`;
http
  .createServer(async (req, res) => {
    try {
      const url = new URL(req.url, "http://localhost");
      const path = url.pathname;
      res.setHeader("Cache-Control", "no-store");
      if (path.startsWith("/spike/")) {
        res.setHeader("Content-Type", "application/json");
        if (req.method !== "GET") {
          res.writeHead(405);
          res.end(JSON.stringify({ error: "Read-only fixture" }));
          return;
        }
        const payloads = {
          status: fixture.status,
          groups: { revision: 7, groups },
          connections: fixture.connections,
          capabilities: JSON.parse(
            readFileSync(
              resolve(root, "ui/tests/fixtures/control-api-v1.json"),
            ),
          ),
          outbound: { mode: "rule" },
          policies: { policies: members },
          "group-tests": { tasks: [] },
          logs: { sequence: 0, entries: [] },
          events: { sequence: 0, events: [] },
          providers: { providers: [] },
          modules: { modules: [] },
          profiles: { profiles: [] },
          "metrics.json": {
            uptime_seconds: 86400,
            revision: 7,
            started_at_unix: 1788800000,
            connections: {
              live: 1,
              started_total: 10,
              finished_total: 9,
              succeeded_total: 8,
              failed_total: 1,
              kill_requests_total: 0,
            },
            traffic: {
              upload_bytes_total: 12345,
              download_bytes_total: 456789,
            },
            dns: { cache_entries: 24, fake_ip_entries: 8 },
            session_pools: [],
          },
        };
        const key = path.slice("/spike/".length);
        if (!(key in payloads)) {
          res.writeHead(404);
          res.end("{}");
          return;
        }
        if (key === "metrics.json")
          Object.assign(payloads[key], {
            events: { retained: 0, sequence: 0 },
            group_tests: {
              queued: 0,
              running: 0,
              completed: 0,
              failed: 0,
              cancelled: 0,
            },
          });
        res.end(JSON.stringify(payloads[key]));
        return;
      }
      if (path === "/") {
        res.setHeader("Content-Type", "text/html");
        res.end(index);
        return;
      }
      if (path === "/deck-mock.js") {
        res.setHeader("Content-Type", "text/javascript");
        res.end(chromeMock + report);
        return;
      }
      if (path === "/host-theme.css" && hostTheme) {
        res.setHeader("Content-Type", "text/css");
        res.end(readFileSync(hostTheme));
        return;
      }
      let base = resolve(root, "ui/dist"),
        rel =
          path === "/eui" ? "index.html" : decodeURIComponent(path).slice(1);
      if (path.startsWith("/deck/") && deck) {
        base = deck;
        rel = decodeURIComponent(path.slice(6));
      }
      if (path.startsWith("/luci/") && luci) {
        base = luci;
        rel = decodeURIComponent(path.slice(6));
      }
      const file = resolve(base, rel);
      if (!file.startsWith(base + sep) || !statSync(file).isFile()) {
        res.writeHead(404);
        res.end();
        return;
      }
      let body = readFileSync(file);
      if (path === "/eui")
        body = body
          .toString()
          .replace(
            "<head>",
            `<head><script>localStorage.setItem('spike-web:connection:v1',JSON.stringify({baseUrl:location.origin,secret:''}));localStorage.setItem('spike.eui.language','en');${report}</script>`,
          );
      if (/^\/deck\/(popup|options|tools)\.html$/.test(path))
        body = body
          .toString()
          .replace("<head>", '<head><script src="/deck-mock.js"></script>');
      if (path.endsWith("/preview/frame.html"))
        body = body
          .toString()
          .replace(
            '<meta charset="utf-8" />',
            `<meta charset="utf-8" />${hostTheme ? '<link rel="stylesheet" href="/host-theme.css">' : ""}<script>window.SPIKE_DESIGN_FIXTURE=${JSON.stringify({ groups })};</script>`,
          );
      res.setHeader(
        "Content-Type",
        types[extname(file)] || "application/octet-stream",
      );
      res.end(body);
    } catch {
      res.writeHead(404);
      res.end("Fixture not found");
    }
  })
  .listen(port, "127.0.0.1", () =>
    console.log(`Read-only UI fixture: http://127.0.0.1:${port}`),
  );
