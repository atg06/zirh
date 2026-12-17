"""OZ-035: single-file, offline, dependency-free HTML report.

Safety model: findings are embedded as JSON inside ``<script type="application/json">``
with ``<``, ``>``, ``&`` and U+2028/9 escaped (so ``</script>`` can never be formed), and
the page builds its DOM with ``textContent`` only (never ``innerHTML``). Every value that
is interpolated into the static HTML skeleton goes through ``html.escape``. Reference
links are kept only when they are http(s) URLs and get ``rel="noopener noreferrer"``.
"""

from __future__ import annotations

import html
import json
from urllib.parse import urlparse

from zirh import __version__
from zirh.i18n import language, tr
from zirh.template import SEVERITIES

_LABELS = ["title", "search", "severity", "tag", "file", "all", "theme", "no_results", "fix",
           "references", "showing", "findings", "files", "templates", "clean", "reset"]


def _json_for_script(obj) -> str:
    s = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    return (s.replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e")
             .replace("\u2028", "\\u2028").replace("\u2029", "\\u2029"))


def _safe_links(refs: list) -> list:
    out = []
    for r in refs or []:
        try:
            u = urlparse(str(r).strip())
        except ValueError:
            continue
        if u.scheme in ("http", "https") and u.netloc:
            out.append(str(r).strip())
    return out


def render_html(result) -> str:
    from zirh.report import safe, _counts
    cnt = _counts(result.findings)
    findings = []
    for f in result.findings:
        findings.append({
            "id": safe(f.template_id), "name": safe(f.name), "severity": f.severity,
            "path": safe(f.path), "line": f.line, "snippet": safe(f.snippet or ""),
            "description": safe(f.description or ""), "remediation": safe(f.remediation or ""),
            "detail": safe(f.detail or ""), "tags": [safe(str(t)) for t in f.tags],
            "cwe": safe(str(f.cwe)) if f.cwe else "", "refs": _safe_links(f.references),
        })
    data = {
        "version": __version__,
        "summary": {"findings": len(result.findings), "files": result.files_scanned,
                    "templates": result.templates_run,
                    "by_severity": {s: cnt.get(s, 0) for s in SEVERITIES}},
        "sev_labels": {s: tr(f"severity.{s}") for s in SEVERITIES},
        "labels": {k: tr(f"html.{k}") for k in _LABELS},
        "findings": findings,
    }
    e = html.escape
    title = e(tr("html.title"))
    return (_PAGE.replace("@@LANG@@", e(language())).replace("@@TITLE@@", title)
            .replace("@@VERSION@@", e(__version__))
            .replace("@@DATA@@", _json_for_script(data)))


_PAGE = r"""<!DOCTYPE html>
<html lang="@@LANG@@">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>@@TITLE@@</title>
<style>
:root{--bg:#f6f7f9;--fg:#15181d;--muted:#5b6472;--card:#fff;--line:#d9dde3;--accent:#0b5fff;--code:#eef0f3;
--critical:#b00020;--high:#d93f0b;--medium:#b7791f;--low:#0b7285;--info:#6b7280}
:root[data-theme=dark]{--bg:#0f1216;--fg:#e6e9ee;--muted:#9aa4b2;--card:#171b21;--line:#2a313b;--accent:#6ea0ff;--code:#0c0f13;
--critical:#ff6b81;--high:#ff9a62;--medium:#f2c14e;--low:#4fc3d4;--info:#9aa4b2}
@media (prefers-color-scheme:dark){:root:not([data-theme=light]){--bg:#0f1216;--fg:#e6e9ee;--muted:#9aa4b2;--card:#171b21;--line:#2a313b;--accent:#6ea0ff;--code:#0c0f13;
--critical:#ff6b81;--high:#ff9a62;--medium:#f2c14e;--low:#4fc3d4;--info:#9aa4b2}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
header{display:flex;gap:12px;align-items:center;justify-content:space-between;padding:16px 24px;border-bottom:1px solid var(--line);background:var(--card)}
h1{font-size:20px;margin:0}h1 small{color:var(--muted);font-weight:400;font-size:13px}
main{max-width:1100px;margin:0 auto;padding:20px 24px 60px}
button,input,select{font:inherit;color:var(--fg);background:var(--card);border:1px solid var(--line);border-radius:6px;padding:6px 10px}
button{cursor:pointer}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:10px;margin-bottom:16px}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:10px 14px}
.card b{display:block;font-size:24px;line-height:1.2}.card span{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.04em}
.card.sev{border-left:4px solid var(--c);cursor:pointer}
.filters{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:12px}.filters input[type=search]{flex:1;min-width:200px}
.count{color:var(--muted);margin:0 0 10px}
details.f{background:var(--card);border:1px solid var(--line);border-left:4px solid var(--c);border-radius:8px;margin-bottom:8px}
details.f>summary{cursor:pointer;padding:10px 14px;display:flex;gap:10px;align-items:baseline;flex-wrap:wrap;list-style:none}
details.f>summary::-webkit-details-marker{display:none}
.badge{color:#fff;background:var(--c);border-radius:4px;padding:1px 8px;font-size:12px;font-weight:600}
:root[data-theme=dark] .badge{color:#0f1216}@media (prefers-color-scheme:dark){:root:not([data-theme=light]) .badge{color:#0f1216}}
.loc{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:13px;color:var(--muted);word-break:break-all}
.body{padding:0 14px 14px}.body h4{margin:12px 0 4px;font-size:13px;color:var(--muted);text-transform:uppercase;letter-spacing:.04em}
pre{background:var(--code);border-radius:6px;padding:8px 10px;overflow:auto;margin:0;white-space:pre-wrap;word-break:break-all;font-size:13px}
.tag{display:inline-block;border:1px solid var(--line);border-radius:10px;padding:0 8px;font-size:12px;margin-right:4px;color:var(--muted)}
a{color:var(--accent)}.empty{padding:40px;text-align:center;color:var(--muted)}
</style>
</head>
<body>
<header><h1 id="ttl"></h1><button id="theme" type="button"></button></header>
<main>
<div class="cards" id="cards"></div>
<div class="filters">
<input type="search" id="q" autocomplete="off">
<select id="fsev"></select><select id="ftag"></select><select id="ffile"></select>
<button id="reset" type="button"></button>
</div>
<p class="count" id="count"></p>
<div id="list"></div>
</main>
<script type="application/json" id="zirh-data">@@DATA@@</script>
<script>
(function(){
"use strict";
var D=JSON.parse(document.getElementById("zirh-data").textContent),L=D.labels,S=D.summary;
var SEV=["critical","high","medium","low","info"],root=document.documentElement;
function el(t,c,x){var e=document.createElement(t);if(c)e.className=c;if(x!==undefined)e.textContent=x;return e}
function sevColor(s){return "var(--"+(SEV.indexOf(s)>=0?s:"info")+")"}
function $(id){return document.getElementById(id)}
document.title=L.title+" "+D.version;
var h=$("ttl");h.textContent=L.title+" ";h.appendChild(el("small","","v"+D.version));
// theme
var themeBtn=$("theme");
function setTheme(t,save){root.setAttribute("data-theme",t);if(save){try{localStorage.setItem("zirh-theme",t)}catch(e){}}themeBtn.textContent=L.theme+": "+t}
var saved=null;try{saved=localStorage.getItem("zirh-theme")}catch(e){}
var dark=window.matchMedia&&window.matchMedia("(prefers-color-scheme: dark)").matches;
setTheme(saved==="light"||saved==="dark"?saved:(dark?"dark":"light"),false);
themeBtn.addEventListener("click",function(){setTheme(root.getAttribute("data-theme")==="dark"?"light":"dark",true)});
// cards
var cards=$("cards");
function card(n,label,sev){var c=el("div","card"+(sev?" sev":""));if(sev)c.style.setProperty("--c",sevColor(sev));
c.appendChild(el("b","",String(n)));c.appendChild(el("span","",label));cards.appendChild(c);return c}
card(S.findings,L.findings);card(S.files,L.files);card(S.templates,L.templates);
SEV.slice().forEach(function(s){var c=card(S.by_severity[s]||0,D.sev_labels[s],s);
c.addEventListener("click",function(){fsev.value=fsev.value===s?"":s;render()})});
// filters
var q=$("q"),fsev=$("fsev"),ftag=$("ftag"),ffile=$("ffile");
q.placeholder=L.search;$("reset").textContent=L.reset;
function opt(sel,v,t){var o=document.createElement("option");o.value=v;o.textContent=t;sel.appendChild(o)}
opt(fsev,"",L.severity+": "+L.all);SEV.forEach(function(s){opt(fsev,s,D.sev_labels[s])});
var tags={},files={};D.findings.forEach(function(f){f.tags.forEach(function(t){tags[t]=1});files[f.path]=1});
opt(ftag,"",L.tag+": "+L.all);Object.keys(tags).sort().forEach(function(t){opt(ftag,t,t)});
opt(ffile,"",L.file+": "+L.all);Object.keys(files).sort().forEach(function(t){opt(ffile,t,t)});
function match(f){
 if(fsev.value&&f.severity!==fsev.value)return false;
 if(ftag.value&&f.tags.indexOf(ftag.value)<0)return false;
 if(ffile.value&&f.path!==ffile.value)return false;
 var s=q.value.trim().toLowerCase();
 if(s){var hay=(f.name+" "+f.id+" "+f.path+" "+f.snippet+" "+f.description+" "+f.tags.join(" ")).toLowerCase();if(hay.indexOf(s)<0)return false}
 return true}
function section(parent,title,node){parent.appendChild(el("h4","",title));parent.appendChild(node)}
function render(){
 var list=$("list");while(list.firstChild)list.removeChild(list.firstChild);
 var shown=D.findings.filter(match);
 $("count").textContent=L.showing+": "+shown.length+" / "+D.findings.length;
 if(!shown.length){list.appendChild(el("div","empty",D.findings.length?L.no_results:L.clean));return}
 shown.forEach(function(f){
  var d=el("details","f");d.style.setProperty("--c",sevColor(f.severity));
  var sm=el("summary");var b=el("span","badge",D.sev_labels[f.severity]||f.severity);
  sm.appendChild(b);sm.appendChild(el("strong","",f.name));sm.appendChild(el("span","loc",f.path+":"+f.line));d.appendChild(sm);
  var body=el("div","body");
  body.appendChild(el("div","loc",f.id+(f.cwe?" · "+f.cwe:"")));
  if(f.snippet)body.appendChild(el("pre","",f.snippet));
  if(f.detail)body.appendChild(el("p","",f.detail));
  if(f.description)body.appendChild(el("p","",f.description));
  if(f.remediation){section(body,L.fix,el("p","",f.remediation))}
  if(f.tags.length){var tg=el("div");f.tags.forEach(function(t){tg.appendChild(el("span","tag",t))});body.appendChild(tg)}
  var refs=f.refs.filter(function(u){return /^https?:\/\//i.test(u)});
  if(refs.length){var ul=el("ul");refs.forEach(function(u){var li=el("li"),a=el("a","",u);
   a.setAttribute("href",u);a.setAttribute("rel","noopener noreferrer");a.setAttribute("target","_blank");li.appendChild(a);ul.appendChild(li)});
   section(body,L.references,ul)}
  d.appendChild(body);list.appendChild(d)})}
[q,fsev,ftag,ffile].forEach(function(e){e.addEventListener("input",render)});
$("reset").addEventListener("click",function(){q.value="";fsev.value="";ftag.value="";ffile.value="";render()});
render();
})();
</script>
</body>
</html>
"""
