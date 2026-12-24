"""Embedded management UI (single file, no external assets, RTL Persian)."""

PAGE = r"""<!doctype html>
<html lang="fa" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="color-scheme" content="dark">
<title>پنل مدیریت Proxy Gateway</title>
<link rel="icon" href="assets/favicon.ico">
<link rel="preload" href="assets/fonts/Vazirmatn-Variable.woff2" as="font" type="font/woff2" crossorigin>
<style>
@font-face{font-family:"Vazirmatn";src:url("assets/fonts/Vazirmatn-Variable.woff2") format("woff2");font-weight:100 900;font-style:normal;font-display:swap}
:root{
  --bg:#0b1016; --bg2:#111923; --card:#151e2b; --card2:#1a2535; --line:#243246;
  --text:#e7eef7; --muted:#8ea3ba; --accent:#2dd4bf; --accent2:#38bdf8;
  --ok:#34d399; --warn:#fbbf24; --bad:#f87171; --violet:#a78bfa;
  --radius:14px; --mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
}
*{box-sizing:border-box}
body{
  margin:0; background:radial-gradient(1200px 600px at 15% -10%,#123042 0%,transparent 55%),var(--bg);
  color:var(--text); font-family:"Segoe UI",Tahoma,Arial,sans-serif; font-size:14px;
  min-height:100vh;
}
a{color:var(--accent2)}
.wrap{max-width:1280px;margin:0 auto;padding:18px 18px 48px}
header.top{
  display:flex;flex-wrap:wrap;gap:14px;align-items:center;justify-content:space-between;
  background:linear-gradient(135deg,rgba(45,212,191,.10),rgba(56,189,248,.06));
  border:1px solid var(--line); border-radius:18px; padding:14px 18px; margin-bottom:16px;
}
.brand{display:flex;align-items:center;gap:12px}
.logo{
  width:42px;height:42px;border-radius:12px;display:grid;place-items:center;
  background:linear-gradient(135deg,var(--accent),var(--accent2)); color:#04222a;
  font-weight:800;font-size:19px; box-shadow:0 4px 18px rgba(45,212,191,.35);
}
.brand h1{font-size:17px;margin:0;font-weight:700}
.brand small{color:var(--muted);font-size:12px}
.pill{
  display:inline-flex;align-items:center;gap:6px;padding:4px 10px;border-radius:999px;
  border:1px solid var(--line);background:var(--bg2);font-size:12px;color:var(--muted);
}
.pill .dot{width:8px;height:8px;border-radius:50%;background:var(--muted)}
.pill.ok .dot{background:var(--ok);box-shadow:0 0 8px var(--ok)}
.pill.bad .dot{background:var(--bad);box-shadow:0 0 8px var(--bad)}
.pill.warn .dot{background:var(--warn)}
.actions{display:flex;flex-wrap:wrap;gap:8px}
button{
  font-family:inherit;font-size:13px;border-radius:10px;border:1px solid var(--line);
  background:var(--card2);color:var(--text);padding:8px 13px;cursor:pointer;
  transition:.15s border-color,.15s transform,.15s background;
}
button:hover{border-color:var(--accent);transform:translateY(-1px)}
button:disabled{opacity:.5;cursor:not-allowed;transform:none}
button.primary{background:linear-gradient(135deg,var(--accent),var(--accent2));color:#03222b;border:none;font-weight:700}
button.danger{color:var(--bad);border-color:rgba(248,113,113,.35)}
button.small{padding:5px 9px;font-size:12px;border-radius:8px}
nav.tabs{display:flex;gap:6px;flex-wrap:wrap;margin-bottom:16px}
nav.tabs button{border-radius:999px;padding:7px 15px;background:transparent}
nav.tabs button.active{background:var(--card2);border-color:var(--accent);color:var(--accent)}
.grid{display:grid;gap:12px}
.cards{grid-template-columns:repeat(auto-fit,minmax(190px,1fr))}
.card{
  background:linear-gradient(180deg,var(--card),var(--bg2));border:1px solid var(--line);
  border-radius:var(--radius);padding:14px 15px;min-width:0;
}
.card h3{margin:0 0 8px;font-size:12px;color:var(--muted);font-weight:600;letter-spacing:.2px}
.card .big{font-size:24px;font-weight:800;line-height:1.1}
.card .sub{font-size:12px;color:var(--muted);margin-top:5px}
.row{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.spacer{flex:1}
.panel{background:var(--card);border:1px solid var(--line);border-radius:var(--radius);padding:14px 15px;margin-top:12px;min-width:0}
.panel h2{margin:0 0 12px;font-size:15px;display:flex;align-items:center;gap:8px}
.panel h2 .count{font-size:11px;color:var(--muted);font-weight:500}
table{width:100%;border-collapse:collapse;font-size:12.5px}
th,td{text-align:right;padding:8px 9px;border-bottom:1px solid var(--line);vertical-align:middle}
th{color:var(--muted);font-weight:600;font-size:11.5px;white-space:nowrap}
tr:last-child td{border-bottom:none}
tbody tr:hover{background:rgba(45,212,191,.045)}
.mono{font-family:var(--mono);font-size:11.5px;direction:ltr;display:inline-block;text-align:left}
.badge{display:inline-flex;align-items:center;padding:2px 7px;border-radius:999px;font-size:11px;border:1px solid transparent;white-space:nowrap}
.badge.ok{color:var(--ok);background:rgba(52,211,153,.09);border-color:rgba(52,211,153,.25)}
.badge.bad{color:var(--bad);background:rgba(248,113,113,.09);border-color:rgba(248,113,113,.25)}
.badge.warn{color:var(--warn);background:rgba(251,191,36,.09);border-color:rgba(251,191,36,.25)}
.badge.info{color:var(--accent2);background:rgba(56,189,248,.09);border-color:rgba(56,189,248,.25)}
.badge.muted{color:var(--muted);background:rgba(142,163,186,.08);border-color:var(--line)}
.tablewrap{overflow-x:auto}
.muted{color:var(--muted)}
.empty{padding:18px;text-align:center;color:var(--muted);font-size:12.5px}
pre.logs{
  margin:0;background:#070b10;border:1px solid var(--line);border-radius:10px;
  padding:12px;max-height:460px;overflow:auto;font-family:var(--mono);font-size:11.5px;
  line-height:1.55;white-space:pre-wrap;direction:ltr;text-align:left;color:#c9d7e6;
}
form.settings{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:12px}
label.field{display:flex;flex-direction:column;gap:5px;font-size:12px;color:var(--muted)}
input[type=text],input[type=number]{
  font-family:inherit;font-size:13px;background:var(--bg2);border:1px solid var(--line);
  color:var(--text);border-radius:9px;padding:8px 10px;outline:none;width:100%;
}
input:focus{border-color:var(--accent)}
input[dir=ltr]{direction:ltr;text-align:left;font-family:var(--mono);font-size:12px}
.source-row{display:grid;grid-template-columns:180px 1fr auto;gap:8px;margin-bottom:8px;align-items:center}
@media(max-width:680px){
  .source-row{grid-template-columns:1fr;}
  .wrap{padding:10px}
  .card .big{font-size:20px}
}
#toast{
  position:fixed;left:18px;bottom:18px;display:flex;flex-direction:column;gap:8px;z-index:50;
}
#toast .item{
  background:var(--card2);border:1px solid var(--line);border-radius:11px;padding:10px 14px;
  box-shadow:0 8px 24px rgba(0,0,0,.45);font-size:12.5px;max-width:360px;
}
#toast .item.ok{border-color:rgba(52,211,153,.45)}
#toast .item.bad{border-color:rgba(248,113,113,.45)}
.hidden{display:none!important}
.kv{display:grid;grid-template-columns:auto 1fr;gap:6px 14px;font-size:12.5px}
.kv dt{color:var(--muted)}
.kv dd{margin:0}
.error-box{background:rgba(248,113,113,.08);border:1px solid rgba(248,113,113,.3);border-radius:10px;padding:10px 12px;font-size:12.5px;color:#fecaca;margin-top:10px}
.ok-box{background:rgba(52,211,153,.08);border:1px solid rgba(52,211,153,.3);border-radius:10px;padding:10px 12px;font-size:12.5px;color:#bbf7d0;margin-top:10px}

/* mode switch + telegram proxy tab */
.mode-bar{display:flex;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:14px}
.mode-switch{display:inline-flex;gap:4px;padding:4px;border-radius:999px;background:var(--bg2);border:1px solid var(--line)}
.mode-switch button{border:none;background:transparent;color:var(--muted);border-radius:999px;padding:7px 15px;font-weight:600}
.mode-switch button.active{background:linear-gradient(135deg,var(--accent),var(--accent2));color:#03222b}
body.proxy-mode #tabs{display:none}
select{font-family:inherit;font-size:12.5px;background:var(--bg2);border:1px solid var(--line);color:var(--text);border-radius:9px;padding:7px 9px;outline:none;max-width:100%}
select:focus{border-color:var(--accent)}
.proxy-filters{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-top:12px}
.proxy-filters input[type=text]{flex:1;min-width:210px}
.chk-label{display:inline-flex;align-items:center;gap:6px;font-size:12px;color:var(--muted);white-space:nowrap}
.proxy-card-big{font-size:20px}
.proxy-subtabs{margin-bottom:12px}
.proxy-pane{margin-top:4px}
.proxy-source-row{display:grid;grid-template-columns:160px minmax(180px,1fr) 130px auto auto;gap:8px;align-items:center;margin-bottom:8px}
.proxy-source-row label{display:inline-flex;align-items:center;gap:5px;font-size:12px;color:var(--muted);white-space:nowrap}
.proxy-source-row input[type=checkbox]{width:16px;height:16px;accent-color:var(--accent)}
.proxy-source-row input, .proxy-source-row select{min-width:0;width:100%}
.proxy-legend{display:flex;flex-wrap:wrap;gap:8px 14px;font-size:12px;color:var(--muted);line-height:1.9;margin-top:10px}
.proxy-legend b{color:var(--text)}
.proxy-scope-card .sub{min-height:34px}
.proxy-check-line{display:flex;align-items:center;gap:8px;font-size:12.5px;color:var(--text);margin:6px 0}
.proxy-check-line input{width:17px;height:17px;accent-color:var(--accent)}
.proxy-inline-actions{display:flex;flex-wrap:wrap;gap:8px;align-items:center}
@media(max-width:760px){.proxy-source-row{grid-template-columns:1fr}}

/* config text-list popup */
.text-list{overflow:auto; display:flex; flex-direction:column; gap:7px; margin:8px 0; padding-inline-end:3px; max-height:56vh}
.text-item{display:flex; gap:9px; align-items:flex-start; padding:8px 9px; border:1px solid var(--line); border-radius:10px; background:rgba(8,14,22,.55)}
.text-item .ti-index{flex:none; width:24px; height:24px; border-radius:7px; display:grid; place-items:center; background:rgba(45,212,191,.10); color:var(--accent); font-size:11px; font-weight:700; margin-top:1px}
.text-item .ti-body{flex:1; min-width:0}
.text-item .ti-meta{display:flex; gap:5px; align-items:center; flex-wrap:wrap; font-size:11px; margin-bottom:4px}
.text-item .ti-raw{direction:ltr; text-align:left; font-family:var(--mono); font-size:10.5px; line-height:1.6; word-break:break-all; background:rgba(7,12,18,.75); border:1px solid rgba(125,168,200,.14); border-radius:8px; padding:6px 8px; white-space:pre-wrap; user-select:all}
.text-card{width:100%; max-width:860px; max-height:90vh; display:flex; flex-direction:column}
.text-card .panel{margin-top:0; display:flex; flex-direction:column; min-height:0}
.modal-overlay{position:fixed; inset:0; z-index:90; display:grid; place-items:center; padding:18px; background:rgba(4,8,13,.72); backdrop-filter:blur(3px)}

/* --- UI polish: bundled Vazirmatn font, readability, focus, responsive --- */
html{-webkit-text-size-adjust:100%;scroll-behavior:smooth}
body{font-family:"Vazirmatn","Segoe UI",Tahoma,Arial,sans-serif;font-size:14.5px;line-height:1.65;-webkit-font-smoothing:antialiased;text-rendering:optimizeLegibility}
::selection{background:rgba(45,212,191,.32);color:#fff}
button,select,input{font-family:inherit}
button{min-height:36px;font-size:13px;line-height:1.4}
button.small{min-height:32px;padding:6px 10px;font-size:12px}
button:active{transform:none}
button:focus-visible,select:focus-visible,input:focus-visible,a:focus-visible,[tabindex]:focus-visible{outline:2px solid var(--accent2);outline-offset:2px}
button:disabled{opacity:.55;cursor:not-allowed}
.brand h1{font-size:18px;line-height:1.4}
.brand small{font-size:12.5px;line-height:1.6;display:block}
.logo{background:linear-gradient(135deg,rgba(45,212,191,.2),rgba(56,189,248,.14));padding:0;overflow:hidden;flex:0 0 auto}
.logo img{width:100%;height:100%;object-fit:cover;display:block}
.pill{font-size:12.5px;padding:5px 11px;min-height:28px}
.mode-switch button{font-size:13px}
.mode-short{display:none}
nav.tabs{scrollbar-width:none}
nav.tabs button{min-height:36px;font-size:13px}
.card,.panel{backdrop-filter:blur(2px)}
.card h3{font-size:12.5px;letter-spacing:normal;line-height:1.6}
.card .big{font-size:25px}
.card .sub{font-size:12.5px;line-height:1.65}
.panel h2{font-size:15.5px;line-height:1.5}
table{font-size:13px}
th{font-size:12px}
th,td{padding:9px 10px}
.badge{font-size:11.5px;padding:3px 8px;line-height:1.55}
.mono{font-size:12px}
.muted{color:#9db2c9}
label.field{font-size:12.5px;line-height:1.5}
input[type=text],input[type=number],select{min-height:38px;font-size:13.5px}
input::placeholder{color:#7f94ab;opacity:1}
input[type=number]{direction:ltr;text-align:right}
input[type=checkbox]{accent-color:var(--accent);width:18px;height:18px;cursor:pointer}
pre.logs{font-size:12px;line-height:1.7}
.tablewrap{-webkit-overflow-scrolling:touch;overscroll-behavior-x:contain;scrollbar-width:thin;scrollbar-color:var(--line) transparent;border-radius:10px}
.tablewrap::-webkit-scrollbar{height:8px}
.tablewrap::-webkit-scrollbar-thumb{background:var(--line);border-radius:8px}
.scroll-hint{display:none;align-items:center;justify-content:center;gap:6px;font-size:11.5px;color:var(--muted);margin-top:6px;text-align:center}
#sourcesTable{min-width:720px}
#sbPoolTable,#xrPoolTable{min-width:820px}
#historyTable{min-width:780px}
#localTable{min-width:1120px}
#proxySourceTable{min-width:680px}
#proxyTable{min-width:980px}
#proxyLocalTable{min-width:900px}
#localTable td,#proxyTable td,#proxyLocalTable td{vertical-align:top}
#localTable td:last-child{white-space:normal;overflow-wrap:anywhere;word-break:normal;min-width:180px;max-width:300px;line-height:1.55;font-size:11.5px}
#localTable th:nth-child(11),#localTable td:nth-child(11){min-width:150px}
#proxyTable td:nth-child(4),#proxyLocalTable td:nth-child(3){min-width:170px}
#proxyTable td:nth-child(6),#proxyLocalTable td:nth-child(5){min-width:150px}
#proxySourceTable td:last-child{white-space:normal;overflow-wrap:anywhere;min-width:180px}
.source-row{grid-template-columns:190px minmax(0,1fr) auto}
.proxy-source-row{grid-template-columns:150px minmax(0,1fr) 120px auto auto}
.text-card{width:min(860px,100%)}
.text-item .ti-raw{font-size:11px}
#toast .item{font-size:13px;line-height:1.6;border-radius:12px}
@media(max-width:760px){
  .wrap{padding:10px 10px 36px}
  header.top{padding:12px;gap:10px;border-radius:16px}
  .brand{flex:1 1 100%}
  .brand h1{font-size:16px}
  .brand small{font-size:11px;line-height:1.6}
  header.top > .row{width:100%;justify-content:flex-start;gap:6px}
  header.top > .actions{width:100%;display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:6px}
  .actions button{padding:8px 4px;font-size:11.5px;line-height:1.45;min-height:40px}
  .mode-bar{gap:8px;margin-bottom:12px}
  .mode-switch{width:100%;padding:3px;gap:3px}
  .mode-switch button{flex:1;min-width:0;padding:8px 4px;font-size:11.5px;min-height:40px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
  .mode-full{display:none}.mode-short{display:inline}
  #modeHint{font-size:11px!important;line-height:1.6}
  nav.tabs{gap:5px;flex-wrap:nowrap;overflow-x:auto;padding-bottom:3px;margin-bottom:12px}
  nav.tabs button{flex:0 0 auto;padding:7px 11px;font-size:12px}
  .proxy-subtabs{flex-wrap:nowrap;overflow-x:auto}
  .cards{grid-template-columns:repeat(2,minmax(0,1fr));gap:8px}
  .card{padding:11px;border-radius:12px}
  .card h3{font-size:11px;line-height:1.55}
  .card .big{font-size:19px}
  .card .sub{font-size:10.5px;line-height:1.55}
  .panel{padding:12px;border-radius:12px}
  .panel h2{font-size:14px}
  table{font-size:12px}
  th,td{padding:7px 8px}
  .badge{font-size:10.5px;padding:2px 6px}
  button.small{min-height:36px}
  .mono{font-size:11px}
  .scroll-hint{display:flex}
  .tablewrap table tbody td:first-child,.tablewrap table thead th:first-child{position:sticky;right:0;z-index:1;background:var(--card);box-shadow:-7px 0 9px -8px rgba(0,0,0,.7)}
  .tablewrap table thead th:first-child{z-index:2}
  form.settings{grid-template-columns:repeat(2,minmax(0,1fr));gap:10px 8px}
  label.field{font-size:11.5px;line-height:1.5}
  input[type=text],input[type=number],select{min-height:36px;font-size:12.5px;padding:7px 8px}
  .source-row,.proxy-source-row{grid-template-columns:1fr;gap:6px}
  .proxy-filters{gap:6px}
  .proxy-filters input[type=text]{min-width:100%;flex-basis:100%}
  .proxy-filters select{flex:1 1 46%;min-width:0}
  .chk-label{white-space:normal}
  .row{gap:6px}
  .text-card{max-height:94vh}
  .modal-overlay{padding:8px}
  .kv{grid-template-columns:1fr;gap:2px}
  .kv dt{margin-top:6px}
  .kv dd{margin-bottom:2px}
  .text-item .ti-raw{font-size:10.5px}
  .text-item{gap:7px;padding:7px}
}
@media(prefers-reduced-motion:reduce){*{transition:none!important;animation:none!important;scroll-behavior:auto!important}}
</style>
</head>
<body>
<div class="wrap">
  <header class="top">
    <div class="brand">
      <div class="logo"><img src="assets/logo.png" alt="Proxy Gateway" width="42" height="42"></div>
      <div>
        <h1>پنل مدیریت Proxy Gateway</h1>
        <small>استخر کانفیگ‌های تست‌شده • <bdi dir="ltr">sing-box + Xray</bdi> • <bdi dir="ltr">fail-closed</bdi></small>
      </div>
    </div>
    <div class="row">
      <span id="svcPill" class="pill"><span class="dot"></span><span id="svcText">در حال اتصال…</span></span>
      <span id="verText" class="pill mono"></span>
    </div>
    <div class="actions">
      <button id="btnRefresh" class="primary">⟳ رفرش الآن</button>
      <button id="btnRestart">↻ ری‌استارت هسته‌ها</button>
      <button id="btnEgress">⇄ تست خروجی</button>
    </div>
  </header>

  <div class="mode-bar">
    <div class="mode-switch" id="modeSwitch">
      <button data-mode="vpn" class="active" title="جستجوی VPN / کانفیگ‌ها"><span class="mode-full">🔐 جستجوی VPN / کانفیگ‌ها</span><span class="mode-short">🔐 VPN / کانفیگ‌ها</span></button>
      <button data-mode="proxy" title="جستجوی پراکسی تلگرام"><span class="mode-full">✈️ جستجوی پراکسی تلگرام</span><span class="mode-short">✈️ پراکسی تلگرام</span></button>
    </div>
    <span id="modeHint" class="muted" style="font-size:12px">کانفیگ‌های Xray/V2Ray • استخر و تست لوکال</span>
  </div>

  <nav class="tabs" id="tabs">
    <button data-tab="overview" class="active">نمای کلی</button>
    <button data-tab="pool">استخر کانفیگ‌ها</button>
    <button data-tab="config">تنظیمات و منابع</button>
    <button data-tab="history">تاریخچهٔ سیکل‌ها</button>
    <button data-tab="local">تست لوکال (ایران)</button>
    <button data-tab="logs">لاگ‌ها</button>
  </nav>

  <div id="tab-overview">
    <div class="grid cards" id="cards"></div>
    <div id="egressResult"></div>
    <div class="panel">
      <h2>وضعیت منابع <span class="count" id="sourcesCount"></span></h2>
      <div class="tablewrap"><table id="sourcesTable"></table></div>
    </div>
    <div class="panel">
      <h2>جزئیات آخرین سیکل</h2>
      <div id="lastCycle"></div>
    </div>
  </div>

  <div id="tab-pool" class="hidden">
    <div class="panel">
      <h2>استخر sing-box <span class="count" id="sbPoolCount"></span></h2>
      <div class="row" id="poolRegions" style="margin-bottom:10px;flex-wrap:wrap"></div>
      <div class="tablewrap"><table id="sbPoolTable"></table></div>
    </div>
    <div class="panel">
      <h2>استخر Xray <span class="count" id="xrPoolCount"></span></h2>
      <div class="tablewrap"><table id="xrPoolTable"></table></div>
    </div>
    <div class="panel">
      <h2>IPهای تمیز Cloudflare <span class="count" id="cfIpsCount"></span></h2>
      <div id="cfIpsBox"></div>
      <p class="muted" style="font-size:12px;margin:8px 0 0">کانفیگ‌های Workers که مستقیم جواب نمی‌دهند با این IPهای لبهٔ Cloudflare دوباره تست می‌شوند.</p>
    </div>
    <div class="panel">
      <h2>لیست سیاه <span class="count" id="blCount"></span></h2>
      <div id="blacklistBox"></div>
      <p class="muted" style="font-size:12px;margin:8px 0 0">کانفیگ‌های لیست‌سیاه در سیکل بعدی تست نمی‌شوند.</p>
    </div>
  </div>

  <div id="tab-config" class="hidden">
    <div class="panel">
      <h2>تنظیمات پایه</h2>
      <form class="settings" id="settingsForm" onsubmit="return false">
        <label class="field">تست هم‌زمان (concurrency)
          <input type="number" id="cfgConcurrency" min="1" max="64"></label>
        <label class="field">حداکثر تست در هر سیکل (max_test)
          <input type="number" id="cfgMaxTest" min="1" max="2000"></label>
        <label class="field">حداکثر کانفیگ نگه‌داشته‌شده (max_proxies)
          <input type="number" id="cfgMaxProxies" min="1" max="200"></label>
        <label class="field">فاصلهٔ رفرش (دقیقه)
          <input type="number" id="cfgRefresh" min="1" max="1440"></label>
        <label class="field">اعتبار تست موفق (دقیقه) — retest_ok_minutes
          <input type="number" id="cfgRetest" min="1" max="10080"></label>
        <label class="field">تایم‌اوت تست (ثانیه)
          <input type="number" id="cfgTimeout" min="0.5" max="120" step="0.5"></label>
        <label class="field">پورت SOCKS
          <input type="number" id="cfgSocksPort" min="1" max="65535"></label>
        <label class="field">پورت HTTP
          <input type="number" id="cfgHttpPort" min="1" max="65535"></label>
        <label class="field">پورت داخلی Xray
          <input type="number" id="cfgXrayPort" min="1" max="65535"></label>
        <label class="field" style="grid-column:1/-1">آدرس تست (test_url)
          <input type="text" id="cfgTestUrl" dir="ltr"></label>
        <label class="field" style="flex-direction:row;align-items:center;gap:8px;grid-column:1/-1;color:var(--text)">
          <input type="checkbox" id="cfgCfRescue" style="width:16px;height:16px;accent-color:var(--accent)">
          نجات کانفیگ‌های Cloudflare Workers با جایگزینی IP تمیز (cf_rescue)
        </label>
        <label class="field">تعداد IP آزمایشی در هر اسکن (cf_probe_count)
          <input type="number" id="cfgCfProbeCount" min="1" max="200"></label>
        <label class="field">تعداد IP تمیز نگه‌داشته‌شده (cf_keep)
          <input type="number" id="cfgCfKeep" min="1" max="20"></label>
        <label class="field">حداکثر تلاش نجات در سیکل (max_rescue)
          <input type="number" id="cfgMaxRescue" min="1" max="200"></label>
      </form>
    </div>
    <div class="panel">
      <h2>منابع سابسکریپشن <span class="count" id="cfgSourcesCount"></span></h2>
      <div id="sourcesEditor"></div>
      <div class="row" style="margin-top:10px">
        <button id="btnAddSource">+ افزودن منبع</button>
        <span class="spacer"></span>
        <button id="btnSaveConfig" class="primary">ذخیرهٔ تنظیمات</button>
      </div>
      <p class="muted" style="font-size:12px;margin:10px 0 0">
        تغیرات پس از ذخیره در سیکل بعدی اعمال می‌شود. برای اعمال فوری، «رفرش الآن» را بزنید.
      </p>
    </div>
  </div>

  <div id="tab-history" class="hidden">
    <div class="panel">
      <h2>تاریخچهٔ سیکل‌ها <span class="count" id="historyCount"></span></h2>
      <div class="tablewrap"><table id="historyTable"></table></div>
    </div>
  </div>

  <div id="tab-local" class="hidden">
    <div class="panel">
      <h2>پیدا کردن کانفیگ‌های سالم از شبکهٔ لوکال / اینترنت ایران</h2>
      <p class="muted" style="font-size:12.5px;line-height:1.9;margin-top:0">
        سرور کانفیگ‌های گردآوری‌شده را آماده می‌کند؛ برنامهٔ <b>ProxGateLocal.exe</b> را روی هر سیستم ویندوزی
        (لپ‌تاپ خودتان یا دوستان‌تان) اجرا کنید. پنجرهٔ گرافیکی در مرورگر باز می‌شود، تست اتصال + دانلود اسپید + گوگل + جمینای
        را از اینترنت واقعی همان سیستم انجام می‌دهد و خروجی‌های دسته‌بندی‌شده برای v2rayN را می‌سازد.
      </p>
      <div class="row">
        <button id="btnDownloadSetup" class="primary">⬇ دانلود نصب‌کننده ProxGateLocal-Setup.exe (ویندوز)</button>
        <button id="btnDownloadPortable">⬇ نسخهٔ پرتابل (ZIP)</button>
        <button id="btnDownloadGui">⬇ تک‌فایل ProxGateLocal.exe</button>
        <button id="btnDownloadAgent">⬇ اسکریپت پایتون (اختیاری)</button>
        <button id="btnLocalRefresh">↻ بارگذاری مجدد نتایج</button>
      </div>
      <div class="ok-box" style="margin-top:12px">
        <div class="row" style="gap:10px;flex-wrap:wrap">
          <span>لینک عمومی برنامه برای دیگران:</span>
          <span class="mono" id="sharePublicUrl">—</span>
          <button class="small" id="btnCopyPublicUrl">کپی لینک</button>
          <span>کد دسترسی تست (توکن):</span>
          <span class="mono" id="shareToken">—</span>
          <button class="small" id="btnCopyToken">کپی توکن</button>
        </div>
        <div style="font-size:12px;margin-top:6px">لینک عمومی و این توکن را به هر کسی بدهید؛ فقط به تست‌های لوکال دسترسی دارد، نه به کل پنل.</div>
      </div>
      <pre class="logs" style="margin-top:12px;direction:rtl;text-align:right" id="localHelp"></pre>
    </div>
    <div class="panel">
      <h2>خروجی‌های آماده برای v2rayN <span class="count" id="localClientInfo"></span></h2>
      <div class="row" style="margin-bottom:10px">
        <label class="muted" for="localClientSelect">دستگاه / کاربر:</label>
        <select id="localClientSelect" style="background:var(--bg2);color:var(--text);border:1px solid var(--line);border-radius:9px;padding:7px 10px"></select>
      </div>
      <div class="grid cards" id="localExports"></div>
      <h3 style="font-size:13px;color:var(--muted);margin:16px 0 8px">خروجی بر اساس محدودهٔ جغرافیایی (متصل‌ها)</h3>
      <div class="grid cards" id="localRegionExports"></div>
      <p class="muted" style="font-size:12px;margin:10px 0 0">
        فایل <span class="mono">.txt</span> را مستقیم (Import from clipboard / file) و فایل
        <span class="mono">-sub.txt</span> را به‌عنوان سابسکریپشن base64 در v2rayN وارد کنید.
      </p>
    </div>
    <div class="panel">
      <h2>نتایج تست لوکال <span class="count" id="localCount"></span></h2>
      <div id="localLast"></div>
      <div class="tablewrap"><table id="localTable"></table></div>
    </div>
    <div class="panel">
      <h2>کاربران، نام‌های کاربری و دستگاه‌ها <span class="count" id="usersSummary"></span></h2>
      <p class="muted" style="font-size:12px;margin-top:0">
        هر نصب یک نام کاربری پیش‌فرض در دیتابیس دارد. نام کاربری یکتاست (بدون حساسیت به بزرگی/کوچکی حروف)؛
        کاربر می‌تواند نام کاربری را تغییر دهد یا با گذاشتن رمز آن را ثبت‌نام کند تا دستگاه‌های دیگر (مثل گوشی) با همان حساب وارد شوند.
        <a href="local-client/account/" target="_blank" rel="noopener">صفحهٔ عمومی حساب و همگام‌سازی موبایل ↗</a>
      </p>
      <div class="tablewrap"><table id="usersTable"></table></div>
    </div>
  </div>

  <div id="tab-proxy" class="hidden">
    <div class="panel">
      <div class="row" style="justify-content:space-between;align-items:flex-start">
        <div>
          <h2 style="margin:0">پراکسی‌های تلگرام (MTProto) <span class="count" id="proxyCount"></span></h2>
          <div class="sub" style="margin-top:4px">لیست‌های عمومی خودبه‌روز • تأیید واقعی تلگرام + SPEED TEST • خروجی آمادهٔ <span class="mono">tg://proxy</span> / <span class="mono">t.me/proxy</span></div>
        </div>
        <div class="row">
          <button id="btnProxyRefresh" class="primary">⟳ رفرش لیست و تست کامل</button>
          <button id="btnProxySpeedTest">⚡ SPEED TEST (تأیید تلگرام)</button>
          <select id="proxyExportScope" title="محدودهٔ خروجی" aria-label="محدودهٔ خروجی پراکسی">
            <option value="healthy">سالم (تأیید تلگرام)</option>
            <option value="telegram">تأیید تلگرام سرور</option>
            <option value="local_telegram">تأیید تلگرام لوکال</option>
            <option value="local_ok">سالم لوکال</option>
            <option value="tls">FakeTLS تأییدشده</option>
            <option value="verified">تأییدشدهٔ منبع</option>
            <option value="all">همه</option>
          </select>
          <select id="proxyExportFormat" title="فرمت خروجی" aria-label="فرمت خروجی پراکسی">
            <option value="tg">tg://proxy</option>
            <option value="tme">t.me/proxy</option>
          </select>
          <button id="btnProxyCopyHealthy">کپی خروجی</button>
          <button id="btnProxyDownload">⬇ دانلود خروجی</button>
        </div>
      </div>
      <nav class="tabs proxy-subtabs" id="proxySubtabs">
        <button data-ptab="overview" class="active">نمای کلی و منابع</button>
        <button data-ptab="catalog">لیست پراکسی‌ها</button>
        <button data-ptab="local">تست لوکال و خروجی‌ها</button>
        <button data-ptab="settings">تنظیمات و منابع پراکسی</button>
      </nav>

      <div id="proxy-pane-overview" class="proxy-pane">
        <div class="grid cards" id="proxyCards"></div>
        <div id="proxySources" style="margin-top:10px;font-size:12px;color:var(--muted)"></div>
        <div style="margin-top:12px">
          <h3 style="font-size:13px;color:var(--muted);margin:0 0 8px">سلامت منابع پراکسی</h3>
          <div class="tablewrap"><table id="proxySourceTable"></table></div>
        </div>
        <div class="proxy-legend">
          <span><b>TCP سالم:</b> اتصال TCP برقرار شد (زمان اتصال TCP).</span>
          <span><b>FakeTLS ✓/✗:</b> هندشیک FakeTLS با کلید secret تأیید شد.</span>
          <span><b>تلگرام ✓:</b> پاسخ واقعی <span class="mono">resPQ</span> تلگرام از طریق پراکسی دریافت شد.</span>
          <span><b>⚡ SPEED TEST:</b> زمان کامل اتصال تا دریافت پاسخ تلگرام (کمتر = سریع‌تر).</span>
          <span><b>لوکال:</b> نتیجهٔ تست از دستگاه/شبکهٔ انتخاب‌شده در ProxGate Local.</span>
        </div>
        <p class="muted" style="font-size:12px;margin:10px 0 0">
          پراکسی MTProto فقط ترافیک تلگرام را عبور می‌دهد؛ بنابراین تست سرعت به‌جای دانلود HTTP، زمان واقعی اتصال، هندشیک و رفت‌وبرگشت تلگرام را می‌سنجد.
        </p>
      </div>

      <div id="proxy-pane-catalog" class="proxy-pane hidden">
        <div class="proxy-filters" style="margin-top:2px">
          <input type="text" id="proxySearch" placeholder="جستجو: سرور، پورت، کشور، منبع، SNI…" aria-label="جستجو در لیست پراکسی‌ها">
          <select id="proxyStatus" aria-label="فیلتر وضعیت پراکسی">
            <option value="all">همه وضعیت‌ها</option>
            <option value="telegram">تأیید تلگرام</option>
            <option value="telegram_fail">ناموفق در تأیید تلگرام</option>
            <option value="healthy">سالم (تأیید تلگرام/سریع)</option>
            <option value="reachable">TCP سالم</option>
            <option value="tls">FakeTLS سالم</option>
            <option value="tls_fail">FakeTLS ناموفق</option>
            <option value="verified">منبع تأییدشده</option>
            <option value="local_telegram">تأیید تلگرام لوکال</option>
            <option value="local_ok">لوکال سالم</option>
            <option value="local_tested">تست‌شده لوکال</option>
            <option value="local_untested">تست‌نشده لوکال</option>
            <option value="unreachable">TCP ناموفق</option>
          </select>
          <select id="proxyKind" aria-label="فیلتر پروتکل"><option value="">همه پروتکل‌ها</option><option value="mtproto">MTProto</option></select>
          <select id="proxyType" aria-label="فیلتر نوع secret">
            <option value="">همه انواع</option>
            <option value="fake_tls">FakeTLS (ee)</option>
            <option value="secure">Secure (dd)</option>
            <option value="plain">ساده (Plain)</option>
          </select>
          <select id="proxySource" aria-label="فیلتر منبع پراکسی"><option value="">همه منابع</option></select>
          <select id="proxySort" aria-label="مرتب‌سازی پراکسی‌ها">
            <option value="speed">⚡ سریع‌ترین اتصال (SPEED TEST)</option>
            <option value="latency">کمترین تاخیر TCP سرور</option>
            <option value="local_speed">⚡ سریع‌ترین اتصال لوکال</option>
            <option value="local_latency">کمترین تاخیر TCP لوکال</option>
            <option value="verified">تأییدشده‌ها اول</option>
            <option value="country">کشور</option>
            <option value="server">سرور</option>
            <option value="port">پورت</option>
            <option value="recent">جدیدترین</option>
          </select>
          <select id="proxyLocalProfile" aria-label="پروفایل تست لوکال"><option value="">آخرین دستگاه تست‌کننده (خودکار)</option></select>
          <label class="chk-label"><input type="checkbox" id="proxyVerified" aria-label="فقط تأییدشده"> فقط تأییدشده</label>
        </div>
        <div class="tablewrap" style="margin-top:10px"><table id="proxyTable"></table></div>
        <div class="row" style="margin-top:8px">
          <span id="proxyPageInfo" class="muted" style="font-size:12px"></span>
          <span class="spacer"></span>
          <button id="btnProxyMore" class="small hidden">نمایش بیشتر</button>
        </div>
      </div>

      <div id="proxy-pane-local" class="proxy-pane hidden">
        <div class="row" style="justify-content:space-between;margin-bottom:10px">
          <div class="row">
            <label class="muted" for="proxyLocalProfile2" style="font-size:12px">دستگاه / پروفایل لوکال:</label>
            <select id="proxyLocalProfile2"><option value="">آخرین دستگاه تست‌کننده (خودکار)</option></select>
            <span id="proxyLocalMeta" class="muted" style="font-size:12px"></span>
          </div>
          <button id="btnProxyLocalReload" class="small">↻ بارگذاری مجدد نتایج لوکال</button>
        </div>
        <div class="grid cards" id="proxyLocalCards"></div>
        <div class="row" style="margin:10px 0">
          <input type="text" id="proxyLocalSearch" placeholder="جستجو در نتایج تست لوکال: سرور، کشور، شناسه…" style="flex:1;min-width:210px" aria-label="جستجو در نتایج تست لوکال پراکسی">
          <select id="proxyLocalFilter" aria-label="فیلتر نتایج لوکال">
            <option value="all">همه نتایج لوکال</option>
            <option value="working">تأیید تلگرام / سالم</option>
            <option value="failed">ناموفق</option>
            <option value="tls">FakeTLS سالم</option>
            <option value="unverified">بدون تأیید تلگرام</option>
          </select>
        </div>
        <div class="tablewrap"><table id="proxyLocalTable"></table></div>
        <div id="proxyLocalLast" class="muted" style="font-size:12px;margin-top:8px"></div>

        <h3 style="font-size:13px;color:var(--muted);margin:18px 0 8px">خروجی‌های آمادهٔ پراکسی</h3>
        <div class="grid cards" id="proxyExportCards"></div>
        <p class="muted" style="font-size:12px;margin:10px 0 0">
          فرمت خروجی از انتخاب‌گر بالای صفحه (<span class="mono">tg://proxy</span> یا <span class="mono">t.me/proxy</span>) خوانده می‌شود؛
          خروجی‌های لوکال بر اساس پروفایل انتخاب‌شده و خروجی‌های سرور بر اساس فیلترهای فعال مرتب می‌شوند.
        </p>
      </div>

      <div id="proxy-pane-settings" class="proxy-pane hidden">
        <div class="panel" style="margin-top:0;background:var(--bg2)">
          <h2>تنظیمات به‌روزرسانی و تست پراکسی‌ها</h2>
          <form class="settings" id="proxySettingsForm" onsubmit="return false">
            <label class="field">فاصلهٔ رفرش پراکسی‌ها (دقیقه) — proxy_refresh_minutes
              <input type="number" id="cfgProxyRefresh" min="1" max="1440"></label>
            <label class="field">تایم‌اوت هر پراکسی (ثانیه) — proxy_timeout_s
              <input type="number" id="cfgProxyTimeout" min="0.5" max="30" step="0.5"></label>
            <label class="field">تست هم‌زمان سرور — proxy_concurrency
              <input type="number" id="cfgProxyConcurrency" min="1" max="512"></label>
            <label class="field">حداکثر کاندیدای هر رفرش — proxy_max_candidates
              <input type="number" id="cfgProxyMaxCandidates" min="1" max="10000"></label>
            <label class="field">نگهداری پراکسی سالم حذف‌شده (ساعت) — proxy_retain_healthy_hours
              <input type="number" id="cfgProxyRetain" min="1" max="168"></label>
            <label class="field" style="grid-column:1/-1;flex-direction:row;align-items:center;gap:8px;color:var(--text)">
              <input type="checkbox" id="cfgProxyEnabled" style="width:16px;height:16px;accent-color:var(--accent)">
              فعال بودن رفرش خودکار پراکسی‌ها (proxy_enabled)
            </label>
            <label class="field" style="grid-column:1/-1;flex-direction:row;align-items:center;gap:8px;color:var(--text)">
              <input type="checkbox" id="cfgProxyFullProbe" style="width:16px;height:16px;accent-color:var(--accent)">
              تست کامل MTProto + تأیید واقعی تلگرام + SPEED TEST (proxy_full_probe — پیشنهادی)
            </label>
            <label class="field" style="grid-column:1/-1;flex-direction:row;align-items:center;gap:8px;color:var(--text)">
              <input type="checkbox" id="cfgProxyTlsProbe" style="width:16px;height:16px;accent-color:var(--accent)">
              بررسی FakeTLS برای secretهای ee (proxy_tls_probe)
            </label>
          </form>
          <p class="muted" style="font-size:12px;margin:10px 0 0">
            اگر «تست کامل» خاموش باشد، فقط TCP و هندشیک سادهٔ TLS آزمایش می‌شود و SPEED TEST/تأیید تلگرام انجام نمی‌شود.
            تغییرات پس از ذخیره در رفرش بعدی یا با دکمهٔ «رفرش لیست و تست کامل» اعمال می‌شود.
          </p>
        </div>
        <div class="panel" style="background:var(--bg2)">
          <h2>منابع پراکسی (proxy_sources) <span class="count" id="proxyCfgSourcesCount"></span></h2>
          <div id="proxySourcesEditor"></div>
          <div class="row" style="margin-top:10px">
            <button id="btnAddProxySource" class="small">+ افزودن منبع پراکسی</button>
            <span class="spacer"></span>
            <button id="btnSaveProxyConfig" class="primary">ذخیرهٔ تنظیمات پراکسی</button>
          </div>
          <p class="muted" style="font-size:12px;margin:10px 0 0">
            هر منبع یکی از فرمت‌های <span class="mono">text</span> (لینک‌های <span class="mono">tg://proxy</span> / <span class="mono">t.me/proxy</span> در هر خط) یا
            <span class="mono">0xradikal-json</span> (فایل JSON با متادیتای کشور/ASN) را می‌پذیرد.
            ذخیره از طریق همان <span class="mono">/api/config</span> انجام می‌شود و تنظیمات VPN را دست‌نخورده نگه می‌دارد.
          </p>
        </div>
      </div>
    </div>
  </div>

  <div id="tab-logs" class="hidden">
    <div class="panel">
      <div class="row" style="margin-bottom:10px">
        <h2 style="margin:0">لاگ‌های برنامه</h2>
        <span class="spacer"></span>
        <button id="btnReloadLogs" class="small">بارگذاری مجدد</button>
      </div>
      <pre class="logs" id="logBox">—</pre>
    </div>
  </div>
</div>
<div id="textOverlay" class="modal-overlay hidden" role="dialog" aria-modal="true" aria-labelledby="textTitle">
  <div class="text-card">
    <div class="panel">
      <div class="row" style="margin-bottom:4px">
        <h2 id="textTitle" style="margin:0">لیست کانفیگ‌ها</h2>
        <span class="spacer"></span>
        <button class="small" id="btnTextClose" aria-label="بستن">✕</button>
      </div>
      <div id="textSubtitle" class="sub" style="font-size:12px;margin-bottom:6px"></div>
      <div id="textLoading" class="empty">در حال دریافت لیست کانفیگ‌ها…</div>
      <div id="textError" class="error-box hidden"></div>
      <div id="textList" class="text-list"></div>
      <div class="row" id="textActions" style="margin-top:8px">
        <button class="primary small" id="btnTextCopyAll">کپی همه</button>
        <button class="small" id="btnTextDownloadPlain">دانلود .txt</button>
        <button class="small" id="btnTextDownloadSub">دانلود -sub.txt</button>
        <button class="small" id="btnTextClose2">بستن</button>
      </div>
    </div>
  </div>
</div>
<div id="toast" role="status" aria-live="polite" aria-atomic="false"></div>

<script>
(function(){
  'use strict';
  const $ = (id) => document.getElementById(id);
  const BASE = location.pathname.replace(/\/+$/, '');
  const state = {status:null, config:null, tab:'overview', fetchedAt:0, nextIn:null, loadingConfig:false, localResults:{}, localData:null, localClient:'', mode:'vpn', vpnTab:'overview', proxy:null, proxyFilters:{q:'',status:'all',kind:'',type:'',source:'',sort:'speed',verified:false,profile:''}, proxyLimit:50, proxyPollTimer:null, proxyPane:'overview', proxyLocalFilter:'all', proxyLocalSearch:''};
  const esc = (v) => String(v === null || v === undefined ? "" : v).replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
  const escRaw = (v) => String(v === null || v === undefined ? "" : v);

  function el(tag, attrs, children){
    const node = document.createElement(tag);
    if (attrs) for (const [k,v] of Object.entries(attrs)) {
      if (k === 'text') node.textContent = v;
      else if (k === 'cls') node.className = v;
      else if (k.startsWith('on')) node.addEventListener(k.slice(2), v);
      else node.setAttribute(k, v);
    }
    if (children) for (const c of children) {
      if (c === null || c === undefined) continue;
      node.appendChild(typeof c === 'string' ? document.createTextNode(c) : c);
    }
    return node;
  }

  function toast(msg, kind){
    const box = $('toast');
    const item = el('div', {cls:'item ' + (kind || ''), text: msg});
    box.appendChild(item);
    setTimeout(() => item.remove(), 4200);
  }

  async function api(path, opts){
    const options = Object.assign({headers:{}}, opts || {});
    if (options.method === 'POST') {
      options.headers['X-Requested-With'] = 'proxgate-panel';
      options.headers['Content-Type'] = 'application/json';
      if (options.body && typeof options.body !== 'string') options.body = JSON.stringify(options.body);
    }
    const res = await fetch(BASE + path, options);
    if (res.status === 401) throw new Error('احراز هویت ناموفق');
    let data = null;
    try { data = await res.json(); } catch(e) {}
    if (!res.ok) throw new Error((data && data.error) || ('HTTP ' + res.status));
    return data;
  }

  function fmtUptime(s){
    s = Math.max(0, Number(s) || 0);
    const d = Math.floor(s/86400), h = Math.floor(s%86400/3600), m = Math.floor(s%3600/60);
    if (d) return d + ' روز و ' + h + ' ساعت';
    if (h) return h + ' ساعت و ' + m + ' دقیقه';
    if (m) return m + ' دقیقه';
    return s + ' ثانیه';
  }
  function fmtTime(iso){
    if (!iso) return '—';
    const d = new Date(iso);
    if (isNaN(d)) return escRaw(iso);
    return d.toLocaleString('fa-IR', {hour12:false, year:'numeric', month:'2-digit', day:'2-digit', hour:'2-digit', minute:'2-digit', second:'2-digit'});
  }
  function fmtMs(ms){
    if (ms === null || ms === undefined) return '—';
    return Math.round(ms) + ' ms';
  }
  function badge(text, kind){
    return el('span', {cls:'badge ' + (kind || 'muted'), text:text});
  }

  const REGION_FA = {
    asia: 'آسیا', europe: 'اروپا', 'north-america': 'آمریکای شمالی',
    'south-america': 'آمریکای جنوبی', africa: 'آفریقا', oceania: 'اقیانوسیه',
    antarctica: 'جنوبگان', unknown: 'نامشخص'
  };
  function regionLabel(region){ return REGION_FA[region] || REGION_FA.unknown; }
  const NETWORK_FA = {wifi:'وای‌فای', irancell:'ایرانسل', mci:'همراه اول', other:'سایر', unknown:'نامشخص'};
  function networkLabel(network){ return NETWORK_FA[network] || (network || NETWORK_FA.unknown); }
  function flagEmoji(code){
    code = String(code || '').toUpperCase();
    if (!/^[A-Z]{2}$/.test(code)) return '';
    return String.fromCodePoint(...code.split('').map(ch => 0x1F1E6 + ch.charCodeAt(0) - 65));
  }
  let COUNTRY_DISPLAY = null;
  function countryName(code){
    code = String(code || '').toUpperCase();
    if (!code) return '';
    try {
      if (!COUNTRY_DISPLAY && window.Intl && Intl.DisplayNames) {
        COUNTRY_DISPLAY = new Intl.DisplayNames(['fa'], {type:'region'});
      }
      if (COUNTRY_DISPLAY) return COUNTRY_DISPLAY.of(code) || code;
    } catch (e) {}
    return code;
  }
  function locationBadge(entry){
    const country = String((entry && entry.country) || '').toUpperCase();
    const region = (entry && entry.region) || (country ? 'unknown' : 'unknown');
    if (!country) return badge('نامشخص', 'muted');
    const name = countryName(country);
    const label = [flagEmoji(country), name, '(' + country + ')', '•', regionLabel(region)].filter(Boolean).join(' ');
    return badge(label, 'info');
  }
  function renderRegionChips(container, counts){
    container.innerHTML = '';
    const entries = Object.entries(counts || {});
    if (!entries.length) {
      container.appendChild(el('span', {cls:'muted', text:'موقعیتی ثبت نشده'}));
      return;
    }
    for (const [region, count] of entries) {
      container.appendChild(el('span', {cls:'badge info', style:'padding:4px 9px', text: regionLabel(region) + ': ' + count}));
    }
  }

  function renderCards(st){
    const cards = $('cards');
    cards.innerHTML = '';
    const cores = st.cores || {};
    const sb = cores.singbox || {}, xr = cores.xray || {};
    const sOk = sb.running, xOk = !!xr.configured && xr.running;
    const sbCount = ((st.pool || {}).singbox || []).length;
    const xrCount = ((st.pool || {}).xray || []).length;
    const last = st.last_cycle;
    const sourceReports = (st.sources || []).filter(s => s.configured !== false);
    const srcOk = sourceReports.filter(s => s.ok === true).length;

    const coreCard = el('div', {cls:'card'}, [
      el('h3', {text:'وضعیت هسته‌ها'}),
      el('div', {cls:'row'}, [
        badge('sing-box ' + (sOk ? 'فعال' : (sb.configured ? 'خاموش' : 'ندارد')), sOk ? 'ok' : 'bad'),
        badge('Xray ' + (xOk ? 'فعال' : (xr.configured ? 'خاموش' : 'ندارد')), xOk ? 'ok' : 'bad')
      ]),
      el('div', {cls:'sub', text:'uptime سرویس: ' + fmtUptime((st.service || {}).uptime_s)})
    ]);

    const poolCard = el('div', {cls:'card'}, [
      el('h3', {text:'استخر فعلی'}),
      el('div', {cls:'big', text: sbCount + ' / ' + xrCount}),
      el('div', {cls:'sub', text:'sing-box / Xray کانفیگ'})
    ]);

    const list = (((st.listeners || {}).socks_port) || '—') + ' : ' + (((st.listeners || {}).http_port) || '—');
    const listenCard = el('div', {cls:'card'}, [
      el('h3', {text:'شنوندگان داخلی'}),
      el('div', {cls:'big mono', text:list}),
      el('div', {cls:'sub', text:'SOCKS / HTTP روی شبکهٔ proxy-gateway-net'})
    ]);

    const lastCard = el('div', {cls:'card'}, [
      el('h3', {text:'آخرین سیکل'}),
      el('div', {cls:'big', text: last ? (last.working + ' کانفیگ در استخر') : '—'}),
      el('div', {cls:'sub', text: last ? ('تست فعال: ' + last.tested + ' • کش‌شده: ' + (last.cached_ok || 0) + ' • مردهٔ جدید: ' + (last.new_dead || 0) + ' • پیش‌بررسی سرور: ' + (last.precheck_dead || 0)) : ''}),
      el('div', {cls:'sub', text: last ? ('مدت: ' + last.duration_s + ' ثانیه • ' + fmtTime(last.at)) : 'هنوز سیکلی ثبت نشده'})
    ]);

    const nextText = state.nextIn === null ? '—' : (state.nextIn > 0 ? Math.floor(state.nextIn/60) + ' دقیقه و ' + (state.nextIn%60) + ' ثانیه' : 'به‌زودی');
    const nextCard = el('div', {cls:'card'}, [
      el('h3', {text:'رفرش بعدی'}),
      el('div', {cls:'big', text: nextText}),
      el('div', {cls:'sub', text:'فاصلهٔ تنظیم‌شده: ' + escRaw(st.refresh_minutes) + ' دقیقه'})
    ]);

    const srcCard = el('div', {cls:'card'}, [
      el('h3', {text:'منابع'}),
      el('div', {cls:'big', text: srcOk + ' / ' + sourceReports.length}),
      el('div', {cls:'sub', text:'منابع سالم در آخرین سیکل'})
    ]);

    const blCard = el('div', {cls:'card'}, [
      el('h3', {text:'لیست سیاه'}),
      el('div', {cls:'big', text: (st.blacklist || []).length}),
      el('div', {cls:'sub', text:'کانفیگ‌های کنارگذاشته‌شده'})
    ]);

    const sm = st.server_memory || {total:0, ok:0, dead:0};
    const memCard = el('div', {cls:'card'}, [
      el('h3', {text:'حافظهٔ تست سرور'}),
      el('div', {cls:'big', text: (sm.ok || 0) + ' / ' + (sm.dead || 0)}),
      el('div', {cls:'sub', text: 'سالم / مرده • کل تست‌شده: ' + (sm.total || 0)}),
      el('div', {cls:'sub', text: 'شبکه: IP اصلی سرور • مرده‌ها دیگر تست یا منتشر نمی‌شوند'})
    ]);

    const ls = st.local_summary || {ok:0, total:0, connected:0, fast:0, stable:0, good:0, google:0, gemini:0};
    const localCard = el('div', {cls:'card'}, [
      el('h3', {text:'متصل در لوکال (ایران)'}),
      el('div', {cls:'big', text: (ls.connected || 0) + ' / ' + (ls.total || 0)}),
      el('div', {cls:'sub', text: 'خوب: ' + (ls.good || 0) + ' • پایدار: ' + (ls.stable || 0) + ' • سریع: ' + (ls.fast || 0) + ' • گوگل: ' + (ls.google || 0) + ' • جمینای: ' + (ls.gemini || 0)}),
      el('div', {cls:'sub', text: (st.local_last_run && st.local_last_run.at) ? ('آخرین تست: ' + fmtTime(st.local_last_run.at) + ' • ' + escRaw(st.local_last_run.client || '')) : 'هنوز تست لوکالی ثبت نشده'})
    ]);

    [coreCard, poolCard, listenCard, lastCard, nextCard, srcCard, blCard, memCard, localCard].forEach(c => cards.appendChild(c));

    const pill = $('svcPill'), txt = $('svcText');
    if (sOk) { pill.className = 'pill ok'; txt.textContent = 'سرویس فعال'; }
    else { pill.className = 'pill bad'; txt.textContent = 'هسته‌ها خاموش'; }
    $('verText').textContent = 'v' + ((st.service || {}).version || '?') + ' • ' + ((st.service || {}).build || 'dev');

    // sources table on overview
    const stbl = $('sourcesTable');
    stbl.innerHTML = '';
    stbl.appendChild(el('thead', {}, [el('tr', {}, [
      el('th', {text:'نام'}), el('th', {text:'آدرس'}), el('th', {text:'وضعیت'}),
      el('th', {text:'لینک‌ها'}), el('th', {text:'بازده تست'}), el('th', {text:'خطا'})
    ])]));
    const tbody = el('tbody');
    if (!(st.sources || []).length) tbody.appendChild(el('tr', {}, [el('td', {colspan:'6', cls:'empty', text:'منبعی ثبت نشده'})]));
    for (const s of (st.sources || [])) {
      const stBadge = s.ok === true ? badge('سالم', 'ok') : (s.ok === false ? badge('خطا', 'bad') : badge('تست‌نشده', 'muted'));
      const yTested = Number(s.tested || 0);
      const yOk = Number(s.yield_ok || 0);
      const yRate = (yTested > 0 && s.yield_rate !== null && s.yield_rate !== undefined)
        ? (Math.round(Number(s.yield_rate) * 100) + '٪') : '—';
      const yCell = yTested > 0 ? (yOk + ' / ' + yTested + ' (' + yRate + ')') : '—';
      tbody.appendChild(el('tr', {}, [
        el('td', {}, [el('strong', {text:escRaw(s.name)}), s.configured === false ? el('div', {cls:'muted', text:'(حذف‌شده از تنظیمات)'}) : null]),
        el('td', {}, [el('span', {cls:'mono', text:escRaw(s.url)})]),
        el('td', {}, [stBadge]),
        el('td', {text: s.links === null || s.links === undefined ? '—' : escRaw(s.links)}),
        el('td', {text: yCell, title: 'سالم / کل تست‌شده‌های واقعی و نرخ موفقیت'}),
        el('td', {}, [el('span', {cls:'muted', text:escRaw((s.error || '').slice(0,120))})])
      ]));
    }
    stbl.appendChild(tbody);
    $('sourcesCount').textContent = (st.sources || []).length + ' منبع';

    // last cycle details
    const lc = $('lastCycle');
    lc.innerHTML = '';
    if (!last) {
      lc.appendChild(el('div', {cls:'empty', text:'هنوز هیچ سیکلی اجرا نشده است.'}));
    } else {
      const dl = el('dl', {cls:'kv'});
      const rows = [
        ['زمان شروع', fmtTime(last.started_at)],
        ['مدت', last.duration_s + ' ثانیه'],
        ['منابع', last.sources_ok + ' سالم / ' + (last.sources_ok + last.sources_failed) + ' کل'],
        ['لینک‌های یکتا', last.links],
        ['لیست‌سیاه‌شده', last.blacklisted],
        ['نادیده‌گرفته‌شده (مرده/کش‌شده)', (last.skipped_dead || 0) + ' / ' + (last.cached_ok || 0)],
        ['تست‌شده این سیکل', last.tested],
        ['مرده‌شده جدید', last.new_dead || 0],
        ['ردشده در پیش‌بررسی TCP سرور', last.precheck_dead || 0],
        ['سالم (استخر)', last.working],
        ['نجات CF (موفق/تلاش)', (last.rescued || 0) + ' / ' + (last.rescue_tested || 0)],
        ['sing-box منتشر شد', last.written ? 'بله' : 'خیر'],
        ['Xray منتشر شد', last.xray_written ? 'بله' : 'خیر'],
        ['swap sing-box', last.swap_ok === null || last.swap_ok === undefined ? '—' : (last.swap_ok ? 'موفق' : 'ناموفق')],
        ['swap Xray', last.xray_swap_ok === null || last.xray_swap_ok === undefined ? '—' : (last.xray_swap_ok ? 'موفق' : 'ناموفق')]
      ];
      for (const [k,v] of rows) {
        dl.appendChild(el('dt', {text:k}));
        dl.appendChild(el('dd', {text:String(v)}));
      }
      lc.appendChild(dl);
      if ((last.problems || []).length) {
        lc.appendChild(el('div', {cls:'error-box'}, [
          el('div', {text:'مشکلات پارس/سیکل:'}),
          el('div', {cls:'mono', style:'white-space:pre-wrap;margin-top:4px', text: last.problems.join('\n')})
        ]));
      }
    }
    if (st.last_error) {
      lc.appendChild(el('div', {cls:'error-box', text:'آخرین خطای سیکل (' + fmtTime(st.last_error.at) + '): ' + st.last_error.message}));
    }
  }

  function poolTable(table, entries, coreName, st){
    table.innerHTML = '';
    table.appendChild(el('thead', {}, [el('tr', {}, [
      el('th', {text:'تگ'}), el('th', {text:'پروتکل'}), el('th', {text:'سرور'}),
      el('th', {text:'موقعیت (کشور / محدوده)'}), el('th', {text:'ترنسپورت'}),
      el('th', {text:'TLS'}), el('th', {text:'تاخیر'}),
      el('th', {text:'لوکال (ایران)'}), el('th', {text:'عملیات'})
    ])]));
    const tbody = el('tbody');
    const blTags = new Set(st.blacklist_tags || []);
    if (!entries.length) {
      tbody.appendChild(el('tr', {}, [el('td', {colspan:'9', cls:'empty', text:'استخر خالی است'})]));
    }
    for (const e of entries) {
      const tag = e.tag || '';
      const isBl = blTags.has(tag);
      const rescuedFlag = e.rescued || /-cf-/.test(tag);
      const local = state.localResults[tag];
      const localBadge = local
        ? (local.ok ? badge('سالم', 'ok') : badge('ناموفق', 'bad'))
        : badge('—', 'muted');
      const label = (e.scheme || '?') + ' ' + (e.server || '') + ':' + (e.port || '');
      const btn = isBl
        ? el('button', {cls:'small', text:'حذف از لیست سیاه', onclick: () => unblacklist(tag)})
        : el('button', {cls:'small danger', text:'لیست سیاه', onclick: () => blacklist(tag, label)});
      tbody.appendChild(el('tr', {}, [
        el('td', {}, [el('span', {cls:'mono', text:escRaw(tag)}), rescuedFlag ? el('span', {cls:'badge warn', style:'margin-inline-start:6px', text:'CF-IP'}) : null]),
        el('td', {}, [badge(escRaw(e.scheme || '?'), 'info')]),
        el('td', {}, [el('span', {cls:'mono', text:escRaw((e.server || '') + ':' + (e.port || ''))})]),
        el('td', {}, [locationBadge(e)]),
        el('td', {text: escRaw(e.transport || 'tcp')}),
        el('td', {}, [e.tls ? badge('TLS', 'ok') : badge('plain', 'muted')]),
        el('td', {text: fmtMs(e.latency_ms)}),
        el('td', {}, [localBadge, local && local.latency_ms !== null && local.latency_ms !== undefined ? el('span', {cls:'sub', style:'margin-inline-start:5px', text: Math.round(local.latency_ms) + 'ms'}) : null]),
        el('td', {}, [btn])
      ]));
    }
    table.appendChild(tbody);
  }

  function renderPool(st){
    const sb = ((st.pool || {}).singbox || []);
    const xr = ((st.pool || {}).xray || []);
    poolTable($('sbPoolTable'), sb, 'sing-box', st);
    poolTable($('xrPoolTable'), xr, 'xray', st);
    renderRegionChips($('poolRegions'), st.region_summary || {});
    $('sbPoolCount').textContent = sb.length + ' کانفیگ';
    $('xrPoolCount').textContent = xr.length + ' کانفیگ';

    const cfBox = $('cfIpsBox');
    cfBox.innerHTML = '';
    const cfIps = st.cf_ips || [];
    $('cfIpsCount').textContent = cfIps.length ? (cfIps.length + ' IP • ' + fmtTime(st.cf_scanned_at)) : 'هنوز اسکن نشده';
    if (!cfIps.length) {
      cfBox.appendChild(el('div', {cls:'empty', text:'هنوز IP تمیز Cloudflare کشف نشده است.'}));
    } else {
      const cfWrap = el('div', {cls:'row'});
      for (const entry of cfIps) {
        cfWrap.appendChild(el('span', {cls:'badge ok', style:'gap:6px;padding:5px 9px'}, [
          el('span', {cls:'mono', text:escRaw(entry.ip)}),
          el('span', {text:(entry.colo ? ' ' + escRaw(entry.colo) : '') + (entry.latency_ms !== undefined && entry.latency_ms !== null ? ' • ' + Math.round(entry.latency_ms) + 'ms' : '')})
        ]));
      }
      cfBox.appendChild(cfWrap);
    }

    const box = $('blacklistBox');
    box.innerHTML = '';
    const bl = st.blacklist || [];
    $('blCount').textContent = bl.length + ' مورد';
    if (!bl.length) {
      box.appendChild(el('div', {cls:'empty', text:'لیست سیاه خالی است.'}));
      return;
    }
    const wrap = el('div', {cls:'row'});
    for (const item of bl) {
      wrap.appendChild(el('span', {cls:'badge warn', style:'gap:6px;padding:5px 9px'}, [
        el('span', {cls:'mono', text:escRaw(item.tag)}),
        el('span', {text:escRaw(item.label || '')}),
        el('button', {cls:'small', text:'✕', onclick: () => unblacklist(item.tag)})
      ]));
    }
    box.appendChild(wrap);
  }

  function renderHistory(st){
    const table = $('historyTable');
    table.innerHTML = '';
    const hist = st.history || [];
    $('historyCount').textContent = hist.length + ' رکورد';
    table.appendChild(el('thead', {}, [el('tr', {}, [
      el('th', {text:'زمان'}), el('th', {text:'مدت'}), el('th', {text:'منابع'}),
      el('th', {text:'لینک'}), el('th', {text:'تست'}), el('th', {text:'سالم'}),
      el('th', {text:'sing-box'}), el('th', {text:'Xray'}), el('th', {text:'swap'})
    ])]));
    const tbody = el('tbody');
    if (!hist.length) tbody.appendChild(el('tr', {}, [el('td', {colspan:'9', cls:'empty', text:'تاریخچه‌ای وجود ندارد'})]));
    for (const h of hist) {
      tbody.appendChild(el('tr', {}, [
        el('td', {text: fmtTime(h.at)}),
        el('td', {text: h.duration_s + 's'}),
        el('td', {text: h.sources_ok + '/' + (h.sources_ok + h.sources_failed)}),
        el('td', {text: h.links}),
        el('td', {text: h.tested}),
        el('td', {text: h.working}),
        el('td', {}, [h.written ? badge('منتشر شد', 'ok') : badge('بدون تغییر', 'muted')]),
        el('td', {}, [h.xray_written ? badge('منتشر شد', 'ok') : badge('بدون تغییر', 'muted')]),
        el('td', {}, [h.swap_ok === null || h.swap_ok === undefined ? badge('—', 'muted') : badge(h.swap_ok ? 'موفق' : 'ناموفق', h.swap_ok ? 'ok' : 'bad')])
      ]));
    }
    table.appendChild(tbody);
  }

  function renderConfigForm(st){
    const conf = state.config || st.settings || {};
    if (!state.config) state.config = JSON.parse(JSON.stringify(conf));
    const c = state.config;
    $('cfgConcurrency').value = c.concurrency ?? 24;
    $('cfgMaxTest').value = c.max_test ?? 400;
    $('cfgMaxProxies').value = c.max_proxies ?? 20;
    $('cfgRefresh').value = c.refresh_minutes ?? 30;
    $('cfgRetest').value = c.retest_ok_minutes ?? 180;
    $('cfgTimeout').value = c.timeout_s ?? 8;
    $('cfgSocksPort').value = c.socks_port ?? 1080;
    $('cfgHttpPort').value = c.http_port ?? 8080;
    $('cfgXrayPort').value = c.xray_socks_port ?? 1081;
    $('cfgTestUrl').value = c.test_url || '';
    $('cfgCfRescue').checked = c.cf_rescue !== false;
    $('cfgCfProbeCount').value = c.cf_probe_count ?? 48;
    $('cfgCfKeep').value = c.cf_keep ?? 6;
    $('cfgMaxRescue').value = c.max_rescue ?? 40;
    renderSourcesEditor();
  }

  function renderSourcesEditor(){
    const box = $('sourcesEditor');
    box.innerHTML = '';
    const c = state.config || {};
    if (!Array.isArray(c.sources)) c.sources = [];
    $('cfgSourcesCount').textContent = c.sources.length + ' منبع';
    c.sources.forEach((src, idx) => {
      const nameInput = el('input', {type:'text', placeholder:'نام منبع', value: escRaw(src.name || ''), 'aria-label':'نام منبع سابسکریپشن'});
      nameInput.addEventListener('input', () => { c.sources[idx].name = nameInput.value; });
      const urlInput = el('input', {type:'text', dir:'ltr', placeholder:'https://...', value: escRaw(src.url || ''), 'aria-label':'آدرس منبع سابسکریپشن'});
      urlInput.addEventListener('input', () => { c.sources[idx].url = urlInput.value; });
      const remove = el('button', {cls:'small danger', text:'حذف', onclick: () => {
        c.sources.splice(idx, 1); renderSourcesEditor();
      }});
      box.appendChild(el('div', {cls:'source-row'}, [nameInput, urlInput, remove]));
    });
  }

  function readConfigForm(){
    if (!state.config) state.config = {};
    const c = state.config;
    c.concurrency = Number($('cfgConcurrency').value);
    c.max_test = Number($('cfgMaxTest').value);
    c.max_proxies = Number($('cfgMaxProxies').value);
    c.refresh_minutes = Number($('cfgRefresh').value);
    c.retest_ok_minutes = Number($('cfgRetest').value);
    c.timeout_s = Number($('cfgTimeout').value);
    c.socks_port = Number($('cfgSocksPort').value);
    c.http_port = Number($('cfgHttpPort').value);
    c.xray_socks_port = Number($('cfgXrayPort').value);
    c.test_url = $('cfgTestUrl').value.trim();
    c.cf_rescue = !!$('cfgCfRescue').checked;
    c.cf_probe_count = Number($('cfgCfProbeCount').value);
    c.cf_keep = Number($('cfgCfKeep').value);
    c.max_rescue = Number($('cfgMaxRescue').value);
    c.sources = (c.sources || []).map(s => ({name: String(s.name || '').trim(), url: String(s.url || '').trim()}));
    return c;
  }

  function renderLocalExports(summary, regionCounts){
    const box = $('localExports');
    box.innerHTML = '';
    const defs = [
      {key:'success', title:'همهٔ کانفیگ‌های موفق تست‌شده', desc:'همهٔ کانفیگ‌هایی که تست اتصال آن‌ها موفق بوده (شامل موفق‌های قبلی ذخیره‌شده)'},
      {key:'connected', title:'کانفیگ‌های متصل (با اسپید)', desc:'اتصال 2xx + دانلود موفق با سرعت بالای حد مجاز'},
      {key:'fast', title:'کانفیگ‌های سریع', desc:'متصل با سرعت بالای آستانهٔ fast'},
      {key:'google', title:'کانفیگ‌های گوگل', desc:'متصل + دسترسی google.com'},
      {key:'gemini', title:'کانفیگ‌های جمینای', desc:'متصل + Gemini API و وب'},
      {key:'stable', title:'کانفیگ‌های پایدار', desc:'اتصال تکرارشوندهٔ موفق حتی در سرعت کم'},
      {key:'good', title:'کانفیگ‌های خوب (تأیید دو مرحله‌ای)', desc:'≥۱Mbps + نمونهٔ دوم ۲۵۶KiB + جیتر کم'},
      {key:'clean_ip', title:'نسخه‌های IP تمیز', desc:'کانفیگ‌های متصل با IP جایگزین Cloudflare (همان SNI/Host)'}
    ];
    for (const d of defs) {
      const count = d.key === 'success'
        ? ((summary && (summary.success !== undefined ? summary.success : summary.ok)) || 0)
        : ((summary && summary[d.key]) || 0);
      const card = el('div', {cls:'card'}, [
        el('h3', {text:d.title}),
        el('div', {cls:'big', text:String(count)}),
        el('div', {cls:'sub', text:d.desc}),
        el('div', {cls:'row', style:'margin-top:10px'}, [
          el('button', {cls:'small', text:'متن', title:'نمایش لیست متنی کانفیگ‌ها در پنجرهٔ پاپ‌آپ', onclick: () => openTextModal(d.key, '', d.title, d.desc)}),
          el('button', {cls:'small', text:'کپی لینک‌ها', onclick: () => exportCategory(d.key, 'plain', 'copy')}),
          el('button', {cls:'small primary', text:'⬇ سابسکریپشن', onclick: () => exportCategory(d.key, 'base64', 'download')})
        ])
      ]);
      box.appendChild(card);
    }
    const regionBox = $('localRegionExports');
    if (regionBox) {
      regionBox.innerHTML = '';
      const entries = Object.entries(regionCounts || {});
      if (!entries.length) {
        regionBox.appendChild(el('div', {cls:'empty', text:'هنوز کانفیگ متصلی با موقعیت مشخص ثبت نشده است.'}));
        return;
      }
      for (const [region, count] of entries) {
        regionBox.appendChild(el('div', {cls:'card'}, [
          el('h3', {text: 'کانفیگ‌های متصل • ' + regionLabel(region)}),
          el('div', {cls:'big', text:String(count || 0)}),
          el('div', {cls:'sub', text:'خروجی منطقه‌ای برای v2rayN'}),
          el('div', {cls:'row', style:'margin-top:10px'}, [
            el('button', {cls:'small', text:'متن', title:'نمایش لیست متنی در پنجره', onclick: () => openTextModal('connected', region, 'کانفیگ‌های متصل • ' + regionLabel(region))}),
            el('button', {cls:'small', text:'کپی لینک‌ها', onclick: () => exportCategory('connected', 'plain', 'copy', region)}),
            el('button', {cls:'small primary', text:'⬇ سابسکریپشن', onclick: () => exportCategory('connected', 'base64', 'download', region)})
          ])
        ]));
      }
    }
  }

  function localClientQuery(){
    return state.localClient ? ('&profile=' + encodeURIComponent(state.localClient)) : '';
  }

  async function exportCategory(category, fmt, action, region){
    try {
      const regionQuery = region ? ('&region=' + encodeURIComponent(region)) : '';
      const res = await api('/api/local/export?format=' + fmt + '&category=' + encodeURIComponent(category) + regionQuery + localClientQuery());
      if (!res.count) { toast('در این دسته هنوز کانفیگ سالمی ثبت نشده است', 'bad'); return; }
      if (action === 'copy') {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          await navigator.clipboard.writeText(res.content);
        } else {
          const ta = document.createElement('textarea');
          ta.value = res.content; document.body.appendChild(ta); ta.select();
          document.execCommand('copy'); ta.remove();
        }
        toast(res.count + ' لینک کپی شد', 'ok');
      } else {
        const blob = new Blob([res.content], {type:'text/plain;charset=utf-8'});
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = 'proxgate-' + category + (region ? '-' + region : '') + (fmt === 'base64' ? '-sub' : '') + '.txt';
        document.body.appendChild(a); a.click(); a.remove();
        URL.revokeObjectURL(url);
        toast(res.count + ' کانفیگ دانلود شد', 'ok');
      }
    } catch (e) { toast('خطا: ' + e.message, 'bad'); }
  }

  let textModal = {items:[], category:'connected', region:'', title:''};

  let textModalReturnFocus = null;
  function closeTextModal(){
    $('textOverlay').classList.add('hidden');
    textModal = {items:[], category:'connected', region:'', title:''};
    $('textList').innerHTML = '';
    if (textModalReturnFocus && textModalReturnFocus.focus) {
      try { textModalReturnFocus.focus(); } catch (e) {}
    }
    textModalReturnFocus = null;
  }

  function renderTextModal(data){
    const items = Array.isArray(data.items) ? data.items : [];
    textModal.items = items;
    $('textSubtitle').textContent = items.length + ' کانفیگ • مرتب‌شده بر اساس سرعت';
    const list = $('textList');
    list.innerHTML = '';
    if (!items.length) {
      list.appendChild(el('div', {cls:'empty', text:'هیچ کانفیگی در این بخش پیدا نشد.'}));
      $('btnTextCopyAll').disabled = true;
      $('btnTextDownloadPlain').disabled = true;
      $('btnTextDownloadSub').disabled = true;
      return;
    }
    items.forEach((it, idx) => {
      const speedVal = (it.speed_mbps !== null && it.speed_mbps !== undefined) ? Number(it.speed_mbps) : null;
      const copyBtn = el('button', {cls:'small', title:'کپی این کانفیگ', text:'کپی', onclick: async () => {
        await copyText(String(it.raw || '') + '\n', 'کانفیگ کپی شد');
      }});
      list.appendChild(el('div', {cls:'text-item'}, [
        el('div', {cls:'ti-index', text:String(idx + 1)}),
        el('div', {cls:'ti-body'}, [
          el('div', {cls:'ti-meta'}, [
            badge(String(it.scheme || '?'), 'info'),
            el('span', {cls:'mono', text:escRaw((it.server || '') + (it.port ? ':' + it.port : ''))}),
            speedVal !== null ? badge(speedVal.toFixed(2) + ' Mbps', 'ok') : null,
            it.latency_ms !== null && it.latency_ms !== undefined ? el('span', {cls:'sub', text:Math.round(it.latency_ms) + ' ms'}) : null,
            it.country ? badge(String(it.country), 'info') : null,
            it.connected ? badge('متصل', 'ok') : badge('اسپید ناکافی', 'warn')
          ]),
          el('div', {cls:'ti-raw mono', dir:'ltr', text:escRaw(it.raw || '')})
        ]),
        copyBtn
      ]));
    });
    $('btnTextCopyAll').disabled = false;
    $('btnTextDownloadPlain').disabled = false;
    $('btnTextDownloadSub').disabled = false;
  }

  async function openTextModal(category, region, title, subtitle){
    textModal = {items:[], category:category || 'connected', region:region || '', title:title || 'لیست کانفیگ‌ها'};
    $('textTitle').textContent = textModal.title;
    $('textSubtitle').textContent = subtitle || '';
    $('textList').innerHTML = '';
    $('textError').classList.add('hidden');
    $('textLoading').classList.remove('hidden');
    $('btnTextCopyAll').disabled = true;
    $('btnTextDownloadPlain').disabled = true;
    $('btnTextDownloadSub').disabled = true;
    textModalReturnFocus = document.activeElement;
    $('textOverlay').classList.remove('hidden');
    setTimeout(() => { try { $('btnTextClose').focus(); } catch (e) {} }, 0);
    const regionQ = textModal.region ? ('&region=' + encodeURIComponent(textModal.region)) : '';
    try {
      const data = await api('/api/local/export-items?category=' + encodeURIComponent(textModal.category) + regionQ + localClientQuery());
      $('textLoading').classList.add('hidden');
      renderTextModal(data);
    } catch (e) {
      $('textLoading').classList.add('hidden');
      $('textError').classList.remove('hidden');
      $('textError').textContent = e.message || 'دریافت لیست کانفیگ‌ها ناموفق بود';
    }
  }

  function renderLocalResults(data){
    state.localData = data;
    // The profile key (device::network) is the selection identity -- never
    // overwrite it with the bare device name: data.client is the device label,
    // while every query/export uses data.profile. Overwriting it made the
    // select jump back to the first/latest profile on the next 8s poll.
    const clients = (data && data.clients) || [];
    const sel = $('localClientSelect');
    const responseProfile = (data && data.profile) || '';
    if (responseProfile) state.localClient = responseProfile;
    if (sel) {
      const opts = clients.length
        ? clients.map(c => {
            const counts = c.counts || {};
            const prof = c.key || c.client || '';
            return {
              value: prof,
              text: c.client + ' • ' + (c.network_label || networkLabel(c.network)) + ' • ' +
                    (counts.connected || 0) + ' متصل / ' + (counts.tested || 0)
            };
          })
        : [{value:'', text:'—'}];
      const optsKey = JSON.stringify(opts);
      if (sel.dataset.optionsKey !== optsKey) {
        sel.innerHTML = '';
        for (const o of opts) sel.appendChild(el('option', {value:o.value, text:o.text}));
        sel.dataset.optionsKey = optsKey;
      }
      const wanted = state.localClient || responseProfile || '';
      sel.value = wanted;
      if (sel.value !== wanted) {
        // Selection no longer exists (e.g. deleted profile): fall back to the
        // server-resolved profile instead of silently showing the wrong one.
        state.localClient = responseProfile || '';
        sel.value = state.localClient;
      }
      sel.onchange = () => {
        state.localClient = sel.value || '';
        loadLocalResults(false, state.localClient);
      };
    }
    $('localClientInfo').textContent = (data && data.client)
      ? ('دستگاه: ' + data.client + ' • شبکه: ' + (data.network_label || networkLabel(data.network)))
      : '';
    const results = (data && data.results) || [];
    const summary = (data && data.summary) || {tested:0, ok:0, connected:0, fast:0, google:0, gemini:0};
    $('localCount').textContent = (summary.connected || 0) + ' متصل از ' + (summary.tested || 0);
    renderLocalExports(summary, summary.regions || {});
    const last = data && data.last_run;
    const lastBox = $('localLast');
    lastBox.innerHTML = '';
    if (last) {
      lastBox.appendChild(el('div', {cls:'sub', style:'margin-bottom:8px;font-size:12px', text:
        'آخرین اجرا: ' + fmtTime(last.at) + ' از دستگاه ' + (last.client || '?') + ' • تست‌شده ' + last.tested + ' • سالم ' + last.ok}));
    }
    if ((summary.sni_blocked || 0) > 0) {
      lastBox.appendChild(el('div', {cls:'error-box', text:
        (summary.sni_blocked || 0) + ' کانفیگ دارای SNI مسدود/نامعتبر روی Cloudflare تشخیص داده شد؛ برای این‌ها معمولاً باید دامنهٔ اختصاصی (Custom Domain) روی Worker/Pages استفاده شود.'}));
    }
    const yesNo = (v) => v === true ? badge('سالم', 'ok') : (v === false ? badge('ناموفق', 'bad') : badge('—', 'muted'));
    const sniBadge = (r) => {
      if (r.sni_blocked) return badge('SNI مسدود', 'bad');
      if (r.sni_ok === true) return badge('SNI سالم', 'ok');
      if (r.sni_status === 'edge_unreachable') return badge('لبهٔ CF در دسترس نیست', 'warn');
      if (r.cf_fronted) return badge('—', 'muted');
      return el('span', {cls:'muted', text:'—'});
    };
    const table = $('localTable');
    table.innerHTML = '';
    table.appendChild(el('thead', {}, [el('tr', {}, [
      el('th', {text:'وضعیت'}), el('th', {text:'تگ'}), el('th', {text:'پروتکل'}),
      el('th', {text:'سرور'}), el('th', {text:'موقعیت (کشور / محدوده)'}),
      el('th', {text:'تاخیر'}), el('th', {text:'دانلود اسپید'}),
      el('th', {text:'SNI / Cloudflare'}), el('th', {text:'جمینای'}), el('th', {text:'گوگل'}),
      el('th', {text:'دستگاه / زمان'}), el('th', {text:'خطا'})
    ])]));
    const tbody = el('tbody');
    if (!results.length) tbody.appendChild(el('tr', {}, [el('td', {colspan:'12', cls:'empty', text:'هنوز نتیجه‌ای از تست لوکال ثبت نشده است.'})]));
    for (const r of results) {
      let stBadge;
      if (r.connected || (r.connected === undefined && r.ok)) stBadge = badge('متصل با اسپید', 'ok');
      else if (r.ok) stBadge = badge('اتصال کند/ناموفق در اسپید', 'warn');
      else stBadge = badge('ناموفق', 'bad');
      const stableBadge = r.stable ? el('span', {cls:'badge ok', style:'margin-inline-start:5px', text:'پایدار'}) : null;
      const goodBadge = r.good ? el('span', {cls:'badge ok', style:'margin-inline-start:5px', text:'خوب'}) : null;
      const speed = (r.speed_mbps !== null && r.speed_mbps !== undefined)
        ? (Number(r.speed_mbps).toFixed(2) + ' Mbps') : '—';
      const err = r.error || r.speed_error || (r.gemini_ok === null || r.gemini_ok === undefined ? (r.gemini_error || '') : '');
      const isVariant = r.cf_variant || /-cf-/.test(r.tag || '');
      tbody.appendChild(el('tr', {}, [
        el('td', {}, [stBadge, goodBadge, stableBadge, r.fast ? el('span', {cls:'badge warn', style:'margin-inline-start:5px', text:'FAST'}) : null,
          isVariant ? el('span', {cls:'badge info', style:'margin-inline-start:5px', text:'IP تمیز'}) : null]),
        el('td', {}, [el('span', {cls:'mono', text:escRaw(r.tag || '')})]),
        el('td', {}, [badge(escRaw(r.scheme || '?'), 'info')]),
        el('td', {}, [el('span', {cls:'mono', text:escRaw((r.server || '') + (r.port ? ':' + r.port : ''))})]),
        el('td', {}, [locationBadge(r)]),
        el('td', {text: fmtMs(r.latency_ms)}),
        el('td', {text: speed}),
        el('td', {}, [sniBadge(r)]),
        el('td', {}, [yesNo(r.gemini_ok)]),
        el('td', {}, [yesNo(r.google_ok)]),
        el('td', {text: (r.client || '') + ' • ' + networkLabel(r.network) + ' • ' + fmtTime(r.at)}),
        el('td', {}, [el('span', {cls:'muted', text:escRaw((r.sni_blocked ? (r.sni_error || err) : err).slice(0,90))})])
      ]));
    }
    table.appendChild(tbody);
  }

  let localResultsSeq = 0;
  async function loadLocalResults(showToast, client){
    const requested = (client === undefined || client === null)
      ? (state.localClient || '') : String(client || '');
    const seq = ++localResultsSeq;
    try {
      const q = requested ? ('?profile=' + encodeURIComponent(requested)) : '';
      const data = await api('/api/local/results' + q);
      // A slower response for a previous profile must never overwrite the
      // profile the user has just selected.
      if (seq !== localResultsSeq) return;
      state.localResults = {};
      for (const r of (data.results || [])) state.localResults[r.tag] = r;
      if (data && data.profile) state.localClient = data.profile;
      renderLocalResults(data);
      if (showToast) toast('نتایج لوکال بارگذاری شد', 'ok');
      if (state.status) renderPool(state.status);
    } catch (e) {
      if (showToast) toast('خطا در بارگذاری نتایج لوکال: ' + e.message, 'bad');
    }
  }

  async function refreshStatus(){
    if (document.hidden) return;
    try {
      const st = await api('/api/status');
      state.status = st;
      state.fetchedAt = Date.now();
      state.nextIn = st.next_refresh_in_s;
      updateShareBox(st);
      if (state.tab === 'pool' || state.tab === 'local') {
        // Always go through the sequence-guarded loader so polling and a
        // user's manual profile change cannot race each other.
        await loadLocalResults(false, state.localClient);
      }
      renderCards(st);
      renderPool(st);
      renderHistory(st);
      if (state.mode === 'proxy' && state.tab === 'proxy') {
        loadProxies(false);
        if (state.proxyPane === 'local') loadProxyLocalResults(false);
      }
    } catch (e) {
      $('svcPill').className = 'pill bad';
      $('svcText').textContent = 'قطع ارتباط با پنل';
    }
  }

  async function loadConfig(){
    try {
      state.loadingConfig = true;
      const res = await api('/api/config');
      state.config = res.config || {};
      renderConfigForm(state.status || {});
    } catch (e) { toast('خطا در خواندن تنظیمات: ' + e.message, 'bad'); }
    finally { state.loadingConfig = false; }
  }

  async function loadUsers(){
    try {
      const data = await api('/api/users');
      const table = $('usersTable');
      if (!table) return;
      table.innerHTML = '<thead><tr><th>نام کاربری</th><th>وضعیت</th><th>دستگاه‌ها</th><th>پروفایل‌ها</th><th>تست / سالم / متصل</th><th>آخرین فعالیت</th></tr></thead>';
      const tbody = document.createElement('tbody');
      const users = data.users || [];
      for (const u of users) {
        const tr = document.createElement('tr');
        const tdName = document.createElement('td'); tdName.className = 'mono'; tdName.textContent = u.username || '';
        const tdType = document.createElement('td');
        const badge = document.createElement('span'); badge.className = 'badge ' + (u.is_registered ? 'ok' : '');
        badge.textContent = u.is_registered ? 'ثبت‌شده (رمزدار)' : 'مهمان';
        tdType.appendChild(badge);
        const tdDevices = document.createElement('td');
        const devices = u.devices || [];
        tdDevices.textContent = devices.length
          ? devices.map(d => (d.device_name || d.device_id) + ' (' + d.device_id + ')').join(' • ')
          : '—';
        const tdProfiles = document.createElement('td'); tdProfiles.textContent = String(u.profiles || 0);
        const c = u.counts || {};
        const tdCounts = document.createElement('td');
        tdCounts.textContent = (c.tested || 0) + ' / ' + (c.ok || 0) + ' / ' + (c.connected || 0);
        const tdLast = document.createElement('td'); tdLast.className = 'muted';
        tdLast.textContent = u.last_activity || u.updated_at || '—';
        tr.append(tdName, tdType, tdDevices, tdProfiles, tdCounts, tdLast);
        tbody.appendChild(tr);
      }
      if (!users.length) {
        const tr = document.createElement('tr');
        const td = document.createElement('td'); td.colSpan = 6; td.className = 'muted';
        td.textContent = 'هنوز کاربری ثبت نشده است.';
        tr.appendChild(td); tbody.appendChild(tr);
      }
      table.appendChild(tbody);
      const counts = data.counts || {};
      const sum = $('usersSummary');
      if (sum) sum.textContent = (counts.total || 0) + ' کاربر • ' + (counts.registered || 0) + ' ثبت‌شده • ' + (counts.guest || 0) + ' مهمان • ' + (counts.devices || 0) + ' دستگاه';
    } catch (e) { /* keep previous table on poll errors */ }
  }

  async function loadLogs(){
    try {
      const res = await api('/api/logs?lines=300');
      const box = $('logBox');
      box.textContent = (res.lines && res.lines.length) ? res.lines.join('\n') : '— لاگی موجود نیست —';
      box.scrollTop = box.scrollHeight;
    } catch (e) { /* silent on background refresh */ }
  }

  async function blacklist(tag, label){
    try {
      await api('/api/blacklist', {method:'POST', body:{tag, label}});
      toast('به لیست سیاه اضافه شد؛ در رفرش بعدی اعمال می‌شود', 'ok');
      refreshStatus();
    } catch (e) { toast('خطا: ' + e.message, 'bad'); }
  }
  async function unblacklist(tag){
    try {
      await api('/api/unblacklist', {method:'POST', body:{tag}});
      toast('از لیست سیاه حذف شد', 'ok');
      refreshStatus();
    } catch (e) { toast('خطا: ' + e.message, 'bad'); }
  }

  function showTab(name){
    state.tab = name;
    if (name !== 'proxy') {
      state.vpnTab = name;
      const pt = document.getElementById('tab-proxy');
      if (pt) pt.classList.add('hidden');
    }
    document.querySelectorAll('#tabs button').forEach(b => { b.classList.toggle('active', b.dataset.tab === name); b.setAttribute('aria-current', b.dataset.tab === name ? 'page' : 'false'); });
    for (const t of ['overview','pool','config','history','local','logs']) {
      document.getElementById('tab-' + t).classList.toggle('hidden', t !== name);
    }
    const activeTab = document.querySelector('#tabs button[data-tab="' + name + '"]');
    if (activeTab && activeTab.scrollIntoView) {
      try { activeTab.scrollIntoView({block:'nearest', inline:'center', behavior:'smooth'}); } catch (e) {}
    }
    if (name === 'config' && !state.loadingConfig) loadConfig();
    if (name === 'logs') loadLogs();
    if (name === 'pool') refreshStatus();
    if (name === 'local') { loadLocalResults(false); loadUsers(); }
  }

  $('tabs').addEventListener('click', (ev) => {
    const btn = ev.target.closest('button[data-tab]');
    if (btn) showTab(btn.dataset.tab);
  });

  $('btnRefresh').addEventListener('click', async () => {
    try {
      const res = await api('/api/refresh', {method:'POST'});
      toast(res.message || 'درخواست رفرش ثبت شد', 'ok');
    } catch (e) { toast('خطا: ' + e.message, 'bad'); }
  });

  $('btnRestart').addEventListener('click', async () => {
    const btn = $('btnRestart'); btn.disabled = true; btn.textContent = 'در حال ری‌استارت…';
    try {
      const res = await api('/api/restart', {method:'POST'});
      if (res.ok) toast('هسته‌ها ری‌استارت شدند: ' + JSON.stringify(res.cores), 'ok');
      else toast('ری‌استارت ناموفق: ' + (res.error || ''), 'bad');
      refreshStatus();
    } catch (e) { toast('خطا: ' + e.message, 'bad'); }
    finally { btn.disabled = false; btn.textContent = '↻ ری‌استارت هسته‌ها'; }
  });

  $('btnEgress').addEventListener('click', async () => {
    const btn = $('btnEgress'); btn.disabled = true; btn.textContent = 'در حال تست…';
    const box = $('egressResult');
    try {
      const res = await api('/api/test-egress', {method:'POST'});
      box.innerHTML = '';
      const cls = res.ok ? 'ok-box' : 'error-box';
      box.appendChild(el('div', {cls, text: res.ok
        ? ('خروجی سالم است • کد ' + res.status_code + ' • تاخیر ' + res.latency_ms + ' میلی‌ثانیه • از ' + res.proxy)
        : ('تست خروجی ناموفق بود: ' + (res.error || ('HTTP ' + res.status_code)) + ' • تاخیر ' + res.latency_ms + ' میلی‌ثانیه')}));
    } catch (e) {
      box.innerHTML = '';
      box.appendChild(el('div', {cls:'error-box', text:'خطا در تست خروجی: ' + e.message}));
    } finally { btn.disabled = false; btn.textContent = '⇄ تست خروجی'; }
  });

  $('btnReloadLogs').addEventListener('click', loadLogs);

  function updateShareBox(st){
    const prefix = BASE || '';
    let pub = (st && st.public_url) ? st.public_url.replace(/\/+$/, '') : (location.origin + prefix);
    const publicClient = pub + '/local-client/';
    if ($('sharePublicUrl')) $('sharePublicUrl').textContent = publicClient;
    if ($('shareToken')) $('shareToken').textContent = (st && st.probe_token) ? st.probe_token : '—';
  }

  $('localHelp').textContent =
    'روش ساده (بدون ترمینال و بدون تونل SSH):\n' +
    '۱) نصب‌کننده ProxGateLocal-Setup.exe را دانلود و اجرا کنید (یا نسخهٔ پرتابل ZIP / تک‌فایل exe را بردارید).\n' +
    '۲) در حالت نصب، میان‌بر دسکتاپ/منوی استارت ساخته می‌شود؛ در حالت پرتابل داده‌ها کنار exe ذخیره می‌شود.\n' +
    '۳) در پنجرهٔ بازشده، آدرس پنل عمومی، کد دسترسی تست و شبکه/اپراتور فعلی (وای‌فای / ایرانسل / همراه اول / سایر) را مشخص کنید و «شروع تست» را بزنید.\n' +
    '۴) خروجی‌های connected / fast / google / gemini و خروجی‌های منطقه‌ای را دانلود یا ZIP بگیرید.\n\n' +
    'روش خط فرمان (اختیاری):\n' +
    'python local_probe.py --server ' + (location.origin + (BASE || '')) + ' --token <probe token> --network wifi --limit 60';

  $('btnDownloadAgent').addEventListener('click', () => {
    window.location.href = BASE + '/api/local/agent';
  });

  $('btnDownloadGui').addEventListener('click', () => {
    window.location.href = BASE + '/api/local/gui';
  });

  $('btnDownloadSetup').addEventListener('click', () => {
    window.location.href = BASE + '/api/local/setup';
  });

  $('btnDownloadPortable').addEventListener('click', () => {
    window.location.href = BASE + '/api/local/portable';
  });

  function copyText(text, okMsg){
    if (!text || text === '—') { toast('مقداری برای کپی نیست', 'bad'); return; }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(() => toast(okMsg, 'ok')).catch(() => toast('کپی ناموفق', 'bad'));
    } else {
      const ta = document.createElement('textarea');
      ta.value = text; document.body.appendChild(ta); ta.select();
      document.execCommand('copy'); ta.remove(); toast(okMsg, 'ok');
    }
  }
  $('btnCopyPublicUrl').addEventListener('click', () => copyText($('sharePublicUrl').textContent, 'لینک عمومی کپی شد'));
  $('btnCopyToken').addEventListener('click', () => copyText($('shareToken').textContent, 'توکن تست کپی شد'));

  $('btnLocalRefresh').addEventListener('click', () => { loadLocalResults(true, state.localClient); loadUsers(); });

  $('btnAddSource').addEventListener('click', () => {
    const c = readConfigForm();
    c.sources.push({name:'', url:''});
    state.config = c;
    renderSourcesEditor();
  });

  $('btnSaveConfig').addEventListener('click', async () => {
    const btn = $('btnSaveConfig'); btn.disabled = true;
    try {
      const payload = readConfigForm();
      const res = await api('/api/config', {method:'POST', body: payload});
      state.config = res.config;
      renderConfigForm(state.status || {});
      toast(res.message || 'ذخیره شد', 'ok');
      refreshStatus();
    } catch (e) {
      toast('خطای اعتبارسنجی/ذخیره: ' + e.message, 'bad');
    } finally { btn.disabled = false; }
  });

  // -- Telegram MTProto proxy mode -----------------------------------
  function proxyTypeLabel(t){
    if (t === 'fake_tls') return 'FakeTLS';
    if (t === 'secure') return 'Secure';
    if (t === 'plain') return 'Plain';
    return t || '—';
  }
  function proxyIsWorking(st){
    st = st || {};
    if (typeof st.telegram_ok === 'boolean') return st.telegram_ok;
    return !!st.ok;
  }
  function proxySpeedValue(st){
    st = st || {};
    if (st.speed_ms !== null && st.speed_ms !== undefined) return Number(st.speed_ms);
    if (st.rtt_ms !== null && st.rtt_ms !== undefined) return Number(st.rtt_ms);
    return null;
  }
  function proxySpeedBadge(st){
    const v = proxySpeedValue(st);
    if (v === null || !isFinite(v)) return null;
    const kind = v <= 800 ? 'ok' : (v <= 1800 ? 'info' : 'warn');
    const b = badge('⚡ ' + Math.round(v) + 'ms', kind);
    b.title = 'SPEED TEST: زمان کامل اتصال تا پاسخ تلگرام' +
      (st.rtt_ms !== null && st.rtt_ms !== undefined ? (' • پینگ تلگرام: ' + Math.round(st.rtt_ms) + 'ms') : '') +
      (st.latency_ms !== null && st.latency_ms !== undefined ? (' • TCP: ' + Math.round(st.latency_ms) + 'ms') : '');
    return b;
  }
  function clearProxyPoll(){
    if (state.proxyPollTimer) { clearTimeout(state.proxyPollTimer); state.proxyPollTimer = null; }
  }
  function scheduleProxyPoll(){
    clearProxyPoll();
    state.proxyPollTimer = setTimeout(() => { loadProxies(false); }, 2000);
  }
  function proxyQueryParams(){
    const f = state.proxyFilters, p = new URLSearchParams();
    if (f.q) p.set('q', f.q);
    if (f.status && f.status !== 'all') p.set('status', f.status);
    if (f.kind) p.set('kind', f.kind);
    if (f.type) p.set('type', f.type);
    if (f.source) p.set('source', f.source);
    if (f.sort) p.set('sort', f.sort);
    if (f.verified) p.set('verified', '1');
    if (f.profile) p.set('profile', f.profile);
    p.set('limit', String(state.proxyLimit));
    p.set('offset', '0');
    return p.toString();
  }
  function renderServerTestCell(it){
    const st = it.server_test || {};
    const td = el('td', {});
    if (st && Object.keys(st).length) {
      if (st.ok) td.appendChild(badge('TCP ' + fmtMs(st.latency_ms), 'ok'));
      else {
        const b = badge('TCP ناموفق', 'bad');
        if (st.error) b.title = st.error;
        td.appendChild(b);
      }
      if (st.tls_ok === true) {
        const b = badge('FakeTLS ✓', 'ok');
        b.title = 'هندشیک FakeTLS با کلید secret تأیید شد (' + fmtMs(st.tls_latency_ms) + ')';
        const w = el('span', {style:'margin-inline-start:4px'}, [b]);
        td.appendChild(w);
      } else if (st.tls_ok === false) {
        const b = badge('FakeTLS ✗', 'warn');
        if (st.tls_error) b.title = st.tls_error;
        td.appendChild(el('span', {style:'margin-inline-start:4px'}, [b]));
      }
      if (st.telegram_ok === true) {
        const b = badge('تلگرام ✓', 'ok');
        b.title = 'پاسخ واقعی resPQ تلگرام از طریق این پراکسی با nonce ما تأیید شد';
        td.appendChild(el('span', {style:'margin-inline-start:4px'}, [b]));
      } else if (st.telegram_ok === false) {
        const b = badge('تلگرام ✗', 'bad');
        if (st.telegram_error) b.title = st.telegram_error;
        td.appendChild(el('span', {style:'margin-inline-start:4px'}, [b]));
      }
      const sp = proxySpeedBadge(st);
      if (sp) {
        sp.style.marginInlineStart = '4px';
        td.appendChild(sp);
      } else if (st.telegram_ok !== true && st.level && st.level !== 'none') {
        td.appendChild(el('span', {cls:'badge muted', style:'margin-inline-start:4px', text:'فقط ' + (st.level === 'tls' ? 'TLS' : 'TCP')}));
      }
    } else {
      td.appendChild(badge('تست‌نشده', 'muted'));
    }
    return td;
  }
  function renderLocalTestCell(it){
    const local = it.local || {};
    const td = el('td', {});
    if (!local || !Object.keys(local).length) {
      td.appendChild(badge('—', 'muted'));
      return td;
    }
    if (local.ok) {
      const kind = (local.telegram_ok === false) ? 'warn' : 'ok';
      td.appendChild(badge('TCP ' + fmtMs(local.latency_ms), kind));
    } else {
      const b = badge('ناموفق', 'bad');
      if (local.error) b.title = local.error;
      td.appendChild(b);
    }
    if (local.tls_ok === true) td.appendChild(el('span', {style:'margin-inline-start:4px'}, [badge('FakeTLS ✓', 'ok')]));
    else if (local.tls_ok === false) {
      const b = badge('FakeTLS ✗', 'warn');
      if (local.tls_error) b.title = local.tls_error;
      td.appendChild(el('span', {style:'margin-inline-start:4px'}, [b]));
    }
    if (local.telegram_ok === true) {
      const b = badge('تلگرام ✓', 'ok');
      b.title = 'پاسخ واقعی تلگرام از شبکهٔ دستگاه شما تأیید شد';
      td.appendChild(el('span', {style:'margin-inline-start:4px'}, [b]));
    } else if (local.telegram_ok === false) {
      const b = badge('تلگرام ✗', 'bad');
      if (local.telegram_error) b.title = local.telegram_error;
      td.appendChild(el('span', {style:'margin-inline-start:4px'}, [b]));
    }
    const sp = proxySpeedBadge(local);
    if (sp) {
      sp.style.marginInlineStart = '4px';
      td.appendChild(sp);
    }
    return td;
  }
  function proxyTypeCell(it){
    return el('td', {}, [badge(proxyTypeLabel(it.secret_type), it.secret_type === 'fake_tls' ? 'ok' : (it.secret_type === 'secure' ? 'info' : 'muted'))]);
  }
  function proxyAddrCell(it){
    const td = el('td', {}, [el('div', {}, [el('span', {cls:'mono', text:escRaw((it.server || '') + ':' + (it.port || ''))})])]);
    if (it.sni) td.appendChild(el('div', {cls:'sub mono', style:'font-size:10.5px', text:'SNI: ' + it.sni}));
    if (it.id) td.appendChild(el('div', {cls:'sub mono', style:'font-size:10px', text:'#' + it.id}));
    return td;
  }
  function proxyGeoCell(it){
    const td = el('td', {}, [el('div', {text:(it.country || '—') + (it.region ? ' • ' + it.region : '')})]);
    if (it.asn_org) {
      td.appendChild(el('div', {cls:'sub', style:'font-size:11px', text:it.asn_org + (it.site_rtt_ms !== null && it.site_rtt_ms !== undefined ? ' • rtt ' + Math.round(it.site_rtt_ms) + 'ms' : '')}));
    }
    return td;
  }
  function proxySourceCell(it){
    const td = el('td', {});
    const names = [...(it.source_names || []), ...((it.origin_sources || []).slice(0, 2).map(x => '↳' + x))];
    td.appendChild(el('div', {cls:'mono', style:'font-size:10.5px', text:names.join(', ') || '—'}));
    if (it.source_verified) td.appendChild(el('span', {cls:'badge ok', style:'margin-inline-start:4px', text:'تأییدشده'}));
    return td;
  }
  function proxyActionsCell(it){
    const td = el('td', {});
    td.appendChild(el('button', {cls:'small', text:'کپی', onclick:() => copyText(it.link || '', 'لینک MTProto کپی شد')}));
    if (it.tme_link) {
      td.appendChild(el('button', {cls:'small', style:'margin-inline-start:5px', text:'باز کردن', onclick:() => window.open(it.tme_link, '_blank', 'noopener')}));
      td.appendChild(el('button', {cls:'small', style:'margin-inline-start:5px', text:'کپی t.me', onclick:() => copyText(it.tme_link, 'لینک t.me کپی شد')}));
    }
    return td;
  }
  function proxyProfileSelectOptions(sel, data, current){
    if (!sel) return;
    const opts = [{value:'', text:'آخرین دستگاه تست‌کننده (خودکار)'}];
    for (const c of (data.profile_clients || [])) {
      const counts = c.counts || {};
      opts.push({
        value: c.key,
        text: (c.client || c.key) + ' • ' + (c.network_label || c.network || '?') +
              ' (' + (counts.ok || 0) + ' تأیید / ' + (counts.tested || 0) + ' تست)'
      });
    }
    if (current && !opts.some(o => o.value === current)) {
      opts.push({value:current, text:current});
    }
    const optsKey = JSON.stringify(opts);
    if (sel.dataset.optionsKey !== optsKey) {
      sel.innerHTML = '';
      for (const o of opts) sel.appendChild(el('option', {value:o.value, text:o.text}));
      sel.dataset.optionsKey = optsKey;
    }
    sel.value = current || '';
  }
  function renderProxyExportCards(){
    const box = $('proxyExportCards');
    if (!box) return;
    const s = (state.proxy && state.proxy.summary) || {};
    const defs = [
      {scope:'local_telegram', title:'تأیید تلگرام لوکال', desc:'تست کامل MTProto از دستگاه/شبکهٔ شما موفق بوده', count:s.local_telegram_ok || 0},
      {scope:'local_ok', title:'سالم لوکال', desc:'نتیجهٔ سالم/تأییدشده در پروفایل انتخاب‌شده', count:s.local_ok || 0},
      {scope:'telegram', title:'تأیید تلگرام سرور', desc:'پاسخ واقعی تلگرام از طریق پراکسی در تست سرور', count:s.telegram_ok || 0},
      {scope:'healthy', title:'سالم سرور', desc:'تأیید تلگرام (یا TCP در حالت تست سریع)', count:(s.working !== undefined ? s.working : (s.reachable || 0))},
      {scope:'tls', title:'FakeTLS تأییدشده', desc:'هندشیک FakeTLS با کلید secret تأیید شده', count:s.tls_ok || 0},
      {scope:'verified', title:'تأییدشدهٔ منبع', desc:'پراکسی‌هایی که فید معتبر تأیید کرده', count:s.source_verified || 0},
      {scope:'all', title:'همهٔ پراکسی‌ها', desc:'کل کاتالوگ فعلی بدون فیلتر', count:s.total || 0}
    ];
    box.innerHTML = '';
    for (const d of defs) {
      box.appendChild(el('div', {cls:'card proxy-scope-card'}, [
        el('h3', {text:d.title}),
        el('div', {cls:'big', text:String(d.count)}),
        el('div', {cls:'sub', text:d.desc}),
        el('div', {cls:'row', style:'margin-top:10px'}, [
          el('button', {cls:'small', text:'کپی', onclick:() => proxyExportScope(d.scope, 'copy')}),
          el('button', {cls:'small primary', text:'⬇ دانلود', onclick:() => proxyExportScope(d.scope, 'download')})
        ])
      ]));
    }
  }
  function renderProxies(data){
    state.proxy = data;
    const s = data.summary || {};
    const stObj = data.state || {};
    const refreshing = !!(data.refreshing || stObj.refreshing);
    const speedtesting = !!(data.speedtesting || stObj.speedtesting);
    const cards = $('proxyCards');
    cards.innerHTML = '';
    function pcard(title, big, sub){
      return el('div', {cls:'card'}, [
        el('h3', {text:title}),
        el('div', {cls:'big proxy-card-big', text:String(big)}),
        el('div', {cls:'sub', text:sub || ''})
      ]);
    }
    cards.appendChild(pcard('کل پراکسی‌ها', s.total || 0, (data.kinds || []).join(' / ') || 'MTProto'));
    cards.appendChild(pcard('تأیید تلگرام (کامل)', (s.telegram_ok || 0) + ' / ' + (s.total || 0),
      'پاسخ واقعی تلگرام • ناموفق: ' + (s.telegram_fail || 0) + (s.telegram_untested ? (' • تست‌نشده: ' + s.telegram_untested) : '')));
    cards.appendChild(pcard('TCP سالم', (s.reachable || 0) + ' / ' + (s.total || 0), 'قابل اتصال از سرور'));
    cards.appendChild(pcard('FakeTLS سالم', (s.tls_ok || 0) + (s.tls_fail ? (' / ناموفق ' + s.tls_fail) : ''), 'هندشیک تأییدشده با کلید secret'));
    cards.appendChild(pcard('⚡ SPEED TEST', s.fastest_ms !== null && s.fastest_ms !== undefined ? (Math.round(s.fastest_ms) + 'ms') : '—',
      'سریع‌ترین اتصال • میانگین: ' + (s.avg_speed_ms !== null && s.avg_speed_ms !== undefined ? (Math.round(s.avg_speed_ms) + 'ms') : '—')));
    cards.appendChild(pcard('لوکال تأیید تلگرام', (s.local_telegram_ok || 0) + ' / ' + (s.local_tested || 0),
      'سالم لوکال: ' + (s.local_ok || 0) + ' • سریع‌ترین: ' + (s.local_fastest_ms !== null && s.local_fastest_ms !== undefined ? (Math.round(s.local_fastest_ms) + 'ms') : '—')));
    cards.appendChild(pcard('منبع تأییدشده', s.source_verified || 0, 'تأیید فید معتبر'));
    let refreshBig = 'آماده';
    let refreshSub = 'هنوز رفرشی اجرا نشده';
    if (refreshing) {
      refreshBig = 'در حال رفرش…';
      refreshSub = (stObj.progress || 0) + ' از ' + (stObj.total || 0);
    } else if (speedtesting) {
      refreshBig = 'SPEED TEST…';
      refreshSub = (stObj.progress || 0) + ' از ' + (stObj.total || 0);
    } else if (data.last_refresh) {
      refreshSub = 'آخرین رفرش: ' + fmtTime(data.last_refresh) + ' • ' + (stObj.duration_s || 0) + 's';
      if (stObj.last_speedtest) refreshSub += ' • SPEED TEST: ' + fmtTime(stObj.last_speedtest);
    }
    cards.appendChild(pcard('رفرش / تست سرعت', refreshBig, refreshSub));

    const srcLine = $('proxySources');
    srcLine.innerHTML = '';
    const srcs = data.sources || [];
    if (srcs.length) {
      const okCount = srcs.filter(x => x.ok).length;
      srcLine.appendChild(el('span', {text:'منابع سالم: ' + okCount + ' از ' + srcs.length + ' • '}));
      for (const src of srcs) {
        srcLine.appendChild(el('span', {
          cls: 'badge ' + (src.ok ? 'ok' : 'bad'),
          style: 'margin-inline-start:6px',
          text: (src.name || '?') + ' • ' + (src.ok ? ((src.records || 0) + ' لینک') : String(src.error || 'خطا').slice(0, 35))
        }));
      }
    } else {
      srcLine.appendChild(el('span', {text:'هنوز گزارشی از منابع ثبت نشده است.'}));
    }
    if (stObj.last_error) {
      srcLine.appendChild(el('span', {cls:'error-box', style:'margin-inline-start:8px', text:'آخرین خطا: ' + stObj.last_error}));
    }
    if (stObj.cap_skipped) {
      srcLine.appendChild(el('span', {cls:'muted', style:'margin-inline-start:8px', text:'(' + stObj.cap_skipped + ' مورد به‌خاطر سقف نوبت تست حذف شد)'}));
    }

    const sourceTable = $('proxySourceTable');
    if (sourceTable) {
      sourceTable.innerHTML = '';
      const sh = el('tr');
      ['منبع', 'وضعیت', 'تعداد لینک', 'جزئیات'].forEach(t => sh.appendChild(el('th', {text:t})));
      sourceTable.appendChild(el('thead', {}, [sh]));
      const sb = el('tbody');
      if (!srcs.length) {
        sb.appendChild(el('tr', {}, [el('td', {colspan:'4', cls:'empty', text:'گزارش منابع هنوز ثبت نشده است.'})]));
      } else {
        for (const src of srcs) {
          const nameCell = el('td', {}, [
            el('div', {text:src.name || '?'}),
            el('div', {cls:'sub mono', style:'font-size:10.5px', text:src.url || ''})
          ]);
          const statusCell = el('td', {}, [badge(src.ok ? 'سالم' : 'خطا', src.ok ? 'ok' : 'bad')]);
          const countCell = el('td', {text:String(src.records || 0) + (src.errors ? (' • ' + src.errors + ' خطای پارس') : '')});
          const detailCell = el('td', {cls:'muted', style:'font-size:11.5px;white-space:normal', text:src.error || '—'});
          sb.appendChild(el('tr', {}, [nameCell, statusCell, countCell, detailCell]));
        }
      }
      sourceTable.appendChild(sb);
    }

    const current = state.proxyFilters.profile || '';
    proxyProfileSelectOptions($('proxyLocalProfile'), data, current);
    proxyProfileSelectOptions($('proxyLocalProfile2'), data, current);

    const sourceSel = $('proxySource');
    if (sourceSel) {
      const currentSource = state.proxyFilters.source || '';
      const srcOpts = [{value:'', text:'همه منابع'}];
      for (const name of Object.keys(data.by_source || {})) {
        srcOpts.push({value:name, text:name + ' (' + data.by_source[name] + ')'});
      }
      if (currentSource && !srcOpts.some(o => o.value === currentSource)) {
        srcOpts.push({value:currentSource, text:currentSource});
      }
      const srcKey = JSON.stringify(srcOpts);
      if (sourceSel.dataset.optionsKey !== srcKey) {
        sourceSel.innerHTML = '';
        for (const o of srcOpts) sourceSel.appendChild(el('option', {value:o.value, text:o.text}));
        sourceSel.dataset.optionsKey = srcKey;
      }
      sourceSel.value = currentSource;
    }

    const table = $('proxyTable');
    table.innerHTML = '';
    const headRow = el('tr');
    ['تأیید سرور / سرعت', 'وضعیت لوکال', 'نوع', 'آدرس', 'کشور / شبکه', 'منبع و تأیید', 'عملیات']
      .forEach(t => headRow.appendChild(el('th', {text:t})));
    table.appendChild(el('thead', {}, [headRow]));
    const tbody = el('tbody');
    const items = data.items || [];
    if (!items.length) {
      tbody.appendChild(el('tr', {}, [el('td', {
        colspan:'7', cls:'empty',
        text: data.total ? 'موردی با این فیلترها پیدا نشد.' : 'لیست پراکسی هنوز دریافت نشده؛ دکمهٔ «رفرش لیست و تست کامل» را بزنید.'
      })]));
    }
    for (const it of items) {
      tbody.appendChild(el('tr', {}, [
        renderServerTestCell(it), renderLocalTestCell(it), proxyTypeCell(it),
        proxyAddrCell(it), proxyGeoCell(it), proxySourceCell(it), proxyActionsCell(it)
      ]));
    }
    table.appendChild(tbody);
    $('proxyCount').textContent = (data.filtered || 0) + ' از ' + (data.total || 0) + ' پراکسی';
    $('proxyPageInfo').textContent = items.length ? ('نمایش ' + items.length + ' مورد از ' + (data.filtered || 0)) : '';
    const more = $('btnProxyMore');
    if (more) more.classList.toggle('hidden', items.length >= (data.filtered || 0));
    renderProxyExportCards();
    if (refreshing || speedtesting) scheduleProxyPoll(); else clearProxyPoll();
  }

  let proxySeq = 0;
  async function loadProxies(showToast){
    const seq = ++proxySeq;
    try {
      const data = await api('/api/proxies?' + proxyQueryParams());
      if (seq !== proxySeq) return;
      renderProxies(data);
      if (state.proxyPane === 'local') loadProxyLocalResults(false);
      if (showToast) toast('لیست پراکسی‌ها به‌روز شد', 'ok');
    } catch (e) {
      if (showToast) toast('خطا در دریافت پراکسی‌ها: ' + e.message, 'bad');
    }
  }

  function renderProxyLocalResults(data){
    state.proxyLocal = data;
    const s = data.summary || {};
    const cards = $('proxyLocalCards');
    if (cards) {
      cards.innerHTML = '';
      const defs = [
        ['تست‌شده لوکال', s.tested || 0, 'کل نتایج ثبت‌شده برای این پروفایل'],
        ['تأیید تلگرام لوکال', s.telegram_ok || 0, 'عبور کامل MTProto + پاسخ تلگرام'],
        ['سالم لوکال', s.ok || 0, 'تأیید تلگرام یا TCP سالم در تست سریع'],
        ['TCP سالم لوکال', s.tcp_ok || 0, 'اتصال TCP از شبکهٔ شما'],
        ['FakeTLS لوکال', s.tls_ok || 0, 'هندشیک FakeTLS تأییدشده'],
        ['⚡ سریع‌ترین اتصال', s.fastest_ms !== null && s.fastest_ms !== undefined ? (Math.round(s.fastest_ms) + 'ms') : '—', 'میانگین: ' + (s.avg_speed_ms !== null && s.avg_speed_ms !== undefined ? (Math.round(s.avg_speed_ms) + 'ms') : '—')]
      ];
      for (const [title, big, sub] of defs) {
        cards.appendChild(el('div', {cls:'card'}, [
          el('h3', {text:title}),
          el('div', {cls:'big proxy-card-big', text:String(big)}),
          el('div', {cls:'sub', text:sub})
        ]));
      }
    }
    const meta = $('proxyLocalMeta');
    if (meta) {
      meta.textContent = 'پروفایل: ' + (data.profile || '—') +
        (data.client ? (' • دستگاه: ' + data.client) : '') +
        (data.network ? (' • شبکه: ' + networkLabel(data.network)) : '');
    }
    const lastBox = $('proxyLocalLast');
    if (lastBox) {
      const lr = data.last_run;
      lastBox.textContent = lr
        ? ('آخرین اجرا: ' + fmtTime(lr.at) + ' • ' + (lr.tested || 0) + ' تست • ' + (lr.ok || 0) + ' سالم' +
           (lr.telegram_ok ? (' • ' + lr.telegram_ok + ' تأیید تلگرام') : ''))
        : 'هنوز نتیجه‌ای برای این پروفایل ثبت نشده؛ در ProxGate Local وارد حالت «جستجوی پراکسی تلگرام» شوید و تست را اجرا کنید.';
    }
    const table = $('proxyLocalTable');
    if (table) {
      table.innerHTML = '';
      const hr = el('tr');
      ['وضعیت لوکال', 'نوع', 'آدرس', 'کشور / شبکه', 'منبع و تأیید', 'عملیات']
        .forEach(t => hr.appendChild(el('th', {text:t})));
      table.appendChild(el('thead', {}, [hr]));
      const tb = el('tbody');
      const filter = state.proxyLocalFilter || 'all';
      const q = String(state.proxyLocalSearch || '').trim().toLowerCase();
      const rows = (data.results || []).filter(it => {
        const local = it.local || {};
        const working = proxyIsWorking(local);
        if (filter === 'working' && !working) return false;
        if (filter === 'failed' && working) return false;
        if (filter === 'tls' && local.tls_ok !== true) return false;
        if (filter === 'unverified' && local.telegram_ok === true) return false;
        if (q) {
          const hay = [it.server, it.port, it.country, it.id, it.sni, it.secret_type,
            local.error, local.telegram_error, local.tls_error,
            (it.source_names || []).join(' ')].join(' ').toLowerCase();
          if (hay.indexOf(q) === -1) return false;
        }
        return true;
      });
      if (!rows.length) {
        tb.appendChild(el('tr', {}, [el('td', {colspan:'6', cls:'empty', text:'نتیجه‌ای با این فیلترها پیدا نشد.'})]));
      } else {
        for (const it of rows) {
          tb.appendChild(el('tr', {}, [
            renderLocalTestCell(it), proxyTypeCell(it), proxyAddrCell(it),
            proxyGeoCell(it), proxySourceCell(it), proxyActionsCell(it)
          ]));
        }
      }
      table.appendChild(tb);
    }
    renderProxyExportCards();
  }

  let proxyLocalSeq = 0;
  async function loadProxyLocalResults(showToast){
    const seq = ++proxyLocalSeq;
    const profile = state.proxyFilters.profile || '';
    try {
      const q = profile ? ('?profile=' + encodeURIComponent(profile)) : '';
      const data = await api('/api/local/proxies/results' + q);
      if (seq !== proxyLocalSeq) return;
      // Ignore a response that resolved to a different profile than the one
      // currently selected (e.g. invalid key fallback race).
      const current = state.proxyFilters.profile || '';
      if (profile && data && data.profile && data.profile !== profile && data.profile !== current) return;
      renderProxyLocalResults(data);
      if (showToast) toast('نتایج تست لوکال بارگذاری شد', 'ok');
    } catch (e) {
      if (showToast) toast('خطا در دریافت نتایج لوکال: ' + e.message, 'bad');
    }
  }

  function renderProxyConfigForm(){
    const c = state.config || {};
    if (!$('cfgProxyRefresh')) return;
    $('cfgProxyRefresh').value = c.proxy_refresh_minutes ?? 60;
    $('cfgProxyTimeout').value = c.proxy_timeout_s ?? 4;
    $('cfgProxyConcurrency').value = c.proxy_concurrency ?? 128;
    $('cfgProxyMaxCandidates').value = c.proxy_max_candidates ?? 3000;
    $('cfgProxyRetain').value = c.proxy_retain_healthy_hours ?? 24;
    $('cfgProxyEnabled').checked = c.proxy_enabled !== false;
    $('cfgProxyFullProbe').checked = c.proxy_full_probe !== false;
    $('cfgProxyTlsProbe').checked = c.proxy_tls_probe !== false;
    renderProxySourcesEditor();
  }
  function renderProxySourcesEditor(){
    const box = $('proxySourcesEditor');
    if (!box) return;
    box.innerHTML = '';
    const c = state.config || {};
    if (!Array.isArray(c.proxy_sources)) c.proxy_sources = [];
    $('proxyCfgSourcesCount').textContent = c.proxy_sources.length + ' منبع';
    c.proxy_sources.forEach((src, idx) => {
      if (!src || typeof src !== 'object') { c.proxy_sources[idx] = {name:'', url:'', format:'text', verified:false}; src = c.proxy_sources[idx]; }
      const nameInput = el('input', {type:'text', placeholder:'نام منبع', value: src.name || '', 'aria-label':'نام منبع پراکسی'});
      nameInput.addEventListener('input', () => { src.name = nameInput.value; });
      const urlInput = el('input', {type:'text', dir:'ltr', placeholder:'https://raw.githubusercontent.com/...', value: src.url || '', 'aria-label':'آدرس منبع پراکسی'});
      urlInput.addEventListener('input', () => { src.url = urlInput.value; });
      const fmtSel = el('select', {}, [
        el('option', {value:'text', text:'text'}),
        el('option', {value:'0xradikal-json', text:'0xradikal-json'})
      ]);
      fmtSel.value = src.format === '0xradikal-json' ? '0xradikal-json' : 'text';
      fmtSel.addEventListener('change', () => { src.format = fmtSel.value; });
      const chk = el('input', {type:'checkbox'});
      chk.checked = !!src.verified;
      chk.addEventListener('change', () => { src.verified = !!chk.checked; });
      const verifyLabel = el('label', {}, [chk, 'تأییدشده']);
      const remove = el('button', {cls:'small danger', text:'حذف', onclick: () => {
        c.proxy_sources.splice(idx, 1);
        renderProxySourcesEditor();
      }});
      box.appendChild(el('div', {cls:'proxy-source-row'}, [nameInput, urlInput, fmtSel, verifyLabel, remove]));
    });
  }
  function readProxyConfigForm(){
    if (!state.config) state.config = {};
    const c = state.config;
    c.proxy_enabled = !!$('cfgProxyEnabled').checked;
    c.proxy_refresh_minutes = Number($('cfgProxyRefresh').value);
    c.proxy_timeout_s = Number($('cfgProxyTimeout').value);
    c.proxy_concurrency = Number($('cfgProxyConcurrency').value);
    c.proxy_max_candidates = Number($('cfgProxyMaxCandidates').value);
    c.proxy_retain_healthy_hours = Number($('cfgProxyRetain').value);
    c.proxy_full_probe = !!$('cfgProxyFullProbe').checked;
    c.proxy_tls_probe = !!$('cfgProxyTlsProbe').checked;
    if (!Array.isArray(c.proxy_sources)) c.proxy_sources = [];
    c.proxy_sources = c.proxy_sources.map(s => ({
      name: String(s.name || '').trim(),
      url: String(s.url || '').trim(),
      format: s.format === '0xradikal-json' ? '0xradikal-json' : 'text',
      verified: !!s.verified
    }));
    return c;
  }
  async function loadProxyConfig(){
    try {
      const res = await api('/api/config');
      state.config = res.config || {};
      renderProxyConfigForm();
    } catch (e) {
      toast('خطا در خواندن تنظیمات پراکسی: ' + e.message, 'bad');
    }
  }
  function showProxyPane(name){
    state.proxyPane = name;
    document.querySelectorAll('#proxySubtabs button').forEach(b => { b.classList.toggle('active', b.dataset.ptab === name); b.setAttribute('aria-current', b.dataset.ptab === name ? 'page' : 'false'); });
    for (const t of ['overview', 'catalog', 'local', 'settings']) {
      const node = document.getElementById('proxy-pane-' + t);
      if (node) node.classList.toggle('hidden', t !== name);
    }
    const activePaneTab = document.querySelector('#proxySubtabs button[data-ptab="' + name + '"]');
    if (activePaneTab && activePaneTab.scrollIntoView) {
      try { activePaneTab.scrollIntoView({block:'nearest', inline:'center', behavior:'smooth'}); } catch (e) {}
    }
    if (name === 'settings') loadProxyConfig();
    if (name === 'local') {
      if (!state.proxy) loadProxies(false);
      loadProxyLocalResults(false);
    }
    if ((name === 'overview' || name === 'catalog') && !state.proxy) loadProxies(false);
  }

  async function proxyExportScope(scope, action){
    const fmt = ($('proxyExportFormat') && $('proxyExportFormat').value) || 'tg';
    const f = state.proxyFilters;
    const p = new URLSearchParams({format:fmt, scope:scope});
    if (f.kind) p.set('kind', f.kind);
    if (f.source) p.set('source', f.source);
    if (f.verified) p.set('verified', '1');
    if (f.profile) p.set('profile', f.profile);
    try {
      const res = await api('/api/proxies/export?' + p.toString());
      if (!res.count) { toast('لینک سالمی برای این خروجی پیدا نشد', 'bad'); return; }
      if (action === 'copy') {
        copyText(res.content, res.count + ' لینک پراکسی کپی شد');
      } else {
        const blob = new Blob([res.content], {type:'text/plain;charset=utf-8'});
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = 'proxgate-telegram-' + scope + '-' + fmt + '.txt';
        document.body.appendChild(a); a.click(); a.remove();
        URL.revokeObjectURL(url);
        toast(res.count + ' لینک دانلود شد', 'ok');
      }
    } catch (e) { toast('خطا در خروجی پراکسی: ' + e.message, 'bad'); }
  }

  function switchMode(mode){
    state.mode = mode;
    document.body.classList.toggle('proxy-mode', mode === 'proxy');
    document.querySelectorAll('#modeSwitch button').forEach(b => { b.classList.toggle('active', b.dataset.mode === mode); b.setAttribute('aria-pressed', b.dataset.mode === mode ? 'true' : 'false'); });
    const hint = $('modeHint');
    if (hint) hint.textContent = mode === 'proxy'
      ? 'جستجوی پراکسی‌های MTProto تلگرام • تأیید واقعی تلگرام + SPEED TEST • خروجی tg://'
      : 'جستجوی کانفیگ‌های Xray/V2Ray • استخر و تست لوکال';
    if (mode === 'proxy') {
      state.tab = 'proxy';
      for (const t of ['overview','pool','config','history','local','logs']) {
        const node = document.getElementById('tab-' + t);
        if (node) node.classList.add('hidden');
      }
      $('tab-proxy').classList.remove('hidden');
      showProxyPane(state.proxyPane || 'overview');
      loadProxies(false);
    } else {
      $('tab-proxy').classList.add('hidden');
      clearProxyPoll();
      showTab(state.vpnTab || 'overview');
    }
  }

  let proxySearchTimer = null;
  if ($('modeSwitch')) {
    $('modeSwitch').addEventListener('click', (ev) => {
      const btn = ev.target.closest('button[data-mode]');
      if (btn) switchMode(btn.dataset.mode);
    });
    $('proxySubtabs').addEventListener('click', (ev) => {
      const btn = ev.target.closest('button[data-ptab]');
      if (btn) showProxyPane(btn.dataset.ptab);
    });
    $('btnProxyRefresh').addEventListener('click', async () => {
      const btn = $('btnProxyRefresh');
      btn.disabled = true; const old = btn.textContent; btn.textContent = 'در حال ثبت درخواست…';
      try {
        const res = await api('/api/proxies/refresh', {method:'POST'});
        if (res.ok) {
          toast(res.message || 'درخواست ثبت شد', 'ok');
          setTimeout(() => loadProxies(false), 1200);
        } else toast(res.error || 'به‌روزرسانی فعال نیست', 'bad');
      } catch (e) { toast('خطا: ' + e.message, 'bad'); }
      finally { btn.disabled = false; btn.textContent = old; }
    });
    $('btnProxySpeedTest').addEventListener('click', async () => {
      const btn = $('btnProxySpeedTest');
      btn.disabled = true; const old = btn.textContent; btn.textContent = 'در حال ثبت SPEED TEST…';
      try {
        const res = await api('/api/proxies/speedtest', {method:'POST'});
        if (res.ok) {
          toast(res.message || 'درخواست SPEED TEST ثبت شد', 'ok');
          setTimeout(() => loadProxies(false), 1200);
        } else toast(res.error || 'تست سرعت روی این نمونه فعال نیست', 'bad');
      } catch (e) { toast('خطا: ' + e.message, 'bad'); }
      finally { btn.disabled = false; btn.textContent = old; }
    });
    $('btnProxyCopyHealthy').addEventListener('click', () => {
      const scope = ($('proxyExportScope') && $('proxyExportScope').value) || 'healthy';
      proxyExportScope(scope, 'copy');
    });
    $('btnProxyDownload').addEventListener('click', () => {
      const scope = ($('proxyExportScope') && $('proxyExportScope').value) || 'healthy';
      proxyExportScope(scope, 'download');
    });
    const setFilterAndLoad = (key, value) => {
      state.proxyFilters[key] = value;
      state.proxyLimit = 50;
      loadProxies(false);
    };
    $('proxySearch').addEventListener('input', (ev) => {
      const val = ev.target.value || '';
      clearTimeout(proxySearchTimer);
      proxySearchTimer = setTimeout(() => setFilterAndLoad('q', val.trim()), 350);
    });
    for (const id of ['proxyStatus','proxySort']) {
      $(id).addEventListener('change', (ev) => setFilterAndLoad(id === 'proxyStatus' ? 'status' : 'sort', ev.target.value));
    }
    $('proxyKind').addEventListener('change', (ev) => setFilterAndLoad('kind', ev.target.value));
    $('proxyType').addEventListener('change', (ev) => setFilterAndLoad('type', ev.target.value));
    $('proxySource').addEventListener('change', (ev) => setFilterAndLoad('source', ev.target.value));
    for (const sel of [$('proxyLocalProfile'), $('proxyLocalProfile2')]) {
      if (!sel) continue;
      sel.addEventListener('change', (ev) => {
        const val = ev.target.value;
        for (const other of [$('proxyLocalProfile'), $('proxyLocalProfile2')]) {
          if (other && other !== ev.target) other.value = val;
        }
        state.proxyFilters.profile = val;
        state.proxyLimit = 50;
        loadProxies(false);
        loadProxyLocalResults(false);
      });
    }
    $('proxyVerified').addEventListener('change', (ev) => setFilterAndLoad('verified', !!ev.target.checked));
    $('btnProxyMore').addEventListener('click', () => {
      state.proxyLimit += 50;
      loadProxies(false);
    });
    $('btnProxyLocalReload').addEventListener('click', () => {
      loadProxyLocalResults(true);
      loadProxies(false);
    });
    $('proxyLocalSearch').addEventListener('input', (ev) => {
      state.proxyLocalSearch = ev.target.value || '';
      if (state.proxyLocal) renderProxyLocalResults(state.proxyLocal);
    });
    $('proxyLocalFilter').addEventListener('change', (ev) => {
      state.proxyLocalFilter = ev.target.value;
      if (state.proxyLocal) renderProxyLocalResults(state.proxyLocal);
    });
    $('btnAddProxySource').addEventListener('click', () => {
      if (!state.config) state.config = {};
      if (!Array.isArray(state.config.proxy_sources)) state.config.proxy_sources = [];
      state.config.proxy_sources.push({name:'', url:'', format:'text', verified:false});
      renderProxySourcesEditor();
    });
    $('btnSaveProxyConfig').addEventListener('click', async () => {
      const btn = $('btnSaveProxyConfig');
      btn.disabled = true;
      try {
        const payload = readProxyConfigForm();
        const res = await api('/api/config', {method:'POST', body: payload});
        state.config = res.config || payload;
        renderProxyConfigForm();
        toast(res.message || 'تنظیمات پراکسی ذخیره شد', 'ok');
        refreshStatus();
      } catch (e) {
        toast('خطای اعتبارسنجی/ذخیرهٔ تنظیمات پراکسی: ' + e.message, 'bad');
      } finally { btn.disabled = false; }
    });
  }

  function installUiHints(){
    document.querySelectorAll('.tablewrap').forEach(w => {
      if (w.nextElementSibling && w.nextElementSibling.classList && w.nextElementSibling.classList.contains('scroll-hint')) return;
      const hint = el('div', {cls:'scroll-hint', text:'↔ برای دیدن ستون‌های بیشتر، جدول را افقی بکشید'});
      w.insertAdjacentElement('afterend', hint);
    });
    document.querySelectorAll('button:not([type])').forEach(b => b.setAttribute('type', 'button'));
    const tabs = $('tabs');
    if (tabs) tabs.setAttribute('aria-label', 'بخش‌های پنل');
  }
  installUiHints();
  document.addEventListener('keydown', (ev) => {
    if (ev.key === 'Escape' && $('textOverlay') && !$('textOverlay').classList.contains('hidden')) {
      ev.preventDefault();
      closeTextModal();
    }
  });
  let statusTimer = null;
  let logTimer = null;
  function startPolling(){
    if (statusTimer) clearInterval(statusTimer);
    if (logTimer) clearInterval(logTimer);
    statusTimer = null;
    logTimer = null;
    if (document.hidden) return;
    refreshStatus();
    statusTimer = setInterval(() => { if (!document.hidden) refreshStatus(); }, 8000);
    logTimer = setInterval(() => {
      if (!document.hidden && state.tab === 'logs') loadLogs();
    }, 8000);
  }
  document.addEventListener('visibilitychange', startPolling);
  startPolling();
})();
</script>
</body>
</html>
"""

LOCAL_CLIENT_PAGE = r"""<!doctype html>
<html lang="fa" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ProxGate Local Tester — تست از سیستم شما</title>
<link rel="icon" href="__PREFIX__/local-client/favicon.ico">
<link rel="preload" href="__PREFIX__/local-client/fonts/Vazirmatn-Variable.woff2" as="font" type="font/woff2" crossorigin>
<style>
@font-face{font-family:"Vazirmatn";src:url("__PREFIX__/local-client/fonts/Vazirmatn-Variable.woff2") format("woff2");font-weight:100 900;font-style:normal;font-display:swap}
:root{
  --bg:#070c12;--panel:#101a26;--panel2:#0b141f;--line:rgba(125,168,200,.16);--line2:rgba(125,168,200,.28);
  --text:#e9f1fa;--muted:#8ba0b8;--dim:#63788f;--accent:#2dd4bf;--accent2:#38bdf8;--violet:#a78bfa;
  --ok:#34d399;--warn:#fbbf24;--bad:#f87171;--mono:ui-monospace,"Cascadia Code",Consolas,monospace;
}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{
  margin:0;min-height:100vh;overflow-x:hidden;color:var(--text);font-size:14px;line-height:1.7;
  font-family:"Vazirmatn","Segoe UI",Tahoma,Arial,sans-serif;
  background:
    radial-gradient(1100px 560px at 88% -12%,rgba(45,212,191,.16) 0%,transparent 55%),
    radial-gradient(900px 520px at 8% 0%,rgba(56,189,248,.13) 0%,transparent 52%),
    radial-gradient(700px 400px at 50% 110%,rgba(167,139,250,.08) 0%,transparent 60%),var(--bg);
  background-attachment:fixed;
}
.wrap{position:relative;max-width:1120px;margin:0 auto;padding:24px 20px 56px}
.hero{
  position:relative;display:flex;gap:18px;align-items:center;flex-wrap:wrap;padding:22px 24px;margin-bottom:16px;
  border-radius:22px;border:1px solid var(--line);
  background:linear-gradient(135deg,rgba(22,37,55,.94),rgba(10,18,28,.94));box-shadow:0 20px 50px rgba(0,0,0,.35);
  overflow:hidden;
}
.hero::before{content:"";position:absolute;inset:0 0 auto 0;height:1px;background:linear-gradient(90deg,transparent,rgba(45,212,191,.7),rgba(56,189,248,.7),transparent)}
.hero-logo{width:74px;height:74px;border-radius:20px;flex:none;box-shadow:0 12px 32px rgba(45,212,191,.28),inset 0 0 0 1px rgba(255,255,255,.06);background:var(--panel2)}
.hero-body{flex:1;min-width:250px}
.hero h1{margin:0;font-size:21px;letter-spacing:-.2px;display:flex;align-items:center;gap:9px;flex-wrap:wrap}
.ver{font-size:11px;color:var(--accent);background:rgba(45,212,191,.11);border:1px solid rgba(45,212,191,.28);padding:2px 9px;border-radius:999px;font-weight:700;direction:ltr}
.hero p{margin:6px 0 0;color:var(--muted);font-size:13px;line-height:1.9}
.badges{display:flex;gap:7px;flex-wrap:wrap;margin-top:10px}
.badge{display:inline-flex;align-items:center;gap:5px;padding:3px 10px;border-radius:999px;font-size:11px;font-weight:600;border:1px solid var(--line);background:rgba(8,14,22,.5);color:var(--muted)}
.badge .dot{width:6px;height:6px;border-radius:50%;background:var(--accent)}
.badge.ok{color:#a7f3d0;border-color:rgba(52,211,153,.28);background:rgba(52,211,153,.08)}
.badge.ok .dot{background:var(--ok)}
.badge.info{color:#bae6fd;border-color:rgba(56,189,248,.28);background:rgba(56,189,248,.08)}
.badge.info .dot{background:var(--accent2)}
.badge.violet{color:#ddd6fe;border-color:rgba(167,139,250,.28);background:rgba(167,139,250,.08)}
.badge.violet .dot{background:var(--violet)}
section.card{
  position:relative;border-radius:20px;border:1px solid var(--line);
  background:linear-gradient(180deg,rgba(18,30,44,.94),rgba(11,20,30,.94));box-shadow:0 14px 36px rgba(0,0,0,.24);
  padding:20px 22px;margin-bottom:16px;overflow:hidden;
}
section.card::before{content:"";position:absolute;inset:0 0 auto 0;height:1px;background:linear-gradient(90deg,transparent,rgba(45,212,191,.5),rgba(56,189,248,.5),transparent)}
.head{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:13px}
.head .ico{width:34px;height:34px;border-radius:10px;display:grid;place-items:center;flex:none;background:rgba(45,212,191,.1);color:var(--accent);border:1px solid rgba(45,212,191,.2)}
.head h2{margin:0;font-size:15px}
.head .hint{margin-inline-start:auto;color:var(--dim);font-size:11.5px}
.downloads{display:grid;grid-template-columns:1.25fr 1fr 1fr;gap:12px}
@media(max-width:900px){.downloads{grid-template-columns:1fr}}
.dl{
  display:flex;flex-direction:column;gap:8px;border-radius:16px;border:1px solid var(--line);
  padding:15px;background:rgba(8,14,22,.5);transition:.15s;min-width:0;
}
.dl:hover{border-color:var(--line2);transform:translateY(-1px);background:rgba(12,22,34,.7)}
.dl.recommended{border-color:rgba(45,212,191,.45);background:linear-gradient(180deg,rgba(45,212,191,.10),rgba(8,14,22,.5));box-shadow:0 12px 32px rgba(45,212,191,.10)}
.dl-top{display:flex;align-items:center;gap:9px}
.dl-ico{width:38px;height:38px;border-radius:11px;display:grid;place-items:center;flex:none;background:rgba(45,212,191,.12);color:var(--accent);border:1px solid rgba(45,212,191,.22)}
.dl.recommended .dl-ico{background:linear-gradient(135deg,var(--accent),var(--accent2));color:#03222b;border:none}
.dl.sql .dl-ico{background:rgba(56,189,248,.12);color:var(--accent2);border-color:rgba(56,189,248,.22)}
.dl.portable .dl-ico{background:rgba(167,139,250,.12);color:#c4b5fd;border-color:rgba(167,139,250,.22)}
.dl-title{font-size:13.5px;font-weight:800}
.dl-file{font-family:var(--mono);font-size:10.5px;color:var(--dim);direction:ltr;text-align:left;word-break:break-all}
.dl p{margin:0;font-size:11.5px;color:var(--muted);line-height:1.8;flex:1}
.dl-meta{display:flex;align-items:center;gap:6px;font-size:10.5px;color:var(--dim)}
.btn{
  display:inline-flex;align-items:center;justify-content:center;gap:7px;text-decoration:none;
  border-radius:11px;padding:10px 15px;font-weight:700;font-size:13px;font-family:inherit;
  border:1px solid var(--line);color:var(--text);background:rgba(20,33,49,.85);cursor:pointer;
  transition:transform .12s,border-color .15s,background .15s,box-shadow .15s;min-height:40px;
}
.btn:hover{transform:translateY(-1px);border-color:var(--line2);background:rgba(26,43,64,.95)}
.btn.primary{background:linear-gradient(135deg,var(--accent),var(--accent2));color:#03222b;border:none;box-shadow:0 8px 22px rgba(45,212,191,.22)}
.btn.small{padding:7px 11px;font-size:12px;min-height:34px;border-radius:9px}
.btn svg{flex:none}
.dl .btn{width:100%}
.hidden{display:none!important}
.secondary{display:flex;gap:8px;flex-wrap:wrap;margin-top:12px;padding-top:12px;border-top:1px dashed var(--line);align-items:center}
.secondary .lbl{font-size:11.5px;color:var(--dim)}
.panel-addr{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-top:12px;padding:10px 12px;border-radius:12px;border:1px dashed rgba(45,212,191,.32);background:rgba(45,212,191,.05);font-size:12px;color:var(--muted)}
.panel-addr .sep{color:var(--dim)}
.panel-addr code{font-size:11.5px;user-select:all}
.upd-box{display:flex;gap:12px;align-items:flex-start;border-radius:14px;border:1px solid rgba(56,189,248,.26);background:linear-gradient(135deg,rgba(56,189,248,.08),rgba(45,212,191,.04));padding:13px 14px}
.upd-box .u-ico{width:36px;height:36px;border-radius:10px;display:grid;place-items:center;flex:none;background:rgba(56,189,248,.14);color:var(--accent2);border:1px solid rgba(56,189,248,.25)}
.upd-box b{display:block;font-size:13px;margin-bottom:2px}
.upd-box span{display:block;font-size:12px;color:var(--muted);line-height:1.9}
.steps{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px;margin:0;padding:0;list-style:none;counter-reset:step}
.steps li{
  display:flex;gap:10px;align-items:flex-start;border:1px solid var(--line);border-radius:13px;
  padding:11px 12px;background:rgba(8,14,22,.38);font-size:12.5px;color:var(--muted);line-height:1.85;
}
.steps li::before{
  counter-increment:step;content:counter(step);flex:none;width:24px;height:24px;border-radius:8px;
  display:grid;place-items:center;font-weight:800;font-size:11px;color:var(--accent);
  background:rgba(45,212,191,.10);border:1px solid rgba(45,212,191,.24);direction:ltr;
}
.steps b{color:var(--text)}
@media(max-width:720px){.steps{grid-template-columns:1fr}}
code{
  font-family:var(--mono);font-size:11.5px;direction:ltr;display:inline-block;unicode-bidi:embed;
  background:#070b10;border:1px solid var(--line);border-radius:6px;padding:1px 6px;color:#bae6fd;
}
.note{font-size:12px;color:var(--dim);line-height:1.9;margin:11px 0 0}
.error-box{background:rgba(248,113,113,.08);border:1px solid rgba(248,113,113,.3);border-radius:11px;padding:10px 12px;color:#fecaca;margin-top:12px;font-size:12px}
.footer{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;color:var(--dim);font-size:11.5px;padding:0 4px;margin-top:18px}
.footer .mono{font-family:var(--mono);direction:ltr;font-size:10.5px}
@media(max-width:640px){
  .wrap{padding:14px 10px 40px}
  .hero{padding:16px;border-radius:18px}
  .hero-logo{width:58px;height:58px;border-radius:16px}
  .hero h1{font-size:17px}
  section.card{padding:15px;border-radius:16px}
  .head .hint{width:100%;margin-inline-start:0}
}
@media (prefers-reduced-motion:reduce){*{transition:none!important;scroll-behavior:auto!important}}
</style>
</head>
<body>
<div class="wrap">
  <header class="hero">
    <img class="hero-logo" src="__PREFIX__/local-client/logo.png" alt="ProxGate Local" width="74" height="74">
    <div class="hero-body">
      <h1>تست کانفیگ از اینترنت خودتان <span class="ver">v__VERSION__</span></h1>
      <p>
        برنامهٔ <b>ProxGate Local</b> کانفیگ‌های جمع‌آوری‌شدهٔ سرور را روی <b>همین سیستم</b> و از <b>شبکهٔ واقعی شما</b>
        تست می‌کند: اتصال، سرعت دانلود، گوگل و جمینای. خروجی‌های آمادهٔ v2rayN را در چند دسته تحویل می‌گیرید.
      </p>
      <div class="badges">
        <span class="badge ok"><span class="dot"></span>بدون نیاز به ترمینال یا پایتون</span>
        <span class="badge info"><span class="dot"></span>تست هدف‌محور با ادامهٔ خودکار</span>
        <span class="badge violet"><span class="dot"></span>کپی تکی/کلی و QR موبایل</span>
        <span class="badge"><span class="dot"></span>بررسی اینترنت سیستم</span>
        <span class="badge"><span class="dot"></span>گزارش لحظه‌ای RAM و CPU</span>
      </div>
    </div>
  </header>

  <section class="card">
    <div class="head">
      <div class="ico"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3v12"/><path d="m7 10 5 5 5-5"/><path d="M4 19h16"/></svg></div>
      <h2>دانلود برنامه برای ویندوز</h2>
      <span class="hint">هر سه بسته هم‌ارز هستند؛ یکی را انتخاب کنید</span>
    </div>
    <div class="downloads">
      <div class="dl recommended __SETUP_CLASS__">
        <div class="dl-top">
          <div class="dl-ico"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3 4.5 6v6c0 4.6 3.2 7.6 7.5 9 4.3-1.4 7.5-4.4 7.5-9V6L12 3Z"/><path d="m9 12 2 2 4-4"/></svg></div>
          <div style="min-width:0">
            <div class="dl-title">نصب‌کنندهٔ ویندوزی <span class="badge ok" style="font-size:10px;padding:1px 7px"><span class="dot"></span>توصیه‌شده</span></div>
            <div class="dl-file">ProxGateLocal-Setup.exe</div>
          </div>
        </div>
        <p>نصب برای کاربر فعلی بدون نیاز به دسترسی ادمین؛ ساخت میان‌بر دسکتاپ و منوی استارت و قابلیت حذف از بخش برنامه‌های تنظیمات ویندوز.</p>
        <div class="dl-meta"><span>__SETUP_SIZE__</span><span>•</span><span>ویندوز ۱۰ و ۱۱</span></div>
        <a class="btn primary" href="__PREFIX__/local-client/ProxGateLocal-Setup.exe">دانلود نصب‌کننده</a>
      </div>

      <div class="dl portable __PORTABLE_CLASS__">
        <div class="dl-top">
          <div class="dl-ico"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M4 7h16v13H4z"/><path d="M9 7V4h6v3"/><path d="M4 12h16"/></svg></div>
          <div style="min-width:0">
            <div class="dl-title">نسخهٔ پرتابل</div>
            <div class="dl-file">ProxGateLocal-Portable.zip</div>
          </div>
        </div>
        <p>پوشهٔ آماده برای فلش یا انتقال به سیستم دیگر؛ همهٔ داده‌ها و کش در پوشه‌ای کنار برنامه ذخیره می‌شود.</p>
        <div class="dl-meta"><span>__PORTABLE_SIZE__</span><span>•</span><span>بدون نصب</span></div>
        <a class="btn" href="__PREFIX__/local-client/ProxGateLocal-Portable.zip">دانلود فایل ZIP</a>
      </div>

      <div class="dl sql __EXE_CLASS__">
        <div class="dl-top">
          <div class="dl-ico"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M14 3H6v18h12V7z"/><path d="M14 3v4h4"/><path d="M9 13h6M9 17h4"/></svg></div>
          <div style="min-width:0">
            <div class="dl-title">تک‌فایل پرتابل</div>
            <div class="dl-file">ProxGateLocal.exe</div>
          </div>
        </div>
        <p>یک فایل اجرایی مستقل بدون نصب؛ با دابل‌کلیک اجرا می‌شود و داده‌ها را کنار خودش نگه می‌دارد.</p>
        <div class="dl-meta"><span>__EXE_SIZE__</span><span>•</span><span>تک‌فایل</span></div>
        <a class="btn" href="__PREFIX__/local-client/ProxGateLocal.exe">دانلود فایل اجرایی</a>
      </div>
    </div>
    <div class="secondary">
      <span class="lbl">گزینه‌های دیگر:</span>
      <a class="btn small" href="__PREFIX__/local-client/account/">حساب کاربری و همگام‌سازی موبایل</a>
      <a class="btn small" href="__PREFIX__/local-client/local_probe.py">اسکریپت پایتون برای خط فرمان</a>
      <a class="btn small" href="__PREFIX__/local-client/update.json">اطلاعات آخرین نسخه</a>
      <a class="btn small" href="__PREFIX__/">ورود مدیر به پنل</a>
    </div>
    <div class="panel-addr">
      <span>آدرس پنل:</span>
      <code dir="ltr">__PANEL_URL__</code>
      <span class="sep">•</span>
      <span>کد دسترسی تست (X-Probe-Token):</span>
      <code dir="ltr" class="probe-token">__PROBE_TOKEN__</code>
    </div>
    <p class="note" style="margin-top:8px">
      برنامهٔ <b>ProxGate Local</b> آدرس پنل را از قبل دارد و کد دسترسی تست را خودش از همین سرور می‌گیرد؛
      برای استفادهٔ عادی نیازی به کپی‌کردن این دو مقدار نیست. اگر می‌خواهید اسکریپت خط فرمان را دستی اجرا کنید:
      <code dir="ltr">python local_probe.py --server __PANEL_URL__ --token __PROBE_TOKEN__ --network wifi</code>
    </p>
    __ASSET_NOTE__
  </section>

  <section class="card __ANDROID_CLASS__">
    <div class="head">
      <div class="ico"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="6" y="2" width="12" height="20" rx="2.5"/><path d="M10 18h4"/></svg></div>
      <h2>دانلود برنامه برای اندروید</h2>
      <span class="hint">APK نصبی — اندروید ۸ به بالا (arm64)</span>
    </div>
    <div class="downloads">
      <div class="dl recommended" style="grid-column:1/-1">
        <div class="dl-top">
          <div class="dl-ico"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="6" y="2" width="12" height="20" rx="2.5"/><path d="M10 18h4"/></svg></div>
          <div style="min-width:0">
            <div class="dl-title">نسخهٔ اندروید <span class="badge ok" style="font-size:10px;padding:1px 7px"><span class="dot"></span>جدید</span></div>
            <div class="dl-file">ProxGateAndroid.apk</div>
          </div>
        </div>
        <p>برنامهٔ نصبی اندروید با رابط WebView فارسی و هستهٔ xray-core درون‌برنامه؛ تست کانفیگ‌ها از اینترنت واقعی گوشی، اندازه‌گیری سرعت دانلود، بررسی گوگل و جمینای و ساخت خروجی‌های v2rayN. بدون نیاز به نصب پایتون یا ترمینال.</p>
        <div class="dl-meta"><span>__ANDROID_SIZE__</span><span>•</span><span>اندروید ۸+ (arm64)</span></div>
        <a class="btn primary" href="__PREFIX__/local-client/ProxGateAndroid.apk">دانلود ProxGateAndroid.apk</a>
      </div>
    </div>
    <p class="note" style="margin-top:8px">پس از نصب، برنامه آدرس پنل و کد دسترسی تست را خودکار می‌گیرد؛ فقط شبکه/اپراتور فعلی (وای‌فای، ایرانسل، همراه اول یا سایر) را انتخاب کنید و «شروع تست» را بزنید.</p>
  </section>

  <section class="card">
    <div class="head">
      <div class="ico"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12 16V4"/><path d="m7 9 5-5 5 5"/><path d="M5 20h14"/></svg></div>
      <h2>به‌روزرسانی خودکار</h2>
      <span class="hint">فقط یک‌بار نصب کنید</span>
    </div>
    <div class="upd-box">
      <div class="u-ico"><svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12a9 9 0 1 1-2.6-6.4"/><path d="M21 4v5h-5"/></svg></div>
      <span>
        <b>اعلان نسخهٔ جدید روی صفحهٔ برنامه</b>
        پس از نصب، برنامه در هر اجرا و به‌صورت دوره‌ای نسخهٔ جدید را از همین سرور بررسی می‌کند. اگر نسخه‌ای منتشر شده باشد،
        نوتیفیکیشن آن روی صفحه نمایش داده می‌شود؛ با کلیک روی «به‌روزرسانی»، فایل جدید با نوار پیشرفت دانلود و از نظر سلامت
        بررسی می‌شود، سپس برنامه خودش جایگزین و دوباره راه‌اندازی می‌شود.
      </span>
    </div>
  </section>

  <section class="card">
    <div class="head">
      <div class="ico"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M8 6h13M8 12h13M8 18h13"/><path d="M3 6h.01M3 12h.01M3 18h.01"/></svg></div>
      <h2>راهنمای استفاده</h2>
    </div>
    <ol class="steps">
      <li><span><b>نصب:</b> فایل نصب‌کننده را اجرا کنید و «نصب روی این سیستم» را بزنید؛ میان‌بر دسکتاپ و منوی استارت ساخته می‌شود و برای حذف از بخش برنامه‌های تنظیمات ویندوز استفاده می‌کنید.</span></li>
      <li><span><b>پرتابل:</b> فایل ZIP را در یک پوشه باز کنید و فایل اجرایی را دابل‌کلیک کنید؛ داده‌ها در پوشهٔ <code>ProxGateLocal-data</code> کنار فایل اجرایی ذخیره می‌شود.</span></li>
      <li><span><b>اجرای تست:</b> برنامه را اجرا کنید؛ آدرس پنل از قبل تنظیم شده و کد دسترسی تست به‌صورت خودکار از سرور دریافت می‌شود. هدف تست را انتخاب کنید (مثلاً «۱۰ کانفیگ متصل با جمینای» یا «جمینای سریع»)، شبکه یا اپراتور فعلی را مشخص کنید و روی «شروع تست» بزنید. برنامه خودکار در دورهای بعدی ادامه می‌دهد تا هدف کامل شود یا کاندیداها تمام شوند. برای اتصال دستی یا اسکریپت CLI، آدرس پنل و کد دسترسی در بالای همین صفحه آمده است.</span></li>
      <li><span><b>خروجی، کپی و QR:</b> خروجی‌های دسته‌بندی‌شده را دانلود کنید یا با یک کلیک همهٔ کانفیگ‌های متصل را کپی کنید؛ در جدول نتایج هر کانفیگ دکمهٔ «کپی» و «QR» دارد تا لینک را مستقیم در v2rayN/گوشی وارد کنید. فایل <code>.txt</code> را در v2rayN با گزینهٔ ورود از کلیپ‌بورد بارگذاری کنید و فایل <code>-sub.txt</code> را به‌عنوان سابسکریپشن base64 اضافه کنید.</span></li>
      <li><span><b>موفق‌های قبلی و تست مجدد:</b> لیست کانفیگ‌های موفق قبلی در پروفایل شما روی سرور ذخیره می‌شود و بعد از ریلود یا اجرای مجدد برنامه هم قابل مشاهده است. با دکمهٔ «تست مجدد موفق‌های قبلی» همهٔ آن‌ها دوباره بررسی می‌شوند تا موارد قطع‌شده از لیست حذف و سالم‌ها باقی بمانند؛ حتی اگر یک کانفیگ سالم از سابسکریپشن حذف شود، لینک خام آن برای تست مجدد و کپی نگه داشته می‌شود.</span></li>
      <li><span><b>به‌روزرسانی سابسکریپشن‌ها:</b> منابع ثبت‌شده به‌صورت سابسکریپشن به‌طور دوره‌ای (پیش‌فرض هر ۳۰ دقیقه) دوباره دریافت می‌شوند و کانفیگ‌های جدید به‌طور خودکار با تگ جدید وارد استخر کاندیداها می‌شوند تا در تست‌های بعدی بررسی شوند.</span></li>
      <li><span><b>بررسی اینترنت سیستم:</b> پیش از شروع تست، اتصال و سرعت پایهٔ اینترنت خود سیستم سنجیده می‌شود؛ اگر اینترنت قطع یا از حداقل سرعت لازم برای هدف کندتر باشد، تست متوقف می‌شود تا کانفیگ‌های سالم اشتباه «ناموفق» ثبت نشوند.</span></li>
      <li><span><b>گزارش لحظه‌ای RAM و CPU:</b> بخش «مصرف لحظه‌ای منابع سیستم» در بالای برنامه، مصرف واقعی رم و CPU خود برنامه و پروسه‌های فرزندش (sing-box و مرورگر بررسی جمینای) را هر ۱٫۵ ثانیه نشان می‌دهد و بر اساس تنظیمات فعلی (limit، تست هم‌زمان، تایم‌اوت، حجم نمونهٔ سرعت و…) برآورد می‌کند که مصرف کم، متوسط یا زیاد می‌شود و کدام تنظیمات آن را بالا/پایین می‌برند.</span></li>
    </ol>
    <p class="note">
      بررسی جمینای نیازی به ورود به حساب گوگل ندارد: صفحهٔ چت <code>gemini.google.com/app</code> با مرورگر باز می‌شود و موفقیت (صفحهٔ چت) یا خطای Forbidden / عدم دسترسی لوکیشن تشخیص داده می‌شود.
      این برنامه به SSH، نصب پایتون یا کتابخانه‌های اضافه نیاز ندارد و هستهٔ موردنیاز را خودش به‌صورت امن از همین سرور می‌گیرد.
    </p>
  </section>

  <footer class="footer">
    <span>ProxGate Local — تست کانفیگ از شبکهٔ واقعی ایران</span>
    <span>نسخهٔ <span class="mono">v__VERSION__</span> • مسیر پنل: <span class="mono">__PREFIX__/</span></span>
  </footer>
</div>
</body>
</html>
"""


ACCOUNT_PAGE = r"""<!doctype html>
<html lang="fa" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>حساب کاربری و همگام‌سازی — ProxGate</title>
<link rel="icon" href="__PREFIX__/local-client/favicon.ico">
<link rel="preload" href="__PREFIX__/local-client/fonts/Vazirmatn-Variable.woff2" as="font" type="font/woff2" crossorigin>
<style>
@font-face{font-family:"Vazirmatn";src:url("__PREFIX__/local-client/fonts/Vazirmatn-Variable.woff2") format("woff2");font-weight:100 900;font-style:normal;font-display:swap}
:root{--bg:#070c12;--bg2:#0c141e;--panel:#101a26;--line:rgba(125,168,200,.18);--text:#e9f1fa;--muted:#8ba0b8;--accent:#2dd4bf;--ok:#34d399;--bad:#f87171;--warn:#fbbf24;--mono:ui-monospace,"Cascadia Code",Consolas,monospace}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;color:var(--text);font-family:"Vazirmatn","Segoe UI",Tahoma,sans-serif;font-size:14px;line-height:1.8;background:radial-gradient(900px 500px at 88% -10%,rgba(45,212,191,.16),transparent 55%),radial-gradient(700px 420px at 5% 0%,rgba(56,189,248,.12),transparent 52%),var(--bg);background-attachment:fixed}
a{color:var(--accent);text-decoration:none}
.wrap{max-width:880px;margin:0 auto;padding:22px 14px 50px}
.hero{display:flex;gap:12px;align-items:center;margin-bottom:14px}
.hero img{width:54px;height:54px;border-radius:14px}
h1{font-size:20px;margin:0}
.sub{color:var(--muted);font-size:12px}
.card{background:linear-gradient(180deg,var(--panel),var(--bg2));border:1px solid var(--line);border-radius:16px;padding:16px;margin-bottom:14px;box-shadow:0 14px 36px rgba(0,0,0,.25)}
h2{font-size:15px;margin:0 0 10px}
.muted{color:var(--muted);font-size:12px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:10px}
label{display:block;font-size:12px;color:var(--muted);margin-bottom:4px}
input,select{width:100%;padding:10px;border-radius:10px;border:1px solid var(--line);background:#0b131d;color:var(--text);font-family:inherit;font-size:14px}
.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
button,.btn{display:inline-flex;align-items:center;justify-content:center;gap:6px;padding:9px 13px;border-radius:10px;border:1px solid var(--line);background:#132133;color:var(--text);font-family:inherit;font-size:13px;cursor:pointer;min-height:40px}
button.primary,.btn.primary{background:linear-gradient(135deg,#14b8a6,#0ea5e9);border-color:transparent;color:#04121a;font-weight:700}
button.danger{border-color:rgba(248,113,113,.4);color:#fecaca;background:rgba(248,113,113,.08)}
button:disabled{opacity:.55;cursor:not-allowed}
.msg{margin-top:10px;font-size:12.5px;min-height:20px}
.msg.bad{color:var(--bad)}.msg.ok{color:var(--ok)}
.pill{display:inline-block;padding:2px 9px;border-radius:999px;border:1px solid var(--line);font-size:11px;color:var(--muted)}
.devices{display:flex;flex-direction:column;gap:6px;margin-top:8px}
.device{display:flex;justify-content:space-between;gap:8px;flex-wrap:wrap;padding:8px 10px;border:1px solid var(--line);border-radius:10px;background:rgba(255,255,255,.02);font-size:12px}
.tablewrap{overflow-x:auto}
table{width:100%;border-collapse:collapse;font-size:12px}
th,td{padding:8px 7px;border-bottom:1px solid var(--line);text-align:right;white-space:nowrap}
th{color:var(--muted);font-weight:600}
.mono{font-family:var(--mono);direction:ltr;unicode-bidi:embed}
.ok{color:var(--ok)}.bad{color:var(--bad)}.warn{color:var(--warn)}
.hidden{display:none!important}
.stat{display:inline-flex;gap:6px;align-items:center;padding:5px 9px;border:1px solid var(--line);border-radius:10px;font-size:12px;margin:2px}
.guide{font-size:12px;color:var(--muted);line-height:1.9}
code{font-family:var(--mono);direction:ltr;unicode-bidi:embed;background:#0b131d;padding:2px 6px;border-radius:6px;border:1px solid var(--line);font-size:11.5px}
</style>
</head>
<body>
<div class="wrap">
  <div class="hero">
    <img src="__PREFIX__/local-client/logo.png" alt="ProxGate">
    <div>
      <h1>حساب کاربری و همگام‌سازی بین دستگاه‌ها</h1>
      <div class="sub">استفادهٔ عادی بدون ثبت‌نام (حالت مهمان) است • نسخهٔ <span class="mono">__VERSION__</span></div>
    </div>
  </div>

  <section class="card" id="authCard">
    <div class="row" style="justify-content:space-between">
      <h2 style="margin:0">ورود / ثبت‌نام حساب</h2>
      <span class="pill" id="sessionBadge">در حال بررسی…</span>
    </div>
    <p class="guide" style="margin:8px 0 12px">
      اگر روی لپ‌تاپ یا کامپیوتر نام کاربری خود را با گذاشتن رمز ثبت‌نام کنید، می‌توانید همین نام کاربری و رمز را در این صفحه روی گوشی وارد کنید
      تا لیست کانفیگ‌های موفق تست‌شده روی هر دو دستگاه همگام شود. رمز شما هش‌شده در دیتابیس سرور نگهداری می‌شود.
    </p>
    <div class="grid">
      <div><label for="username">نام کاربری</label><input id="username" dir="ltr" autocomplete="username" placeholder="user-xxxxxx" spellcheck="false"></div>
      <div><label for="password">رمز عبور</label><input id="password" dir="ltr" type="password" autocomplete="current-password" placeholder="حداقل ۶ نویسه"></div>
      <div><label for="deviceName">نام این دستگاه</label><input id="deviceName" placeholder="مثلاً گوشی من" autocomplete="off"></div>
      <div><label for="network">شبکه / اپراتور فعلی</label>
        <select id="network">
          <option value="wifi">وای‌فای (WiFi)</option>
          <option value="irancell">ایرانسل</option>
          <option value="mci">همراه اول (MCI)</option>
          <option value="other">سایر</option>
        </select>
      </div>
    </div>
    <div class="row" style="margin-top:12px">
      <button class="primary" id="btnLogin">ورود به حساب</button>
      <button id="btnRegister">ثبت‌نام با همین نام کاربری</button>
      <button id="btnCheck" class="small">بررسی یکتایی نام کاربری</button>
      <button id="btnLogout" class="danger hidden">خروج از حساب</button>
    </div>
    <div id="authMsg" class="msg"></div>
    <div class="muted" style="font-size:11.5px;margin-top:6px">کاربر مهمان: با وارد کردن نام کاربری دلخواه و زدن «ثبت‌نام» رمز بگذارید، یا از نوار پایین همین صفحه برنامهٔ ویندوز را روی کامپیوتر نصب کنید تا نام کاربری پیش‌فرض ساخته شود.</div>
  </section>

  <section class="card hidden" id="accountCard">
    <div class="row" style="justify-content:space-between">
      <h2 style="margin:0">حساب <span class="mono" id="accountName"></span></h2>
      <span class="pill" id="accountMode"></span>
    </div>
    <div class="row" style="margin-top:8px" id="summaryRow"></div>
    <h2 style="margin-top:16px">دستگاه‌های متصل به این حساب</h2>
    <div class="devices" id="devicesBox"></div>
    <div class="grid" style="margin-top:10px">
      <div><label for="newDeviceName">تغییر نام این دستگاه</label><div class="row"><input id="newDeviceName" placeholder="نام جدید دستگاه" style="flex:1"><button id="btnRenameDevice" class="small">ذخیره</button></div></div>
    </div>
    <div id="accountMsg" class="msg"></div>
  </section>

  <section class="card hidden" id="resultsCard">
    <div class="row" style="justify-content:space-between">
      <h2 style="margin:0">کانفیگ‌های موفق همگام‌شده</h2>
      <button id="btnReloadResults" class="small">↻ بروزرسانی</button>
    </div>
    <div class="row" style="margin:10px 0">
      <label style="margin:0">شبکه:</label>
      <select id="filterNetwork" style="width:auto">
        <option value="">همه شبکه‌ها</option>
        <option value="wifi">وای‌فای</option>
        <option value="irancell">ایرانسل</option>
        <option value="mci">همراه اول</option>
        <option value="other">سایر</option>
      </select>
      <button id="btnExport" class="small">⬇ دانلود خروجی base64 (متصل‌ها)</button>
      <button id="btnExportFast" class="small">⬇ خروجی سریع</button>
    </div>
    <div id="resultsMsg" class="msg"></div>
    <div class="tablewrap"><table id="resultsTable"></table></div>
  </section>

  <section class="card">
    <h2>راهنمای سریع</h2>
    <div class="guide">
      <div>۱) روی کامپیوتر، در برنامهٔ <b>ProxGateLocal</b> در بخش «حساب کاربری» یک رمز بگذارید و «ثبت‌نام» را بزنید تا نام کاربری پیش‌فرض همان نصب، حساب ثبت‌شده شود.</div>
      <div>۲) در همین صفحه روی گوشی، همان نام کاربری و رمز را وارد کنید و «ورود به حساب» را بزنید. نام کاربری در دیتابیس یکتاست؛ دو نفر نمی‌توانند یک نام کاربری را ثبت کنند.</div>
      <div>۳) کانفیگ‌هایی که روی کامپیوتر یا گوشی تست و موفق می‌شوند در همان حساب ذخیره می‌شوند و در هر دو دستگاه دیده و خروجی گرفته می‌شوند. هر دستگاه با نام خودش در فهرست دستگاه‌ها ثبت می‌شود.</div>
      <div>۴) اگر رمز نگذارید، برنامه در «حالت مهمان» کار می‌کند و نتایج فقط با همان نام کاربری پیش‌فرض همان نصب ذخیره می‌شود.</div>
    </div>
    <div class="row" style="margin-top:12px">
      <a class="btn" href="__PREFIX__/local-client/">دانلود برنامهٔ ویندوز</a>
      <a class="btn" href="__PREFIX__/local-client/local_probe.py">اسکریپت خط فرمان</a>
      <a class="btn" href="__PREFIX__/">ورود مدیر به پنل</a>
    </div>
  </section>
</div>

<script>
(function(){
  const PREFIX = "__PREFIX__";
  const API = PREFIX + "/api/local/account";
  let probeToken = "";
  let userToken = "";
  let deviceId = localStorage.getItem("pg_device_id") || "";
  if (!deviceId) {
    const rand = (crypto && crypto.getRandomValues) ? Array.from(crypto.getRandomValues(new Uint8Array(6))).map(b => b.toString(16).padStart(2,"0")).join("") : String(Date.now()).slice(-10);
    deviceId = "phone-" + rand;
    localStorage.setItem("pg_device_id", deviceId);
  }
  userToken = localStorage.getItem("pg_user_token") || "";
  const $ = (id) => document.getElementById(id);
  function msg(id, text, kind) {
    const el = $(id); if (!el) return;
    el.textContent = text || "";
    el.className = "msg" + (kind ? " " + kind : "");
  }
  async function loadConfig() {
    if (probeToken) return;
    const res = await fetch(PREFIX + "/local-client/config.json", {cache:"no-store"});
    if (!res.ok) throw new Error("دریافت تنظیمات پنل ناموفق بود");
    const data = await res.json();
    probeToken = data.probe_token || "";
  }
  async function call(path, opts) {
    opts = opts || {};
    await loadConfig();
    const headers = {"X-Probe-Token": probeToken};
    if (userToken) headers["X-User-Token"] = userToken;
    if (opts.body !== undefined) { headers["Content-Type"] = "application/json"; headers["X-Requested-With"] = "proxgate-panel"; }
    const res = await fetch(API + path, {method: opts.method || (opts.body !== undefined ? "POST" : "GET"),
      headers, body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined, cache: "no-store"});
    let data = {};
    try { data = await res.json(); } catch (e) { data = {}; }
    if (!res.ok || data.ok === false) {
      throw new Error(data.error || ("HTTP " + res.status));
    }
    return data;
  }
  function networkLabel(n) { return ({wifi:"وای‌فای", irancell:"ایرانسل", mci:"همراه اول", other:"سایر"})[n] || n || "—"; }
  function esc(v) { return String(v === null || v === undefined ? "" : v).replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c])); }
  function num(v) { try { return Number(v || 0).toLocaleString("fa-IR"); } catch (e) { return String(v || 0); } }
  function deviceInfo() {
    return {device_id: deviceId, device_name: ($("deviceName").value || "").trim() || "گوشی", network: $("network").value || "wifi"};
  }
  function showLogged(data) {
    $("authCard").classList.add("hidden");
    $("accountCard").classList.remove("hidden");
    $("resultsCard").classList.remove("hidden");
    $("sessionBadge").textContent = "وارد شده";
    $("accountName").textContent = data.user ? data.user.username : "";
    $("accountMode").textContent = "حساب ثبت‌شده — همگام‌سازی فعال";
    renderDevices(data.devices || []);
  }
  function showGuest() {
    $("authCard").classList.remove("hidden");
    $("accountCard").classList.add("hidden");
    $("resultsCard").classList.add("hidden");
    $("sessionBadge").textContent = "خارج از حساب";
    $("btnLogout").classList.add("hidden");
  }
  function renderDevices(devices) {
    const box = $("devicesBox"); box.innerHTML = "";
    if (!devices.length) { box.textContent = "هنوز دستگاهی ثبت نشده است."; return; }
    for (const d of devices) {
      const row = document.createElement("div"); row.className = "device";
      const left = document.createElement("span");
      left.innerHTML = "<b>" + esc(d.device_name || d.device_id) + "</b> <span class='mono muted'>" + esc(d.device_id) + "</span>";
      const right = document.createElement("span"); right.className = "muted";
      const nets = (d.networks || []).map(networkLabel).join("، ");
      right.textContent = (nets ? "شبکه‌ها: " + nets + " • " : "") + (d.last_seen_at ? "آخرین فعالیت: " + esc(d.last_seen_at) : "");
      row.appendChild(left); row.appendChild(right); box.appendChild(row);
    }
  }
  async function refreshAccount() {
    if (!userToken) { showGuest(); return; }
    try {
      const me = await call("/me");
      $("btnLogout").classList.remove("hidden");
      showLogged({user: me.user, devices: me.devices || []});
      await loadResults();
    } catch (e) {
      userToken = ""; localStorage.removeItem("pg_user_token"); localStorage.removeItem("pg_username");
      showGuest(); msg("authMsg", "نشست منقضی شده است؛ دوباره وارد شوید.", "bad");
    }
  }
  async function doAuth(path, okText) {
    const info = deviceInfo();
    msg("authMsg", "در حال ارتباط با سرور…");
    try {
      const data = await call(path, {body: {username: $("username").value.trim(), password: $("password").value, device_id: deviceId, device_name: info.device_name, network: info.network}});
      userToken = data.token || ""; localStorage.setItem("pg_user_token", userToken);
      localStorage.setItem("pg_username", (data.user || {}).username || $("username").value.trim());
      $("password").value = "";
      msg("authMsg", okText, "ok");
      if (data.device && data.device.device_name) localStorage.setItem("pg_device_name", data.device.device_name);
      await refreshAccount();
    } catch (e) { msg("authMsg", e.message || String(e), "bad"); }
  }
  $("btnLogin").addEventListener("click", () => doAuth("/login", "ورود موفق بود."));
  $("btnRegister").addEventListener("click", () => doAuth("/register", "حساب ساخته شد و همگام‌سازی فعال است."));
  $("btnCheck").addEventListener("click", async () => {
    try {
      await loadConfig();
      const res = await fetch(API + "/available?username=" + encodeURIComponent($("username").value.trim()), {headers: {"X-Probe-Token": probeToken}, cache:"no-store"});
      const data = await res.json();
      if (data.error) { msg("authMsg", data.error, "bad"); return; }
      msg("authMsg", data.available ? "این نام کاربری آزاد است و در دیتابیس تکراری نیست." : "این نام کاربری قبلاً ثبت شده است؛ نام دیگری انتخاب کنید یا وارد شوید.", data.available ? "ok" : "bad");
    } catch (e) { msg("authMsg", e.message || String(e), "bad"); }
  });
  $("btnLogout").addEventListener("click", async () => {
    try { await call("/logout", {body: {}}); } catch (e) {}
    userToken = ""; localStorage.removeItem("pg_user_token"); localStorage.removeItem("pg_username");
    showGuest(); msg("authMsg", "از حساب خارج شدید.", "ok");
  });
  $("btnRenameDevice").addEventListener("click", async () => {
    const name = ($("newDeviceName").value || "").trim();
    if (!name) { msg("accountMsg", "نام جدید دستگاه را وارد کنید.", "bad"); return; }
    try {
      const data = await call("/device/rename", {body: {device_id: deviceId, device_name: name}});
      msg("accountMsg", "نام دستگاه ذخیره شد.", "ok");
      renderDevices(data.devices || []);
      $("newDeviceName").value = "";
    } catch (e) { msg("accountMsg", e.message || String(e), "bad"); }
  });
  async function loadResults() {
    const net = $("filterNetwork").value || "";
    msg("resultsMsg", "در حال دریافت لیست همگام‌شده…");
    try {
      const data = await call("/results?only=success" + (net ? "&network=" + encodeURIComponent(net) : ""));
      const results = data.results || [];
      const summary = data.summary || {};
      $("summaryRow").innerHTML = "";
      for (const [label, val] of [["تست‌شده", summary.tested], ["سالم", summary.ok], ["متصل", summary.connected], ["پایدار", summary.stable || 0], ["خوب", summary.good || 0], ["سریع", summary.fast], ["گوگل", summary.google], ["جمینای", summary.gemini]]) {
        const s = document.createElement("span"); s.className = "stat";
        s.innerHTML = esc(label) + ": <b>" + esc(num(val || 0)) + "</b>"; $("summaryRow").appendChild(s);
      }
      const table = $("resultsTable"); table.innerHTML = "<thead><tr><th>#</th><th>تگ</th><th>سرور</th><th>شبکه</th><th>پینگ</th><th>سرعت</th><th>کشور</th><th>وضعیت</th><th>دستگاه</th></tr></thead>";
      const tb = document.createElement("tbody");
      results.forEach((r, idx) => {
        const tr = document.createElement("tr");
        const bad = !r.ok;
        tr.innerHTML = "<td>" + esc(num(idx + 1)) + "</td><td class='mono'>" + esc(r.tag || "") + "</td><td class='mono'>" + esc((r.server || "") + (r.port ? ":" + r.port : "")) + "</td><td>" + esc(networkLabel(r.network)) + "</td><td>" + (r.latency_ms != null ? esc(Math.round(r.latency_ms)) + " ms" : "—") + "</td><td>" + (r.speed_mbps != null ? esc(Number(r.speed_mbps).toFixed(2)) + " Mbps" : "—") + "</td><td>" + esc(r.country || "—") + "</td><td class='" + (bad ? "bad" : "ok") + "'>" + (bad ? "ناموفق" : "سالم") + "</td><td>" + esc(r.device_name || r.client || "—") + "</td>";
        tb.appendChild(tr);
      });
      table.appendChild(tb);
      if (!results.length) $("resultsTable").innerHTML = "<tbody><tr><td class='muted'>هنوز کانفیگ موفقی در این حساب ثبت نشده است. یک تست روی کامپیوتر یا گوشی اجرا کنید.</td></tr></tbody>";
      msg("resultsMsg", (data.profile ? "پروفایل: " + data.profile + " • " : "") + num(results.length) + " کانفیگ موفق همگام‌شده", "ok");
    } catch (e) { msg("resultsMsg", e.message || String(e), "bad"); }
  }
  async function exportCats(category) {
    try {
      const net = $("filterNetwork").value || "";
      const data = await call("/export?format=base64&category=" + encodeURIComponent(category) + (net ? "&network=" + encodeURIComponent(net) : ""));
      const blob = new Blob([data.content || ""], {type: "text/plain;charset=utf-8"});
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a"); a.href = url;
      a.download = "proxgate-account-" + category + "-sub.txt";
      document.body.appendChild(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1500);
      msg("resultsMsg", "خروجی " + category + " آماده شد (" + num(data.count || 0) + " کانفیگ).", "ok");
    } catch (e) { msg("resultsMsg", e.message || String(e), "bad"); }
  }
  $("btnExport").addEventListener("click", () => exportCats("connected"));
  $("btnExportFast").addEventListener("click", () => exportCats("fast"));
  $("btnReloadResults").addEventListener("click", loadResults);
  $("filterNetwork").addEventListener("change", loadResults);
  $("btnLogout").classList.add("hidden");
  const savedName = localStorage.getItem("pg_username") || "";
  if (savedName) $("username").value = savedName;
  const savedDeviceName = localStorage.getItem("pg_device_name") || "";
  if (savedDeviceName) $("deviceName").value = savedDeviceName;
  refreshAccount();
})();
</script>
</body>
</html>
"""
