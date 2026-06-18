"""
FIM Web Dashboard
-----------------
Real-time dashboard with SSE push, severity counters, bar chart, and event log.
Run with --dashboard flag: python fim.py watch <dir> --dashboard
Then open http://localhost:5000
"""

import json
import queue
import threading
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from core.engine import Database

try:
    from flask import Flask, Response, jsonify, render_template_string, stream_with_context
except ImportError:
    print("[!] Flask not installed. Run: pip install flask")
    sys.exit(1)

app = Flask(__name__)
db  = Database()

_clients: list[queue.Queue] = []
_clients_lock = threading.Lock()


def broadcast(event: dict):
    data = json.dumps(event)
    with _clients_lock:
        dead = []
        for q in _clients:
            try:
                q.put_nowait(data)
            except queue.Full:
                dead.append(q)
        for q in dead:
            _clients.remove(q)


DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>FIM Dashboard</title>
<style>
  :root{
    --bg:#0d1117;--surface:#161b22;--border:#30363d;
    --text:#e6edf3;--muted:#8b949e;
    --crit:#ff4444;--high:#ff8c00;--med:#ffd700;--low:#3fb950;
    --accent:#58a6ff;
  }
  *{box-sizing:border-box;margin:0;padding:0}
  body{background:var(--bg);color:var(--text);font-family:'Courier New',monospace;min-height:100vh}
  header{background:var(--surface);border-bottom:1px solid var(--border);
         padding:16px 24px;display:flex;align-items:center;gap:12px}
  header .logo{font-size:1.3rem;font-weight:700;letter-spacing:2px;color:var(--accent)}
  header .status{margin-left:auto;display:flex;align-items:center;gap:8px;
                 font-size:.8rem;color:var(--muted)}
  .dot{width:8px;height:8px;border-radius:50%;background:var(--low);animation:pulse 2s infinite}
  @keyframes pulse{0%,100%{opacity:1}50%{opacity:.4}}

  /* Stat cards */
  .grid{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;padding:20px 24px}
  .card{background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:16px}
  .card .label{font-size:.7rem;text-transform:uppercase;letter-spacing:1px;color:var(--muted)}
  .card .value{font-size:2rem;font-weight:700;margin-top:4px}
  .card.crit .value{color:var(--crit)}
  .card.high .value{color:var(--high)}
  .card.med  .value{color:var(--med)}
  .card.low  .value{color:var(--low)}

  /* Two-column layout */
  .main{display:grid;grid-template-columns:1fr 340px;gap:16px;padding:0 24px 24px}

  /* Event log */
  .section h2{font-size:.8rem;text-transform:uppercase;letter-spacing:2px;
               color:var(--muted);margin-bottom:12px;border-bottom:1px solid var(--border);padding-bottom:8px}
  .log{background:var(--surface);border:1px solid var(--border);border-radius:8px;
       max-height:440px;overflow-y:auto}
  .event{display:flex;gap:12px;padding:10px 14px;border-bottom:1px solid var(--border);
         align-items:flex-start;transition:background .2s}
  .event:hover{background:#1c2128}
  .event:last-child{border-bottom:none}
  .sev{min-width:70px;font-size:.7rem;font-weight:700;text-align:center;
       padding:2px 6px;border-radius:4px;margin-top:2px}
  .sev.CRITICAL{background:#ff44441a;color:var(--crit);border:1px solid var(--crit)}
  .sev.HIGH    {background:#ff8c001a;color:var(--high);border:1px solid var(--high)}
  .sev.MEDIUM  {background:#ffd7001a;color:var(--med); border:1px solid var(--med)}
  .sev.LOW     {background:#3fb9501a;color:var(--low); border:1px solid var(--low)}
  .etype{min-width:80px;font-size:.75rem;font-weight:600;color:var(--accent)}
  .filepath{font-size:.82rem;word-break:break-all;flex:1}
  .time{font-size:.7rem;color:var(--muted);white-space:nowrap}
  .flash{animation:flash .6s ease-out}
  @keyframes flash{0%{background:#58a6ff22}100%{background:transparent}}
  .empty{padding:40px;text-align:center;color:var(--muted);font-size:.85rem}

  /* Bar chart */
  .chart-panel{background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:20px}
  .chart-panel h2{font-size:.8rem;text-transform:uppercase;letter-spacing:2px;
                  color:var(--muted);margin-bottom:20px;border-bottom:1px solid var(--border);padding-bottom:8px}
  .bar-row{display:flex;align-items:center;gap:10px;margin-bottom:14px}
  .bar-label{font-size:.72rem;width:64px;text-align:right}
  .bar-track{flex:1;background:#21262d;border-radius:4px;height:18px;overflow:hidden}
  .bar-fill{height:100%;border-radius:4px;transition:width .5s ease;min-width:2px}
  .bar-fill.CRITICAL{background:var(--crit)}
  .bar-fill.HIGH    {background:var(--high)}
  .bar-fill.MEDIUM  {background:var(--med)}
  .bar-fill.LOW     {background:var(--low)}
  .bar-count{font-size:.75rem;color:var(--muted);width:28px}

  /* Event type mini chart */
  .type-row{display:flex;gap:8px;margin-top:24px}
  .type-box{flex:1;background:#21262d;border-radius:6px;padding:10px;text-align:center}
  .type-box .tv{font-size:1.4rem;font-weight:700}
  .type-box .tl{font-size:.65rem;color:var(--muted);margin-top:2px}
  .type-box.added   .tv{color:var(--low)}
  .type-box.modified .tv{color:var(--med)}
  .type-box.deleted  .tv{color:var(--crit)}
</style>
</head>
<body>
<header>
  <div class="logo">⬡ FIM</div>
  <span style="color:var(--muted);font-size:.8rem">File Integrity Monitor — Advanced</span>
  <div class="status">
    <div class="dot" id="dot"></div>
    <span id="conn-status">Connecting...</span>
  </div>
</header>

<div class="grid">
  <div class="card crit"><div class="label">Critical</div><div class="value" id="c-crit">0</div></div>
  <div class="card high"><div class="label">High</div><div class="value" id="c-high">0</div></div>
  <div class="card med" ><div class="label">Medium</div><div class="value" id="c-med">0</div></div>
  <div class="card low" ><div class="label">Low</div><div class="value" id="c-low">0</div></div>
</div>

<div class="main">
  <div class="section">
    <h2>Live Event Log</h2>
    <div class="log" id="log">
      <div class="empty" id="empty-msg">Waiting for events...</div>
    </div>
  </div>

  <div>
    <div class="chart-panel">
      <h2>Severity Distribution</h2>
      <div class="bar-row">
        <span class="bar-label" style="color:var(--crit)">CRITICAL</span>
        <div class="bar-track"><div class="bar-fill CRITICAL" id="bar-crit" style="width:0%"></div></div>
        <span class="bar-count" id="bc-crit">0</span>
      </div>
      <div class="bar-row">
        <span class="bar-label" style="color:var(--high)">HIGH</span>
        <div class="bar-track"><div class="bar-fill HIGH" id="bar-high" style="width:0%"></div></div>
        <span class="bar-count" id="bc-high">0</span>
      </div>
      <div class="bar-row">
        <span class="bar-label" style="color:var(--med)">MEDIUM</span>
        <div class="bar-track"><div class="bar-fill MEDIUM" id="bar-med" style="width:0%"></div></div>
        <span class="bar-count" id="bc-med">0</span>
      </div>
      <div class="bar-row">
        <span class="bar-label" style="color:var(--low)">LOW</span>
        <div class="bar-track"><div class="bar-fill LOW" id="bar-low" style="width:0%"></div></div>
        <span class="bar-count" id="bc-low">0</span>
      </div>

      <div class="type-row">
        <div class="type-box added">
          <div class="tv" id="t-added">0</div>
          <div class="tl">➕ ADDED</div>
        </div>
        <div class="type-box modified">
          <div class="tv" id="t-modified">0</div>
          <div class="tl">✏️ MODIFIED</div>
        </div>
        <div class="type-box deleted">
          <div class="tv" id="t-deleted">0</div>
          <div class="tl">🗑️ DELETED</div>
        </div>
      </div>
    </div>
  </div>
</div>

<script>
const counts = {CRITICAL:0,HIGH:0,MEDIUM:0,LOW:0};
const types  = {ADDED:0,MODIFIED:0,DELETED:0};
const sevIds = {CRITICAL:'c-crit',HIGH:'c-high',MEDIUM:'c-med',LOW:'c-low'};
const barIds = {CRITICAL:'bar-crit',HIGH:'bar-high',MEDIUM:'bar-med',LOW:'bar-low'};
const bcIds  = {CRITICAL:'bc-crit',HIGH:'bc-high',MEDIUM:'bc-med',LOW:'bc-low'};
const typeIds= {ADDED:'t-added',MODIFIED:'t-modified',DELETED:'t-deleted'};

function updateBars(){
  const total = counts.CRITICAL+counts.HIGH+counts.MEDIUM+counts.LOW||1;
  for(const sev of ['CRITICAL','HIGH','MEDIUM','LOW']){
    const pct = (counts[sev]/total*100).toFixed(1);
    document.getElementById(barIds[sev]).style.width = pct+'%';
    document.getElementById(bcIds[sev]).textContent  = counts[sev];
  }
}

function updateCounts(sev, etype){
  counts[sev]=(counts[sev]||0)+1;
  types[etype]=(types[etype]||0)+1;
  document.getElementById(sevIds[sev]).textContent = counts[sev];
  if(typeIds[etype]) document.getElementById(typeIds[etype]).textContent = types[etype];
  updateBars();
}

function addRow(ev){
  const log=document.getElementById('log');
  const empty=document.getElementById('empty-msg');
  if(empty) empty.remove();

  const icons={ADDED:'➕',MODIFIED:'✏️',DELETED:'🗑️'};
  const d=document.createElement('div');
  d.className='event flash';
  const t=ev.created_at?ev.created_at.replace('T',' ').split('.')[0]:'now';
  d.innerHTML=`
    <span class="sev ${ev.severity}">${ev.severity}</span>
    <span class="etype">${icons[ev.event_type]||''} ${ev.event_type}</span>
    <span class="filepath">${ev.filepath}</span>
    <span class="time">${t}</span>`;
  log.insertBefore(d,log.firstChild);
  updateCounts(ev.severity, ev.event_type);
}

// Load history
fetch('/api/events').then(r=>r.json()).then(data=>{
  data.slice().reverse().forEach(ev=>addRow(ev));
});

// SSE
const es=new EventSource('/stream');
es.onopen=()=>{
  document.getElementById('conn-status').textContent='Live';
  document.getElementById('dot').style.background='var(--low)';
};
es.onerror=()=>{
  document.getElementById('conn-status').textContent='Reconnecting...';
  document.getElementById('dot').style.background='var(--crit)';
};
es.onmessage=e=>{
  const ev=JSON.parse(e.data);
  addRow(ev);
};
</script>
</body>
</html>"""


@app.route("/")
def index():
    return render_template_string(DASHBOARD_HTML)

@app.route("/api/events")
def api_events():
    return jsonify(db.get_events(limit=100))

@app.route("/api/stats")
def api_stats():
    return jsonify(db.get_stats())

@app.route("/stream")
def stream():
    q: queue.Queue = queue.Queue(maxsize=100)
    with _clients_lock:
        _clients.append(q)

    def generate():
        try:
            while True:
                try:
                    data = q.get(timeout=30)
                    yield f"data: {data}\n\n"
                except queue.Empty:
                    yield ": heartbeat\n\n"
        finally:
            with _clients_lock:
                if q in _clients:
                    _clients.remove(q)

    return Response(
        stream_with_context(generate()),
        mimetype="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"}
    )


def run_dashboard(host="0.0.0.0", port=5000, debug=False):
    app.run(host=host, port=port, debug=debug, use_reloader=False, threaded=True)

if __name__ == "__main__":
    run_dashboard(debug=True)
