"""
MEMBER 4 : Interface & Visual Meter   (app.py)
Name : ______________________   USN : ______________
Job  : Show the verdict with a Green / Yellow / Red meter.
Run  : python app.py                      (type URLs one by one)
       python app.py -f urls.txt --chart  (bar chart in terminal)
       python app.py --web                (dashboard in browser)
       python app.py -f urls.txt --html report.html
"""
import sys, html, math, argparse, webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from scorer import scan

sys.stdout.reconfigure(encoding="utf-8")          # so ▰ ✔ ✖ show on Windows
COLOR = {"SAFE": "#22c55e", "SUSPICIOUS": "#eab308", "DANGEROUS": "#ef4444"}
ANSI = {"SAFE": "\033[92m", "SUSPICIOUS": "\033[93m", "DANGEROUS": "\033[91m"}
ICON = {"SAFE": "✔", "SUSPICIOUS": "▲", "DANGEROUS": "✖"}
ADVICE = {"SAFE": "No strong phishing signals found. Stay careful with unknown senders.",
          "SUSPICIOUS": "Do not enter passwords or OTPs. Verify the sender first.",
          "DANGEROUS": "Do not open this link. Report it and delete the message."}
EXAMPLES = ["https://www.google.com", "http://paypa1-secure-login.xyz/verify",
            "https://gooogle.com", "http://192.168.1.5:8080/login", "http://bit.ly/3xYz"]


# ---------------- terminal: the 2-line result ----------------
def show(r):
    c, end = (ANSI[r["verdict"]], "\033[0m") if sys.stdout.isatty() else ("", "")
    n = round(r["score"] / 10)
    print(f'{c}{ICON[r["verdict"]]} {r["verdict"]:<10} {r["score"]:>3}/100 {"▰" * n}{"▱" * (10 - n)}{end}  {r["host"][:38]}')
    names = " · ".join(f[0] for f in r["flags"][:3])
    more = f' (+{len(r["flags"]) - 3} more)' if len(r["flags"]) > 3 else ""
    print("  ↳ " + (names + more if names else "no suspicious signals found"))


def chart(r):
    for name, points, _, _ in r["flags"]:
        print(f"  {name:<20} {'█' * (points // 2)} +{points}")
    print()


# ---------------- web dashboard ----------------
CSS = """
body{margin:0;font-family:system-ui,sans-serif;background:#0b1220;color:#e6ecf8}
.wrap{max-width:900px;margin:auto;padding:20px 14px}
h1{text-align:center}h1 span{color:#2dd4bf}
form{display:flex;gap:8px}
input{flex:1;padding:12px;border-radius:10px;border:1px solid #2a3a5e;background:#0f1930;color:#fff}
button{padding:0 22px;border:0;border-radius:10px;background:#2dd4bf;font-weight:700}
.chips span{display:inline-block;margin:8px 6px 14px 0;padding:5px 10px;border-radius:16px;background:#12203d;font-size:12px;cursor:pointer}
.card{background:#111b33;border:1px solid #22345c;border-radius:16px;padding:18px;margin-bottom:16px}
.top{display:flex;flex-wrap:wrap;gap:20px;align-items:center}.top>div{flex:1;min-width:240px}
.big{font-size:44px;font-weight:800}.big small{font-size:16px;color:#8b97b3}
.pill{border:1px solid;border-radius:20px;padding:4px 14px;font-weight:700}
.url{font-family:monospace;font-size:13px;word-break:break-all;background:#0b1429;padding:10px;border-radius:8px}
.stats{display:grid;grid-template-columns:1fr 1fr;gap:8px;margin:12px 0}
.stats div{background:#0d1730;padding:8px 10px;border-radius:10px;font-weight:700}
.stats i{display:block;font-size:11px;color:#7f8db0;font-style:normal}
.advice{border-left:4px solid;padding:8px 12px;background:#ffffff0d}
h3{font-size:14px;color:#b7c4e4;text-transform:uppercase}
h3 i{display:inline-block;width:10px;height:10px;margin:0 4px 0 12px}
.row{display:grid;grid-template-columns:minmax(110px,200px) 1fr 40px;gap:10px;align-items:center;margin:8px 0}
.track{height:12px;background:#0b1429;border-radius:6px;overflow:hidden}.track div{height:100%;animation:grow 1s}
.stack{display:flex;height:26px;border-radius:8px;overflow:hidden}
.stack div{text-align:center;color:#04111f;font-weight:700;animation:grow 1s}
.Structure{background:#22d3ee}.Brand{background:#c084fc}
ul{padding:0}li{list-style:none;background:#0d1730;padding:8px 12px;margin:6px 0;border-radius:8px}
table{width:100%}td{padding:6px;border-top:1px solid #1b2a4d}
@keyframes grow{from{width:0}}@keyframes sweep{from{transform:rotate(-90deg)}}
"""


def gauge(score):
    """Half-circle meter: green / yellow / red zones + a needle."""
    arc, length = "M20 110 A90 90 0 0 1 200 110", math.pi * 90
    zones = "".join(f'<path d="{arc}" fill="none" stroke="{c}" stroke-width="18" '
                    f'stroke-dasharray="{(b - a) * length:.0f} {length:.0f}" stroke-dashoffset="{-a * length:.0f}"/>'
                    for a, b, c in [(0, .3, "#22c55e"), (.3, .6, "#eab308"), (.6, 1, "#ef4444")])
    return (f'<svg viewBox="0 0 220 125" width="260">{zones}'
            f'<g style="transform-origin:110px 110px;transform:rotate({score * 1.8 - 90}deg);animation:sweep 1.2s">'
            f'<line x1="110" y1="110" x2="110" y2="34" stroke="#fff" stroke-width="4"/></g>'
            f'<circle cx="110" cy="110" r="8" fill="#fff"/></svg>')


def card(r):
    col, e = COLOR[r["verdict"]], html.escape
    bars = "".join(f'<div class="row"><span>{e(n)}</span><div class="track"><div class="{c}" '
                   f'style="width:{min(100, p * 100 // 30)}%"></div></div><b>+{p}</b></div>'
                   for n, p, _, c in r["flags"]) or "<p>✔ No red flags found</p>"
    cats = {}
    for _, p, _, c in r["flags"]:
        cats[c] = cats.get(c, 0) + p
    stack = "".join(f'<div class="{c}" style="width:{p * 100 // r["total"]}%">{p}</div>' for c, p in cats.items())
    reasons = "".join(f"<li>{e(t)}</li>" for t in r["reasons"]) or "<li>Nothing suspicious detected</li>"
    return f"""
<div class="card"><div class="top">
 <div style="text-align:center">{gauge(r['score'])}
  <div class="big" style="color:{col}">{r['score']}<small>/100</small></div>
  <span class="pill" style="color:{col}">{ICON[r['verdict']]} {r['verdict']}</span></div>
 <div><div class="url">{e(r['url'])}</div>
  <div class="stats"><div><i>Protocol</i>{r['protocol'] or '-'}</div><div><i>Domain</i>{e(r['domain'] or r['host'])}</div>
   <div><i>Red flags</i>{len(r['flags'])}</div><div><i>Total points</i>{r['total']}</div></div>
  <p class="advice" style="border-color:{col}">💡 {ADVICE[r['verdict']]}</p></div></div></div>
<div class="card"><h3>Risk factors <i class="Structure"></i>Structure <i class="Brand"></i>Brand</h3>{bars}</div>
<div class="card"><h3>Where the risk comes from</h3><div class="stack">{stack}</div></div>
<div class="card"><h3>Why it was flagged</h3><ul>{reasons}</ul></div>"""


def page(results, detail=1, form=True):
    chips = "".join(f"<span onclick=\"document.getElementById('u').value=this.innerText\">{x}</span>" for x in EXAMPLES)
    top = (f'<form method="post"><input id="u" name="url" placeholder="Paste a link to check..." required>'
           f'<button>Scan</button></form><div class="chips">{chips}</div>') if form else ""
    body = "".join(card(r) for r in results[:detail]) or '<div class="card">Paste a link above to see its risk meter.</div>'
    rows = "".join(f'<tr><td>{html.escape(r["url"][:60])}</td><td style="color:{COLOR[r["verdict"]]}">'
                   f'{r["score"]} {r["verdict"]}</td></tr>' for r in results)
    hist = f'<div class="card"><h3>Scan history</h3><table>{rows}</table></div>' if len(results) > 1 else ""
    return (f'<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            f'<title>PhishGuard</title><style>{CSS}</style><div class="wrap"><h1>🛡️ Phish<span>Guard</span></h1>'
            f'{top}{body}{hist}</div>')


HISTORY = []                                       # latest scan first


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):                              # show the page
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(page(HISTORY).encode())

    def do_POST(self):                             # a link was submitted
        data = parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())
        HISTORY.insert(0, scan(data["url"][0]))
        self.send_response(303)
        self.send_header("Location", "/")
        self.end_headers()

    def log_message(self, *args):
        pass


# ---------------- main ----------------
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("urls", nargs="*")
    ap.add_argument("-f", "--file", help="text file, one URL per line")
    ap.add_argument("--web", action="store_true", help="open dashboard in browser")
    ap.add_argument("--chart", action="store_true", help="bar chart in terminal")
    ap.add_argument("--html", help="save a visual HTML report")
    a = ap.parse_args()

    urls = list(a.urls)
    if a.file:
        urls += [l.strip() for l in open(a.file, encoding="utf-8") if l.strip() and not l.startswith("#")]

    if a.web:
        HISTORY[:] = [scan(u) for u in reversed(urls)]
        print("Dashboard running at http://127.0.0.1:8000  (Ctrl+C to stop)")
        webbrowser.open("http://127.0.0.1:8000")
        try:
            HTTPServer(("127.0.0.1", 8000), Handler).serve_forever()
        except KeyboardInterrupt:
            pass
        return

    results = []

    def run(u):
        results.append(scan(u))
        show(results[-1])
        if a.chart:
            chart(results[-1])

    if urls:
        for u in urls:
            run(u)
        if len(results) > 1:
            print(f"\n{len(results)} scanned | " + " | ".join(
                f"{v} {sum(r['verdict'] == v for r in results)}" for v in COLOR))
    else:
        print("PhishGuard - type a URL ('q' to quit)")
        while (u := input("URL> ").strip()) != "q":
            if u:
                run(u)

    if a.html and results:
        open(a.html, "w", encoding="utf-8").write(page(results, len(results), form=False))
        print("HTML report saved:", a.html)


if __name__ == "__main__":
    main()
