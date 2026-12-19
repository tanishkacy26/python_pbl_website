import html
import math
import streamlit as st
from scorer import scan

# ---------------- Configuration & Constants ----------------
st.set_page_config(page_title="PhishGuard", page_icon="🛡️", layout="centered")

COLOR = {"SAFE": "#22c55e", "SUSPICIOUS": "#eab308", "DANGEROUS": "#ef4444"}
ICON = {"SAFE": "✔", "SUSPICIOUS": "▲", "DANGEROUS": "✖"}
ADVICE = {
    "SAFE": (
        "No strong phishing signals found. Stay careful with unknown senders."
    ),
    "SUSPICIOUS": (
        "Do not enter passwords or OTPs. Verify the sender first."
    ),
    "DANGEROUS": "Do not open this link. Report it and delete the message.",
}
EXAMPLES = [
    "https://www.google.com",
    "http://paypa1-secure-login.xyz/verify",
    "https://gooogle.com",
    "http://192.168.1.5:8080/login",
    "http://bit.ly/3xYz",
]


# ---------------- Helper Functions ----------------
def gauge_svg(score):
  """Half-circle meter: green / yellow / red zones + a needle."""
  arc, length = "M20 110 A90 90 0 0 1 200 110", math.pi * 90
  zones = "".join(
      f'<path d="{arc}" fill="none" stroke="{c}" stroke-width="18" '
      f'stroke-dasharray="{(b - a) * length:.0f} {length:.0f}"'
      f' stroke-dashoffset="{-a * length:.0f}"/>'
      for a, b, c in [(0, 0.3, "#22c55e"), (0.3, 0.6, "#eab308"), (0.6, 1, "#ef4444")]
  )
  return (
      f'<svg viewBox="0 0 220 125" width="260">{zones}'
      '<g style="transform-origin:110px 110px;'
      f'transform:rotate({score * 1.8 - 90}deg)">'
      '<line x1="110" y1="110" x2="110" y2="34" stroke="#ffffff"'
      ' stroke-width="4"/></g>'
      '<circle cx="110" cy="110" r="8" fill="#ffffff"/></svg>'
  )


# ---------------- Session State (Scan History) ----------------
if "history" not in st.session_state:
  st.session_state.history = []
if "url_input" not in st.session_state:
  st.session_state.url_input = ""

# ---------------- Main UI ----------------
st.markdown(
    "<h1 style='text-align: center;'>🛡️ Phish<span"
    " style='color:#2dd4bf;'>Guard</span></h1>",
    unsafe_allow_html=True,
)
st.caption("Paste a link below to inspect its phishing risk score.")

# Input form
with st.form("scan_form", clear_on_submit=False):
  col1, col2 = st.columns([4, 1])
  with col1:
    url = st.text_input(
        "URL",
        value=st.session_state.url_input,
        placeholder="Paste a link to check...",
        label_visibility="collapsed",
    )
  with col2:
    submitted = st.form_submit_button("Scan", use_container_width=True)

# Quick example chips
st.write("**Try an example:**")
chip_cols = st.columns(len(EXAMPLES))
for i, ex in enumerate(EXAMPLES):
  if chip_cols[i].button(
      ex.replace("https://", "").replace("http://", "")[:14] + "...",
      key=f"ex_{i}",
      help=ex,
  ):
    st.session_state.url_input = ex
    st.session_state.history.insert(0, scan(ex))
    st.rerun()

# Run scan when form is submitted
if submitted and url.strip():
  st.session_state.url_input = url.strip()
  st.session_state.history.insert(0, scan(url.strip()))

st.divider()

# ---------------- Display Latest Result ----------------
if st.session_state.history:
  r = st.session_state.history[0]
  col = COLOR[r["verdict"]]

  # Top Verdict Card
  left, right = st.columns([1, 1.3])
  with left:
    st.markdown(
        f"""
            <div style="text-align:center;">
                {gauge_svg(r['score'])}
                <div style="font-size:42px;font-weight:800;color:{col};line-height:1;">
                    {r['score']}<small style="font-size:16px;color:#8b97b3;">/100</small>
                </div>
                <span style="display:inline-block;margin-top:8px;border:1px solid {col};border-radius:20px;padding:4px 14px;font-weight:700;color:{col};">
                    {ICON[r['verdict']]} {r['verdict']}
                </span>
            </div>
            """,
        unsafe_allow_html=True,
    )

  with right:
    st.code(r["url"], language=None)
    m1, m2 = st.columns(2)
    m1.metric("Protocol", r["protocol"] or "-")
    m2.metric("Domain", r["domain"] or r["host"])
    m3, m4 = st.columns(2)
    m3.metric("Red flags", len(r["flags"]))
    m4.metric("Total points", r["total"])
    st.info(f"💡 {ADVICE[r['verdict']]}")

  # Risk Factors Breakdown
  st.subheader("Risk factors")
  if r["flags"]:
    for name, points, _, category in r["flags"]:
      bar_color = "#22d3ee" if category == "Structure" else "#c084fc"
      width = min(100, points * 100 // 30)
      st.markdown(
          f"""
                <div style="display:grid;grid-template-columns:180px 1fr 45px;gap:10px;align-items:center;margin:6px 0;">
                    <span>{html.escape(name)} <small style="color:{bar_color};">({category})</small></span>
                    <div style="height:12px;background:#0b1429;border-radius:6px;overflow:hidden;">
                        <div style="height:100%;width:{width}%;background:{bar_color};border-radius:6px;"></div>
                    </div>
                    <b>+{points}</b>
                </div>
                """,
          unsafe_allow_html=True,
      )
  else:
    st.success("✔ No red flags found")

  # Why it was flagged
  st.subheader("Why it was flagged")
  if r["reasons"]:
    for reason in r["reasons"]:
      st.write(f"- {reason}")
  else:
    st.write("- Nothing suspicious detected")

  # Scan History Table
  if len(st.session_state.history) > 1:
    st.divider()
    st.subheader("Scan history")
    history_data = [
        {
            "URL": item["url"][:60],
            "Score": item["score"],
            "Verdict": item["verdict"],
        }
        for item in st.session_state.history
    ]
    st.dataframe(history_data, use_container_width=True, hide_index=True)
else:
  st.info("Paste a link above or click an example to see its risk meter.")
```[cite: 1]

---

### 3. Your exact `requirements.txt`

Since all 4 of your friend's files only use Python's built-in standard library (`math`, `re`, `difflib`, `urllib.parse`), your `requirements.txt` only needs **one single line**[cite: 1, 2, 3, 4]:

```text
streamlit
