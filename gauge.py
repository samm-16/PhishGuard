"""Animated semicircular risk gauge (pure HTML/SVG/JS, rendered with components.html)."""
from __future__ import annotations

ARC_LENGTH = 314.16  # half-circumference for r = 100


def score_color(score: int) -> str:
    return "#22c55e" if score < 30 else "#f59e0b" if score < 60 else "#ef4444"


_TEMPLATE = """<!doctype html><html><head><meta charset="utf-8"><style>
html,body{margin:0;background:transparent;font-family:'Source Sans Pro',system-ui,-apple-system,Segoe UI,sans-serif}
.wrap{display:flex;flex-direction:column;align-items:center;justify-content:center;height:100%}
svg{width:100%;max-width:340px;overflow:visible}
.track{fill:none;stroke:rgba(148,163,184,.25);stroke-width:18;stroke-linecap:round}
.bar{fill:none;stroke:__COLOR__;stroke-width:18;stroke-linecap:round;
  stroke-dasharray:__ARC__;stroke-dashoffset:__ARC__;
  transition:stroke-dashoffset 1.4s cubic-bezier(.22,.8,.2,1);
  filter:drop-shadow(0 0 6px __COLOR__88)}
.num{font-size:46px;font-weight:800;fill:__COLOR__}
.of{font-size:13px;fill:#94a3b8}
.tick{font-size:11px;fill:#94a3b8}
.verdict{margin-top:6px;font-size:17px;font-weight:700;color:__COLOR__;letter-spacing:.3px}
</style></head><body><div class="wrap">
<svg viewBox="0 0 240 150" role="img" aria-label="Risk score __SCORE__ out of 100">
<path class="track" d="M 20 130 A 100 100 0 0 1 220 130"/>
<path id="bar" class="bar" d="M 20 130 A 100 100 0 0 1 220 130"/>
<text id="num" class="num" x="120" y="112" text-anchor="middle">0</text>
<text class="of" x="120" y="132" text-anchor="middle">RISK SCORE / 100</text>
<text class="tick" x="20" y="148" text-anchor="middle">0</text>
<text class="tick" x="220" y="148" text-anchor="middle">100</text>
</svg><div class="verdict">__VERDICT__</div></div>
<script>
var target=__SCORE__, arc=__ARC__, bar=document.getElementById('bar'), num=document.getElementById('num');
setTimeout(function(){bar.style.strokeDashoffset=arc*(1-target/100);},80);
var t0=null, dur=1400;
function ease(x){return 1-Math.pow(1-x,3)}
function step(ts){if(!t0)t0=ts;var p=Math.min((ts-t0)/dur,1);num.textContent=Math.round(target*ease(p));if(p<1)requestAnimationFrame(step);}
requestAnimationFrame(step);
</script></body></html>"""


def gauge_html(score: int, verdict: str) -> str:
    score = max(0, min(100, int(score)))
    safe_verdict = verdict.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return (_TEMPLATE.replace("__SCORE__", str(score))
            .replace("__ARC__", str(ARC_LENGTH))
            .replace("__COLOR__", score_color(score))
            .replace("__VERDICT__", safe_verdict))
