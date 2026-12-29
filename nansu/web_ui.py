"""Offline interactive Retro Numbers-Station Cipher Studio HTML generator for nansu-broadcast."""

from __future__ import annotations

from pathlib import Path

HTML_STUDIO = """<!doctype html>
<html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>난수방송 암호 스튜디오 (nansu-broadcast)</title>
<style>
:root{--bg:#0a0f14;--sf:#111920;--line:#223340;--ink:#d8f5e3;--mute:#78a391;--acc:#22c55e;--warn:#f59e0b}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.55 ui-monospace,Consolas,'Noto Sans KR',monospace}
main{max-width:860px;margin:0 auto;padding:28px 20px 64px}.card{background:var(--sf);border:1px solid var(--line);border-radius:12px;padding:18px 20px;margin-bottom:14px}
h1{margin:0 0 6px;font-size:20px;color:var(--acc)}label{display:block;font-size:12px;color:var(--mute);margin:10px 0 4px}
input,textarea{width:100%;background:#070b0f;color:var(--ink);border:1px solid var(--line);border-radius:8px;padding:9px 11px;font:14px ui-monospace,monospace}
.row{display:flex;gap:8px;margin-top:12px;flex-wrap:wrap}button{background:var(--acc);color:#04120a;border:none;border-radius:8px;padding:8px 14px;font-weight:700;cursor:pointer}
button.sec{background:transparent;color:var(--ink);border:1px solid var(--line)}pre{background:#070b0f;border:1px solid var(--line);padding:12px;border-radius:8px;white-space:pre-wrap;color:var(--warn)}
</style></head><body><main>
<section class="card"><h1>난수방송 암호 스튜디오 (교육·취미용)</h1><p style="color:var(--mute);margin:0">사슬덧셈 키 생성 · Mod-10 일회용 난수표(OTP) 5자리 군 암호화/복호화</p>
<label>시드 숫자 (5자리 이상)</label><input id="seed" value="31415" />
<label>숫자 평문 또는 암호문</label><textarea id="inp" rows="3">01234 56789 24680</textarea>
<div class="row"><button id="enc">암호화 (Mod-10 +)</button><button id="dec" class="sec">복호화 (Mod-10 -)</button></div>
<label>5자리 난수 군 출력</label><pre id="out">-</pre></section></main>
<script>
const digits = s => s.replace(/[^0-9]/g, '').split('').map(Number);
const chain = (seed, n) => {
  const buf = seed.slice();
  const out = [];
  const off = seed.length > 1 ? 1 : 0;
  for (let i = 0; i < n; i++) {
    const d = (buf[i] + buf[i + off]) % 10;
    buf.push(d);
    out.push(d);
  }
  return out;
};
const fmt5 = a => a.join('').replace(/(.{5})/g, '$1 ').trim();
function run(sign) {
  const s = digits(document.getElementById('seed').value);
  const p = digits(document.getElementById('inp').value);
  if (!s.length || !p.length) return;
  const k = chain(s, p.length);
  const r = p.map((d, i) => (d + sign * k[i] + 10) % 10);
  document.getElementById('out').textContent = fmt5(r);
}
document.getElementById('enc').onclick = () => run(1);
document.getElementById('dec').onclick = () => run(-1);
run(1);
</script></body></html>
"""


def write_studio_html(output: str | Path) -> Path:
    p = Path(output)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(HTML_STUDIO, encoding="utf-8")
    return p
