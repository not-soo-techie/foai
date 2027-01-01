"""Builds the public class-page site. Runs on GitHub (workflow publish.yml) every 15 minutes, and locally for tests.
  PAGE_KEY=... python build.py OUT_DIR            NOW=2027-01-11T20:05+05:30 to test another moment
Every page is stored encrypted in enc/NAME.json (password: PAGE_KEY), so the public repository shows no content.
A page whose time in release.json has come is written out in full at its usual address (/lec05, /w03);
before that the address shows only "opens on ...". /preview/NAME asks for the instructors' password and opens any page."""
import base64, datetime as dt, html, json, os, re, sys
from pathlib import Path
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

IST = dt.timezone(dt.timedelta(hours=5, minutes=30))
ROOT = Path(__file__).resolve().parent
STYLE = ("body{font:18px/1.6 Arial,sans-serif;max-width:700px;margin:40px auto;padding:0 20px;color:#111;background:#fff}"
         "h1{color:#174374;line-height:1.25}a{color:#174374}li{margin:12px 0}input,button{font:inherit;padding:10px 14px}"
         "button{background:#174374;color:#fff;border:0;border-radius:6px}input{border:1px solid #888;border-radius:6px;width:min(100%,360px)}")


def page(title, body, robots=False):
    meta = '<meta name="robots" content="noindex">' if robots else ""
    return (f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">{meta}'
            f"<title>{html.escape(title)}</title><style>{STYLE}</style></head><body>{body}</body></html>\n")


def decrypt(d, key):
    k = PBKDF2HMAC(hashes.SHA256(), 32, base64.b64decode(d["salt"]), d["iter"]).derive(key.encode())
    return AESGCM(k).decrypt(base64.b64decode(d["iv"]), base64.b64decode(d["ct"]), None).decode()


def when(at):
    t = dt.datetime.fromisoformat(at).astimezone(IST)
    return t.strftime("%a %d %b, %I:%M %p").replace(" 0", " ").replace("AM", "am").replace("PM", "pm")


PREVIEW = """<h1>{label}</h1><p>Instructors only. Type the instructors' password.</p>
<form id="f"><input id="p" type="password" autocomplete="current-password" aria-label="Password"> <button>Open</button></form><p id="m"></p>
<p><a href="./">All pages</a></p>
<script>
const D = {data};
const b = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
async function unlock(pw) {{
  const raw = await crypto.subtle.importKey("raw", new TextEncoder().encode(pw), "PBKDF2", false, ["deriveKey"]);
  const k = await crypto.subtle.deriveKey({{name: "PBKDF2", salt: b(D.salt), iterations: D.iter, hash: "SHA-256"}}, raw, {{name: "AES-GCM", length: 256}}, false, ["decrypt"]);
  return new TextDecoder().decode(await crypto.subtle.decrypt({{name: "AES-GCM", iv: b(D.iv)}}, k, b(D.ct)));
}}
async function go(pw, saved) {{
  document.getElementById("m").textContent = "Opening...";
  try {{ const h = await unlock(pw); localStorage.setItem("foaiPreview", pw); document.open(); document.write(h); document.close(); }}
  catch (e) {{ if (saved) localStorage.removeItem("foaiPreview"); document.getElementById("m").textContent = saved ? "" : "Wrong password."; }}
}}
document.getElementById("f").onsubmit = e => {{ e.preventDefault(); go(document.getElementById("p").value, false); }};
const s = localStorage.getItem("foaiPreview"); if (s) go(s, true);
</script>"""


def build(out, key, now):
    rel = json.loads((ROOT / "release.json").read_text())["pages"]
    due = lambda n: rel.get(n, {}).get("at") and dt.datetime.fromisoformat(rel[n]["at"]) <= now
    (out / "preview").mkdir(parents=True, exist_ok=True)
    listed, previews = [], []
    for f in sorted((ROOT / "enc").glob("*.json")):
        n = f.stem; d = json.loads(f.read_text()); info = rel.get(n, {}); label = info.get("label", n)
        (out / "preview" / f"{n}.html").write_text(page(f"{label} (instructors)", PREVIEW.format(label=html.escape(label), data=json.dumps(d)), True))
        previews.append((n, label))
        if info.get("of"): continue  # an "after class" version: served at its main page's address once due
        after = next((a for a, i in rel.items() if i.get("of") == n), None)
        if due(n):
            src = after if after and due(after) and (ROOT / "enc" / f"{after}.json").exists() else n
            s = decrypt(json.loads((ROOT / "enc" / f"{src}.json").read_text()), key)
            listed.append((n, (re.search(r"<title>(.*?)</title>", s, re.S) or [None, label])[1]))
        else:
            at = info.get("at")
            msg = ("opens in class" if info.get("in_class") else "opens on " + when(at)) if at else "opens soon"
            s = page(label, f"<h1>{html.escape(label)}: this page {msg}</h1><p>Come back then and reload this page.</p>", True)
        (out / f"{n}.html").write_text(s)
    links = "".join(f'<li><a href="{n}">{t}</a></li>' for n, t in listed)
    (out / "index.html").write_text(page("Fundamentals of AI: class pages", f"<h1>Fundamentals of AI: class pages</h1><ul>{links}</ul>"))
    plinks = "".join(f'<li><a href="{n}">{html.escape(l)}</a></li>' for n, l in previews)
    (out / "preview" / "index.html").write_text(page("Class pages (instructors)", f"<h1>Class pages: instructors</h1><p>Every page, before it opens for students. Each asks for the instructors' password once per device.</p><ul>{plinks}</ul>", True))
    (out / ".nojekyll").write_text("")
    return [n for n, _ in listed]


if __name__ == "__main__":
    now = dt.datetime.fromisoformat(os.environ["NOW"]) if os.environ.get("NOW") else dt.datetime.now(IST)
    print("open now:", build(Path(sys.argv[1] if len(sys.argv) > 1 else "_site"), os.environ["PAGE_KEY"], now))
