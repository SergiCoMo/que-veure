#!/usr/bin/env python3
"""Xifra o desxifra les pàgines de «Què veure» amb la clau d'accés.

La clau no es guarda enlloc: es demana en executar-lo (o es llegeix de QV_CLAU).

  python3 eines/xifra.py desxifra index.html  > /tmp/index.html   # per editar
  python3 eines/xifra.py xifra /tmp/index.html index.html /tmp/tv.html tv/index.html   # per publicar
  (Xifra sempre totes les pàgines juntes: comparteixen la sal i l'aparell recorda la clau per a totes.)

Les pàgines publicades contenen el contingut xifrat (AES-GCM, clau derivada amb
PBKDF2-SHA256). Sense la clau, ni la pàgina ni el repositori en mostren res.
"""
import base64, getpass, html, json, os, re, sys
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

ITER = 310000
b64 = lambda b: base64.b64encode(b).decode()


def clau():
    return os.environ.get("QV_CLAU") or getpass.getpass("Clau d'accés: ")


def deriva(c, salt, n):
    return PBKDF2HMAC(hashes.SHA256(), 32, salt, n).derive(c.encode())


def capcalera(font):
    """Les etiquetes de <head> que han de quedar visibles (títol, previsualització, icones)."""
    head = font.split("</head>", 1)[0]
    tags = re.findall(r"<title>.*?</title>|<meta\b[^>]*>|<link\b[^>]*>", head, re.S | re.I)
    tags = [t for t in tags if not re.search(r'stylesheet|preconnect|charset|name="viewport"', t)]
    if not any('name="robots"' in t for t in tags):
        tags.append('<meta name="robots" content="noindex">')
    return "\n".join(tags)


def xifra(parells):
    """Xifra parells (font, destí) amb la mateixa clau i sal, perquè l'aparell la recordi per a totes."""
    c = clau()
    salt = sal_actual(parells[0][1], c) or os.urandom(16)
    k = AESGCM(deriva(c, salt, ITER))
    for src, dst in parells:
        font = open(src, encoding="utf-8").read()
        if 'id="qv-x"' in font:
            sys.exit(f"{src} ja està xifrat.")
        iv = os.urandom(12)
        paq = json.dumps({"s": b64(salt), "i": b64(iv), "n": ITER, "c": b64(k.encrypt(iv, font.encode(), None))})
        out = PORTA.replace("@@HEAD@@", capcalera(font)).replace("@@DADES@@", html.escape(paq, quote=False))
        open(dst, "w", encoding="utf-8").write(out)


def sal_actual(dst, c):
    """La sal ja publicada, si la clau és la mateixa: així els aparells que la recorden no l'han de tornar a escriure."""
    try:
        m = re.search(r'<script type="application/json" id="qv-x">(.*?)</script>', open(dst, encoding="utf-8").read(), re.S)
        p = json.loads(html.unescape(m.group(1)))
        d = lambda k: base64.b64decode(p[k])
        AESGCM(deriva(c, d("s"), p["n"])).decrypt(d("i"), d("c"), None)
        return d("s") if p["n"] == ITER else None
    except Exception:
        return None


def desxifra(src):
    t = open(src, encoding="utf-8").read()
    m = re.search(r'<script type="application/json" id="qv-x">(.*?)</script>', t, re.S)
    if not m:
        sys.exit("Aquest fitxer no està xifrat.")
    p = json.loads(html.unescape(m.group(1)))
    d = lambda k: base64.b64decode(p[k])
    sys.stdout.write(AESGCM(deriva(clau(), d("s"), p["n"])).decrypt(d("i"), d("c"), None).decode())


PORTA = r"""<!DOCTYPE html>
<html lang="ca">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
@@HEAD@@
<style>
:root{color-scheme:dark}
*{box-sizing:border-box}
html,body{margin:0;height:100%}
body{background:#1b1512;color:#fff4e8;font:22px/1.4 system-ui,sans-serif;display:grid;place-items:center;padding:24px 16px}
form{width:min(100%,460px);display:grid;gap:16px}
h1{font-size:44px;line-height:1.05;margin:0}
p{margin:0;color:#e9d9c6}
label{font-weight:700}
input[type=password]{width:100%;min-height:64px;padding:12px 16px;font:inherit;font-size:26px;color:#fff;background:#2c231e;border:3px solid #b8a28c;border-radius:12px}
.rec{display:flex;gap:12px;align-items:center;font-size:20px}
.rec input{width:28px;height:28px;accent-color:#ffb347}
button{min-height:64px;font:700 26px/1 system-ui,sans-serif;color:#1b1512;background:#ffb347;border:0;border-radius:12px;cursor:pointer}
:focus-visible{outline:4px solid #fff;outline-offset:3px}
output{min-height:32px;font-weight:700;color:#ff8f80}
</style>
</head>
<body>
<form id="porta" hidden>
<h1>Què veure</h1>
<p>Escriu la clau d'accés per entrar.</p>
<label for="clau">Clau d'accés</label>
<input id="clau" type="password" autocomplete="current-password" autocapitalize="off" spellcheck="false" required>
<label class="rec"><input type="checkbox" id="recorda" checked> Recorda-la en aquest aparell</label>
<button type="submit">Entra</button>
<output id="msg" role="status"></output>
</form>
<script type="application/json" id="qv-x">@@DADES@@</script>
<script>
{
const P=JSON.parse(document.getElementById("qv-x").textContent),u8=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
const K="qv-acces",get=()=>{try{return localStorage.getItem(K)}catch{return null}},set=v=>{try{v?localStorage.setItem(K,v):localStorage.removeItem(K)}catch{}};
const obre=async raw=>{const k=await crypto.subtle.importKey("raw",u8(raw),"AES-GCM",false,["decrypt"]);
  const t=new TextDecoder().decode(await crypto.subtle.decrypt({name:"AES-GCM",iv:u8(P.i)},k,u8(P.c)));
  document.open();document.write(t);document.close()};
const deriva=async c=>{const b=await crypto.subtle.importKey("raw",new TextEncoder().encode(c),"PBKDF2",false,["deriveBits"]);
  const bits=await crypto.subtle.deriveBits({name:"PBKDF2",hash:"SHA-256",salt:u8(P.s),iterations:P.n},b,256);
  return btoa(String.fromCharCode(...new Uint8Array(bits)))};
const f=document.getElementById("porta"),msg=document.getElementById("msg");
const mostra=()=>{f.hidden=false;document.getElementById("clau").focus()};
const desada=get();
if(desada)obre(desada.split(":")[1]||"").catch(()=>{set(null);mostra()});else mostra();
f.addEventListener("submit",async e=>{e.preventDefault();msg.textContent="Obrint…";
  const rec=document.getElementById("recorda").checked;
  try{const raw=await deriva(document.getElementById("clau").value.trim());await obre(raw);if(rec)set(P.s+":"+raw)}
  catch{msg.textContent="Aquesta clau no és correcta."}});
}
</script>
</body>
</html>
"""

if __name__ == "__main__":
    if len(sys.argv) >= 4 and len(sys.argv) % 2 == 0 and sys.argv[1] == "xifra":
        xifra(list(zip(sys.argv[2::2], sys.argv[3::2])))
    elif len(sys.argv) == 3 and sys.argv[1] == "desxifra":
        desxifra(sys.argv[2])
    else:
        sys.exit(__doc__)
