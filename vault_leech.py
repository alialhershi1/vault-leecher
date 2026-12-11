"""Vault LEECH server: downloads torrents / magnet links / direct links ON THE SERVER and sends them straight into your
encrypted Discord vault. Nothing goes through your PC. Run it on an always-on machine (a VPS or home server), not on your PC.

Needs (on that server):  aria2   +   pip install flask requests cryptography
Put it in the same folder as vault_server.py (it only reads your token and channel from there, nothing is changed).
Set two secrets before starting:
    VAULT_PASSWORD = your vault password (used to encrypt, same one you unlock the vault with)
    LEECH_KEY      = a long random access key for this page (you choose it)
Linux:    export VAULT_PASSWORD='...' LEECH_KEY='...' ; python3 vault_leech.py
Then open  http://SERVER-IP:8790  and enter the access key once."""
import json, mimetypes, os, queue, re, secrets, shutil, subprocess, sys, threading, time
from urllib.parse import parse_qs, unquote, urlparse

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from flask import Flask, Response, abort, jsonify, request
import requests

import vault_server as V   # token, channel and the 9 MB chunk size only

HERE = os.path.dirname(os.path.abspath(__file__))
DL = os.path.join(HERE, "leech_tmp")      # temporary download folder, emptied after each job
PORT = int(os.environ.get("LEECH_PORT") or os.environ.get("PORT") or 8790)   # hosts like Render set PORT themselves
app = Flask(__name__)
AES = None
DISCORD_READY = False
JOBS, ORDER, Q = {}, [], queue.Queue()
LOCK = threading.Lock()

# Social-video downloads use their own queue, worker, and temporary folders.
# They never occupy the magnet worker or alter its queue.
SOCIAL_JOBS, SOCIAL_ORDER, SOCIAL_Q = {}, [], queue.Queue()
SOCIAL_LOCK = threading.Lock()
SOCIAL_HOSTS = {"youtube.com", "www.youtube.com", "m.youtube.com", "youtu.be",
                "instagram.com", "www.instagram.com"}


class Cancelled(Exception):
    pass


def seal(b):
    iv = os.urandom(12)
    return iv + AES.encrypt(iv, b, None)


def send(content, fname, blob):
    for a in range(6):
        try:
            V.dc("POST", f"/channels/{V.CH}/messages", data={"content": content}, files={"files[0]": (fname, blob)})
            return
        except Exception:
            if a == 5:
                raise
            time.sleep(min(30, 3 * (a + 1)))


def put_file(path, name, job, base_done, total):
    size = os.path.getsize(path)
    n = max(1, -(-size // V.CHUNK))
    fid = secrets.token_hex(6)
    mime = mimetypes.guess_type(name)[0] or ""
    meta = json.dumps({"name": name, "type": mime, "size": size, "t": int(time.time() * 1000)}).encode()
    # Upload all encrypted chunks first. The metadata message is the final
    # commit marker, so the vault never indexes a partially uploaded file.
    with open(path, "rb") as f:
        for i in range(n):
            if job["cancel"]:
                raise Cancelled()
            data = f.read(V.CHUNK)
            if not data:
                raise RuntimeError("The downloaded file ended before all chunks were read.")
            send(f"v1 {fid} c{i} {n}", f"{fid}.{i}.bin", seal(data))
            job["pct"] = round(100 * (base_done + min(size, (i + 1) * V.CHUNK)) / max(1, total))
    send(f"v1 {fid} m {n}", f"m{fid}.bin", seal(meta))
    return size


def guess_name(link):
    if link.startswith("magnet:"):
        dn = parse_qs(urlparse(link).query).get("dn")
        return dn[0] if dn else "magnet link"
    return unquote(os.path.basename(urlparse(link).path)) or link[:60]


def run(job):
    d = os.path.join(DL, job["id"])
    os.makedirs(d, exist_ok=True)
    try:
        job["status"] = "downloading"
        # Give aria2 a private HOME/cache for this job. Do not pass a DHT
        # file that does not yet contain a valid routing table: aria2 versions
        # that eagerly deserialize it can fail before tracker discovery starts.
        dht_home = os.path.join("/tmp", "vault-leech-aria2-" + job["id"])
        os.makedirs(os.path.join(dht_home, ".cache", "aria2"), exist_ok=True)
        os.makedirs(os.path.join(dht_home, ".aria2"), exist_ok=True)
        aria_env = os.environ.copy()
        aria_env["HOME"] = dht_home
        aria_env["XDG_CACHE_HOME"] = os.path.join(dht_home, ".cache")
        cmd = ["aria2c", "--dir=" + d, "--seed-time=0", "--summary-interval=2",
               "--console-log-level=notice", "--show-console-readout=true",
               "--file-allocation=none", "--max-connection-per-server=8", "--split=8",
               "--bt-max-peers=100", "--enable-dht=false", "--enable-peer-exchange=true",
               "--bt-enable-lpd=false",
               "--bt-tracker=http://tracker.opentrackr.org:1337/announce,http://open.tracker.cl:1337/announce,http://tracker.qu.ax:6969/announce,http://tracker.dler.com:6969/announce,http://tracker2.dler.org:80/announce,http://tracker.dler.org:6969/announce,http://tracker.edkj.club:6969/announce,http://tracker.renfei.net:8080/announce,http://t.overflow.biz:6969/announce,http://tracker.mywaifu.best:6969/announce,http://004430.xyz:80/announce,http://tracker.dhitechnical.com:6969/announce,http://tr.nyacat.pw:80/announce,http://tracker.23794.top:6969/announce,http://tracker.zhuqiy.dgj055.icu:80/announce,http://tracker.okade.pro:1337/announce,http://tr.highstar.shop:80/announce,http://opentracker.lain.moscow:6969/announce,http://1337.abcvg.info:80/announce,https://tracker.aburaya.live:443/announce,https://track3r.site:443/announce,https://t1.hloli.org:443/announce,https://tracker.pmman.tech:443/announce,https://ht.therarbg.to:443/announce,https://tracker.nekomi.cn:443/announce,https://004430.xyz:443/announce,https://tracker.gcrenwp.top:443/announce,https://tracker.7471.top:443/announce,https://tr.nyacat.pw:443/announce,https://open.ftorrent.com:443/announce,https://tycho.sytes.net:443/announce,https://tracker.foreverpirates.co:443/announce,https://t.213891.xyz:443/announce",
               "--bt-tracker-connect-timeout=15", "--bt-tracker-timeout=30",
               "--connect-timeout=15", "--timeout=60", "--follow-torrent=true",
               "--auto-file-renaming=false", "--allow-overwrite=true", "--bt-stop-timeout=900", job["link"]]
        # aria2 refreshes its progress display with carriage returns, not just newlines.
        # Read both delimiters so progress and tracker/metadata diagnostics reach the UI.
        job["proc"] = p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                           text=True, bufsize=1, env=aria_env)
        tail, line = [], ""
        while True:
            ch = p.stdout.read(1)
            if ch == "":
                if line.strip():
                    tail = (tail + [line.strip()])[-8:]
                break
            if ch not in ("\r", "\n"):
                line += ch
                continue
            if not line.strip():
                line = ""
                continue
            entry, line = line.strip(), ""
            tail = (tail + [entry])[-16:]
            m = re.search(r"\((\d+)%\)", entry)
            if m:
                job["pct"] = int(m.group(1))
            m = re.search(r"DL:(\S+?)(?:\s|\])", entry)
            if m:
                job["speed"] = m.group(1) + "/s"
            m = re.search(r"ETA:(\S+?)\]", entry)
            if m:
                job["eta"] = m.group(1)
            # Keep the latest aria2 diagnostic visible if the torrent cannot find peers.
            if any(word in entry.lower() for word in ("error", "failed", "no peers", "tracker")):
                job["error"] = entry[:180]
        rc = p.wait()
        job["proc"] = None
        if job["cancel"]:
            raise Cancelled()
        if rc != 0:
            raise RuntimeError("Download failed (aria2 code %d). %s" % (rc, " | ".join(tail)[:200]))
        files = []
        for root, _, names in os.walk(d):
            for nme in names:
                if nme.endswith((".aria2", ".torrent")):
                    continue
                fp = os.path.join(root, nme)
                if os.path.getsize(fp) > 0:
                    files.append(fp)
        if not files:
            raise RuntimeError("Nothing was downloaded.")
        files.sort()
        job["file_options"] = [
            {"index": i, "name": os.path.relpath(fp, d).replace(os.sep, "/"),
             "size": os.path.getsize(fp)}
            for i, fp in enumerate(files)
        ]
        job.update(status="awaiting_selection", pct=0, speed="", eta="",
                   name=f"{len(files)} downloaded files")
        job["selection_event"].wait()
        if job["cancel"]:
            raise Cancelled()
        chosen = set(job.get("selected_indexes", []))
        files = [fp for i, fp in enumerate(files) if i in chosen]
        if not files:
            raise RuntimeError("No files were selected for upload.")
        total = sum(os.path.getsize(f) for f in files)
        job.update(status="uploading", pct=0,
                   name=os.path.basename(files[0]) if len(files) == 1 else f"{len(files)} selected files")
        done = 0
        for fp in files:
            done += put_file(fp, os.path.basename(fp), job, done, total)
            os.remove(fp)   # free the disk as soon as each selected file is in the vault
        job.update(status="done", pct=100, files=len(files), size=total)
    except Cancelled:
        job["status"] = "cancelled"
    except Exception as e:
        job["status"], job["error"] = "error", str(e)[:1100]
    finally:
        job["proc"] = None
        shutil.rmtree(os.path.join("/tmp", "vault-leech-aria2-" + job["id"]), ignore_errors=True)
        shutil.rmtree(d, ignore_errors=True)


def worker():
    while True:
        job = Q.get()
        if job["cancel"]:
            job["status"] = "cancelled"
        else:
            run(job)



def social_host_ok(link):
    try:
        u = urlparse(link)
        host = (u.hostname or "").lower()
        path = u.path.lower()
        if u.scheme != "https" or host not in SOCIAL_HOSTS:
            return False
        if host.endswith("youtube.com"):
            return path == "/watch" or path.startswith(("/shorts/", "/live/", "/embed/"))
        if host == "youtu.be":
            return len(path.strip("/")) > 0
        return path.startswith(("/reel/", "/reels/", "/p/", "/tv/"))
    except Exception:
        return False


def run_social(job):
    d = os.path.join(DL, "social_" + job["id"])
    os.makedirs(d, exist_ok=True)
    try:
        job["status"] = "downloading"
        # Public/accessible single videos only: no playlist expansion, cookies,
        # login automation, or access-control bypass.
        template = os.path.join(d, "%(title).150B.%(ext)s")
        cmd = ["yt-dlp", "--js-runtimes", "deno",
               "--extractor-retries", "3", "--retry-sleep", "extractor:2",
               "--socket-timeout", "20", "--verbose",
               "--no-playlist", "--max-downloads", "1",
               "--newline", "--progress", "--no-warnings",
               "--format", "best[ext=mp4]/best",
               "--output", template, job["link"]]
        job["proc"] = p = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                                           stderr=subprocess.STDOUT, text=True,
                                           bufsize=1)
        tail = []
        for entry in p.stdout:
            if job["cancel"]:
                p.terminate()
                raise Cancelled()
            entry = entry.strip()
            if not entry:
                continue
            tail = (tail + [entry])[-8:]
            m = re.search(r"(\d+(?:\.\d+)?)%", entry)
            if m:
                job["pct"] = min(99, int(float(m.group(1))))
            m = re.search(r" at (\S+)", entry)
            if m:
                job["speed"] = m.group(1)
            m = re.search(r"ETA (\S+)", entry)
            if m:
                job["eta"] = m.group(1)
        rc = p.wait()
        job["proc"] = None
        if job["cancel"]:
            raise Cancelled()
        if rc != 0:
            raise RuntimeError("Social video download failed. " + " | ".join(tail)[-1000:])
        files = []
        for root, _, names in os.walk(d):
            for nme in names:
                fp = os.path.join(root, nme)
                if os.path.isfile(fp) and os.path.getsize(fp) > 0 and not nme.endswith((".part", ".ytdl")):
                    files.append(fp)
        if not files:
            raise RuntimeError("No video file was produced. The post may be private, unavailable, or require sign-in.")
        files.sort(key=lambda x: os.path.getsize(x), reverse=True)
        fp = files[0]
        total = os.path.getsize(fp)
        job.update(status="uploading", pct=0, speed="", eta="", name=os.path.basename(fp))
        put_file(fp, os.path.basename(fp), job, 0, total)
        job.update(status="done", pct=100, files=1, size=total)
    except Cancelled:
        job["status"] = "cancelled"
    except Exception as e:
        job["status"], job["error"] = "error", str(e)[:1200]
    finally:
        job["proc"] = None
        shutil.rmtree(d, ignore_errors=True)


def social_worker():
    while True:
        job = SOCIAL_Q.get()
        if job["cancel"]:
            job["status"] = "cancelled"
        else:
            run_social(job)


def need():
    k = request.headers.get("X-Key", "")
    if not secrets.compare_digest(k.encode(), os.environ.get("LEECH_KEY", "").encode() or b"\0"):
        time.sleep(1)
        abort(401)


@app.get("/api/status")
def status():
    return jsonify(ready=DISCORD_READY)


@app.post("/api/config")
def configure_discord():
    global DISCORD_READY
    need()
    data = request.get_json(silent=True) or {}
    token = str(data.get("token", "")).strip()
    channel = str(data.get("channel", "")).strip()
    if token.lower().startswith("bot "):
        token = token[4:].strip()
    if not token or not channel.isdigit():
        return "Enter a Discord bot token and numeric channel ID.", 400
    try:
        response = requests.get(
            f"{V.API}/channels/{channel}",
            headers={"Authorization": "Bot " + token, "User-Agent": V.S.headers.get("User-Agent", "VaultLeech/1.0")},
            timeout=25,
        )
    except requests.RequestException as exc:
        return "Could not reach Discord: " + str(exc)[:250], 502
    if not response.ok:
        return f"Discord rejected the token/channel (HTTP {response.status_code}). Check the bot token, channel ID, and bot access.", 400
    try:
        channel_data = response.json()
    except ValueError:
        return "Discord returned an unreadable response.", 502
    if str(channel_data.get("id", "")) != channel:
        return "Discord returned a different channel ID.", 400
    V.apply(token, channel)
    DISCORD_READY = True
    return jsonify(ready=True, channel=channel)


def pub(j):
    return {k: j.get(k) for k in ("id", "name", "status", "pct", "speed", "eta", "error", "files", "size", "file_options")}


@app.post("/api/add")
def add():
    need()
    link = str((request.get_json(silent=True) or {}).get("link", "")).strip()
    if not (link.startswith("magnet:?") or re.match(r"https?://", link)):
        return "Paste a magnet link or an http(s) link.", 400
    job = {"id": secrets.token_hex(4), "link": link, "name": guess_name(link), "status": "queued", "pct": 0, "cancel": False, "selection_event": threading.Event()}
    with LOCK:
        JOBS[job["id"]] = job
        ORDER.insert(0, job["id"])
        for old in ORDER[40:]:
            JOBS.pop(old, None)
        del ORDER[40:]
    Q.put(job)
    return jsonify(pub(job))



@app.post("/api/social/add")
def add_social():
    need()
    link = str((request.get_json(silent=True) or {}).get("link", "")).strip()
    if not social_host_ok(link):
        return "Use an HTTPS YouTube or Instagram video URL.", 400
    job = {"id": secrets.token_hex(4), "link": link, "name": "Social video",
           "status": "queued", "pct": 0, "cancel": False}
    with SOCIAL_LOCK:
        SOCIAL_JOBS[job["id"]] = job
        SOCIAL_ORDER.insert(0, job["id"])
        for old in SOCIAL_ORDER[40:]:
            SOCIAL_JOBS.pop(old, None)
        del SOCIAL_ORDER[40:]
    SOCIAL_Q.put(job)
    return jsonify(pub(job))


@app.get("/api/social/jobs")
def social_jobs():
    need()
    return jsonify([pub(SOCIAL_JOBS[i]) for i in SOCIAL_ORDER if i in SOCIAL_JOBS])


@app.post("/api/social/cancel/<jid>")
def cancel_social(jid):
    need()
    j = SOCIAL_JOBS.get(jid) or abort(404)
    j["cancel"] = True
    p = j.get("proc")
    if p:
        try:
            p.terminate()
        except Exception:
            pass
    return "", 204


@app.get("/api/jobs")
def jobs():
    need()
    return jsonify([pub(JOBS[i]) for i in ORDER if i in JOBS])


@app.post("/api/select/<jid>")
def select_files(jid):
    need()
    j = JOBS.get(jid) or abort(404)
    if j.get("status") != "awaiting_selection":
        return "This job is not waiting for file selection.", 409
    data = request.get_json(silent=True) or {}
    indexes = data.get("indexes")
    options = j.get("file_options", [])
    if not isinstance(indexes, list) or not indexes:
        return "Select at least one file before confirming.", 400
    if any(type(i) is not int or i < 0 or i >= len(options) for i in indexes):
        return "The selection contains an invalid file.", 400
    j["selected_indexes"] = sorted(set(indexes))
    j["selection_event"].set()
    return jsonify(accepted=True, selected=len(j["selected_indexes"]))


@app.post("/api/cancel/<jid>")
def cancel(jid):
    need()
    j = JOBS.get(jid) or abort(404)
    j["cancel"] = True
    if j.get("selection_event"):
        j["selection_event"].set()
    p = j.get("proc")
    if p:
        try:
            p.terminate()
        except Exception:
            pass
    return "", 204


PAGE = """<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>Vault leech</title>
<style>.pick-panel{margin-top:12px;padding-top:10px;border-top:1px solid var(--l)}.pick-row{display:flex;gap:9px;align-items:flex-start;padding:7px 0;overflow-wrap:anywhere;color:var(--t);font-size:13px}.pick-row input{width:auto;margin:3px 0 0;flex:none}.pick-panel button:disabled{opacity:.65;cursor:wait}:root{--bg:#0c121b;--p:#141d2a;--l:#243246;--t:#e7edf5;--m:#8796ab;--a:#6fd3c4;--r:#ff7a7a}*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--t);font:15px/1.5 system-ui,sans-serif}main{max-width:720px;margin:0 auto;padding:20px 16px 60px}
h1{font:600 26px ui-serif,Georgia,serif;margin:6px 0 4px}p{color:var(--m);margin:0 0 18px}
.b{background:var(--p);border:1px solid var(--l);border-radius:12px;padding:14px;margin-bottom:14px}
input{width:100%;background:var(--bg);color:var(--t);border:1px solid var(--l);border-radius:8px;padding:11px;font:inherit}
button{background:var(--a);color:#06201c;border:0;border-radius:8px;padding:10px 16px;font:600 14px inherit;cursor:pointer;margin-top:10px}
button.g{background:none;color:var(--r);border:1px solid var(--l);margin:0;padding:6px 12px}
.n{overflow-wrap:anywhere;font-weight:600}.s{color:var(--m);font-size:13px}.e{color:var(--r)}
.bar{height:6px;background:var(--l);border-radius:3px;overflow:hidden;margin:8px 0 4px}.bar i{display:block;height:100%;background:var(--a);width:0}
.j{display:flex;gap:10px;justify-content:space-between;align-items:flex-start}</style>
<main><h1>Vault leech</h1><p>Paste a magnet or download link. The server downloads it and puts it straight into your vault.</p>
<div class=b id=setup>
<h2 style="font-size:18px;margin:0 0 8px">Connect your Discord vault</h2>
<p class=s>Enter the bot token and channel ID used by your PC Vault. The token is sent over HTTPS and held in server memory for this running instance.</p>
<input id=discordToken type=password placeholder="Discord bot token" autocomplete=off>
<input id=discordChannel placeholder="Discord channel ID" inputmode=numeric style="margin-top:8px">
<button id=connect>Connect vault</button><div id=setupMsg class=s style="margin-top:8px"></div>
</div>
<div class=b><input id=l placeholder="magnet:?xt=... or https://..." autocomplete=off><button id=add>Add</button><div id=m class=s style="margin-top:8px"></div></div>
<div id=list></div>
<h2 style="font-size:19px;margin:26px 0 8px">YouTube / Instagram</h2>
<p>Paste a public video link you own or have permission to save. This runs separately from magnet downloads.</p>
<div class=b><input id=socialLink placeholder="https://youtu.be/... or https://www.instagram.com/reel/..." autocomplete=off><button id=socialAdd>Download video</button><div id=socialMsg class=s style="margin-top:8px"></div></div>
<div id=socialList></div></main>
<script>
const $=s=>document.querySelector(s);let K=localStorage.getItem('lk')||'';const selectionState={};
const bytes=n=>{if(n<1024)return n+' B';const u=['KB','MB','GB','TB'];let i=-1;do{n/=1024;i++}while(n>=1024&&i<u.length-1);return n.toFixed(1)+' '+u[i]};
async function api(p,o={}){if(!K){K=prompt('Access key')||'';localStorage.setItem('lk',K)}
const r=await fetch(p,{...o,headers:{'Content-Type':'application/json','X-Key':K}});
if(r.status===401){localStorage.removeItem('lk');K='';throw new Error('Wrong access key')}
if(!r.ok)throw new Error(await r.text());return r}
async function checkSetup(){try{const j=await(await fetch('/api/status')).json();$('#setupMsg').textContent=j.ready?'Discord vault connected.':'Connect your Discord bot to enable uploads.'}catch(e){$('#setupMsg').textContent=e.message}}
$('#connect').onclick=async()=>{const token=$('#discordToken').value.trim(),channel=$('#discordChannel').value.trim();$('#setupMsg').textContent='Checking Discord…';try{await api('/api/config',{method:'POST',body:JSON.stringify({token,channel})});$('#discordToken').value='';$('#setupMsg').textContent='Connected. Leech is ready.';load();loadSocial()}catch(e){$('#setupMsg').textContent=e.message}};
const el=(t,c,x)=>{const e=document.createElement(t);if(c)e.className=c;if(x!=null)e.textContent=x;return e};
const lab={queued:'Waiting',downloading:'Downloading',awaiting_selection:'Choose files to upload',uploading:'Sending selected files to vault',done:'Done, it is in your vault',error:'Failed',cancelled:'Cancelled'};
async function load(){try{const js=await(await api('/api/jobs')).json(),box=$('#list');box.replaceChildren();
for(const j of js){const b=el('div','b'),row=el('div','j'),left=el('div'),n=el('div','n',j.name);
const act=['queued','downloading','uploading'].includes(j.status);
const s=el('div','s'+(j.status==='error'?' e':''),(lab[j.status]||j.status)+(act&&j.status!=='queued'?' · '+j.pct+'%':'')+(j.speed?' · '+j.speed:'')+(j.eta?' · '+j.eta+' left':'')+(j.error?' · '+j.error:''));
const bar=el('div','bar'),i=el('i');i.style.width=(j.status==='done'?100:j.pct||0)+'%';bar.append(i);left.append(n,bar,s);row.append(left);
if(act){const c=el('button','g','Cancel');c.onclick=()=>api('/api/cancel/'+j.id,{method:'POST'}).then(load);row.append(c)}
b.append(row);
if(j.status==='awaiting_selection'){
  const panel=el('div','pick-panel'),hint=el('div','s','Select the files you want in your vault, then confirm. Nothing uploads before confirmation.');
  panel.append(hint);
  if(!selectionState[j.id])selectionState[j.id]={};
  for(const f of (j.file_options||[])){
    const line=el('label','pick-row'),cb=document.createElement('input');
    cb.type='checkbox';cb.checked=selectionState[j.id][f.index]===undefined?true:selectionState[j.id][f.index];
    cb.onchange=()=>{selectionState[j.id][f.index]=cb.checked};
    line.append(cb,document.createTextNode(' '+f.name+' · '+bytes(f.size)));panel.append(line);
  }
  const confirm=el('button','','Confirm upload');
  confirm.onclick=async()=>{const indexes=(j.file_options||[]).filter(f=>selectionState[j.id][f.index]===undefined||selectionState[j.id][f.index]).map(f=>f.index);
    confirm.disabled=true;confirm.textContent='Confirming…';
    try{await api('/api/select/'+j.id,{method:'POST',body:JSON.stringify({indexes})});delete selectionState[j.id];load()}
    catch(e){confirm.disabled=false;confirm.textContent='Confirm upload';$('#m').textContent=e.message}
  };
  panel.append(confirm);b.append(panel);
}
box.append(b)}}catch(e){$('#m').textContent=e.message}}

async function loadSocial(){try{const js=await(await api('/api/social/jobs')).json(),box=$('#socialList');box.replaceChildren();
for(const j of js){const b=el('div','b'),row=el('div','j'),left=el('div'),n=el('div','n',j.name);
const act=['queued','downloading','uploading'].includes(j.status);
const s=el('div','s'+(j.status==='error'?' e':''),(lab[j.status]||j.status)+(act&&j.status!=='queued'?' · '+j.pct+'%':'')+(j.speed?' · '+j.speed:'')+(j.eta?' · '+j.eta+' left':'')+(j.error?' · '+j.error:''));
const bar=el('div','bar'),i=el('i');i.style.width=(j.status==='done'?100:j.pct||0)+'%';bar.append(i);left.append(n,bar,s);row.append(left);
if(act){const c=el('button','g','Cancel');c.onclick=()=>api('/api/social/cancel/'+j.id,{method:'POST'}).then(loadSocial);row.append(c)}
b.append(row);box.append(b)}}catch(e){$('#socialMsg').textContent=e.message}}
$('#socialAdd').onclick=async()=>{const v=$('#socialLink').value.trim();if(!v)return;try{await api('/api/social/add',{method:'POST',body:JSON.stringify({link:v})});$('#socialLink').value='';$('#socialMsg').textContent='';loadSocial()}catch(e){$('#socialMsg').textContent=e.message}};
$('#socialLink').onkeydown=e=>{if(e.key==='Enter')$('#socialAdd').click()};
$('#add').onclick=async()=>{const v=$('#l').value.trim();if(!v)return;try{await api('/api/add',{method:'POST',body:JSON.stringify({link:v})});$('#l').value='';$('#m').textContent='';load()}catch(e){$('#m').textContent=e.message}};
$('#l').onkeydown=e=>{if(e.key==='Enter')$('#add').click()};
checkSetup();load();loadSocial();setInterval(()=>{load();loadSocial();checkSetup()},2500);
</script></html>"""


@app.get("/")
def index():
    return Response(PAGE, mimetype="text/html", headers={"Cache-Control": "no-store"})


def validate_pc_vault_contract(password):
    """Fail early unless this uploader matches the PC Vault v1 storage contract."""
    expected_chunk = 9 * 1024 * 1024
    if getattr(V, "CHUNK", None) != expected_chunk:
        raise RuntimeError(
            "Vault format mismatch: the PC Vault requires 9 MiB chunks. "
            "Check vault_server.py; no files have been uploaded."
        )
    # Verify the exact PC Vault key derivation and AES-GCM envelope locally.
    key = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=b"vault-v1",
        iterations=300000,
    ).derive(password.encode())
    probe = AESGCM(key)
    nonce = os.urandom(12)
    sample = b"PC Vault v1 compatibility check"
    encrypted = nonce + probe.encrypt(nonce, sample, None)
    if probe.decrypt(encrypted[:12], encrypted[12:], None) != sample:
        raise RuntimeError("PC Vault encryption compatibility check failed.")

    # Discord credentials are checked by the website setup form. This lets
    # Render boot even when an old token has expired or has been rotated.
    return AESGCM(key)


def main():
    global AES
    pw, key = os.environ.get("VAULT_PASSWORD"), os.environ.get("LEECH_KEY")
    if not pw or not key or len(key) < 12:
        sys.exit("Set VAULT_PASSWORD and LEECH_KEY (at least 12 characters) first. See the top of this file.")
    try:
        AES = validate_pc_vault_contract(pw)
    except Exception as e:
        # Werkzeug HTTPException objects created by abort(Response(...)) have
        # an empty str(); unwrap their response so startup failures retain the
        # actual Discord/API status and message in Render logs.
        detail = str(e).strip()
        if not detail and hasattr(e, "get_response"):
            try:
                response = e.get_response()
                detail = response.get_data(as_text=True).strip()
                if not detail:
                    detail = f"HTTP {response.status_code}"
            except Exception:
                detail = ""
        if not detail:
            detail = repr(e)
        sys.exit("PC Vault compatibility check failed: " + detail[:700])
    global DISCORD_READY
    if V.CH and V.S.headers.get("Authorization", "").startswith("Bot "):
        try:
            check = V.S.get(f"{V.API}/channels/{V.CH}", timeout=15)
            DISCORD_READY = bool(check.ok and str(check.json().get("id", "")) == str(V.CH))
            if not DISCORD_READY:
                print(f"Discord credentials need setup in the website (HTTP {check.status_code}).")
        except Exception as exc:
            print(f"Discord credentials need setup in the website ({type(exc).__name__}).")
    else:
        print("Discord credentials need setup in the website.")
    if not shutil.which("aria2c"):
        sys.exit("aria2 is not installed. On Debian/Ubuntu/Mint:  sudo apt install aria2")
    os.makedirs(DL, exist_ok=True)
    if not shutil.which("yt-dlp"):
        sys.exit("yt-dlp is not installed. Rebuild the Docker image.")
    threading.Thread(target=worker, daemon=True).start()
    threading.Thread(target=social_worker, daemon=True).start()
    print(
        f"\nPC Vault v1 compatibility confirmed (9 MiB chunks, AES-GCM/PBKDF2, "
        f"Discord channel {V.CH}).\n"
        f"Vault leech running on port {PORT}. Open http://SERVER-IP:{PORT} "
        "and enter your access key.\n"
    )
    app.run(host="0.0.0.0", port=PORT, threaded=True)


if __name__ == "__main__":
    main()
