import os, sqlite3, hashlib, secrets, time, re
from pathlib import Path
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel
app=FastAPI(docs_url=None,redoc_url=None,openapi_url=None)
DB=os.getenv("DB_PATH","auto_pt.sqlite3")
MODES={"fish","sell","collect","farm","quests","all"}
def db():
    c=sqlite3.connect(DB,timeout=10)
    c.row_factory=sqlite3.Row
    return c
with db() as c:
    c.executescript("CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE, salt TEXT, password TEXT); CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, uid INTEGER, expires INTEGER); CREATE TABLE IF NOT EXISTS selections(uid INTEGER PRIMARY KEY, mode TEXT, active INTEGER); CREATE TABLE IF NOT EXISTS attempts(ip TEXT PRIMARY KEY, count INTEGER, expires INTEGER);")
def digest(p,s):
    return hashlib.pbkdf2_hmac("sha256",p.encode(),bytes.fromhex(s),600000).hex()
def token_hash(t):
    return hashlib.sha256(t.encode()).hexdigest()
def uid(request):
    with db() as c:
        r=c.execute("SELECT uid FROM sessions WHERE token=? AND expires>?",(token_hash(request.cookies.get("pt_session","")),int(time.time()))).fetchone()
    if not r: raise HTTPException(401,"Chưa đăng nhập")
    return r["uid"]
def guard(request):
    if request.headers.get("sec-fetch-site") in ("cross-site","same-site") or request.headers.get("x-pt-request")!="1":
        raise HTTPException(403,"Yêu cầu không hợp lệ")
def rate(request):
    ip=request.client.host if request.client else "unknown"
    now=int(time.time())
    with db() as c:
        c.execute("DELETE FROM attempts WHERE expires<=?",(now,))
        c.execute("INSERT INTO attempts VALUES(?,?,?) ON CONFLICT(ip) DO UPDATE SET count=count+1",(ip,1,now+60))
        n=c.execute("SELECT count FROM attempts WHERE ip=?",(ip,)).fetchone()[0]
    if n>12: raise HTTPException(429,"Thử lại sau một phút")
class Credentials(BaseModel):
    username:str
    password:str
class Selection(BaseModel):
    mode:str
    active:bool
@app.get("/",response_class=HTMLResponse)
def index():
    return HTMLResponse(Path(__file__).with_name("index.html").read_text(),headers={"Cache-Control":"no-store","X-Content-Type-Options":"nosniff","X-Frame-Options":"DENY","Referrer-Policy":"no-referrer","Content-Security-Policy":"default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"})
@app.post("/api/{action}")
def auth(action:str,data:Credentials,request:Request):
    guard(request)
    if action not in ("register","login"): raise HTTPException(404)
    rate(request)
    name=data.username.strip().lower(); p=data.password
    if not re.fullmatch(r"[a-z0-9_]{3,32}",name) or not 10<=len(p)<=128: raise HTTPException(400,"Tên 3–32 ký tự a-z, 0-9, _. Mật khẩu 10–128 ký tự.")
    with db() as c:
        if action=="register":
            s=secrets.token_hex(16)
            try: c.execute("INSERT INTO users(username,salt,password) VALUES(?,?,?)",(name,s,digest(p,s)))
            except sqlite3.IntegrityError: raise HTTPException(409,"Tên đã tồn tại")
        r=c.execute("SELECT * FROM users WHERE username=?",(name,)).fetchone()
        check=digest(p,r["salt"] if r else "00"*16)
        if not r or not secrets.compare_digest(check,r["password"]): raise HTTPException(401,"Sai thông tin đăng nhập")
        t=secrets.token_urlsafe(32)
        c.execute("DELETE FROM sessions WHERE expires<=?",(int(time.time()),))
        c.execute("INSERT INTO sessions VALUES(?,?,?)",(token_hash(t),r["id"],int(time.time())+86400))
    response=JSONResponse({"username":name})
    response.set_cookie("pt_session",t,max_age=86400,httponly=True,secure=True,samesite="strict")
    return response
@app.get("/state")
def state(request:Request):
    u=uid(request)
    with db() as c:
        name=c.execute("SELECT username FROM users WHERE id=?",(u,)).fetchone()["username"]
        r=c.execute("SELECT mode,active FROM selections WHERE uid=?",(u,)).fetchone()
    return JSONResponse({"username":name,"mode":r["mode"] if r else "fish","active":bool(r["active"]) if r else False,"connected":False},headers={"Cache-Control":"no-store"})
@app.post("/selection")
def selection(data:Selection,request:Request):
    guard(request);u=uid(request)
    if data.mode not in MODES: raise HTTPException(400,"Chức năng không hợp lệ")
    with db() as c:
        c.execute("INSERT INTO selections VALUES(?,?,?) ON CONFLICT(uid) DO UPDATE SET mode=excluded.mode,active=excluded.active",(u,data.mode,int(data.active)))
    return {"mode":data.mode,"active":data.active,"connected":False}
@app.post("/logout")
def logout(request:Request):
    guard(request)
    with db() as c: c.execute("DELETE FROM sessions WHERE token=?",(token_hash(request.cookies.get("pt_session","")),))
    r=JSONResponse({"ok":True});r.delete_cookie("pt_session",secure=True,httponly=True,samesite="strict");return r
