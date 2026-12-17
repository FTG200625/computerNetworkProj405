import hashlib, hmac, json, os, shutil, sqlite3
from pathlib import Path
from wire import Failure

DB=os.getenv('DATABASE','mail.sqlite')
def init():
    with sqlite3.connect(DB) as db:
        db.executescript('''pragma journal_mode=WAL;
        create table if not exists users(u text primary key,s blob,h blob);
        create table if not exists mail(id text primary key, addr text,m text,seen integer default 0,gone integer default 0);
        create index if not exists inbox on mail(addr,gone);
        create table if not exists files(mid text,pos integer,data blob,unique(mid,pos));''')

def account(db,t,u,p):
    row=db.execute('select s,h from users where u=?',(u,)).fetchone()
    salt=row[0] if row else os.urandom(16)
    digest=hashlib.pbkdf2_hmac('sha256',p.encode(),salt,200000)
    if t=='LOGIN':
        if not row or not hmac.compare_digest(digest,row[1]): raise Failure(401,'invalid credentials')
    else:
        try:
            with db: db.execute('insert into users values(?,?,?)',(u,salt,digest))
        except sqlite3.IntegrityError: raise Failure(409,'account exists')

def deliver(db,m,paths):
    mid=m['msg_id']; data=json.dumps(m,sort_keys=True)
    with db:
        db.execute('begin immediate'); row=db.execute('select m from mail where id=?',(mid,)).fetchone()
        if row:
            if data!=row[0]: raise Failure(409,'conflicting delivery')
            return
        db.execute('insert into mail(id,addr,m) values(?,?,?)',(mid,m['to'],data))
        for i,p in enumerate(paths):
            rid=db.execute('insert into files values(?,?,zeroblob(?))',(mid,i,p.stat().st_size)).lastrowid
            with db.blobopen('files','data',rid) as b,p.open('rb') as f: shutil.copyfileobj(f,b)

def listing(db,user):
    out=[]
    for data,seen in db.execute('select m,seen from mail where addr=? and gone=0',(user,)):
        m=json.loads(data); out.append({**{k:m[k] for k in ('from','to','subject','msg_id')},'read':bool(seen)})
    return out

def access(db,t,user,mid,tmp):
    with db:
        db.execute('begin immediate'); row=db.execute('select m from mail where addr=? and id=? and gone=0',(user,mid)).fetchone()
        if not row: raise Failure(404,'message not in your inbox')
        if t=='DELETE':
            db.execute('update mail set gone=1 where id=?',(mid,)); db.execute('delete from files where mid=?',(mid,)); return {},[]
        db.execute('update mail set seen=1 where id=?',(mid,)); m=json.loads(row[0]); m['read']=True; paths=[]
        for rid,pos in db.execute('select rowid,pos from files where mid=? order by pos',(mid,)):
            p=Path(tmp)/str(pos); paths.append(p)
            with db.blobopen('files','data',rid,readonly=True) as b,p.open('wb') as f: shutil.copyfileobj(b,f)
        return {'mail':m},paths
