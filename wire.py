import hashlib, json, re, struct
from pathlib import Path

LIMIT = 1 << 20
CHUNK = 65536

class Failure(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code

class FrameSize(ValueError): pass

def exact(s, n):
    buf = bytearray()
    while len(buf) < n:
        data = s.recv(min(n-len(buf), CHUNK))
        if not data: raise EOFError('peer disconnected')
        buf.extend(data)
    return bytes(buf)

def frame(d):
    b = json.dumps(d, ensure_ascii=False, separators=(',', ':')).encode()
    if not 0 < len(b) <= LIMIT: raise FrameSize('bad frame length')
    return struct.pack('!I', len(b)) + b

def send(s,d): s.sendall(frame(d))

def recv(s):
    n, = struct.unpack('!I', exact(s,4))
    if not 0 < n <= LIMIT: raise FrameSize('bad frame length')
    d = json.loads(exact(s,n).decode())
    if not isinstance(d,dict): raise ValueError('expected object')
    return d

def metadata(a):
    if not isinstance(a,list): raise ValueError('expected attachments array')
    out=[]
    for item in a:
        name,size,h=(item[k] for k in ('name','size','sha256'))
        if (not isinstance(name,str) or name in ('','.','..') or any(c in name for c in '/\\\0') or type(size)!=int or size<0 or not re.fullmatch('[a-f0-9]{64}',h)): raise ValueError('bad attachment')
        out.append(dict(name=name,size=size,sha256=h))
    return out

def receive_files(s,items,directory):
    paths=[]; good=True
    for i,m in enumerate(items):
        p=Path(directory)/str(i); paths.append(p)
        left=m['size']; digest=hashlib.sha256()
        with p.open('wb') as f:
            while left:
                b=s.recv(min(CHUNK,left))
                if not b: raise EOFError('short attachment')
                f.write(b); digest.update(b); left-=len(b)
        good &= digest.hexdigest()==m['sha256']
    if not good: raise Failure(451,'attachment checksum mismatch')
    return paths

def transmit(s,paths):
    for p in paths:
        with Path(p).open('rb') as f:
            while b:=f.read(CHUNK): s.sendall(b)
