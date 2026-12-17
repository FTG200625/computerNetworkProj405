"""Single-question RFC 1035 subset, no DNS library."""
import os, secrets, socket, struct, time, threading
from wire import Failure

def encode(n):
    parts=n.rstrip('.').lower().encode('ascii').split(b'.')
    if any(not 0<len(p)<=63 for p in parts) or sum(map(len,parts))+len(parts)>254: raise ValueError('bad domain')
    return b''.join(bytes([len(p)])+p for p in parts)+b'\0'

def name(b,i):
    labels=[]; seen=set(); end=None
    while i not in seen:
        seen.add(i); k=b[i]; i+=1
        if not k: return '.'.join(labels).lower(), end or i
        if k&192==192:
            end=end or i+1; i=((k&63)<<8)|b[i]; continue
        if k>63 or i+k>len(b): break
        labels.append(b[i:i+k].decode('ascii')); i+=k
    raise ValueError('invalid DNS name')

def zones(path):
    records={}
    with open(path) as f:
        for line in f:
            fields=line.split('#')[0].split()
            if not fields: continue
            owner,t,ttl,*v=fields; encode(owner); ttl=int(ttl)
            if t=='MX' and len(v)==2: data=struct.pack('!H',int(v[0]))+encode(v[1]); k=15
            elif t=='A' and len(v)==1: data=socket.inet_pton(socket.AF_INET,v[0]); k=1
            else: raise ValueError('invalid zone record')
            records.setdefault(owner.rstrip('.').lower(),[]).append((k,ttl,data))
    return records

def answer(b,z):
    ident,flags,qd,*_=struct.unpack_from('!6H',b)
    if flags&32768 or qd!=1: raise ValueError('expected query')
    owner,i=name(b,12); k,cls=struct.unpack_from('!HH',b,i); q=encode(owner)+struct.pack('!HH',k,cls)
    rr=[encode(owner)+struct.pack('!HHIH',t,1,ttl,len(d))+d for t,ttl,d in z.get(owner,[]) if k==t and cls==1]
    return struct.pack('!6H',ident,0x8400|(flags&256)|(0 if owner in z else 3),1,len(rr),0,0)+q+b''.join(rr)

def serve():
    z=zones(os.getenv('ZONES','zones.txt'))
    with socket.socket(type=socket.SOCK_DGRAM) as s:
        s.bind((os.getenv('BIND','0.0.0.0'),int(os.getenv('DNS_PORT',53))))
        while True:
            b,addr=s.recvfrom(4096)
            try: s.sendto(answer(b,z),addr)
            except (ValueError,IndexError,struct.error): continue

cache={}; lock=threading.Lock()
def lookup(owner,k):
    key=(owner.lower(),k); now=time.monotonic()
    with lock:
        if key in cache and now<cache[key][0]:
            print('DNS cache hit',owner,k,flush=True); return cache[key][1]
    ident=secrets.randbits(16); q=encode(owner)+struct.pack('!HH',k,1)
    packet=struct.pack('!6H',ident,256,1,0,0,0)+q
    with socket.socket(type=socket.SOCK_DGRAM) as s:
        s.connect((os.environ['NAME_SERVER'],int(os.getenv('DNS_PORT',53)))); s.settimeout(1)
        for _ in range(4):
            print('DNS query',owner,k,flush=True); s.send(packet)
            try: b=s.recv(4096)
            except TimeoutError: continue
            tag,flags,qd,an,*_=struct.unpack_from('!6H',b)
            if tag!=ident or not flags&32768 or qd!=1: continue
            queried,i=name(b,12)
            if queried!=key[0] or struct.unpack_from('!HH',b,i)!=(k,1): continue
            if flags&15==3: raise Failure(550,'unknown domain')
            if flags&15: raise Failure(451,'DNS error')
            i+=4; options=[]
            for _ in range(an):
                host,i=name(b,i); t,c,ttl,n=struct.unpack_from('!HHIH',b,i); i+=10
                if host==key[0] and t==k and c==1:
                    if k==1: options.append((0,socket.inet_ntoa(b[i:i+n]),ttl))
                    else: options.append((struct.unpack_from('!H',b,i)[0],name(b,i+2)[0],ttl))
                i+=n
            if not options: raise Failure(550,'missing DNS record')
            _,value,ttl=min(options)
            with lock: cache[key]=(time.monotonic()+ttl,value)
            return value
    raise Failure(451,'DNS timed out')

if __name__=='__main__': serve()
