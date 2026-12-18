"""Measure SEND through receipt of FETCH bytes; independent byte/hash validation."""
import argparse, csv, hashlib, os, socket, tempfile, time, uuid
from contextlib import ExitStack
from pathlib import Path
from client import draft, rpc, upload
from wire import receive_files

def success(r):
    if r['code']!=200: raise RuntimeError(str(r))
    return r

def measure(src,dst,domain,mode,output):
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        p=Path(tmp)/'sample.bin'; p.write_bytes(os.urandom(1<<20)); size=p.stat().st_size
        u='bench'+uuid.uuid4().hex[:12]; start=None; result='failed'; actual=''; count=0; err=''
        m=draft(u+'@'+domain,'bench','فایل آزمایش',[p]); expected=m['attachments'][0]['sha256']
        try:
            socks=[]
            for host,port in (src,dst):
                s=stack.enter_context(socket.create_connection((host,port),30)); socks.append(s)
                password=uuid.uuid4().hex
                for t in ['REGISTER','LOGIN']: success(rpc(s,t,user=u,password=password))
            start=time.perf_counter(); success(upload(socks[0],m,[p])); mail=success(rpc(socks[1],'FETCH',msg_id=m['msg_id']))['mail']
            paths=receive_files(socks[1],mail['attachments'],tmp); count=paths[0].stat().st_size
            with paths[0].open('rb') as f: actual=hashlib.file_digest(f,'sha256').hexdigest()
            if count!=size or actual!=expected: raise ValueError('file differs')
            result='success'
        except Exception as e: err=str(e); raise
        finally:
            seconds=round(time.perf_counter()-start,6) if start is not None else ''; output=Path(output); output.parent.mkdir(exist_ok=True,parents=True); header=not output.exists() or not output.stat().st_size
            with output.open('a',newline='') as f:
                w=csv.writer(f)
                if header: w.writerow(['condition','file_bytes','duration_seconds','result','sent_sha256','received_bytes','received_sha256','error'])
                w.writerow([mode,size,seconds,result,expected,count,actual,err]); print(mode,size,seconds,result,err)

if __name__=='__main__':
    a=argparse.ArgumentParser(); a.add_argument('condition'); a.add_argument('source_port',type=int); a.add_argument('dest_port',type=int); a.add_argument('dest_domain'); a.add_argument('--output',default='results/results.csv'); v=a.parse_args()
    measure(('127.0.0.1',v.source_port),('127.0.0.1',v.dest_port),v.dest_domain,v.condition,v.output)
