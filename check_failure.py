"""Run from repo root: python check_failure.py. Only temporary loopback servers."""
import csv, hashlib, os, socket, sqlite3, subprocess, sys, tempfile, time, uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from pathlib import Path
ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
from wire import send, recv
from client import rpc, draft, upload


def check(ok, detail):
    if not ok:
        raise RuntimeError(str(detail))


def interrupt(listener, port, stall):
    # Forward the actual handshake and metadata; stop after 1024 payload bytes.
    with listener.accept()[0] as source, socket.create_connection(('127.0.0.2', port), 20) as dest:
        source.settimeout(20)
        for kind, code in [('HELLO', 200), ('RELAY', 202)]:
            req = recv(source)
            check(req['type'] == kind, req)
            send(dest, req)
            reply = recv(dest)
            check(reply['code'] == code, reply)
            send(source, reply)
        remaining = 1024
        while remaining:
            data = source.recv(remaining)
            check(data, 'early EOF')
            dest.sendall(data)
            remaining -= len(data)
        print('RELAY 202; forwarded 1024 bytes; stall =', stall)
        if stall:
            time.sleep(12)
            check(dest.recv(1) == b'', 'expected B timeout and EOF')
            print('B closed stalled relay socket')


def run(tmp, stack, writer):
    def sock(ip, kind=socket.SOCK_STREAM):
        s = stack.enter_context(socket.socket(type=kind))
        s.bind((ip, 0))
        return s
    listener = sock('127.0.0.3'); listener.listen(); listener.settimeout(20)
    port = listener.getsockname()[1]
    udp = sock('127.0.0.1', socket.SOCK_DGRAM); dp = udp.getsockname()[1]; udp.close()
    zone = tmp/'zones'; zone.write_text('b.test MX 30 10 mail.b.test\nmail.b.test A 30 127.0.0.3\n')
    clients = []
    user = 'failcheck'
    for prog, ip, domain in [('dns_service','127.0.0.1',''), ('server','127.0.0.1','a.test'), ('server','127.0.0.2','b.test')]:
        scratch = tmp/('scratch'+domain); scratch.mkdir()
        env = dict(os.environ, DOMAIN=domain, BIND=ip, DATABASE=str(tmp/(domain+'.sqlite')),
                   DNS_PORT=str(dp), MAIL_PORT=str(port), NAME_SERVER='127.0.0.1', ZONES=str(zone),
                   TMPDIR=str(scratch), TEMP=str(scratch), TMP=str(scratch))
        p = subprocess.Popen([sys.executable, str(ROOT/(prog+'.py'))], env=env)
        stack.callback(lambda p=p: (p.terminate(),p.wait()))
        if not domain:
            continue
        for _ in range(100):
            try:
                s = stack.enter_context(socket.create_connection((ip,port), 25)); break
            except OSError:
                time.sleep(.04)
        else:
            raise RuntimeError('startup failed')
        clients.append(s)
        for command in ('REGISTER','LOGIN'):
            check(rpc(s,command,user=user,password='local-only')['code']==200,command)
    pool = stack.enter_context(ThreadPoolExecutor(1))
    path = tmp/'sample.bin'; path.write_bytes(os.urandom(1<<20))
    for stall in (False,True):
        m = draft(user+'@b.test','failure','partial relay',[path])
        task = pool.submit(interrupt,listener,port,stall)
        start = time.perf_counter(); reply = upload(clients[0],m,[path]); elapsed = time.perf_counter()-start
        print(m['msg_id'],reply,round(elapsed,6))
        check(reply['code']==451 and reply.get('message'),reply)
        if stall:
            check('timed out' in reply['message'] and 9 < elapsed < 22, reply)
        task.result(timeout=25)
        inbox = rpc(clients[1],'LIST'); check(inbox.get('messages')==[],inbox)
        check(rpc(clients[0],'LIST')['code']==200,'source session lost')
        time.sleep(.3)
        db = sqlite3.connect(tmp/'b.test.sqlite')
        try:
            for table in ['mail','files']:
                check(db.execute('SELECT count(*) FROM '+table).fetchone()[0]==0,table)
        finally:
            db.close()
        for d in tmp.glob('scratch*'):
            check(not list(d.iterdir()),list(d.iterdir()))
        print('PASS: LIST empty; mail=0 files=0; temp directories empty; source responsive')
        writer.writerow(['stall' if stall else 'disconnect',path.stat().st_size,round(elapsed,6),'failed',m['attachments'][0]['sha256'],1024,'',reply['message'],m['msg_id']])

if __name__=='__main__':
    out = ROOT/'results'; out.mkdir(exist_ok=True)
    print('Output:',out.relative_to(ROOT),flush=True)
    with (out/f'failures_{uuid.uuid4().hex[:10]}.csv').open('x',newline='') as f, tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        writer = csv.writer(f); writer.writerow('condition file_bytes duration_seconds result sent_sha256 forwarded_bytes received_sha256 error msg_id'.split())
        run(Path(tmp),stack,writer)
