"""Isolated integration tests: real UDP/TCP, loopback only, temporary databases."""
import os, socket, subprocess, sys, tempfile, time, unittest, uuid
from pathlib import Path
from contextlib import ExitStack
from concurrent.futures import ThreadPoolExecutor
from client import rpc, upload, draft
from wire import frame, recv, send
from bench import measure

ROOT=Path(__file__).resolve().parent
class Integration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        st=ExitStack(); cls.addClassCleanup(st.close); cls.st=st; cls.tmp=Path(st.enter_context(tempfile.TemporaryDirectory()))
        def port(kind):
            with socket.socket(type=kind) as s: s.bind(('127.0.0.1',0)); return s.getsockname()[1]
        cls.port=port(socket.SOCK_STREAM); dp=port(socket.SOCK_DGRAM)
        z=cls.tmp/'zones'; z.write_text('b.test MX 2 10 mx.b.test\nmx.b.test A 2 127.0.0.2\n')
        cls.env=dict(os.environ,MAIL_PORT=str(cls.port),DNS_PORT=str(dp),NAME_SERVER='127.0.0.1',ZONES=str(z))
        cls.launch('dns_service','127.0.0.1'); cls.launch('server','127.0.0.1','a.test'); cls.b=cls.launch('server','127.0.0.2','b.test')
    @classmethod
    def launch(cls,prog,ip,domain=''):
        p=subprocess.Popen([sys.executable,str(ROOT/(prog+'.py'))],env=dict(cls.env,BIND=ip,DOMAIN=domain,DATABASE=str(cls.tmp/(domain+'.sqlite')))); cls.st.callback(lambda:(p.terminate(),p.wait()))
        if domain:
            for _ in range(100):
                try: socket.create_connection((ip,cls.port),1).close(); break
                except OSError: time.sleep(.03)
            else: raise RuntimeError('server failed to start')
        return p
    def conn(self,ip='127.0.0.1'):
        s=socket.create_connection((ip,self.port),15); self.addCleanup(s.close); return s
    def test_cross_domain_file(self):
        measure(('127.0.0.1',self.port),('127.0.0.2',self.port),'b.test','loopback',os.getenv('TEST_CSV',self.tmp/'results.csv'))
    def test_framing_and_concurrency(self):
        socks=[self.conn() for _ in range(5)]
        def work(s):
            b=frame({'type':'LIST'}); s.sendall(b[:2]); time.sleep(.03); s.sendall(b[2:]+frame({'type':'QUIT'})); return recv(s)['code'],recv(s)['code']
        with ThreadPoolExecutor(5) as pool: self.assertEqual(list(pool.map(work,socks)),[(403,200)]*5)
    def test_mailbox(self):
        s=self.conn(); u='alice'; auth=dict(user=u,password='test'); self.assertEqual(rpc(s,'REGISTER',**auth)['code'],200); self.assertEqual(rpc(s,'REGISTER',**auth)['code'],409); self.assertEqual(rpc(s,'LOGIN',user=u,password='wrong')['code'],401); self.assertEqual(rpc(s,'LOGIN',**auth)['code'],200)
        m=draft('alice@a.test','','سلام',[])
        for _ in range(2): self.assertEqual(upload(s,m,[])['code'],200)
        self.assertEqual(len(rpc(s,'LIST')['messages']),1); self.assertEqual(upload(s,{**m,'body':'different'},[])['code'],409); mid=dict(msg_id=m['msg_id']); self.assertTrue(rpc(s,'FETCH',**mid)['mail']['read']); self.assertEqual(rpc(s,'DELETE',**mid)['code'],200); self.assertEqual(upload(s,m,[])['code'],200); self.assertEqual(rpc(s,'FETCH',**mid)['code'],404)
        self.assertEqual(upload(s,draft('x@unknown.test','','',[]),[])['code'],550)
    def test_relay_and_restart(self):
        ip='127.0.0.2'; b=self.conn(ip); auth=dict(user='reader',password='local'); rpc(b,'REGISTER',**auth); rpc(b,'LOGIN',**auth)
        p=self.conn(ip); m=draft('reader@b.test','','سلام',[]); m['from']='alice@a.test'; self.assertEqual(rpc(p,'RELAY',**m)['code'],403); rpc(p,'HELLO',domain='a.test'); self.assertEqual(rpc(p,'RELAY',**{**m,'from':'alice@x.test'})['code'],403)
        for _ in range(2): self.assertEqual(rpc(p,'RELAY',**m)['code'],250)
        self.assertEqual(rpc(p,'RELAY',**{**m,'subject':'changed'})['code'],409); self.assertTrue(rpc(b,'FETCH',msg_id=m['msg_id'])['mail']['read']); self.b.terminate(); self.b.wait(); self.launch('server',ip,'b.test'); b=self.conn(ip); self.assertEqual(rpc(b,'LOGIN',**auth)['code'],200); self.assertTrue(rpc(b,'LIST')['messages'][0]['read'])
    def test_transfer_failure(self):
        s=self.conn(); auth=dict(user='files',password='local'); rpc(s,'REGISTER',**auth); rpc(s,'LOGIN',**auth); m=draft('files@a.test','','',[]); m['attachments']=[dict(name='x',size=2,sha256='0'*64)]
        self.assertEqual(rpc(s,'SEND',**m)['code'],202); s.sendall(b'xx'); self.assertEqual(recv(s)['code'],451); self.assertEqual(rpc(s,'LIST')['messages'],[])
        self.assertEqual(rpc(s,'SEND',**m)['code'],202); s.sendall(b'x'); self.assertEqual(s.recv(1),b''); n=self.conn(); rpc(n,'LOGIN',**auth); self.assertEqual(rpc(n,'LIST')['messages'],[])

if __name__=='__main__': unittest.main(verbosity=2)
