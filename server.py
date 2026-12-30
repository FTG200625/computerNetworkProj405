import logging, os, socket, socketserver, sqlite3, struct, tempfile, uuid
from contextlib import closing
import store, dns_service as dns
from wire import Failure, FrameSize, metadata, receive_files, recv, send, transmit

DOMAIN=os.environ['DOMAIN']; PORT=int(os.getenv('MAIL_PORT',2525))
ALLOWED={'fresh':{'HELLO','REGISTER','LOGIN'},'user':{'SEND','LIST','FETCH','DELETE'},'peer':{'RELAY'}}
KNOWN=set.union(*ALLOWED.values())|{'QUIT'}

def address(x):
    u,d=x.split('@'); dns.encode(d)
    if not u: raise ValueError('empty mailbox')
    return u,d

def relay(domain,m,paths):
    try:
        host=dns.lookup(dns.lookup(domain,15),1)
        with socket.create_connection((host,PORT),10) as s:
            send(s,{'type':'HELLO','domain':DOMAIN}); r=recv(s)
            if (r.get('type'),r.get('code'))!=('HELLO',200): raise Failure(451,'HELLO rejected')
            send(s,{'type':'RELAY',**m}); r=recv(s)
            if r.get('type')=='RELAY' and r.get('code')==202 and paths:
                transmit(s,paths); r=recv(s)
            if r.get('type')!='RELAY' or r.get('code')!=250:
                code=r.get('code'); raise Failure(code if code in (400,403,409,451,550) else 451,r.get('message','relay failed'))
    except (OSError,EOFError,ValueError,IndexError,struct.error) as e: raise Failure(451,'destination: '+str(e))

class Handler(socketserver.BaseRequestHandler):
    def log_failure(self, t, mid, code, reason):
        """Log a failed request with its message ID whenever one is available."""
        logging.warning(
            '%s command=%s msg_id=%s code=%s error=%s',
            self.client_address[0],
            t,
            mid.get('msg_id', '-'),
            code,
            str(reason),
        )

    def reply(self,t,c,**extra):
        send(self.request,dict(type=t,code=c,**extra)); logging.info('%s %s %d',self.client_address[0],t,c)

    def handle(self):
        self.state='fresh'; self.ident=None
        with closing(sqlite3.connect(store.DB)) as db:
            while True:
                t='ERROR'; mid={}; self.request.settimeout(None)
                try:
                    q=recv(self.request); kind=q.get('type')
                    if not isinstance(kind,str) or kind not in KNOWN: raise ValueError('unknown command')
                    t=kind
                    if t=='QUIT': self.reply(t,200); return
                    if t not in ALLOWED[self.state]: raise Failure(403,'not allowed in this session')
                    if t in ('SEND','RELAY','FETCH','DELETE'):
                        if not isinstance(q.get('msg_id'),str): raise ValueError('expected UUID')
                        uuid.UUID(q['msg_id']); mid={'msg_id':q['msg_id']}
                    with tempfile.TemporaryDirectory() as tmp: self.command(db,q,t,tmp,mid)
                except FrameSize as e:
                    self.log_failure(t,mid,400,e)
                    self.reply(t,400,message=str(e))
                    return
                except (EOFError,ConnectionError,TimeoutError) as e:
                    # The peer is gone or the attachment receive timed out;
                    # no protocol response can be sent on this connection.
                    self.log_failure(t,mid,'no-response',e)
                    return
                except Failure as e:
                    self.log_failure(t,mid,e.code,e)
                    self.reply(t,e.code,message=str(e),**mid)
                except (KeyError,ValueError,AttributeError,TypeError,RecursionError) as e:
                    self.log_failure(t,mid,400,e)
                    self.reply(t,400,message='invalid request',**mid)
                except (sqlite3.Error,OSError,OverflowError) as e:
                    self.log_failure(t,mid,451,e)
                    self.reply(t,451,message='storage or I/O failure',**mid)
                    return

    def command(self,db,q,t,tmp,mid):
        if t in ('LOGIN','REGISTER'):
            u,p=q['user'],q['password']
            if not all(isinstance(x,str) and x for x in (u,p)) or '@' in u: raise ValueError()
            store.account(db,t,u,p)
            if t=='LOGIN': self.state='user'; self.ident=u+'@'+DOMAIN
            self.reply(t,200)
        elif t=='HELLO':
            dns.encode(q['domain']); self.state='peer'; self.ident=q['domain']; self.reply(t,200)
        elif t=='LIST': self.reply(t,200,messages=store.listing(db,self.ident))
        elif t in ('FETCH','DELETE'):
            data,paths=store.access(db,t,self.ident,q['msg_id'],tmp); self.reply(t,200,**data); transmit(self.request,paths)
        else:
            m={k:q[k] for k in ('msg_id','to','subject','body')}
            if not all(isinstance(v,str) for v in m.values()): raise ValueError()
            u,d=address(m['to']); m['from']=q['from'] if t=='RELAY' else self.ident
            if t=='RELAY' and address(m['from'])[1]!=self.ident: raise Failure(403,'sender domain mismatch')
            m['attachments']=metadata(q['attachments'])
            if d==DOMAIN:
                if not db.execute('select 1 from users where u=?',(u,)).fetchone(): raise Failure(550,'unknown recipient')
            elif t=='RELAY': raise Failure(550,'wrong destination domain')
            paths=[]
            if m['attachments']:
                self.reply(t,202,**mid)

             
                self.request.settimeout(10)
                try:
                    paths=receive_files(self.request,m['attachments'],tmp)
                finally:

                  
                    self.request.settimeout(None)
            if d==DOMAIN: store.deliver(db,m,paths)
            else: relay(d,m,paths)
            self.reply(t,250 if t=='RELAY' else 200,**mid)

class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address=True
    daemon_threads=True

if __name__=='__main__':
    logging.basicConfig(level=logging.INFO,format='%(asctime)s %(message)s'); store.init()
    with Server((os.getenv('BIND','0.0.0.0'),PORT),Handler) as server: server.serve_forever()
