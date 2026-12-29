import argparse, getpass, hashlib, json, shlex, shutil, socket, tempfile, uuid
from pathlib import Path
from wire import Failure, metadata, receive_files, recv, send, transmit

def rpc(s,t,**fields):
    send(s,dict(type=t,**fields)); return recv(s)

def draft(to,subject,body,paths):
    items=[]
    for p in paths:
        with p.open('rb') as f: digest=hashlib.file_digest(f,'sha256').hexdigest()
        items.append(dict(name=p.name,size=p.stat().st_size,sha256=digest))
    return dict(msg_id=str(uuid.uuid4()),to=to,subject=subject,body=body,attachments=items)

def upload(s,m,paths):
    r=rpc(s,'SEND',**m)
    if r['code']==202: transmit(s,paths); r=recv(s)
    return r

def main():
    ap=argparse.ArgumentParser(); ap.add_argument('host'); ap.add_argument('port',type=int,nargs='?',default=2525); args=ap.parse_args()
    s=None; last=None
    print('register USER | login USER | send TO "subject" "body" [FILE ...] | retry | list | fetch UUID | delete UUID | quit')
    try:
        while True:
            try:
                parts=shlex.split(input('mail> '));
                if not parts: continue
                cmd,*v=parts; t=cmd.upper()
                if s is None: s=socket.create_connection((args.host,args.port),25)
                if t in ('REGISTER','LOGIN') and len(v)==1: r=rpc(s,t,user=v[0],password=getpass.getpass())
                elif t in ('LIST','QUIT') and not v: r=rpc(s,t)
                elif t in ('DELETE','FETCH') and len(v)==1:
                    r=rpc(s,t,msg_id=v[0]);
                    if t=='FETCH' and r['code']==200:
                        items=metadata(r['mail']['attachments'])
                        with tempfile.TemporaryDirectory() as tmp:
                            previous_timeout = s.gettimeout()
                            try:
                                s.settimeout(10)
                                paths = receive_files(s, items, tmp)
                            finally:

                               
                                if s.fileno() != -1:
                                    s.settimeout(previous_timeout)
                            if paths:
                                Path('downloads').mkdir(exist_ok=True)
                                out = Path(tempfile.mkdtemp(dir='downloads'))
                                print(out)
                                for i, (path, item) in enumerate(zip(paths, items)):
                                    shutil.copyfile(path, out / (str(i) + '-' + item['name']))
                elif t=='SEND' and len(v)>=3:
                    paths=list(map(Path,v[3:])); last=(draft(*v[:3],paths),paths); r=upload(s,*last)
                elif t=='RETRY' and last: r=upload(s,*last)
                else: print('Invalid command or arguments'); continue
                print(json.dumps(r,ensure_ascii=False,indent=2));
                if t=='QUIT': break
            except (OSError,EOFError,Failure) as e:
                print('I/O failed:',e,'; login on a new connection before retrying.')
                if s: s.close(); s=None
                if isinstance(e,EOFError) and not __import__('sys').stdin.isatty(): break
            except ValueError as e: print(e)
    except KeyboardInterrupt: pass
    finally:
        if s: s.close()

if __name__=='__main__': main()
