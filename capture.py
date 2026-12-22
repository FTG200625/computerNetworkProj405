r"""Windows CMD: py -3.11 capture.py (Docker Desktop + Wireshark/TShark)."""
import csv
import re
import shutil
import subprocess as sp
import sys
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent
BASE = ROOT/'results'
FILTER = 'tcp.len > 0 && (tcp.analysis.retransmission || tcp.analysis.fast_retransmission || tcp.analysis.spurious_retransmission)'


def compose(*args, timeout=60):
    return sp.check_output(['docker','compose',*args], cwd=ROOT, timeout=timeout, text=True).strip()


def shell(server, cmd, timeout=60):
    return compose('exec','-T',server,'sh','-ec',cmd,timeout=timeout)


def inspect(pcap, row, tshark):
    digest = row['sent_sha256']
    if not (row['result']=='success' and row['received_bytes']==row['file_bytes']=='1048576'
            and digest==row['received_sha256'] and len(digest)==64
            and digest.encode() in pcap.read_bytes()):
        raise ValueError('Capture does not match the verified transfer')
    stream = sp.check_output([tshark,'-r',str(pcap),'-Y',f'tcp contains "{digest}"','-T','fields','-e','tcp.stream'],text=True).split()
    if len(set(stream))!=1:
        raise ValueError('Expected a unique relay stream for the hash')
    query = 'tcp.stream == '+stream[0]+' && '+FILTER
    frames = sp.check_output([tshark,'-r',str(pcap),'-Y',query,'-T','fields','-e','frame.number','-e','tcp.seq','-e','tcp.len'],text=True).strip()
    pcap.with_suffix('.txt').write_text(query+'\nframe\tseq\tlen\n'+frames+'\n')
    return frames.split()[0] if frames else None


def make_report(out, name, row, frame, run):
    template = (BASE/'report.html').read_text(encoding='utf8')
    note = (f'اجرای تکمیلی Docker با تأخیر ۱۰ میلی‌ثانیه و اتلاف ۱٪ روی خروجی a و b: '
            f'در <code>{name}.pcap</code> بستهٔ {frame} در جریان پیوست با پیشوند هش '
            f'<code>{row["sent_sha256"][:12]}</code> توسط TShark ارسال مجدد تشخیص داده شد. '
            f'زمان {row["duration_seconds"]} ثانیه؛ اندازه و هش برابر. آمار صف در <code>tc_{run}.log</code> است. '
            'این نمونه مستقل از جدول صفحهٔ اول است. آزمون توقف محلی است.')
    html = re.sub('<aside id="extra">.*?</aside>', '<aside>'+note+'</aside>', template)
    (out/f'updated_{run}.html').write_text(html,encoding='utf8')


def fetch(remote, pcap):
    for ext in ('.pcap', '.log'):
        target = pcap.with_suffix(ext)
        data = sp.check_output(['docker','compose','exec','-T','a','cat',remote+ext], cwd=ROOT, timeout=60)
        if not data:
            sys.exit('Empty remote file: '+remote+ext)
        if target.exists():
            if target.read_bytes() != data:
                sys.exit('Will not overwrite '+str(target))
        else:
            with target.open('xb') as f:
                f.write(data)


def recover(name, tshark):
    if not re.fullmatch(r'combined[1-4]_[0-9a-f]{10}',name):
        sys.exit('Invalid trial name')
    run = name.split('_')[1]
    pcap = BASE/(name+'.pcap')
    fetch('/tmp/results'+name, pcap)
    print('Recovered:',pcap,flush=True)
    with (BASE/f'results_{run}.csv').open(newline='',encoding='utf-8-sig') as f:
        row, = [r for r in csv.DictReader(f) if name in r.values()]
    frame = inspect(pcap,row,tshark)
    text = (BASE/f'tc_{run}.log').read_text()
    def total(label):
        return sum(int(re.search(re.escape(name+' '+label+' '+s)+r' [^\n]*netem[^\n]*\n[^\n]*dropped (\d+)',text)[1]) for s in 'ab')
    dropped = total('end')-total('start')
    print(name,'drops:',dropped,'frame:',frame)
    if not frame or dropped <= 0:
        sys.exit('NO MATCH - saved the evidence; no new transfer started.')
    make_report(BASE,name,row,frame,run)
    print('MATCH - verify in Wireshark and print:',BASE/f'updated_{run}.html')


def main():
    tshark = shutil.which('tshark') or r'C:\Program Files\Wireshark\tshark.exe'
    if not Path(tshark).is_file():
        sys.exit('Install Wireshark with TShark first.')
    if sys.version_info < (3,11):
        sys.exit('Python 3.11+ required')
    if len(sys.argv) > 1:
        if len(sys.argv)==3 and sys.argv[1]=='--recover':
            return recover(sys.argv[2],tshark)
        sys.exit('Usage: capture.py [--recover combined1_RUNID]')
    if not {'a','b','dns','reference'} <= set(compose('ps','--services','--status','running').split()):
        sys.exit('Start the four MiniMail services first.')
    for s in 'ab':
        ip = shell(s,'ip -4 addr show dev eth0')
        if ('172.29.71.2/' if s=='a' else '172.29.71.3/') not in ip:
            sys.exit('Unexpected network: '+ip)
        if 'noqueue' not in shell(s,'tc qdisc show dev eth0'):
            sys.exit('Existing qdisc on '+s+'; no changes made.')
    shell('a','command -v tcpdump || (apt-get update && apt-get install -y --no-install-recommends tcpdump)',300)
    out = BASE
    run = uuid.uuid4().hex[:10]
    out.mkdir(exist_ok=True)
    print('Output:',out,flush=True)
    changed = []
    def stats(label):
        drops = 0
        for s in 'ab':
            text = shell(s,'tc -s qdisc show dev eth0')
            with (out/f'tc_{run}.log').open('a') as log:
                print(label,s,text,file=log)
            if 'netem' not in text:
                raise RuntimeError('Missing netem on '+s)
            drops += int(re.search(r'dropped (\d+)',text)[1])
        return drops
    try:
        for s in 'ab':
            shell(s,'tc qdisc add dev eth0 root netem delay 10ms loss 1%')
            changed.append(s)
        for i in range(1,5):
            name = f'combined{i}_{run}'
            remote = '/tmp/'+out.name+name
            pcap = out/(name+'.pcap')
            table = out/f'results_{run}.csv'
            before = stats(name+' start')
            cmd = (f'echo $$ > {remote}.pid; exec tcpdump -Z root -U -i eth0 -s 0 -w {remote}.pcap '
                   f'"tcp port 2525 and host 172.29.71.3" 2>{remote}.log')
            compose('exec','-T','-d','a','sh','-c',cmd)
            try:
                shell('a',f'for i in $(seq 1 50); do if grep -q "listening on" {remote}.log; then exit 0; fi; sleep 0.1; done; exit 1')
                sp.run([sys.executable,'bench.py',name,'2525','2526','b.test','--output',str(table)],cwd=ROOT,check=True,timeout=120)
                time.sleep(1)
            finally:
                shell('a',f'p=$(cat {remote}.pid); test "$(cat /proc/$p/comm)" = tcpdump; kill -INT $p; for i in $(seq 1 50); do test -d /proc/$p || exit 0; sleep 0.1; done; exit 1')
            dropped = stats(name+' end')-before
            fetch(remote, pcap)
            shell('a',f'rm -f {remote}.pcap {remote}.pid {remote}.log')
            with table.open() as f:
                row = list(csv.DictReader(f))[-1]
            frame = inspect(pcap,row,tshark)
            print(name,'drops:',dropped,'frame:',frame)
            if dropped>0 and frame:
                make_report(out,name,row,frame,run)
                print('MATCH - verify in Wireshark and print:',out/f'updated_{run}.html')
                return
        sys.exit('NO MATCH after four trials. Keep the evidence; no claim of a matching retransmission.')
    finally:
        errors = []
        for s in reversed(changed):
            try:
                shell(s,'tc qdisc del dev eth0 root')
            except Exception:
                errors.append(s)
        if errors:
            raise RuntimeError('Manual netem cleanup required: '+str(errors))

if __name__=='__main__':
    main()
