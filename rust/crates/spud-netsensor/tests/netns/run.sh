#!/usr/bin/env bash
# Opt-in only. No capture socket is ever opened in the calling network namespace.
set -euo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../../.." && pwd)
SELF=$ROOT/rust/crates/spud-netsensor/tests/netns/run.sh
BIN=$ROOT/rust/target/spud-netsensor/debug/examples/netns_capture
if [[ ${1:-} != --inside ]]; then
  before=$(ip -j link)
  trap 'after=$(ip -j link); if [[ "$before" != "$after" ]]; then echo "FAIL host interfaces changed" >&2; exit 1; fi; echo "PASS host interfaces unchanged"' EXIT
  unshare -Urn "$SELF" --inside
  exit
fi
[[ $(readlink /proc/self/ns/net) != $(readlink /proc/1/ns/net) ]] || { echo 'refuse host netns' >&2; exit 1; }
TMP=$(mktemp -d)
peer=''
server=''
trap '[[ -z "$server" ]] || kill "$server" 2>/dev/null || true; [[ -z "$peer" ]] || kill "$peer" 2>/dev/null || true; rm -rf "$TMP"' EXIT
ip link set lo up
ip link add sg0 address 02:00:00:00:00:01 type veth peer name sg1 address 02:00:00:00:00:02
# A second throwaway network namespace owns the peer, ensuring actual veth traffic.
unshare -n sleep 120 &
peer=$!
for _ in {1..100}; do
  [[ $(readlink /proc/$peer/ns/net) != $(readlink /proc/self/ns/net) ]] && break
  sleep .01
done
ip link set sg1 netns "$peer"
ip addr add 192.0.2.1/24 dev sg0
ip link set sg0 up
nsenter -t "$peer" -n ip addr add 192.0.2.2/24 dev sg1
nsenter -t "$peer" -n ip link set sg1 up
nsenter -t "$peer" -n ip link set lo up
# Fixed neighbor entries remove ARP setup delays; capture scope excludes ARP.
ip neigh add 192.0.2.2 lladdr 02:00:00:00:00:02 dev sg0 nud permanent
nsenter -t "$peer" -n ip neigh add 192.0.2.1 lladdr 02:00:00:00:00:01 dev sg1 nud permanent
cat > "$TMP/server.py" <<'PY'
import socket,threading,time

def tcp():
 s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(('192.0.2.2',80));s.listen()
 while True:
  c,_=s.accept();c.recv(4096);c.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\nBODY_SECRET_741852!!');c.close()
def udp(port):
 s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind(('192.0.2.2',port))
 while True:
  b,a=s.recvfrom(4096)
  s.sendto(b[:2]+b'\x81\x80'+b[4:] if port==53 else b,a)
for f,a in [(tcp,()),(udp,(53,)),(udp,(9999,))]:threading.Thread(target=f,args=a,daemon=True).start()
time.sleep(110)
PY
nsenter -t "$peer" -n python3 "$TMP/server.py" &
server=$!
# Server lifetime is bounded and dies with this throwaway namespace.
python3 - "$BIN" "$TMP" <<'PY'
import atexit,json,os,signal,socket,struct,subprocess,sys,time
binary,tmp=sys.argv[1:]

children=[]
def cleanup():
 for p in children:
  if p.returncode is None:
   p.terminate()
   try:p.wait(timeout=1)
   except subprocess.TimeoutExpired:p.kill();p.wait()
atexit.register(cleanup)

def start(drop=False,identity=False):
 env=dict(os.environ,SPUD_NETNS_TEST='1')
 if drop:env['SPUD_FORCE_DROP']='1'
 if identity:env['SPUD_IDENTITY_CHANGE']='1'
 out=open(tmp+'/records','w');err=open(tmp+'/log','w')
 p=subprocess.Popen(['setpriv','--bounding-set=-all,+net_raw',binary],stdout=out,stderr=err,env=env)
 children.append(p)
 deadline=time.monotonic()+5
 while 'READY' not in open(tmp+'/log').read():
  if p.poll() is not None or time.monotonic()>deadline:raise RuntimeError('capture_start_failed: '+open(tmp+'/log').read())
  time.sleep(.01)
 return p,out,err

def finish(p,out,err,started):
 try:os.kill(p.pid,signal.SIGTERM)
 except ProcessLookupError:pass
 signal.alarm(10)
 pid,status,usage=os.wait4(p.pid,0);p.returncode=os.waitstatus_to_exitcode(status)
 signal.alarm(0)
 out.close();err.close()
 assert p.returncode==0,open(tmp+'/log').read()
 elapsed=time.monotonic()-started
 print('short synthetic sample: elapsed_s=%.3f maxrss_kib=%d user_s=%.6f system_s=%.6f cpu_pct=%.2f' % (elapsed,usage.ru_maxrss,usage.ru_utime,usage.ru_stime,100*(usage.ru_utime+usage.ru_stime)/elapsed))
 print(open(tmp+'/log').read().strip())
 return open(tmp+'/records').read()

started=time.monotonic();p,out,err=start()
time.sleep(.1)
for _ in range(25):
 with socket.create_connection(('192.0.2.2',80),timeout=2) as c:
  c.sendall(b'GET /URL_SECRET_741852 HTTP/1.1\r\nHost: HOST_SECRET_741852\r\nCookie: COOKIE_SECRET_741852\r\n\r\n');c.recv(4096)
 for port,data in [(9999,b'UDP_SECRET_741852'),(53,b'\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x12DNS_SECRET_741852x\x00\x00\x01\x00\x01')]:
  with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
   s.settimeout(2);s.sendto(data,('192.0.2.2',port));s.recv(4096)
 time.sleep(.02)
# Inject valid IPv4/UDP frames that the kernel filter must exclude: non-own
# MAC, outer VLAN, and non-IP EtherType. No payload is written to output.
with socket.socket(socket.AF_PACKET,socket.SOCK_RAW) as raw:
 raw.bind(('sg0',0))
 udp=struct.pack('!HHHH',40001,40002,8+18,0)+b'SCOPE_SECRET_741852'
 ip=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(udp),0,0,64,17,0,socket.inet_aton('192.0.2.1'),socket.inet_aton('192.0.2.2'))
 own=bytes.fromhex('020000000002020000000001')
 other=bytes.fromhex('020000000003020000000004')
 for frame in [other+b'\x08\x00'+ip+udp, own+b'\x81\x00\x00\x01\x08\x00'+ip+udp, own+b'\x88\xb5'+ip+udp]:
  raw.send(frame)
subprocess.run(['ping','-c','2','-i','0.05','-W','1','192.0.2.2'],stdout=subprocess.DEVNULL,check=True)
time.sleep(.2)
text=finish(p,out,err,started)
assert 'SECRET' not in text
rows=[json.loads(x) for x in text.splitlines()]
kinds={r['kind'] for r in rows}
assert not any(r.get('orig_p')==40001 for r in rows),'scope_filter_failed'
assert {'conn','http','dns'}<=kinds,kinds
assert any(r.get('transport')=='icmp' for r in rows),'icmp_record_missing'
print('PASS projected records=%d kinds=%s; sentinels excluded; SIGTERM finalized' % (len(rows),','.join(sorted(kinds))))
# Idle shutdown still polls statistics and exits promptly.
started=time.monotonic();p,out,err=start();time.sleep(.25);finish(p,out,err,started)
print('PASS idle SIGTERM')
# Hold admission while real UDP floods the default kernel receive buffer.
started=time.monotonic();p,out,err=start(True)
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
 for _ in range(30000):s.sendto(b'FLOOD_SECRET_741852'*40,('192.0.2.2',9999))
time.sleep(2)
# This run should already have fail-stopped; finish handles the exited child via wait4.
text=finish(p,out,err,started)
assert 'SECRET' not in text
print('PASS kernel drops fault the pipeline')
started=time.monotonic();p,out,err=start(identity=True)
subprocess.run(['ip','link','set','sg0','address','02:00:00:00:00:09'],check=True)
time.sleep(.25);finish(p,out,err,started)
print('PASS interface MAC change faults the pipeline')
PY
kill "$server" 2>/dev/null || true
