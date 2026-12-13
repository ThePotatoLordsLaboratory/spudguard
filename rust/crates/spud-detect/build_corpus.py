# Maintainer generator: independently authored IR and synthetic fixtures, no XML reader.
import json,re
from pathlib import Path
root=Path(__file__).parent
# This historical generator predates hand-maintained group/FTS typed definitions.
# Refuse to erase those definitions or their fixtures on an accidental rerun.
if any(e['id'] == '40112' and e['status'] == 'implemented'
       for e in json.loads((root/'census.json').read_text())['entries']):
 raise SystemExit('Historical generator fenced: edit src/corpus.rs and typed fixtures directly.')
rows=[]; fixtures=[]
def rule(i,l,parents=(),equal=None,patterns=None,freq=None,ignore=0,no_log=False,no_alert=False,sample=None):
 rows.append(dict(id=i,level=l,parents=list(parents),equal=equal or {},patterns=patterns or {},freq=freq,ignore=ignore,no_log=no_log,no_alert=no_alert))
 if sample is not None: fixtures.append(dict(id=i,fields=sample))
def family(i,name): rule(i,0,equal={'decoder':name},sample={'decoder':name})
def leaf(i,l,p,field,pattern,sample): rule(i,l,[p],patterns={field:pattern},sample=sample)
def corr(i,p,n,t,same=['srcip'],diff=[],ignore=0): rule(i,10,[p],freq=(p,n,t,same,diff),ignore=ignore)
family(5300,'su');family(5400,'sudo');family(5500,'pam');family(5700,'sshd');family(31100,'web-log');family(4100,'firewall');family(80700,'auditd')
for i,l,kind in [(550,7,'modified'),(553,7,'deleted'),(554,5,'added')]: rule(i,l,equal={'decoder':'fim','fim.kind':kind},sample={'decoder':'fim','fim.kind':kind,'file':'/tmp/example'})
rule(100766,10,[550,554],patterns={'file':r'^/etc/systemd/system/[^/]+\.service$'},sample={'decoder':'fim','fim.kind':'added','file':'/etc/systemd/system/example.service'})
for i,l,p,pat,body in [(5301,5,5300,r'(?i:authentication failure; |failed|BAD su)|^-','failed'),(5302,9,5301,r'(?i:^root)','failed'),(5306,0,5300,r'(?i:unknown class)','unknown class'),(5401,5,5400,r'(?i:incorrect password attempt)','incorrect password attempt'),(5404,10,5401,r'(?i:3 incorrect password attempts)','3 incorrect password attempts'),(5405,5,5400,r'(?i:user NOT in sudoers)','user NOT in sudoers'),(5406,5,5400,r'(?i:command not allowed)','command not allowed'),(5501,3,5500,r'(?i:session opened for user )','session opened for user test'),(5502,3,5500,r'(?i:session closed for user )','session closed for user test'),(5503,5,5500,r'(?i:authentication failure; logname=)','authentication failure; logname=test'),(5504,5,5500,r'(?i:check pass; user unknown)','check pass; user unknown'),(5710,5,5700,r'(?i:illegal user|invalid user)','invalid user test'),(5715,3,5700,r'(?i:^Accepted|authenticated\.$)','Accepted publickey for test'),(5716,5,5700,r'(?i:^Failed|^error: PAM: Authentication)','Failed unknown'),(5760,5,5716,r'(?i:Failed password|Failed keyboard|authentication error)','Failed password for test')]:
 decoder='su' if i<5400 else 'sudo' if i<5500 else 'pam' if i<5700 else 'sshd'
 leaf(i,l,p,'user' if i==5302 else 'message',pat,dict(decoder=decoder,message=body,user='root'))
# 5760's alternative attachment; stable placement only under first existing parent in this subset.
next(r for r in rows if r['id']==5760)['parents'].append(5700)
rule(100767,10,[5405],sample={'decoder':'sudo','message':'user NOT in sudoers'})
for i,rootuser in [(5402,True),(5407,False)]:
 pat=r' ; USER='+('root' if rootuser else '[^ ]+')+r' ; (?:TSID=[^ ]+ ; )?COMMAND='
 leaf(i,3,5400,'message',pat,{'decoder':'sudo','message':'a : TTY=x ; PWD=/ ; USER='+('root' if rootuser else 'test')+' ; COMMAND=/bin/true'})
for i,p,n,t,ig in [(5712,5710,8,120,60),(5720,5716,8,360,0),(5763,5760,8,120,60)]: corr(i,p,n,t,ignore=ig)
# Raw URL bytes: no decoding, no Unicode folding.
sql=['=select%20','select+','insert%20','%20from%20','%20where%20','union%20','union+','where+','null,null','xp_cmdshell']
xss=['%3Cscript','%3C%2Fscript','script>','script%3E','SRC=javascript','IMG%20','%20ONLOAD=','INPUT%20','iframe%20']
susp=['%027','%00','%01','%7f','%2E%2E','%0A','%0D','../..','..\\..','echo;','cmd.exe','root.exe','_mem_bin','msadc','/winnt/','/boot.ini','/x90/','default.ida','/sumthin','nsiislog.dll','chmod%','wget%','cd%20','exec%20','../..//','%5C../%5C','././././','2e%2e%5c%2e','\\x5C\\x5C']
for i,l,parts,url in [(31103,7,sql,'/?q=select+1'),(31104,6,susp,'/?x=%00'),(31105,6,xss,'/?q=%3Cscript')]: leaf(i,l,31100,'url','(?i:'+ '|'.join(re.escape(x) for x in parts)+')',{'decoder':'web-log','url':url,'status':'500'})
leaf(31101,5,31100,'status','^4',{'decoder':'web-log','url':'/missing','status':'404'})
rule(31108,0,[31100],patterns={'status':'^[23]','url':r'^[^?]*$'},sample={'decoder':'web-log','status':'200','url':'/'})
next(r for r in rows if r['id']==31103)['parents'].append(31108)
for i,p,n,t in [(31151,31101,14,90),(31152,31103,8,120),(31153,31104,10,120),(31154,31105,10,120)]: corr(i,p,n,t)
rule(31115,13,[31100],sample={'decoder':'web-log','message':'x'*7900})
rule(31106,6,[31103,31104,31105],patterns={'status':'^200'},sample={'decoder':'web-log','url':'/?q=select+1','status':'200'})
rule(31107,0,[31103,31104,31105],patterns={'url':r'(?i:^/search\.php\?search=|^/index\.php\?searchword=)'},sample={'decoder':'web-log','url':'/search.php?search=select+1'})
leaf(100762,10,31104,'url',r'(?i:\.\./|%2e%2e)',{'decoder':'web-log','url':'/../../a'})
rule(100764,3,[31100,31101,31108],patterns={'url':r'(?i:^/(?:\.git(?:/|$)|\.env(?:$|\?)|admin(?:/|$|\?)|metrics(?:$|\?)|cgi-bin(?:/|$)|server-status(?:$|\?)|wp-admin(?:/|$)))'},no_log=True,sample={'decoder':'web-log','url':'/.env','status':'404'})
corr(100765,100764,5,30,diff=['url'],ignore=60)
rule(100760,3,[4100],patterns={'message':r'^\[UFW BLOCK\].*\bPROTO=TCP\b'},no_log=True,sample={'decoder':'firewall','message':'[UFW BLOCK] SRC=1 PROTO=TCP'})
corr(100761,100760,8,30,['srcip','dstip'],['dstport'],60)
rule(100740,0,[80700],patterns={'audit.key':'(?i:^defense_exec$)','audit.type':'(?i:^SYSCALL$)'},sample={'decoder':'auditd','audit.key':'defense_exec','audit.type':'SYSCALL'})
exe=r'/(?:sh|bash|dash|zsh|ksh|busybox|python(?:3(?:\.[0-9]+)?)?|perl|ruby|php[0-9.]*)$'
base={'decoder':'auditd','audit.key':'defense_exec','audit.type':'SYSCALL','audit.success':'yes','audit.exe':'/bin/sh'}
rule(100741,0,[100740],patterns={'audit.success':'(?i:^yes$)','audit.exe':exe},sample=base)
for i,l,uid in [(100742,10,'33'),(100743,7,'0'),(100744,10,'1000')]:
 eq={'audit.euid':uid}; pat={}
 if i!=100742: eq['audit.auid']='4294967295';pat['audit.tty']=r'^(?:none|\(none\))$'
 if i==100743: pat['audit.exe']=r'/(?:sh|bash|dash|zsh|ksh|busybox)$'
 rule(i,l,[100741],equal=eq,patterns=pat,sample=base|eq|{'audit.tty':'(none)'})
rule(100700,0,equal={'decoder':'json'},patterns={'defense_flow_type':r'[^ ]'},sample={'decoder':'json','defense_flow_type':'unknown'})
for i,l,name in [(701,10,'vertical_scan'),(702,10,'horizontal_scan'),(703,10,'untrusted_admin_attempt'),(704,10,'new_device_sensitive'),(705,7,'new_admin_path'),(706,7,'large_upload'),(707,6,'new_device'),(708,3,'admin_sweep'),(709,12,'threat_intel_contact'),(710,10,'untrusted_outbound_port'),(711,7,'suspicious_outbound_port')]:
 rule(100000+i,l,[100700],patterns={'defense_flow_type':'(?i:^'+name+'$)'},sample={'decoder':'json','defense_flow_type':name})
# Error status branches and their custom Shellshock promotion.
leaf(31120,5,31100,'status','^5',{'decoder':'web-log','status':'500'})
rule(31166,6,[31101,31120],patterns={'message':r'"\(\) *\{ *[A-Za-z0-9_@-]*:?; *\} *;'},sample={'decoder':'web-log','status':'500','message':'"() { :; };'})
rule(100763,10,[31166],sample={'decoder':'web-log','status':'500','message':'"() { :; };'})
leaf(5701,8,5700,'message','(?i:Bad\\ protocol\\ version\\ identification)',{'decoder': 'sshd', 'message': 'Bad protocol version identification'})
leaf(5704,4,5700,'message','(?i:fatal:\\ Timeout\\ before\\ authentication\\ for)',{'decoder': 'sshd', 'message': 'fatal: Timeout before authentication for'})
leaf(5706,6,5700,'message','(?i:Did\\ not\\ receive\\ identification\\ string\\ from)',{'decoder': 'sshd', 'message': 'Did not receive identification string from'})
leaf(5707,14,5700,'message','(?i:fatal:\\ buffer_get_string:\\ bad\\ string)',{'decoder': 'sshd', 'message': 'fatal: buffer_get_string: bad string'})
leaf(5709,0,5700,'message',"(?i:error:\\ Could\\ not\\ get\\ shadow\\ information\\ for\\ NOUSER|fatal:\\ Read\\ from\\ socket\\ failed:\\ |error:\\ ssh_msg_send:\\ write|^syslogin_perform_logout:\\ |^pam_succeed_if\\(sshd:auth\\):\\ error\\ retrieving\\ information\\ about\\ user|can't\\ verify\\ hostname:\\ getaddrinfo)",{'decoder': 'sshd', 'message': 'error: Could not get shadow information for NOUSER'})
leaf(5711,0,5700,'message','(?i:authentication\\ failure;\\ logname=\\ uid=0\\ euid=0\\ tty=ssh|input_userauth_request:\\ invalid\\ user|PAM:\\ User\\ not\\ known\\ to\\ the\\ underlying\\ authentication\\ module\\ for\\ illegal\\ user|error\\ retrieving\\ information\\ about\\ user)',{'decoder': 'sshd', 'message': 'authentication failure; logname= uid=0 euid=0 tty=ssh'})
leaf(5713,6,5700,'message','(?i:Corrupted\\ check\\ bytes\\ on)',{'decoder': 'sshd', 'message': 'Corrupted check bytes on'})
leaf(5717,4,5700,'message','(?i:error:\\ Bad\\ prime\\ description\\ in\\ line)',{'decoder': 'sshd', 'message': 'error: Bad prime description in line'})
leaf(5718,5,5700,'message','(?i:not\\ allowed\\ because)',{'decoder': 'sshd', 'message': 'not allowed because'})
leaf(5721,0,5700,'message','(?i:Received\\ disconnect\\ from)',{'decoder': 'sshd', 'message': 'Received disconnect from'})
leaf(5722,0,5700,'message','(?i:Connection\\ closed)',{'decoder': 'sshd', 'message': 'Connection closed'})
leaf(5723,0,5700,'message','(?i:error:\\ buffer_get_bignum2_ret:\\ negative\\ numbers\\ not\\ supported)',{'decoder': 'sshd', 'message': 'error: buffer_get_bignum2_ret: negative numbers not supported'})
leaf(5724,0,5700,'message','(?i:fatal:\\ buffer_get_bignum2:\\ buffer\\ error)',{'decoder': 'sshd', 'message': 'fatal: buffer_get_bignum2: buffer error'})
leaf(5725,0,5700,'message','(?i:fatal:\\ Write\\ failed:\\ Host\\ is\\ down)',{'decoder': 'sshd', 'message': 'fatal: Write failed: Host is down'})
leaf(5726,5,5700,'message','(?i:error:\\ PAM:\\ Module\\ is\\ unknown\\ for)',{'decoder': 'sshd', 'message': 'error: PAM: Module is unknown for'})
leaf(5727,0,5700,'message','(?i:failed:\\ Address\\ already\\ in\\ use\\.)',{'decoder': 'sshd', 'message': 'failed: Address already in use.'})
leaf(5728,4,5700,'message','(?i:Authentication\\ service\\ cannot\\ retrieve\\ user\\ credentials)',{'decoder': 'sshd', 'message': 'Authentication service cannot retrieve user credentials'})
leaf(5729,0,5700,'message','(?i:debug1:\\ attempt)',{'decoder': 'sshd', 'message': 'debug1: attempt'})
leaf(5731,6,5700,'message','(?i:AKASSH_Version_Mapper1\\.)',{'decoder': 'sshd', 'message': 'AKASSH_Version_Mapper1.'})
leaf(5732,0,5700,'message','(?i:error:\\ connect_to\\ )',{'decoder': 'sshd', 'message': 'error: connect_to '})
leaf(5733,0,5700,'message','(?i:Invalid\\ credentials)',{'decoder': 'sshd', 'message': 'Invalid credentials'})
leaf(5734,0,5700,'message','(?i:Could\\ not\\ load\\ host\\ key)',{'decoder': 'sshd', 'message': 'Could not load host key'})
leaf(5735,0,5700,'message','(?i:Write\\ failed:\\ Broken\\ pipe)',{'decoder': 'sshd', 'message': 'Write failed: Broken pipe'})
leaf(5736,0,5700,'message','(?i:^error:\\ setsockopt\\ SO_KEEPALIVE:\\ Connection\\ reset\\ by\\ peer$|^error:\\ accept:\\ Software\\ caused\\ connection\\ abort$)',{'decoder': 'sshd', 'message': 'error: setsockopt SO_KEEPALIVE: Connection reset by peer'})
leaf(5737,5,5700,'message','(?i:^fatal:\\ Cannot\\ bind\\ any\\ address\\.$)',{'decoder': 'sshd', 'message': 'fatal: Cannot bind any address.'})
leaf(5738,5,5700,'message','(?i:set_loginuid\\ failed\\ opening\\ loginuid$)',{'decoder': 'sshd', 'message': 'set_loginuid failed opening loginuid'})
leaf(5739,4,5700,'message','(?i:^error:\\ Could\\ not\\ stat\\ AuthorizedKeysCommand)',{'decoder': 'sshd', 'message': 'error: Could not stat AuthorizedKeysCommand'})
leaf(5740,4,5700,'message','(?i:Connection\\ reset\\ by\\ peer$)',{'decoder': 'sshd', 'message': 'Connection reset by peer'})
leaf(5741,4,5700,'message','(?i:Connection\\ refused$)',{'decoder': 'sshd', 'message': 'Connection refused'})
leaf(5742,4,5700,'message','(?i:Connection\\ timed\\ out$)',{'decoder': 'sshd', 'message': 'Connection timed out'})
leaf(5743,4,5700,'message','(?i:No\\ route\\ to\\ host$)',{'decoder': 'sshd', 'message': 'No route to host'})
leaf(5744,4,5700,'message','(?i:failure\\ direct\\-tcpip$)',{'decoder': 'sshd', 'message': 'failure direct-tcpip'})
leaf(5745,4,5700,'message','(?i:Transport\\ endpoint\\ is\\ not\\ connected$)',{'decoder': 'sshd', 'message': 'Transport endpoint is not connected'})
leaf(5746,4,5700,'message','(?i:get_remote_port\\ failed$)',{'decoder': 'sshd', 'message': 'get_remote_port failed'})
leaf(5747,6,5700,'message','(?i:bad\\ client\\ public\\ DH\\ value)',{'decoder': 'sshd', 'message': 'bad client public DH value'})
leaf(5748,6,5700,'message','(?i:Corrupted\\ MAC\\ on\\ input\\.)',{'decoder': 'sshd', 'message': 'Corrupted MAC on input.'})
leaf(5749,4,5700,'message','(?i:^Bad\\ packet\\ length)',{'decoder': 'sshd', 'message': 'Bad packet length'})
leaf(5750,0,5700,'message','(?i:Unable\\ to\\ negotiate\\ with\\ |Unable\\ to\\ negotiate\\ a\\ key|fatal:\\ no\\ matching)',{'decoder': 'sshd', 'message': 'Unable to negotiate with '})
leaf(5751,1,5700,'message','(?i:no\\ hostkey\\ alg\\ \\[preauth\\])',{'decoder': 'sshd', 'message': 'no hostkey alg [preauth]'})
leaf(5752,2,5750,'message','(?i:no\\ matching\\ key\\ exchange\\ method\\ found\\.|Unable\\ to\\ negotiate\\ a\\ key\\ exchange\\ method)',{'decoder': 'sshd', 'message': 'Unable to negotiate with no matching key exchange method found.'})
leaf(5753,2,5750,'message','(?i:no\\ matching\\ cipher\\ found)',{'decoder': 'sshd', 'message': 'Unable to negotiate with no matching cipher found'})
leaf(5754,1,5700,'message','(?i:Failed\\ to\\ create\\ session:\\ )',{'decoder': 'sshd', 'message': 'Failed to create session: '})
leaf(5755,3,5700,'message','(?i:bad\\ ownership\\ or\\ modes\\ for\\ file)',{'decoder': 'sshd', 'message': 'bad ownership or modes for file'})
leaf(5756,0,5700,'message','(?i:\\ failed,\\ subsystem\\ not\\ found$)',{'decoder': 'sshd', 'message': ' failed, subsystem not found'})
leaf(5757,0,5700,'message','(?i:but\\ this\\ does\\ not\\ map\\ back\\ to\\ the\\ address\\ \\-\\ POSSIBLE\\ BREAK\\-IN\\ ATTEMPT!$)',{'decoder': 'sshd', 'message': 'but this does not map back to the address - POSSIBLE BREAK-IN ATTEMPT!'})
leaf(5758,8,5700,'message','(?i:^error:\\ maximum\\ authentication\\ attempts\\ exceeded\\ )',{'decoder': 'sshd', 'message': 'error: maximum authentication attempts exceeded '})
leaf(5759,2,5750,'message','(?i:no\\ matching\\ mac\\ found)',{'decoder': 'sshd', 'message': 'Unable to negotiate with no matching mac found'})
leaf(5761,0,5700,'message','(?i:Disconnected\\ from\\ user)',{'decoder': 'sshd', 'message': 'Disconnected from user'})
leaf(5762,4,5700,'message','(?i:Connection\\ reset)',{'decoder': 'sshd', 'message': 'Connection reset'})
corr(5551,5503,8,180)
# Own canary and vulnerability research rules, from approved local author sources.
rule(100500,10,equal={'decoder':'json'},patterns={'defense_canary':r'^pipeline-test-v1$'},sample={'decoder':'json','defense_canary':'pipeline-test-v1'})
rule(100720,0,equal={'decoder':'json'},patterns={'defense_vuln_type':r'\S+'},sample={'decoder':'json','defense_vuln_type':'unknown'})
for i,l,suffix in [(100721,10,'critical'),(100722,7,'high'),(100723,4,'medium')]:
 rule(i,l,[100720],patterns={'defense_vuln_type':'_'+suffix+'$'},sample={'decoder':'json','defense_vuln_type':'finding_'+suffix})
# Emit topologically ordered installation (preserving sibling authored order).
ordered=[]
while rows:
 for r in list(rows):
  if all(p in [a['id'] for a in ordered] for p in r['parents']): ordered.append(r);rows.remove(r)
out=['//! Owner-authored typed corpus from the behavior specification, never upstream XML.','use crate::{Error, TypedRule, Predicate, Frequency};','pub fn baseline_rules() -> Result<Vec<TypedRule>, Error> {','let rules = vec![']
for r in ordered:
 preds=['Predicate::Equal('+json.dumps(k)+','+json.dumps(v)+')' for k,v in r['equal'].items()]
 preds+=['Predicate::pattern('+json.dumps(k)+',r###"'+v+'"###)?' for k,v in r['patterns'].items()]
 if r['id']==31115: preds+=['Predicate::MinBytes("message",7900)']
 f=r['freq'];freq='None' if not f else 'Some(Frequency { seed:%d,count:%d,seconds:%d,same:vec!%s,different:vec!%s })'%(f[0],f[1],f[2],json.dumps(f[3]),json.dumps(f[4]))
 out.append('TypedRule { id:%d,revision:1,level:%d,parents:vec!%s,predicates:vec![%s],frequency:%s,ignore_seconds:%d,no_log:%s,no_alert:%s },'%(r['id'],r['level'],json.dumps(r['parents']),','.join(preds),freq,r['ignore'],str(r['no_log']).lower(),str(r['no_alert']).lower()))
out+=['];','Ok(rules)','}']
(root/'src/corpus.rs').write_text('\n'.join(out)+'\n')
(root/'tests/fixtures').mkdir(exist_ok=True)
(root/'tests/fixtures/rules.json').write_text(json.dumps(fixtures,indent=2)+'\n')
(root/'tests/fixtures/implemented.json').write_text(json.dumps([r['id'] for r in ordered]))
