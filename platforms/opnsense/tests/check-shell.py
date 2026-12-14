#!/usr/bin/env python3
# Run on a Linux workstation; no firewall or root access is needed.
from pathlib import Path
import subprocess,re,json,tempfile,os
root=Path(__file__).resolve().parents[1];script=root/'first30-opnsense.sh';source=script.read_text();reference=json.loads((root/'tests/workflow-reference.json').read_text());n=0

def ok(v,msg):
 global n
 assert v,msg
 print('PASS',msg);n+=1

def body(name,text=source):
 match=re.search(r'^'+re.escape(name)+r'\(\)\s*\{',text,re.M)
 assert match,name
 end=text.index('\n}',match.end())
 return text[match.start():end+2]

subprocess.run(['sh','-n',str(script)],check=True);ok(True,'POSIX shell syntax')
original_modes=set(reference['modes'])
port_modes=set(re.findall(r'^\s+([a-z][a-z0-9-]*)\)',body('main'),re.M))
ok(original_modes<=port_modes,'every original named command mode retained ('+str(len(original_modes))+')')
ok(re.findall(r'^    (chk_\w+|audit_check|decoy_rearm)$',body('every_check'),re.M)==reference['hunt_order'],'exact original hunt checklist order retained')
menu=body('do_menu')
ok(set(range(1,30))<=set(map(int,re.findall(r'^\s+(\d+)\)',menu,re.M))),'all 29 numbered menu choices retained')
names=re.findall(r'^(\w+)\(\)\s*\{',source,re.M)
ok(len(names)==len(set(names)),'no duplicate shell function definitions')
for call in re.findall(r'^    (chk_\w+|audit_check|decoy_rearm)$',body('every_check'),re.M):ok(call in names,'hunt callback exists: '+call)
for mode in sorted((original_modes|{'preflight'})-{'why','scout','learn','menu'}):
 p=subprocess.run(['sh',str(script),mode],capture_output=True,text=True)
 ok(p.returncode==1 and 'Requires OPNsense/FreeBSD' in p.stdout,'non-OPNsense guard and exit status: '+mode)
p=subprocess.run(['sh',str(script),'help'],capture_output=True,text=True);ok(p.returncode==0 and 'lock-svc' in p.stdout,'help works without OPNsense')
p=subprocess.run(['sh',str(script),'why','connection timed out'],capture_output=True,text=True);ok(p.returncode==0 and 'PF rules/states' in p.stdout,'error explainer uses OPNsense tools')
p=subprocess.run(['sh',str(script),'why','text\x1b[31m\rhidden'],capture_output=True,text=True);ok('\x1b' not in p.stdout and '\r' not in p.stdout,'terminal-control output is sanitized')
# Load functions only, then mock privileged/native commands. All state uses a private test directory.
library_source=source.split('# Stream through the source')[0]
with tempfile.TemporaryDirectory(prefix='f30-shell-') as td:
 td=Path(td);lib=td/'shell-functions.sh';lib.write_text(library_source);(td/'dns').write_text('nameserver 203.0.113.53\n')
 lib.write_text(lib.read_text().replace('/etc/resolv.conf',str(td/'dns')))
 iphelper=td/'ip.py';iphelper.write_text('import ipaddress,sys\ntry:\n n=ipaddress.ip_network(sys.argv[-1],strict=False)\n if sys.argv[1]=="canonical":print(n)\n elif sys.argv[1]=="in-net":sys.exit(0 if ipaddress.ip_address(sys.argv[2]) in n else 1)\nexcept ValueError:sys.exit(1)\n')
 setup=f'''FIRST30_CLEAN=1
. '{lib}'
VAULT='{td}/vault';mkdir -p "$VAULT";NOTES="$VAULT/notes.txt";PROTECT="$VAULT/protect.txt";REMIND="$VAULT/reminders.txt"
need_root() {{ :; }}
opn_native() {{ python3 '{iphelper}' "$@"; }}
ifconfig() {{ printf '%s\\n' 'em0: flags=123' ' inet 192.0.2.1 netmask 0xffffff00' 'em1: flags=123' ' inet 198.51.100.2 netmask 0xffffff00'; }}
netstat() {{ printf '%s\\n' 'default 192.0.2.1 UGS em0'; }}
fw_block() {{ printf '%s\\n' "$1" >> "$VAULT/applied"; }}
fw_unblock() {{ [ "${{FAIL_UNBLOCK:-}}" != yes ]; }}
SSH_CLIENT='192.0.2.10 555 22'
'''
 def shell(code):
  p=subprocess.run(['sh'],input=setup+code,capture_output=True,text=True)
  assert p.returncode==0,(p.stdout,p.stderr,code)
  return p.stdout
 # Simulate FreeBSD stat for the two metadata checks on a Linux host.
 snapshot='20261213-150000-00001234'
 recovery_setup="""mkdir -p "$VAULT/recovery"
stat() {
    if [ "$2" = "%u:%Lp" ]; then echo 0:700; else echo 0:600:1; fi
}
ask() { ANS=$pick; }
"""
 for ext in ['tgz','json']:
  target=td/'vault'/'recovery'/(snapshot+'.'+ext)
  target.parent.mkdir(exist_ok=True,parents=True)
  target.write_text('fixture')
  out=shell(recovery_setup+f'pick=1;recovery_source original {ext} && echo "CHOSEN $recovered_source"\n')
  ok('CHOSEN '+str(target) in out,'selected recovered '+ext+' file is used')
  out=shell(recovery_setup+f'pick=0;recovery_source original {ext} && echo "CHOSEN $recovered_source"\n')
  ok('CHOSEN original' in out,'original '+ext+' selection retained')
  shell(recovery_setup+f'pick=999; if recovery_source original {ext}; then exit 1;fi\n')
  ok(True,'invalid '+ext+' selection cancels')
 shell('do_note "rotated one user"\n');ok('rotated one user' in (td/'vault/notes.txt').read_text(),'team note persisted')
 shell('do_nets 192.0.2.0/24 2001:db8::/64\n');ok((td/'vault/ournets.txt').read_text().strip()=='192.0.2.0/24 2001:db8::/64','network settings persisted')
 shell('do_protect 192.0.2.20\n');ok('192.0.2.20' in (td/'vault/protect.txt').read_text(),'protected address persisted')
 for addr,reason in [('192.0.2.20','scorer'),('192.0.2.10','own SSH'),('192.0.2.1','gateway/local IP'),('203.0.113.53','DNS'),('192.0.2.99/24','CIDR covering protected sources')]:
  out=shell(f'if do_block {addr};then exit 9;fi\n')
  ok(not (td/'vault/applied').exists(),'refuses block of '+reason)
 shell('do_block 203.0.113.70\n');ok((td/'vault/applied').read_text().strip()=='203.0.113.70/32','allowed block is canonicalized and applied')
 shell('FAIL_UNBLOCK=yes\nif do_unblock 203.0.113.70;then exit 9;fi\n');ok('203.0.113.70/32' in (td/'vault/blocked.txt').read_text(),'failed unblock retains saved block')
 shell('do_unblock 203.0.113.70\n');ok((td/'vault/blocked.txt').read_text()=='','successful unblock removes saved block')
 shell(': > "$REMIND"\n[ "$(reminders_count)" = 0 ]\n');ok(True,'empty reminders return a single zero')
 shell('if safe_destination /root/../etc/passwd;then exit 9;fi\n');ok(True,'restore rejects parent traversal')
 os.symlink('/etc',td/'linked')
 shell(f'if safe_destination {td}/linked/passwd;then exit 9;fi\n');ok(True,'restore rejects symlinked parents')
 shell('do_locksvc example\n');ok(not (td/'vault/applied').read_text().strip()=='example','lock-svc reports its limit without service mutation')
 shell('DECOYS="$VAULT/missing-decoys";[ "$(decoy_count)" = 0 ]\n');ok(True,'first bait/decoy count is a single zero')
 # A failed native snapshot must never be committed as the baseline.
 shell('BASE="$VAULT/absent-baseline";NOW_SNAP=unused;HOST=fixture;TS=one;proc_table(){ return 0; };snapshot(){ printf partial;return 1; };if recon_body;then exit 9;fi;[ ! -e "$BASE" ]\n');ok(True,'failed snapshot cannot become the baseline')
 shell('procstat(){ return 1; };if proc_table;then exit 9;fi\n');ok(True,'failed procstat inspection stops executable inventory')
 # Snapshot should not disguise a failed native service inventory as a successful baseline.
 shell('opn_native(){ case "$1" in snapshot) return 0;; services) return 1;; esac; };ip_all(){ :; };netstat(){ :; };pfctl(){ :; };sysctl(){ :; };kldstat(){ :; };pkg(){ :; };find(){ :; };if snapshot >/dev/null 2>&1;then exit 9;fi\n');ok(True,'failed native service inventory fails the snapshot')
 shell('getent(){ printf "%s\\n" "ops:*:2000:2000::/home/ops:/bin/sh"; };pkill(){ printf "%s\\n" "$*" > "$VAULT/stopped"; };if user_stop_processes ops 3000;then exit 9;fi;[ ! -e "$VAULT/stopped" ];if user_stop_processes root 0;then exit 9;fi\n');ok(True,'process termination refuses UID drift and system users')
 shell('getent(){ return 1; };pkill(){ exit 9; };user_stop_processes gui 2001\n');ok(True,'GUI-only user does not trigger process termination')
 shell('getent(){ printf "%s\\n" "ops:*:2000:2000::/home/ops:/bin/sh"; };pkill(){ printf "%s\\n" "$*" > "$VAULT/stopped"; };user_stop_processes ops 2000\n');ok((td/'vault/stopped').read_text().strip()=='-KILL -U 2000','only the exact selected UID is passed to pkill')
print(f'{n} shell/static checks passed; native OS mutations were mocked.')
