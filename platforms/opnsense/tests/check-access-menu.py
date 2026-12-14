#!/usr/bin/env python3
"""Drive the real shell menu on a pseudo-terminal with the privileged adapter stubbed."""
import os
import fcntl
import pty
import subprocess
import tempfile
import termios
from pathlib import Path

root = Path(__file__).resolve().parents[1]
script = root / 'first30-opnsense.sh'
source = script.read_text()
count = 0

def check(value, label):
    global count
    assert value, label
    count += 1
    print("PASS", label)

for mode in ['users','keys','users-disable','users-enable','keys-disable','keys-enable']:
    r = subprocess.run(['sh',str(script),mode],text=True,capture_output=True,timeout=10)
    check(r.returncode==1 and 'Requires OPNsense/FreeBSD' in r.stdout, mode+' platform check')
h = subprocess.check_output(['sh',str(script),'help'],text=True)
check('menu 30' in h and 'menu 31' in h and '--expect-config' in h,'menu and CLI help')
with tempfile.TemporaryDirectory(prefix='opn-access-') as tmp:
    folder=Path(tmp)
    library = folder/'functions.sh'
    library.write_text(source.split('# Stream through the source')[0])
    setup=r'''
FIRST30_CLEAN=1
VAULT=$PWD/vault
mkdir -p "$VAULT"
. ./functions.sh
need_root() { :; }
os_name() { say 'fixture'; }
hash_file() { [ "$1" = /conf/config.xml ] && [ "$FAIL" != hash ] || return 1; say old-hash; }
opn_native() {
    printf 'CALL'
    for item in "$@"; do printf ' <%s>' "$item"; done
    printf '\n'
    case "$1" in
        recovery) return 0 ;;
        users|keys) [ "$FAIL" != list ]; return ;;
        keys-disable|keys-enable|users-disable|users-enable)
            case "$*" in
                *--apply*) [ "$FAIL" != apply ] || return 1; echo SAVED ;;
                *) [ "$FAIL" != preview ] || return 1; echo PREVIEW ;;
            esac ;;
        *) exit 96 ;;
    esac
}
user_stop_processes() { exit 97; }
do_menu
'''
    def controlling_terminal():
        os.setsid()
        fcntl.ioctl(0,termios.TIOCSCTTY,0)
    def menu(lines,fail=''):
        master,slave=pty.openpty()
        try:
            attrs=termios.tcgetattr(slave)
            attrs[3] &= ~termios.ECHO
            termios.tcsetattr(slave,termios.TCSANOW,attrs)
            os.write(master,('\n'.join(lines)+'\n').encode())
            r=subprocess.run(['sh','-c',setup],stdin=slave,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                             cwd=folder,preexec_fn=controlling_terminal,text=True,timeout=8,env={'PATH':'/usr/bin:/bin','FAIL':fail})
            assert r.returncode==0 and not r.stderr,(r.returncode,r.stdout,r.stderr)
            return r.stdout
        finally:
            os.close(slave)
            os.close(master)
    out=menu(['32','','q'])
    check('32  Encrypt' in out and 'CALL <recovery>' in out.splitlines(),'recovery submenu route')
    out=menu(['30','3','0','31','3','0','q'])
    check('30  Local users' in out and '31  SSH keys' in out,'visible numbered menu choices')
    check('CALL <users> <--menu>' in out and 'CALL <keys> <--menu>' in out and 'PREVIEW' not in out.splitlines(),'lists return without a change prompt')
    for number,kind in [('30','users'),('31','keys')]:
        for op_choice,op in [('1','disable'),('2','enable')]:
            out=menu([number,op_choice,'2, 4','yes','0','q'])
            calls=[line for line in out.splitlines() if line.startswith('CALL')]
            base='CALL <'+kind+'-'+op+'> <--expect-config> <old-hash> <--rows> <2, 4>'
            expected=[f'CALL <{kind}> <--menu> <--expect-config> <old-hash>',base,base+(' <--console-ready>' if op=='disable' else '')+' <--apply>']
            check(calls==expected,kind+' '+op+' binds the same snapshot and literal rows to list, preview and apply')
            check(out.splitlines().index('PREVIEW')<next(i for i,line in enumerate(out.splitlines()) if 'Type yes' in line)<out.splitlines().index('SAVED'),kind+' '+op+' confirmation after preview')
    for cancel in ['','0']:
        out=menu(['30','1',cancel,'0','q'])
        check('PREVIEW' not in out.splitlines() and 'SAVED' not in out,'row cancellation '+repr(cancel))
    for decline in ['','no','y']:
        out=menu(['31','1','2',decline,'0','q'])
        check('PREVIEW' in out.splitlines() and 'SAVED' not in out,'default denial '+repr(decline))
    for fail,lines in [('hash',['30','1','q']),('list',['31','1','0','q']),('preview',['30','1','2','0','q'])]:
        out=menu(lines,fail)
        check('SAVED' not in out and 'Type yes' not in out,fail+' failure never reaches confirmation or apply')
    out=menu(['31','1','2','yes','0','q'],'apply')
    check('Change refused or incomplete' in out and 'SAVED' not in out,'failed apply reports recovery guidance')
    out=menu(['31','2','2; touch unsafe','0','q'],'preview')
    check('<2; touch unsafe>' in out and not (folder/'unsafe').exists(),'shell passes the row selection as a single literal argument')
    out=menu(['30','x','0','q'])
    check('Choose 1, 2, 3 or 0.' in out and 'CALL' not in out,'unknown menu choice does not select a tool')
    r=subprocess.run(['sh','-c',setup.rsplit('do_menu',1)[0]+'do_access_menu users'],cwd=folder,
                     stdin=subprocess.DEVNULL,text=True,capture_output=True,timeout=8)
    check(r.returncode and 'interactive terminal' in r.stdout,'no interactive row selection from a pipe')
print(f'{count} shell access-menu checks passed on a simulated terminal.')
