// Execute the packaged PHP adapter against real OPNsense XML conversion,
// account policy, key generation and group lookup code in a virtual filesystem.
import { PHP } from '@php-wasm/universal';
import { loadNodeRuntime } from '@php-wasm/node';
import fs from 'node:fs';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import assert from 'node:assert/strict';
const version=process.env.PHP_TEST_VERSION||'8.3';
const php=new PHP(await loadNodeRuntime(version,{emscriptenOptions:{processId:609}}));
const read=p=>fs.readFileSync(new URL(p,import.meta.url),'utf8');
const put=(p,s)=>php.writeFile(p,s);
const get=p=>php.readFileAsText(p);
const hex=s=>createHash('sha256').update(s).digest('hex');
const b64=s=>Buffer.from(s).toString('base64');
const base64JSON=x=>b64(JSON.stringify(x));
let count=0;
function ok(test,label,detail='') {assert.ok(test,label+' '+detail); console.log('PASS '+label); count++;}
for (const dir of ['/etc','/conf','/vault','/fixtures','/usr/local/etc/inc','/usr/local/opnsense/version','/home/ops/.ssh','/home/alex/.ssh','/root/.ssh']) php.mkdirTree(dir);
const manifest=JSON.parse(read('upstream/PROVENANCE.json'));
for (const name of ['access-auth.php','access-xml.php','access-config.php','auth-review-functions.php']) {
  const contents=read('upstream/'+name);
  assert.equal(hex(contents),manifest.access_fixtures.files[name]??manifest.files[name]);
  put('/fixtures/'+name,contents);
}
put('/usr/local/etc/inc/config.inc',read('access-fixture.php'));
for (const f of ['auth.inc','filter.inc','interfaces.inc','util.inc','system.inc']) put('/usr/local/etc/inc/'+f,'<?php');
put('/usr/local/opnsense/version/core','fixture');
const adapter=read('../first30-opnsense.sh').split("<<'FIRST30_OPN_PHP'\n")[1].split('\nFIRST30_OPN_PHP')[0]+'\n';
put('/original.php',adapter);
put('/native.php',adapter.replaceAll("php_uname('s')","'FreeBSD'").replaceAll("!function_exists('posix_geteuid')",'false')
  .replaceAll('posix_geteuid()','0').replaceAll('posix_getpwuid','mock_getpwuid')
  .replaceAll('posix_getpwnam','mock_getpwnam').replaceAll('posix_getlogin','mock_login')
  .replace('function f30_cmd(','function unused_f30_cmd('));
async function script(code) {
  let r;
  try {r=await php.run({code:'<?php '+code});} catch(e) {if (!e.response) throw e; r=e.response;}
  return {code:r.exitCode,out:r.text,err:r.errors};
}
async function must(code) {
  const r=await script(code); assert.equal(r.code,0,r.err+r.out); assert.equal(r.err,''); return r.out;
}
const runtime=await must("token_get_all(file_get_contents('/original.php'), TOKEN_PARSE);echo PHP_VERSION;");
ok(runtime.startsWith(version),'unmodified embedded PHP syntax on '+runtime);
function sshStr(s) {const b=Buffer.from(s),len=Buffer.alloc(4);len.writeUInt32BE(b.length);return Buffer.concat([len,b]);}
const type='ssh-ed25519';
const keyBody=Buffer.from('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a','hex');
const blob=Buffer.concat([sshStr(type),sshStr(keyBody)]);
const fp='SHA256:'+createHash('sha256').update(blob).digest('base64').replace(/=+$/,'');
const key=type+' '+b64(blob),second=type+' '+b64(Buffer.concat([sshStr(type),sshStr(Buffer.alloc(32,3))]));
const optionLine='  command="echo private words ssh-ed25519",restrict '+key+' ops "laptop';
const raw='# approved keys\r\n'+optionLine+'\r\n\r\n'+second+' other workstation\n';
const keyPath='/home/ops/.ssh/authorized_keys';
const rootKey='/root/.ssh/authorized_keys';
const alexKey='/home/alex/.ssh/authorized_keys';
const certType='ssh-ed25519-cert-v01@openssh.com';
const cert=certType+' '+b64(Buffer.concat([sshStr(certType),sshStr('salt'),sshStr(keyBody),Buffer.alloc(12),sshStr('id'),sshStr(''),Buffer.alloc(16),sshStr(''),sshStr(''),sshStr(''),sshStr('ca'),sshStr('sig')]));
const skType='sk-ssh-ed25519@openssh.com';
const sk=skType+' '+b64(Buffer.concat([sshStr(skType),sshStr(keyBody),sshStr('ssh:')]));
const check=spawnSync('ssh-keygen',['-l','-f','-','-E','sha256'],{input:key+'\n',encoding:'utf8'});
ok(check.status===0 && check.stdout.includes(fp),'reference fingerprint agrees with OpenSSH ssh-keygen',check.stderr);
const normalize=s=>s.split(/[\r\n]+/).join('\n')+'\n';
const master=['root:*:0:0::0:0:Administrator:/root:/usr/local/sbin/opnsense-shell',
              'ops:*:2000:0::0:0:Ops:/home/ops:/bin/sh',
              'alex:*:2001:0::0:0:Alex:/home/alex:/bin/sh',
              'unmanaged:*:2222:65534::0:0:Unmanaged:/home/unmanaged:/usr/sbin/nologin'].join('\n')+'\n';
const cfgPath='/conf/config.xml',pwPath='/etc/master.passwd';
function base(){
  return {system:{
    user:[
      {name:'root',uid:'0',scope:'system',descr:'Administrator',password:'ROOT_HASH'},
      {'@attributes':{uuid:'12345678-1111-4111-8111-222222222222'},name:'ops',uid:'2000',scope:'user',descr:'Ops',password:'OPS_HASH',otp_seed:'OTP_SECRET',shell:'/bin/sh',authorizedkeys:b64(raw),disabled:'0'},
      {name:'gui',uid:'2002',scope:'user',password:'GUI_HASH',shell:'',disabled:'0'},
      {name:'alex',uid:'2001',scope:'user',descr:'Alex',password:'A_HASH',shell:'/bin/sh',authorizedkeys:b64(key+' spare')},
      {name:'backup',uid:'1998',scope:'system',password:'BU_HASH'},
      {name:'viewer@example.org',uid:'2101',scope:'user',password:'VIEW_HASH'},
    ],
    group:[{name:'admins',gid:'1999',member:['0,2000,2001'],priv:['page-all,page-dashboard']},
           {name:'viewers',gid:'2020',member:['2002'],priv:['page-dashboard']}],
    webgui:{protocol:'https',authmode:'Local Database'}},
    interfaces:{lan:{if:'vtnet2'}},filter:{rule:[{descr:'do not disturb'}]},OPNsense:{Firewall:{keep:'preserve'}}};
}
let config,flags;
const include="require '/usr/local/etc/inc/config.inc';";
async function reset(edit=()=>{},settings={}) {
  config=base(); edit(config,config.system.user); flags=settings;
  put('/settings',JSON.stringify(flags));put('/actions','');put(pwPath,master);put(cfgPath,'<opnsense/>');
  await must(include+"$c=OPNsense\\Core\\Config::getInstance(); $c->fromArray(json_decode(base64_decode('"+base64JSON(config)+"'),true)); file_put_contents('/conf/config.xml',(string)$c);"+
    "foreach(['/vault','/home/ops','/home/alex','/root','/home/ops/.ssh','/home/alex/.ssh','/root/.ssh']as$d)chmod($d,0700);"+
    "foreach(glob('/vault/*') as $p)unlink($p); foreach(['/root','/home/ops','/home/alex']as$h){$p=$h.'/.ssh/authorized_keys';if(is_file($p)||is_link($p))unlink($p);}");
  for (const [idx,path] of [[0,rootKey],[1,keyPath],[3,alexKey]]) {
    const u=config.system.user[idx];
    if (u.authorizedkeys && u.disabled!=='1') put(path,normalize(Buffer.from(u.authorizedkeys,'base64').toString()));
  }
  await must("foreach(['/root','/home/ops','/home/alex']as$h){$p=$h.'/.ssh/authorized_keys';if(is_file($p))chmod($p,0600);}");
}
const readConfig=async()=>JSON.parse(await must(include+"echo json_encode(parse_config());"));
const digest=()=>hex(get(cfgPath));
const events=()=>get('/actions');
const backupFiles=()=>php.listFiles('/vault').filter(f=>f.endsWith('.xml'));
const accessLog=()=>get('/vault/'+php.listFiles('/vault').find(f=>f.endsWith('.jsonl')));
async function run(...args) {
  const env={VAULT:'/vault',F30_TTY:flags.tty||'',SUDO_USER:flags.sudo||''};
  return await script("foreach(json_decode(base64_decode('"+base64JSON(env)+"'),true)as$k=>$v)putenv($k.'='.$v);$argv=json_decode(base64_decode('"+base64JSON(['native.php',...args])+"'),true);require '/native.php';");
}
function success(r,label,extra=true){ok(!r.code && !r.err && extra,label,JSON.stringify(r));}
function refused(r,label,match=/./){ok(r.code!==0 && match.test(r.err) && events()==='',label,JSON.stringify(r));}
function options(rows){return ['--expect-config',digest(),'--rows',rows];}
async function apply(mode,rows){return run(mode,...options(rows),'--console-ready','--apply');}
const ids=r=>[...r.out.matchAll(/ID  ([0-9a-f]{64})/g)].map(m=>m[1]);
const userKeys=async(idx=1)=>Buffer.from((await readConfig()).system.user[idx].authorizedkeys,'base64').toString();
await reset();
let r=await run('users');
success(r,'read-only numbered account inventory includes shell and GUI identities',r.out.includes('viewer@example.org')&&r.out.includes('GUI')&&r.out.includes('built-in/system')&&r.out.includes(digest()));
ok(/ops\s+2000\s+OS\s+yes\s+enabled\s+2/.test(r.out),'inherited page-all, disabled=0 and non-comment line count');
r=await run('keys'); const originalIds=ids(r);
success(r,'three individually addressable keys, including two identical public keys',originalIds.length===3&&new Set(originalIds).size===3);
ok(r.out.includes(fp)&&r.out.includes('other enabled entries with this fingerprint: 1'),'SHA256 and duplicate visibility across owners');
ok(r.out.includes('options present') && r.out.includes('ops "laptop') && !r.out.includes('private words') && !r.out.includes(b64(blob)) && !/HASH|OTP_SECRET/.test(r.out),'option values and material hidden, freeform comment displayed');
r=await run('keys','--user','ops');
success(r,'owner filter preserves duplicate totals and row IDs',ids(r).length===2&&ids(r)[0]===originalIds[0]&&r.out.includes('other enabled entries')&&!r.out.includes('alex'));
r=await run('keys','--menu');
success(r,'compact interactive list omits long CLI identifiers',!ids(r).length&&r.out.includes(fp));
refused(await run('keys','--user','absent'),'unknown owner filter refused');
refused(await run('users','--apply'),'read-only list rejects apply');
refused(await run('users-disable','--user','ops','--apply','--console-ready'),'apply requires reviewed digest',/expect-config/);
refused(await run('users-disable','--rows','2'),'row selections require a snapshot',/expect-config/);
refused(await run('users-disable',...options('2'),'--apply'),'disable requires console readiness',/console-ready/);
refused(await run('keys-disable','--key','missing'),'unknown or stale key identifier refused');
refused(await run('users-disable',...options('2'),'--user','ops'),'mixed row and identity selection refused');
for(const bad of ['0','-1','2,','2,,3','2-3','2;id','2 99','01','2\n3']) refused(await run('users-disable',...options(bad)),'invalid selection refused '+JSON.stringify(bad));
refused(await apply('users-disable','2,1'),'root protection rejects entire batch',/protected/);
refused(await apply('users-disable','5'),'system-scoped identity protected',/protected/);
refused(await apply('users-enable','3'),'wrong account state refused',/already/);
refused(await run('users-disable','--user','unmanaged'),'OS-only identity refused');
r=await run('users-disable',...options('2, 3 2'));
success(r,'preview deduplicates rows and identifies the two users',r.out.includes('(2 selected)')&&r.out.includes('Preview only'));
ok(!events()&&!backupFiles().length,'list, preview and refusals neither save nor synchronize accounts');
const before=await readConfig(), beforeXml=get(cfgPath), oldDigest=digest();
r=await apply('users-disable','2, 3 2');
success(r,'one verified shell and GUI batch',r.out.includes('verified'));
let saved=await readConfig();
ok(saved.system.user[1].disabled==='1'&&saved.system.user[2].disabled==='1'&&!php.fileExists(keyPath),'policy persisted through native XML conversion and live keys removed for disabled owner');
ok(events()==='write\nlock ops\nplugin ops\nplugin gui\n','one save, no GUI-only OS account and only selected callbacks');
ok(!get(pwPath).includes('gui:')&&get(pwPath).includes('ops:*LOCKED**:')&&get(pwPath).includes('unmanaged:*:'),'native lock verified without touching unmanaged users');
ok(backupFiles().length===1&&get('/vault/'+backupFiles()[0])===beforeXml&&accessLog().includes('verified'),'verified backup matches exact pre-change XML and completion is journaled');
ok(!/HASH|OTP_SECRET|private words|workstation/.test(accessLog()),'no credentials, option values or comments in access journal');
ok((await must("foreach(glob('/vault/*')as$p)echo decoct(fileperms($p)&0777).' ';"))==='600 600 ','recovery XML and journal are private');
put('/actions','');
refused(await run('users-enable','--expect-config',oldDigest,'--rows','2,3','--apply'),'stale user selection refused',/changed/);
r=await run('users-enable','--user','gui','--user','ops','--expect-config',digest(),'--apply');
success(r,'explicit usernames re-enable both selected users');
assert.deepEqual(await readConfig(),before);ok(get(pwPath)===master&&get(keyPath)===normalize(raw),'re-enable restores original accounts, keys, group memberships and unrelated XML');
await reset(); r=await run('keys-disable','--key',originalIds[0]);
success(r,'individual key preview warns about other enabled copies',r.out.includes('WARNING: 1 other')&&!events());
r=await run('keys-disable','--key',originalIds[0],'--expect-config',digest(),'--console-ready','--apply');
success(r,'stable key ID selects the exact option-bearing line');
let stored=await userKeys();
ok(stored===raw.replace(optionLine,'# first30-opnsense-disabled-key-v1:'+b64(optionLine)),'only selected line replaced, CRLF, blanks, comments and other keys retained');
ok(get(keyPath)===normalize(stored)&&get(alexKey)===normalize(key+' spare')&&get(pwPath)===master,'native key serialization matches, other owner and password database unchanged');
r=await run('accounts');
success(r,'account inventory excludes ordinary comments and disabled markers',r.out.includes('"key_lines": 1')&&!r.out.includes('"key_lines": 2'));
r=await run('keys'); const offIds=ids(r);
ok(r.out.includes('disabled')&&r.out.includes(fp)&&offIds[0]!==originalIds[0]&&offIds[1]===originalIds[1],'disabled keys are restorable, state changes invalidate only affected IDs');
put('/actions','');
refused(await run('keys-enable','--key',originalIds[0]),'pre-disable identifier cannot restore a changed key');
refused(await apply('keys-disable','1,2'),'mixed key states reject the whole batch');
r=await run('keys-enable','--key',offIds[0],'--expect-config',digest(),'--apply');
success(r,'individual key re-enable succeeds',await userKeys()===raw&&get(keyPath)===normalize(raw));
await reset(); r=await apply('keys-disable','1,2,3');
success(r,'multi-owner selection warns on last entries and computes remaining copies for whole batch',r.out.includes('No enabled key lines')&&!r.out.includes('WARNING: 1 other'));
ok(events()==='write\nunlock ops\nplugin ops\nunlock alex\nplugin alex\n','one regeneration per owner for a multi-key change');
success(await apply('keys-enable','1 2 3'),'multi-owner restore works',await userKeys()===raw);
await reset((c,u)=>{u[0].authorizedkeys=b64(key+' console');});
r=await apply('keys-disable','1');
success(r,'individual root key can be disabled with explicit recovery confirmation and warning',r.out.includes('Recovery or current-login key')&&get(pwPath)===master&&get(rootKey).startsWith('# first30-'));
success(await apply('keys-enable','1'),'root key re-enable preserves integrated authentication',get(rootKey)===key+' console\n');
await reset((c,u)=>{u[1].authorizedkeys=b64(cert+' certificate\n'+sk+' token\nnot-a-key\n# first30-opnsense-disabled-key-v1:%%\n'+key+' safe\x1b[31m');});
r=await run('keys');
success(r,'certificate and security-key entries, malformed lines and terminal escaping',r.out.includes(certType)&&r.out.includes(skType)&&r.out.includes('unrecognized line')&&!r.out.includes('\x1b')&&ids(r).length===4);
ok((r.out.match(new RegExp(fp.replace(/[.*+?^$()|[\]\\]/g,'\\$&'),'g'))||[]).length===3,'certificate fingerprint uses the underlying public key');
refused(await apply('keys-enable','4'),'malformed disabled marker is never restored');
refused(await apply('keys-disable','1,3'),'unsupported key line aborts a batch');
await reset((c,u)=>{u[1].authorizedkeys='%%%';});
refused(await run('keys'),'invalid base64 field refused',/Invalid/);
await reset((c,u)=>{u[1].authorizedkeys=b64(key+'\0broken');});
refused(await run('keys'),'NUL byte in key field refused');
await reset((c,u)=>{u[1].authorizedkeys=b64('#'.repeat(1048577));});
refused(await run('keys'),'oversize key field refused');
await reset((c,u)=>{u[1].uid='0';});
refused(await run('users'),'duplicate configured UID refused');
await reset((c,u)=>{u[3].name='Ops';});
refused(await run('users'),'ambiguous username refused');
await reset((c,u)=>{u[0].disabled='1';u[3].expires='01/01/1999';});
refused(await apply('users-disable','2'),'last active administrator protected with root disabled and peer expired',/last enabled/);
await reset((c,u)=>{u[0].disabled='1';});
refused(await apply('users-disable','2,4'),'administrator guard considers entire selection',/last enabled/);
await reset((c,u)=>{u[2].disabled='1';u[2].expires='01/01/2001';});
refused(await apply('users-enable','3'),'expired login stays disabled pending native review',/expired/);
for (const [name,f] of Object.entries({login:{login:'ops'},sudo:{sudo:'ops'},ancestors:{parent:'2000'},terminal:{tty:'/dev/pts/2',who:'ops pts/2 10:01 (192.0.2.9)'}})) {
  await reset(()=>{},f); refused(await apply('users-disable','2,3'),'operator protection via '+name,/protected/);
}
await reset(()=>{},{login:false});
refused(await apply('users-disable','2'),'no operator identity prevents account disable',/identify/);
await reset(c=>{c.hasync={synchronizetoip:'192.0.2.1'};});
refused(await apply('users-disable','3'),'HA sync blocks access changes',/HA/);
await reset(c=>{c.hasync={pfsyncpeerip:'192.0.2.1'};});
refused(await apply('keys-disable','1'),'state-sync peer blocks access changes',/HA/);
await reset(c=>{c.system.webgui.authmode='Local Database,remote';});
refused(await apply('users-disable','2'),'remote authentication requires native review',/Remote/);
success(await run('users'),'read-only list available with remote authentication');
await reset();put(pwPath,master.replace('ops:*:2000','ops:*:2010'));
refused(await apply('users-disable','2,3'),'OS UID mismatch rejects the batch');
await reset();put(pwPath,master.replace('ops:*:2000','ops:separate:2000'));
refused(await apply('keys-disable','1'),'separate local password never overwritten',/placeholder/);
await reset();put(pwPath,master.replace('/home/ops:','/wrong:'));
refused(await apply('keys-disable','1'),'unexpected home refused');
await reset();put(keyPath,'additional OS-only key\n');
refused(await apply('users-disable','3,2'),'live key drift prevents any user in the batch from changing',/authorized_keys/);
refused(await apply('keys-disable','1'),'live key drift prevents silent replacement of OS-only keys');
await reset();await must("unlink('/home/ops/.ssh/authorized_keys');symlink('/etc/master.passwd','/home/ops/.ssh/authorized_keys');");
refused(await apply('keys-disable','1'),'symlinked authorized_keys refused',/symlink/);
await reset();await must("chmod('/home/ops/.ssh',0777);");
refused(await apply('users-disable','2'),'writable key directory refused',/Unsafe/);
await reset(()=>{},{fail_save:true});
refused(await apply('users-disable','2'),'native write_config -1 never leads to account synchronization',/write_config/);
ok(accessLog().includes('needs-review')&&!accessLog().includes('verified'),'failed save journal records review state');
await reset(()=>{},{race:true});
refused(await apply('keys-disable','1'),'edit between preview and lock refused',/Concurrent/);
await reset(()=>{},{race_saved:true});
r=await apply('keys-disable','1');
ok(r.code!==0&&events()==='write\n'&&r.err.includes('during/after save'),'post-save drift stops before account synchronization');
await reset(()=>{},{alter_xml:true});
r=await apply('users-disable','2');
ok(r.code!==0&&events()==='write\n'&&r.err.includes('differ from the reviewed'),'saved XML mismatch detected before regeneration');
for (const [name,f] of Object.entries({bad_lock:'ops',fail_native:'ops',fail_plugin:'ops',plugin_race:true,bad_keys:'ops'})) {
  await reset(()=>{},{[name]:f}); r=await apply('users-disable','2,4');
  ok(r.code!==0&&r.err.includes('needs review')&&!events().includes('alex')&&accessLog().includes('needs-review')&&!accessLog().includes('verified'),'partial failure stops later native actions and identifies recovery copy: '+name,JSON.stringify(r));
}
await reset();success(await apply('users-disable','6'),'GUI-only mail-style identity supported without OS provisioning',events()==='write\nplugin viewer@example.org\n');
await reset();put(pwPath,master.replace(':Ops:',':Unexpected:'));
refused(await apply('keys-disable','1'),'description drift is caught before any native account rewrite',/description/);
await reset((c,u)=>{u[2].disabled='unexpected';});
refused(await run('users'),'malformed BooleanField rejected');
await reset((c,u)=>{u[2].uid='1101';});
refused(await apply('users-disable','3'),'reserved UID range is list-only');
await reset((c,u)=>{u[2].authorizedkeys=b64(second+' gui record');});
refused(await apply('keys-disable','3'),'GUI-only stored key requires native shell review',/no login shell/);
await reset((c,u)=>{u[2].disabled='1';u[2].authorizedkeys='%%%%';});
refused(await apply('users-enable','3'),'malformed saved data blocks restoration before a write');
await reset();r=await run('users-disable','--user','ops');
success(r,'preview explains the direction of a policy change',r.out.includes('enabled -> disabled'));
r=await run('keys-disable','--key',originalIds[0],'--expect-config',digest(),'--apply');
refused(r,'explicit key ID cannot bypass recovery confirmation',/console-ready/);
await reset(()=>{},{login:'ops'});
r=await apply('keys-disable','1');
success(r,'current operator key warns about recovery without disabling account',r.out.includes('current-login key')&&get(pwPath)===master);
await reset();
success(await apply('users-disable','2'),'disable a user before editing stored keys');
r=await apply('keys-disable','1');
success(r,'changing a disabled owner’s key preserves the lock and absent file',!php.fileExists(keyPath)&&get(pwPath).includes('ops:*LOCKED**:'));
r=await apply('keys-enable','1');
success(r,'key restore does not unlock its owner',!php.fileExists(keyPath)&&r.out.includes('will stay unavailable')&&r.out.includes('forced commands'));
success(await apply('users-enable','2'),'later owner re-enable restores the reviewed stored policy',get(keyPath)===normalize(raw));
await reset((c,u)=>{u[1].expires='01/01/1998';});
put(pwPath,master.replace('ops:*:','ops:*LOCKED**:'));
await must("unlink('/home/ops/.ssh/authorized_keys');");
r=await apply('keys-disable','2');
success(r,'expired owner keeps no live key file',!php.fileExists(keyPath)&&get(pwPath).includes('ops:*LOCKED**:'));
await reset();put(pwPath,master+'alias:*:2000:0::0:0:Alias:/home/alias:/bin/sh\n');
refused(await apply('keys-disable','1'),'OS-only UID alias blocks selected key regeneration',/ambiguous/);
await reset((c,u)=>{u[0].disabled='1';u[3].priv=['user-config-readonly'];});
refused(await apply('users-disable','2'),'read-only administrator cannot count as a recovery path',/last enabled/);
await reset();r=await run('keys-disable','--key',originalIds[2],'--key',originalIds[0]);
success(r,'repeated explicit key selectors give a single multi-owner preview',r.out.includes('2 selected')&&!events());
await reset();const priorKeyDigest=digest();
success(await apply('keys-disable','2'),'a separate key edit changes the saved snapshot');
put('/actions','');
refused(await run('keys-disable','--expect-config',priorKeyDigest,'--rows','1','--apply','--console-ready'),'stale key selection refused even when its row still exists',/changed/);
await reset((c,u)=>{delete u[1].authorizedkeys;delete u[3].authorizedkeys;});
r=await run('keys');
success(r,'empty list is explicit',r.out.includes('No configured entries.'));
r=await run('keys','--menu','--expect-config',digest());
ok(r.code===2 && r.out.includes('No configured entries.'),'empty interactive list returns to submenu without prompting for rows');
console.log(count+' access checks passed. Host actions were simulated with upstream XML and account routines in PHP '+runtime+'.');
process.exit(0);
