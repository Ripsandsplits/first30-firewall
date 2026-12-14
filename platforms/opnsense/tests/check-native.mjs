// Workstation-only tests: real PHP and pinned OPNsense rule/auth routines;
// native config persistence, OS operations and services are simulated in a virtual FS.
import { PHP } from '@php-wasm/universal';
import { loadNodeRuntime } from '@php-wasm/node';
import fs from 'node:fs';
import assert from 'node:assert/strict';
const php = new PHP(await loadNodeRuntime('8.3',{emscriptenOptions:{processId:601}}));
for(const dir of ['/etc','/usr/local/etc/inc','/usr/local/opnsense/version','/upstream','/conf','/vault','/home/ops/.ssh','/root','/var/cron/tabs'])php.mkdirTree(dir);
const script=fs.readFileSync(new URL('../first30-opnsense.sh',import.meta.url),'utf8');
let native=script.split("<<'FIRST30_OPN_PHP'\n")[1].split('\nFIRST30_OPN_PHP')[0]+'\n';
// Platform guard and command/OS adapters are replaced only in this virtual test copy.
native=native.replaceAll("php_uname('s')","'FreeBSD'").replaceAll("!function_exists('posix_geteuid')",'false').replaceAll('posix_geteuid()','0')
 .replace('function f30_cmd(','function unused_f30_cmd(').replace('function f30_os_user(','function unused_f30_os_user(')
 .replaceAll('posix_getpwuid','mock_getpwuid').replaceAll('posix_getpwnam','mock_getpwnam').replaceAll('posix_getlogin','mock_login');
php.writeFile('/native.php',native);
php.writeFile('/etc/master.passwd','');
for(const f of ['Util.php','Rule.php','FilterRule.php','auth-review-functions.php'])php.writeFile('/upstream/'+f,fs.readFileSync(new URL('upstream/'+f,import.meta.url)));
for(const f of ['util.inc','filter.inc','system.inc','interfaces.inc'])php.writeFile('/usr/local/etc/inc/'+f,'<?php');
php.writeFile('/usr/local/etc/inc/auth.inc',"<?php require_once('/upstream/auth-review-functions.php');");
php.writeFile('/usr/local/opnsense/version/core','{"product_version":"fixture"}');
php.writeFile('/usr/local/etc/inc/config.inc',`<?php
namespace OPNsense\\Core {
class Config {
 static $instance;
 static function getInstance(){return self::$instance??=new self();}
 function forceReload(){ $GLOBALS['config']=json_decode(file_get_contents('/conf/config.xml'),true); }
 function lock(){ $f=\\fixture();$f['locks']++;\\put_fixture($f);if(!empty($f['race_on_lock'])){$c=json_decode(file_get_contents('/conf/config.xml'),true);$c['system']['concurrent']='keep';file_put_contents('/conf/config.xml',json_encode($c));unset($f['race_on_lock']);\\put_fixture($f);}return $this; }
 function unlock(){return $this;}
 function __toString(){return json_encode($GLOBALS['config']);}
}}
namespace OPNsense\\Firewall { class Alias {function __construct($load=true){}function flushCache(){}function getByName($n){return null;}} }
namespace {
require_once('/upstream/Util.php');require_once('/upstream/Rule.php');require_once('/upstream/FilterRule.php');
$prop=new ReflectionProperty('OPNsense\\Firewall\\Rule','aliasMap');$prop->setValue(null,['any'=>'any','(self)'=>'(self)']);
$config=json_decode(file_get_contents('/conf/config.xml'),true);
function fixture(){return json_decode(file_get_contents('/fixture.json'),true);}
function put_fixture($f){file_put_contents('/fixture.json',json_encode($f));}
function parse_config(){return json_decode(file_get_contents('/conf/config.xml'),true);}
function write_config($why=''){
 global $config;$f=fixture();if(!empty($f['write_fails']))return -1;
 file_put_contents('/conf/config.xml',json_encode($config));$f['writes']++;put_fixture($f);
 if(!empty($f['race_after_write'])){$c=$config;$c['system']['concurrent']='keep';file_put_contents('/conf/config.xml',json_encode($c));unset($f['race_after_write']);put_fixture($f);}
 return $config;
}
function generate_uuid(){ $x=bin2hex(random_bytes(16));return substr($x,0,8).'-'.substr($x,8,4).'-4'.substr($x,13,3).'-a'.substr($x,17,3).'-'.substr($x,20); }
function f30_os_user($name){return fixture()['os'][$name]??null;}
function mock_getpwnam($name){return fixture()['os'][$name]??false;}
function mock_getpwuid($uid){foreach(fixture()['os']as$u)if((int)$u['uid']===$uid)return $u;return false;}
function mock_login(){return fixture()['login']??'root';}
function local_user_set(&$user){
 $f=fixture();if((int)$user['uid']===0)throw new RuntimeException('TEST: root account regeneration attempted');
 $f['user_actions'][]=$user['name'];$f['os'][$user['name']]=['name'=>$user['name'],'uid'=>(int)$user['uid'],'dir'=>'/home/'.$user['name']];put_fixture($f);
 $path='/home/'.$user['name'];if(!is_dir($path))mkdir($path,0700,true);
 $kp=$path.'/.ssh/authorized_keys';
 if(empty($user['disabled'])&&!empty($user['authorizedkeys'])){if(!is_dir($path.'/.ssh'))mkdir($path.'/.ssh',0700);file_put_contents($kp,base64_decode($user['authorizedkeys']));}
 elseif(is_file($kp))unlink($kp);
}
function local_group_set($g){$f=fixture();$f['group_actions'][]=$g;put_fixture($f);}
function render_rules($c){
 $out='';$mapping=['lan'=>['if'=>'vtnet1'],'wan'=>['if'=>'vtnet0']];$gws=[];
 foreach($c['filter']['rule']??[]as$r){$r['label']=OPNsense\\Firewall\\Util::calcRuleHash($r);$out.=(string)new OPNsense\\Firewall\\FilterRule($mapping,$gws,$r);}
 // Active PF output does not retain the generated-file description comments.
 return preg_replace('/[ \\t]+#.*$/m','',$out);
}
function filter_configure_sync($verbose=false,$load_aliases=true){
 if($verbose!==false||$load_aliases!==true)throw new RuntimeException('TEST: wrong OPNsense filter API signature');
 $f=fixture();$f['reloads']++;
 if(!empty($f['reload_fail_once'])){unset($f['reload_fail_once']);put_fixture($f);throw new RuntimeException('simulated filter failure');}
 if(!empty($f['reload_error_file'])){put_fixture($f);file_put_contents('/tmp/rules.debug.error','simulated PF parse error');return;}
 if(is_file('/tmp/rules.debug.error'))unlink('/tmp/rules.debug.error');
 if(empty($f['silent_reload_fail']))file_put_contents('/live',render_rules($GLOBALS['config']));
 put_fixture($f);
}
function f30_cmd($args){
 $f=fixture();$f['commands'][]=$args;put_fixture($f);
 if($args[0]==='/sbin/pfctl')return file_get_contents('/live');
 if($args[0]==='/usr/sbin/pw'){
  if(count($args)!==4||$args[1]!=='userdel'||$args[2]!=='-n')throw new RuntimeException('TEST: unsafe native user deletion');
  unset($f['os'][$args[3]]);put_fixture($f);return '';
 }
 if($args[0]==='/usr/local/sbin/pluginctl'&&$args[1]==='-c'&&$args[2]==='user_changed')return '';
 throw new RuntimeException('TEST: unexpected command '.json_encode($args));
}
function plugins_services(){return [
 ['name'=>'unbound','description'=>'DNS','pidfile'=>'/var/run/unbound.pid','php'=>['restart'=>['unbound_configure_do']]],
 ['name'=>'openvpn','id'=>'one','description'=>'VPN one','configd'=>['restart'=>['openvpn restart one']]],
 ['name'=>'openvpn','id'=>'two','description'=>'VPN two','configd'=>['restart'=>['openvpn restart two']]],
 ['name'=>'nocheck','nocheck'=>true,'configd'=>['restart'=>['fixture restart']]]
 ];}
function service_status($s){return empty(fixture()['service_stopped']);}
function service_control_get($name,$extras){foreach(plugins_services()as$s)if($s['name']===$name&&(($s['id']??'')===($extras['id']??'')||!empty(fixture()['wrong_service_resolver'])))return $s;return [];}
function service_control_restart($name,$s){$f=fixture();$f['restarted'][]=$s;put_fixture($f);return 'native restart requested';}
}
`);

let config,fixture,count=0;
const results=[];
function ok(v,m){assert.ok(v,m);results.push('PASS '+m);count++;}
function reset(){
 config={system:{user:[
 {name:'root',uid:'0',scope:'system',password:'ROOT_HASH',priv:['page-all'],shell:'/usr/local/sbin/opnsense-shell'},
 {name:'ops',uid:'2000',scope:'user',password:'OPS_HASH',priv:['user-shell-access'],shell:'/bin/sh',authorizedkeys:Buffer.from('ssh-ed25519 TEST-PUBLIC-KEY').toString('base64')},
 {name:'gui',uid:'2001',scope:'user',password:'GUI_HASH',priv:[],shell:'',disabled:'0'},
 {name:'teammate',uid:'3000',scope:'user',password:'TEAM_HASH',priv:[],shell:'/bin/sh'}],
 group:[{name:'admins',gid:'1999',member:['0,2000,3000'],priv:['page-all,page-system-usermanager']},{name:'readers',gid:'2005',member:['2001'],priv:['page-dashboard']},{name:'unrelated',gid:'2006',member:['0,3000'],priv:['page-dashboard']}],webgui:{protocol:'https'}},
 interfaces:{lan:{if:'vtnet1'},wan:{if:'vtnet0'}},
 filter:{rule:[{type:'pass',interface:'lan',ipprotocol:'inet',source:{any:''},destination:{any:''},descr:'business rule'}]},
 nat:{rule:[{descr:'business NAT'}]},
 OPNsense:{Firewall:{Alias:{aliases:{alias:{uuid:'fixture',name:'business',type:'host',content:'192.0.2.5'}}},Filter:{rules:{existing:'KEEP MVC RULE'}}},Unboundplus:{general:{enabled:'1'}}}};
 fixture={os:{root:{name:'root',uid:0,dir:'/root'},ops:{name:'ops',uid:2000,dir:'/home/ops'},teammate:{name:'teammate',uid:3000,dir:'/home/teammate'},osonly:{name:'osonly',uid:4000,dir:'/home/osonly'}},writes:0,reloads:0,locks:0,user_actions:[],group_actions:[],commands:[],restarted:[]};
 write();php.writeFile('/live','business old live');
}
function write(){php.writeFile('/conf/config.xml',JSON.stringify(config));php.writeFile('/fixture.json',JSON.stringify(fixture));}
function read(){config=JSON.parse(php.readFileAsText('/conf/config.xml'));fixture=JSON.parse(php.readFileAsText('/fixture.json'));return config;}
async function run(action,...args){
 const argv=Buffer.from(JSON.stringify(['native.php',action,...args])).toString('base64');
 let r;try{r=await php.run({code:`<?php if(!defined('STDERR'))define('STDERR',fopen('php://stderr','w'));putenv('VAULT=/vault');$argv=json_decode(base64_decode('${argv}'),true);require '/native.php';`});}catch(e){if(!e.response)throw e;r=e.response;}
 return{code:r.exitCode,text:r.text,err:r.errors};
}
await php.run({code:"<?php chmod('/vault',0700);"});
reset();
for(const ip of ['192.0.2.1','192.0.2.77/24','2001:db8::123/64','::1'])ok((await run('valid-ip',ip)).code===0,'numeric address/prefix accepted: '+ip);
for(const ip of ['1.2.3.999','192.0.2.1/33','::/129','x;id','192.0.2.1/2/3'])ok((await run('valid-ip',ip)).code!==0,'malformed address rejected: '+ip);
ok((await run('canonical','192.0.2.77/24')).text.trim()==='192.0.2.0/24','network host bits normalized');
ok((await run('in-net','2001:db8::9','2001:db8::/64')).code===0&&(await run('in-net','192.0.2.9','::/0')).code!==0,'IPv6 containment and family isolation');
let r=await run('health');ok(r.code===0,'OPNsense native capability check: '+r.err+r.text);
r=await run('accounts');ok(r.code===0&&r.text.includes('page-system-usermanager')&&r.text.includes('gui'),'native comma-separated effective privilege/group inventory');
ok(!r.text.includes('OPS_HASH')&&!r.text.includes('ROOT_HASH')&&!r.text.includes('TEST-PUBLIC-KEY'),'account report omits password hashes and key contents');
ok(r.text.includes('"disabled": false'),'OPNsense disabled=0 is active, not a presence-based disabled flag');
r=await run('user-meta','gui');ok(r.code===0&&r.text.includes('gui-only'),'GUI-only managed account can be selected without an OS login');
const before=JSON.stringify(config);r=await run('block','203.0.113.70');read();ok(r.code===0,'persistent native OPNsense block: '+r.err+r.text);
let rules=config.filter.rule;ok(rules.length===3&&rules[0].interface===''&&rules[0].quick==='1'&&rules[0].log==='1','all-interface OPNsense floating block flags');
ok(rules.slice(0,2).every(x=>/^[0-9a-f-]{36}$/.test(x['@attributes'].uuid)),'created rules have independent UUID attributes');
const live=php.readFileAsText('/live');ok(/^block log quick inet /m.test(live)&&!live.includes('##any##')&&!live.includes('FIRST30_OPN'),'actual upstream renderer emits valid broad logged/quick rules; active labels need no descriptions');
ok(JSON.stringify(config.nat)===JSON.stringify(JSON.parse(before).nat)&&JSON.stringify(config.OPNsense)===JSON.stringify(JSON.parse(before).OPNsense),'block preserves NAT and all current MVC models');
ok(fixture.locks>0&&fixture.reloads===1,'native configuration lock and correct synchronous reload used');
r=await run('unblock','203.0.113.70');read();ok(r.code===0&&config.filter.rule.length===1,'unblock removes only tagged host rules');
ok((await run('block','0.0.0.0/0')).code!==0,'unrestricted block refused');
r=await run('trip-on','46291','46292');read();ok(r.code===0&&config.filter.rule.length===5,'tripwire adds both families for each port');
ok(config.filter.rule.slice(0,4).every(x=>x.log==='1'&&x.destination.network==='(self)'&&x.protocol==='tcp'),'tripwire uses non-empty OPNsense logging and firewall-self TCP destination');
r=await run('trip-trackers');ok(r.code===0&&r.text.trim().split('\n').every(x=>/^[0-9a-f]{32}$/.test(x)),'tripwire records actual native OPNsense hash labels');
r=await run('trip-off');read();ok(r.code===0&&config.filter.rule.length===1,'tripwire removal preserves business rule');
reset();fixture.reload_fail_once=true;write();r=await run('block','203.0.113.71');read();ok(r.code!==0&&config.filter.rule.length===1,'failed reload rolls back saved filter change');
reset();fixture.silent_reload_fail=true;write();r=await run('block','203.0.113.71');read();ok(r.code!==0&&config.filter.rule.length===1,'missing active native hash labels cause rollback');
reset();fixture.reload_error_file=true;write();r=await run('block','203.0.113.71');read();ok(r.code!==0&&config.filter.rule.length===1,'native rules.debug.error is treated as a failed filter load');await php.run({code:"<?php if(is_file('/tmp/rules.debug.error'))unlink('/tmp/rules.debug.error');"});
reset();fixture.write_fails=true;write();r=await run('block','203.0.113.71');read();ok(r.code!==0&&config.filter.rule.length===1&&fixture.reloads===0,'OPNsense write_config=-1 is treated as failure');
reset();fixture.race_on_lock=true;write();r=await run('block','203.0.113.71');read();ok(r.code!==0&&config.system.concurrent==='keep'&&config.filter.rule.length===1,'configuration drift detected under native lock without overwriting GUI edit');
reset();fixture.race_after_write=true;write();r=await run('block','203.0.113.71');read();ok(r.code!==0&&config.system.concurrent==='keep'&&fixture.reloads===0,'post-save independent edits are not adopted as rollback targets');
reset();config.hasync={synchronizetoip:'192.0.2.2'};write();r=await run('block','203.0.113.71');read();ok(r.code!==0&&fixture.writes===0,'HA peer synchronization blocks automatic persistent change');
reset();r=await run('fw-backup','fixture');ok(r.code===0,'OPNsense firewall snapshot created');
config.OPNsense.Firewall.Filter.rules.existing='CHANGED';config.nat.rule=[];config.system.student_setting='KEEP';config.OPNsense.Unboundplus.general.new='KEEP';write();
r=await run('fw-restore','/vault/firewall_fixture.json');read();ok(r.code===0&&config.OPNsense.Firewall.Filter.rules.existing==='KEEP MVC RULE'&&config.nat.rule.length===1,'firewall restore includes current MVC Firewall and legacy sections');
ok(config.system.student_setting==='KEEP'&&config.OPNsense.Unboundplus.general.new==='KEEP','firewall restore preserves users/system and unrelated models');
php.writeFile('/vault/firewall_wrong.json',JSON.stringify({filter:{},nat:{},aliases:{}}));await php.run({code:"<?php chmod('/vault/firewall_wrong.json',0600);"});ok((await run('fw-restore','/vault/firewall_wrong.json')).code!==0,'pfSense/unknown snapshot schema refused');
reset();r=await run('user-action','ops','disable');read();ok(r.code===0&&config.system.user[1].disabled==='1'&&fixture.user_actions.join(',')==='ops','managed disable saves OPNsense BooleanField and regenerates only selected OS account: '+r.err+r.text);
ok(fixture.os.osonly!==undefined&&fixture.user_actions.every(x=>x!=='root')&&config.system.user[1].password==='OPS_HASH','single-account change preserves OS-only accounts, root and password material');
r=await run('user-action','ops','enable');read();ok(r.code===0&&!config.system.user[1].disabled,'enable removes disabled policy flag');
r=await run('user-action','ops','deadmin');read();ok(r.code===0&&config.system.user[1].priv.length===0&&JSON.stringify(config.system.group[0].member)==='["0","3000"]','deprivilege removes only target UID from CSV group members and normalizes native group input');
ok(fixture.group_actions.length===1&&fixture.group_actions[0].name==='admins','only the affected native group is regenerated');
reset();r=await run('user-action','gui','disable');read();ok(r.code===0&&config.system.user[2].disabled==='1'&&fixture.user_actions.length===0,'GUI-only account policy changes without inventing an OS account');
reset();r=await run('user-action','gui','deadmin');read();ok(r.code===0&&fixture.group_actions.length===1&&fixture.group_actions[0].name==='readers'&&JSON.stringify(config.system.group[2].member)==='["0,3000"]','deprivilege leaves unrelated CSV groups untouched');
reset();r=await run('user-action','ops','keys');read();ok(r.code===0&&!config.system.user[1].authorizedkeys,'managed key removal persists and regenerates selected account');
reset();php.writeFile('/home/ops/student-notes.txt','preserve this');r=await run('user-action','ops','delete');read();ok(r.code===0&&!config.system.user.some(x=>x.name==='ops')&&!fixture.os.ops,'delete removes selected managed/OS identity');
ok(php.readFileAsText('/home/ops/student-notes.txt')==='preserve this'&&fixture.commands.some(a=>a[0]==='/usr/sbin/pw'&&!a.includes('-r')),'delete retains the home and never requests recursive deletion');
reset();ok((await run('user-action','root','disable')).code!==0,'built-in root/UID-0 user protected');
fixture.login='ops';write();ok((await run('user-action','ops','disable')).code!==0,'current login account protected');
reset();fixture.os.ops.uid=4001;write();ok((await run('user-action','ops','disable')).code!==0,'configured versus OS UID drift refused');
reset();config.system.user[1].shell='';write();ok((await run('user-action','ops','disable')).code!==0,'stale OS login with no saved shell requires explicit reconciliation');
reset();php.writeFile('/var/cron/tabs/ops','business per-user cron');ok((await run('user-action','ops','delete')).code!==0,'per-user cron must be preserved/removed explicitly before deletion');
await php.run({code:"<?php unlink('/var/cron/tabs/ops');"});
reset();r=await run('service-restart','openvpn');read();ok(r.code!==0&&fixture.restarted.length===0,'ambiguous native service name refused');
r=await run('services');const key=r.text.split('\n').find(x=>x.includes('openvpn')&&x.includes('VPN two')).split(' ')[0];r=await run('service-restart',key);read();ok(r.code===0&&fixture.restarted[0].id==='two','opaque native key selects exact service instance');
reset();fixture.wrong_service_resolver=true;write();r=await run('services');const key2=r.text.split('\n').find(x=>x.includes('openvpn')&&x.includes('VPN two')).split(' ')[0];r=await run('service-restart',key2);read();ok(r.code!==0&&fixture.restarted.length===0,'native resolver mismatch refuses a potentially wrong instance');
reset();r=await run('service-restart','nocheck');ok(r.code===0&&r.text.includes('no process check'),'nocheck service status is explicitly qualified');
results.push(`${count} native adapter assertions passed. OPNsense host APIs/OS actions were simulated; upstream rule rendering and auth review routines were exercised.`);
console.log(results.join('\n'));process.exit(0);
