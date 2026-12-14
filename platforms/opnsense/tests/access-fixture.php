<?php
// Workstation fixture only. Reads/writes the PHP-WASM filesystem, never a host.
namespace OPNsense\Core {
    require_once '/fixtures/access-xml.php';
    class ConfigException extends \RuntimeException {}
    class Config {
        use XmlConversion;
        static $instance;
        private $simplexml;
        private $statusIsValid=true;
        static function getInstance() {
            if (!self::$instance) {
                self::$instance=new self();
                self::$instance->forceReload();
            }
            return self::$instance;
        }
        function forceReload() {
            $this->simplexml=simplexml_load_file('/conf/config.xml','SimpleXMLElement',LIBXML_NOBLANKS);
            return $this;
        }
        function lock() {
            if (\fixture('race')) file_put_contents('/conf/config.xml',"\n",FILE_APPEND);
            return $this->forceReload();
        }
        function unlock() {}
        function save($info,$backup) {
            if (\fixture('fail_save')) throw new ConfigException('simulated write failure');
            \record('write');
            if (\fixture('alter_xml')) $this->simplexml->system->user[0]->descr='unexpected edit';
            file_put_contents('/conf/config.xml',(string)$this);
            if (\fixture('race_saved')) file_put_contents('/conf/config.xml',"\n",FILE_APPEND);
        }
    }
}
namespace AccessFixture {
    require_once '/fixtures/access-auth.php';
    // No real shell execution. The pinned local_user_set handles the key file
    // and chooses the uid/gid, native shell and lock action in this sandbox.
    function exec_safe($format,$params) {return [$format,$params];}
    function popen($args,$mode) {
        [$format,$params]=$args;
        $fp=fopen('php://memory','w+');
        if ($mode==='r' && str_contains($format,'pw usershow')) {
            $row=\master_row($params);
            if (!$row) throw new \RuntimeException('no mock account');
            $row[1]='*'; fwrite($fp,implode(':',$row)."\n");rewind($fp);
        } else throw new \RuntimeException('unexpected host account add/mod');
        return $fp;
    }
    function pclose($fp) {fclose($fp);return 0;}
    // WASM's virtual filesystem ignores umask for newly created files.
    function file_put_contents($file,$content,$flags=0) {
        $new=!file_exists($file);
        $bytes=\file_put_contents($file,$content,$flags);
        if ($new && $bytes!==false) chmod($file,0666 & ~umask());
        return $bytes;
    }
    function chown($path,$name) {return true;}
    function chgrp($path,$name) {return true;}
    function auth_log($why) {throw new \RuntimeException($why);}
    function mwexecfm($fmt,$args) {
        [$action,$n]=$args;
        if ($fmt!=='/usr/sbin/pw %s %s' || !in_array($action,['lock','unlock'],true)) throw new \RuntimeException('unexpected command');
        \record($action.' '.$n);
        if (\fixture('bad_lock')===$n) return 1;
        $lines=file('/etc/master.passwd',FILE_IGNORE_NEW_LINES);
        foreach ($lines as &$line) {
            $row=explode(':',$line);
            if ($row[0]!==$n) continue;
            $row[1]=$action==='lock'?'*LOCKED**':'*';
            $line=implode(':',$row);
        }
        unset($line);
        file_put_contents('/etc/master.passwd',implode("\n",$lines)."\n");
        return 0;
    }
}
namespace {
    require_once '/fixtures/access-config.php';
    require_once '/fixtures/auth-review-functions.php';
    function fixture($key) {return json_decode(file_get_contents('/settings'),true)[$key]??null;}
    function record($v) {file_put_contents('/actions',$v."\n",FILE_APPEND);}
    function plugins_interfaces() {}
    function make_config_revision_entry($desc) {return ['description'=>$desc];}
    function master_row($name) {
        foreach (file('/etc/master.passwd',FILE_IGNORE_NEW_LINES) as $line) {
            $r=explode(':',$line);
            if ($r[0]===$name) return $r;
        }
        return null;
    }
    function mock_login() {return fixture('login')??'root';}
    function mock_getpwnam($name) {
        $r=master_row($name);
        return $r ? ['uid'=>(int)$r[2],'name'=>$name,'dir'=>$r[8]] : false;
    }
    function mock_getpwuid($uid) {
        foreach (file('/etc/master.passwd',FILE_IGNORE_NEW_LINES) as $line) {
            $r=explode(':',$line);
            if ((int)$r[2]===$uid) return mock_getpwnam($r[0]);
        }
        return false;
    }
    function local_user_set(&$u) {
        if (fixture('fail_native')===$u['name']) return false;
        \AccessFixture\local_user_set($u);
        if (fixture('bad_keys')===$u['name']) file_put_contents('/home/'.$u['name'].'/.ssh/authorized_keys','unsynchronized');
    }
    function local_group_set($g) {throw new \RuntimeException('unexpected group sync');}
    function f30_cmd($a) {
        if ($a===['/usr/bin/who']) return fixture('who')??'';
        if ($a===['/bin/ps','-axo','pid=,ppid=,uid=']) return getmypid()." 4000 0\n4000 1 ".(fixture('parent')??'0')."\n";
        if (array_slice($a,0,3)!==['/usr/local/sbin/pluginctl','-c','user_changed']) throw new \RuntimeException('unexpected command');
        record('plugin '.$a[3]);
        if (fixture('fail_plugin')===$a[3]) throw new \RuntimeException('plugin failed');
        if (fixture('plugin_race')) file_put_contents('/conf/config.xml',"\n",FILE_APPEND);
        return '';
    }
}
