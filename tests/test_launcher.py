"""Exercise a POSIX launcher copy against synthetic markers, never live appliances."""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
from pathlib import Path
import pty
import re
import shlex
import select
import shutil
import stat
import subprocess
import tempfile
import termios
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / "first30.sh").read_text()
ENTRIES = {"pfsense": "pf-start.sh", "opnsense": "first30-opnsense.sh", "vyos": "vy-start.sh"}
SIGNALS = {
    "pfsense": ("/etc/inc/config.inc", "/etc/inc/pfsense-utils.inc"),
    "opnsense": ("/usr/local/opnsense/version/core", "/usr/local/etc/inc/config.inc"),
    "vyos": ("/bin/cli-shell-api", "/config", "/usr/libexec/vyos"),
}
DEPS = {
    "pfsense": ("/usr/local/bin/php", "/usr/local/etc/php.ini", "/usr/bin/lockf", "/conf/config.xml"),
    "opnsense": ("/usr/local/bin/php", "/conf/config.xml"),
    "vyos": ("/config/config.boot", "/usr/bin/python3"),
}
RECORDER = """#!/bin/sh
if [ "${1-}" = menu ]; then
    [ -t 0 ] && [ -t 1 ] || exit 99
    printf 'TTY-MENU %s\\n' "$0"
    exit 0
fi
exec /usr/bin/python3 -I -B -c '
import json, os, sys
print(json.dumps(dict(path=sys.argv[1], args=sys.argv[2:], shell=sys.argv[3:4],
                      cwd=os.getcwd(), ssh=os.getenv("SSH_CONNECTION"), vault=os.getenv("VAULT"),
                      clean=os.getenv("FIRST30_CLEAN"), data=sys.stdin.read())))
sys.exit(27 if sys.argv[2:3]==["error"] else 0)' "$0" "$@"
"""


class LauncherTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.top = Path(tmp.name)
        self.tree = self.top / "First30 kit [offline]"
        self.system = self.top / "appliance"
        self.launcher = self.tree / "first30.sh"
        for name, entry in ENTRIES.items():
            path = self.tree / "platforms" / name / entry
            path.parent.mkdir(parents=True)
            path.write_text(RECORDER)
        for parent in ("root", "config/scripts"):
            (self.system / parent).mkdir(parents=True)
        self.index = self.tree / "SHA256SUMS"
        self.configure()

    def mark(self, path):
        local = self.system / path.lstrip("/")
        if path in ("/config", "/usr/libexec/vyos"):
            local.mkdir(parents=True, exist_ok=True)
        else:
            local.parent.mkdir(parents=True, exist_ok=True)
            local.write_text("marker only")
            local.chmod(0o700)
        return local

    def configure(self, name=None, *, uid=0, kernel=None, hasher=False):
        if name:
            for path in SIGNALS[name] + DEPS[name]:
                self.mark(path)
        kernel = kernel or ("Linux" if name == "vyos" else "FreeBSD")
        script = SOURCE.replace("$(uname -s)", shlex.quote(kernel)).replace("$(id -u)", str(uid))
        # Rewrite only the fixture copy. Production has no test-root or platform flag.
        for path in sorted({p for group in (SIGNALS, DEPS) for paths in group.values() for p in paths},
                           key=len, reverse=True):
            script = re.sub(r"(?<!\S)" + re.escape(path) + r"(?=[ ;\n])",
                            shlex.quote(str(self.system) + path), script)
        for parent in ("/config/scripts", "/root"):
            script = script.replace("parent="+parent+"\n", "parent="+shlex.quote(str(self.system)+parent)+"\n")
        parents = re.findall(r"(?m)^\s*parent=(.+)$", script)
        self.assertEqual(sorted(shlex.split(p)[0] for p in parents),
                         sorted(str(self.system / n) for n in ("root", "config/scripts")))
        if hasher:
            script = script.replace('select_hasher() {', '''sha256() {
    [ "$1" = -q ] || exit 89
    sha256sum | cut -d " " -f 1
}
select_hasher() {''')
        self.launcher.write_text(re.sub(r"release_files=\d+", "release_files=4", script))
        self.launcher.chmod(0o755)
        self.reindex()

    def reindex(self):
        tracked = [self.launcher] + [self.tree / "platforms" / n / f for n, f in ENTRIES.items()]
        self.index.write_text("".join(hashlib.sha256(p.read_bytes()).hexdigest() + "  " +
                                     str(p.relative_to(self.tree)) + "\n" for p in tracked))

    def run_cli(self, *args, status=0, stdin="", env=None, interpreter="/bin/sh", launcher=None):
        p = subprocess.run([interpreter, str(launcher or self.launcher), *args], input=stdin,
                           text=True, capture_output=True, cwd=self.top, timeout=15,
                           env={**os.environ, **(env or {})})
        self.assertEqual(p.returncode, status, (p.stdout, p.stderr))
        return p

    def terminal(self, *args, status=0):
        master, slave = pty.openpty()
        try:
            p = subprocess.run(["/bin/sh", str(self.launcher), *args], stdin=slave, stdout=slave,
                               stderr=subprocess.PIPE, cwd=self.top, timeout=8)
            self.assertEqual(p.returncode, status, p.stderr)
            if status:
                return p.stderr.decode()
            return os.read(master, 8192).decode()
        finally:
            os.close(master)
            os.close(slave)

    def test_offline_help_and_version(self):
        self.assertIn("OPNsense", self.run_cli("help").stdout)
        self.assertRegex(self.run_cli("--version").stdout, r"First30 Firewall \d+\.\d+\.\d+")

    def test_pfsense_identity(self):
        self.configure("pfsense")
        self.assertEqual(self.run_cli("detect").stdout, "pfsense\n")

    def test_opnsense_identity(self):
        self.configure("opnsense")
        self.assertEqual(self.run_cli("detect").stdout, "opnsense\n")

    def test_vyos_identity(self):
        self.configure("vyos")
        self.assertEqual(self.run_cli("detect").stdout, "vyos\n")

    def test_unsupported_freebsd(self):
        self.assertIn("FreeBSD", self.run_cli("audit", status=1).stderr)

    def test_unsupported_linux_and_spoofed_environment(self):
        self.configure(kernel="Linux")
        env = {"FIRST30_PLATFORM": "vyos", "platform": "vyos", "kernel": "FreeBSD"}
        self.assertIn("VyOS CLI", self.run_cli("detect", env=env, status=1).stderr)

    def test_unknown_kernel(self):
        self.configure("pfsense", kernel="Darwin")
        self.assertIn("Unsupported", self.run_cli("menu", status=1).stderr)

    def test_conflicting_markers(self):
        self.configure("pfsense")
        self.configure("opnsense")
        for arg in ("detect", "audit", "install"):
            self.assertIn("Both", self.run_cli(arg, status=1).stderr)

    def test_incomplete_opnsense(self):
        self.mark(SIGNALS["opnsense"][0])
        self.assertIn("library", self.run_cli("detect", status=1).stderr)

    def test_wrong_kernel_with_markers(self):
        self.configure("vyos", kernel="FreeBSD")
        self.run_cli("detect", status=1)

    def test_missing_vyos_cli(self):
        self.configure("vyos")
        (self.system / "bin/cli-shell-api").chmod(0o600)
        self.run_cli("audit", status=1)

    def test_check_on_workstation(self):
        self.assertIn("Verified 4", self.run_cli("verify").stdout)

    def test_freebsd_sha256_syntax(self):
        self.configure("opnsense", hasher=True)
        self.assertIn("Local checks passed", self.run_cli("doctor").stdout)

    def test_doctor_reports_missing_dependency(self):
        self.configure("pfsense")
        (self.system / "usr/bin/lockf").unlink()
        p = self.run_cli("doctor", status=1)
        self.assertIn("MISSING", p.stdout)
        self.assertIn("/usr/bin/lockf", p.stdout)

    def test_doctor_does_not_invoke_platform(self):
        self.configure("vyos", uid=1002)
        p = self.run_cli("doctor")
        self.assertIn("UID 0", p.stdout)
        self.assertNotIn('"args"', p.stdout)
        self.assertFalse(list((self.system / "config/scripts").iterdir()))

    def test_menu_needs_terminal_and_uid_zero(self):
        self.configure("vyos", uid=1002)
        self.assertIn("interactive", self.run_cli(status=1).stderr)
        self.assertIn("sudo", self.terminal("menu", status=1))

    def test_pfsense_terminal(self):
        self.configure("pfsense")
        out = self.terminal()
        self.assertIn("Recovery 17", out)
        self.assertIn("pfsense/pf-start.sh", out)

    def test_opnsense_terminal(self):
        self.configure("opnsense")
        out = self.terminal("menu")
        self.assertIn("Recovery 32", out)
        self.assertIn("opnsense/first30-opnsense.sh", out)

    def test_vyos_terminal(self):
        self.configure("vyos")
        out = self.terminal()
        self.assertIn("Recovery 16", out)
        self.assertIn("vyos/vy-start.sh", out)

    def test_noninteractive_no_default_audit(self):
        self.configure("pfsense")
        for args in ([], ["menu"], ["native", "menu"]):
            self.assertIn("interactive", self.run_cli(*args, status=1).stderr)

    def test_literal_arguments_and_input(self):
        self.configure("pfsense")
        args = ["check", "--tcp", "host name:22", "--json", "", "$(touch proof)", "*", "a;b"]
        out = self.run_cli(*args, stdin="keep\n")
        self.assertEqual(out.stderr, "")
        row = json.loads(out.stdout)
        self.assertEqual(row["args"], args)
        self.assertEqual(row["data"], "keep\n")
        self.assertEqual(row["cwd"], str(self.top))
        self.assertFalse((self.top / "proof").exists())

    def test_opnsense_audit_is_recon_only(self):
        self.configure("opnsense")
        self.assertEqual(json.loads(self.run_cli("audit").stdout)["args"], ["recon"])
        self.run_cli("audit", "--apply", status=2)

    def test_opnsense_environment_and_cleanup(self):
        self.configure("opnsense")
        env = {"VAULT": "/root/example", "SSH_CONNECTION": "fixture", "FIRST30_CLEAN": "bypass"}
        result = json.loads(self.run_cli("notes", env=env).stdout)
        self.assertEqual((result["vault"], result["ssh"], result["clean"]), ("/root/example", "fixture", None))

    def test_vyos_audit_arguments(self):
        self.configure("vyos")
        self.assertEqual(json.loads(self.run_cli("audit", "--json").stdout)["args"], ["audit", "--json"])

    def test_escape_reserved_name(self):
        self.configure("vyos")
        args = ["version", "--json"]
        self.assertEqual(json.loads(self.run_cli("native", *args).stdout)["args"], args)

    def test_child_status(self):
        self.configure("pfsense")
        self.assertEqual(json.loads(self.run_cli("error", status=27).stdout)["args"], ["error"])

    def test_invalid_invocations(self):
        self.configure("pfsense")
        for args in (["native"], ["native", ""], ["menu", "--apply"], ["verify", "extra"],
                     ["install", "/some/path"], ["detect", "vyos"], [""]):
            self.run_cli(*args, status=2)

    def test_missing_launcher(self):
        self.configure("opnsense")
        (self.tree / "platforms/opnsense/first30-opnsense.sh").unlink()
        self.assertIn("Missing", self.run_cli("recon", status=1).stderr)

    def test_tamper_refuses_install_before_creating_target(self):
        self.configure("pfsense")
        (self.tree / "platforms/pfsense/pf-start.sh").write_text("changed")
        self.assertIn("mismatch", self.run_cli("install", status=1).stderr)
        self.assertFalse(list((self.system / "root").iterdir()))

    def test_no_user_install(self):
        self.configure("vyos", uid=1002)
        self.assertIn("sudo", self.run_cli("install", status=1).stderr)

    def test_manifest_and_directory_links(self):
        self.configure("pfsense")
        path = self.tree / "platforms/pfsense"
        path.rename(self.top / "aside")
        path.symlink_to(self.top / "aside", target_is_directory=True)
        self.run_cli("verify", status=1)
        self.run_cli("audit", status=1)
        self.index.rename(self.top / "index")
        self.index.symlink_to(self.top / "index")
        self.run_cli("verify", status=1)

    def test_unsafe_duplicate_and_partial_indices(self):
        original = self.index.read_text().splitlines()
        for bad in (original[1:], original[:3]+original[:1], ["f"*64+"  ../outside"],
                    ["f"*64+"  /etc/passwd"], ["G"*64+"  first30.sh"], ["no spaces here"]):
            self.index.write_text("\n".join(bad)+"\n")
            self.run_cli("verify", status=1)

    def test_vyos_versioned_install_separates_operator_files(self):
        self.configure("vyos")
        (self.tree / "personal.log").write_text("do not copy")
        self.run_cli("install")
        destination, = (self.system / "config/scripts").iterdir()
        self.assertFalse((destination / "personal.log").exists())
        self.assertEqual(stat.S_IMODE(destination.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((destination / "first30.sh").stat().st_mode), 0o700)
        self.run_cli("verify", launcher=destination / "first30.sh")
        self.assertIn("Already exists", self.run_cli("install", status=1).stderr)

    def test_bsd_install_destination(self):
        self.configure("opnsense", hasher=True)
        self.run_cli("install")
        destination, = (self.system / "root").iterdir()
        self.assertEqual((destination / "first30.sh").read_bytes(), self.launcher.read_bytes())
        self.assertFalse((destination / ".installing").exists())

    def test_incomplete_installation(self):
        self.configure("opnsense")
        (self.tree / ".installing").touch()
        self.assertIn("did not finish", self.run_cli("audit", status=1).stderr)

    def native_menu(self, name, choice):
        self.configure(name)
        folder = self.tree / "platforms" / name
        shutil.copytree(ROOT / "platforms" / name, folder, dirs_exist_ok=True,
                        ignore=shutil.ignore_patterns("tests", "node_modules"))
        entry = folder / ENTRIES[name]
        source = entry.read_text()
        if name == "pfsense":
            source = source.replace("$(uname -s)", "FreeBSD").replace("$(id -u)", "0")
            for path in DEPS[name]:
                source = source.replace(path, str(self.system) + path)
            entry.write_text(source)
        elif name == "opnsense":
            # Keep main(), the original FIFO, sanitizer and menu loop. Replace
            # the host gate and privileged helpers only in this temporary copy.
            guard = next(row for row in source.splitlines() if row.startswith('    [ "$(uname -s)"') and
                         "For the command list" in row)
            source = source.replace(guard, "    :")
            source = source.replace("# Stream through the source", """
need_root() { :; }
os_name() { echo 'OPNsense fixture'; }
opn_native() { exit 91; }
# Stream through the source""")
            entry.write_text(source)
        else:
            py = folder / "lib" / "toolkit.py"
            source = py.read_text().replace("host = Native()", "from types import SimpleNamespace\n        "
                                "host = SimpleNamespace(state_base=Path(" + repr(str(self.top / 'state')) +
                                "), version='fixture')")
            py.write_text(source.replace("Store(host.state_base, owner=0)", "Store(host.state_base)"))
        master, slave = pty.openpty()
        try:
            def controlling_terminal():
                os.setsid()
                fcntl.ioctl(0, termios.TIOCSCTTY, 0)
            env = {**os.environ, "VAULT": str(self.top / "vault")}
            with subprocess.Popen(["/bin/sh", str(self.launcher)], cwd=self.top, stdin=slave, stdout=slave,
                                  stderr=slave, env=env, preexec_fn=controlling_terminal) as process:
                try:
                    os.write(master, (choice+"\n").encode())
                    transcript = b""
                    deadline = time.monotonic()+12
                    while time.monotonic() < deadline:
                        if select.select([master], [], [], .05)[0]:
                            transcript += os.read(master, 8192)
                        elif process.poll() is not None:
                            break
                    self.assertEqual(process.poll(), 0, transcript[-600:])
                finally:
                    if process.poll() is None:
                        process.kill()
                        process.wait()
            return transcript.decode()
        finally:
            os.close(master)
            os.close(slave)

    def test_pfsense_actual_menu_and_exit(self):
        result = self.native_menu("pfsense", "0")
        self.assertIn("17) Encrypt, verify or recover", result)
        self.assertIn("16) Select SSH keys", result)
        self.assertNotIn("Running: audit", result)

    def test_opnsense_actual_menu_and_exit(self):
        result = self.native_menu("opnsense", "Q")
        self.assertIn("32  Encrypt, verify or recover", result)
        self.assertIn("31  SSH keys", result)
        self.assertFalse((self.top / "vault").exists())

    def test_vyos_actual_menu_and_exit(self):
        result = self.native_menu("vyos", "0")
        self.assertIn("16) Encrypt, verify or recover", result)
        self.assertIn("15) Check native compatibility", result)
        self.assertFalse(list((self.top / "state").iterdir()))

    def test_original_help_entry_points(self):
        # Real, unmodified backends, restricted to their offline help routes.
        for name in ("vyos", "opnsense", "pfsense"):
            with self.subTest(name=name):
                self.configure(name)
                shutil.copytree(ROOT / "platforms" / name, self.tree / "platforms" / name,
                                dirs_exist_ok=True, ignore=shutil.ignore_patterns("tests", "node_modules"))
                self.assertIn(name, self.run_cli("native", "help").stdout.lower())
                shutil.rmtree(self.system)
                self.system.mkdir()


if __name__ == "__main__":
    unittest.main()
