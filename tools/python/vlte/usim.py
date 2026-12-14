"""vlte usim: the durable USIM state (design §9.8, plan S3-5e).

Through the instance's control socket (the daemon's own state, as its uid,
behind the daemon's peer check):
  status, aka-reset [REALM], and while the instance runs, recover confirm and
  provision --new-usim IMSI confirm.
On the host, by virtuallte-usim (never setuid; root where it says so):
  setup-host, provision --new-usim|--lab-zero-sqn IMSI confirm (instance
  stopped), reprovision --new-secrets confirm, recover confirm (instance
  stopped), recover --rebuild-registry confirm, transfer INSTANCE confirm,
  evict IMSI confirm, migrate --sqn-file FILE [--exclude IMSI]...
  [--semantics-verified-by NOTE] confirm.

One USIM per call, never implicit; no host-wide zero path. An operator SQN
is never a recover source.
"""

import os
import re
import shutil
import socket
import subprocess
import sys

from vlte import ctl

ADMIN_NAME = "virtuallte-usim"
SYSTEM_ADMIN = "/usr/sbin/virtuallte-usim"
IMSI_RE = re.compile(r"[0-9]{5,15}\Z")
SQN_RE = re.compile(r"[0-9a-fA-F]{12}\Z")
SEMANTICS = ("last-used", "next-to-use")
SOURCE_MAX = 63                     # the module's stored provenance

# G11: the cores whose SQN export semantics were verified, as docs/upgrade.md
# lists them: (core, semantics). None is verified yet: every migrate names
# who verified its file (--semantics-verified-by).
VERIFIED_SEMANTICS = frozenset()

USAGE = """usage: vlte usim status
       vlte usim aka-reset [REALM]
       vlte usim provision --new-usim IMSI confirm
       vlte usim provision --lab-zero-sqn IMSI confirm        (root, lab only)
       vlte usim recover confirm
       vlte usim recover --rebuild-registry confirm           (root)
       vlte usim reprovision --new-secrets confirm            (root)
       vlte usim transfer INSTANCE confirm                    (root)
       vlte usim evict IMSI confirm                           (root)
       vlte usim setup-host                                   (root)
       vlte usim migrate --sqn-file FILE [--exclude IMSI]... \\
                 [--semantics-verified-by NOTE] confirm        (root)
options: -i NAME (the instance), --config FILE (its configuration, default
/etc/virtuallte/NAME.conf), --state-dir DIR (its state directory, when root
acts on an instance whose directory is not the default one: a non-root
daemon's $XDG_STATE_HOME/virtuallte/NAME), --json"""


class UsimError(Exception):
    def __init__(self, code, message):
        Exception.__init__(self, message)
        self.code = code
        self.message = message


def conf_dir():
    return os.environ.get("VLTE_CONF_DIR") or ctl.CONF_DIR


def admin_path():
    """VLTE_USIM_ADMIN, else the build tree's, else the installed one."""
    env = os.environ.get("VLTE_USIM_ADMIN")
    if env:
        return env
    here = os.path.dirname(os.path.realpath(__file__))
    tree = os.path.join(here, "..", "..", "..", ADMIN_NAME)
    if os.path.isfile(tree) and os.access(tree, os.X_OK):
        return os.path.normpath(tree)
    return SYSTEM_ADMIN             # never a PATH lookup: root runs it


def read_sim(path):
    """[sim] of an instance configuration: {'sim_present', 'imsi', 'state_dir'}."""
    sim, sec = {}, None
    with open(path) as conf:
        for raw in conf:
            line = raw.split("#", 1)[0].split(";", 1)[0].strip()
            if not line:
                continue
            if line.startswith("[") and line.endswith("]"):
                sec = line[1:-1].strip()
            elif sec == "sim" and "=" in line:
                key, val = line.split("=", 1)
                sim[key.strip()] = val.strip()
    present = sim.get("sim_present", "true").lower() in ("1", "true", "yes", "on")
    return {"sim_present": present, "imsi": sim.get("imsi", "")}


def configured():
    """Every configured instance with a SIM: [(name, conf path, imsi)]."""
    out = []
    base = conf_dir()
    try:
        names = sorted(os.listdir(base))
    except OSError:
        names = []
    for fname in names:
        name = fname[:-5]
        if not fname.endswith(".conf") or not ctl.valid_name(name):
            continue
        path = os.path.join(base, fname)
        try:
            sim = read_sim(path)
        except OSError as err:
            raise UsimError(1, "%s: %s" % (path, err))
        if sim["sim_present"] and sim["imsi"]:
            out.append((name, path, sim["imsi"]))
    return out


def run_admin(words, insts=(), state_dir=None):
    """virtuallte-usim [--config C --instance N [--state-dir D]]... WORDS:
    its exit code. state_dir: the one instance's (--state-dir)."""
    argv = [admin_path()]
    for name, path in insts:
        argv += ["--config", path, "--instance", name]
        if state_dir:
            argv += ["--state-dir", state_dir]
    argv += list(words)
    try:
        proc = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              universal_newlines=True)
    except OSError as err:
        raise UsimError(1, "%s: %s" % (argv[0], err))
    sys.stdout.write(proc.stdout)
    sys.stderr.write(proc.stderr)
    return proc.returncode


def _live(name):
    """The instance's client when its daemon answers, else None."""
    found = [inst for inst in ctl.discover(name=name) if inst.state == "running"]
    return found[0] if found else None


def _instance_conf(args, imsi=None):
    """(name, conf) of the instance the verb acts on: -i NAME (and
    --config), else the one configured instance with IMSI."""
    name = args.instance
    if name is None and imsi is not None:
        mine = [(nm, path) for nm, path, imsi_of in configured() if imsi_of == imsi]
        if len(mine) != 1:
            raise UsimError(3, "imsi %s: %s configured instance under %s (give -i "
                            "NAME)" % (imsi, "no" if not mine else "more than one",
                                       conf_dir()))
        name, path = mine[0]
        return name, args.config or path
    if name is None:
        raise UsimError(2, "give the instance: -i NAME")
    if not ctl.valid_name(name):
        raise UsimError(2, "invalid instance name %r" % name)
    return name, args.config or os.path.join(conf_dir(), name + ".conf")


def _ctl(name, words, timeout):
    """The request through the instance's control socket: NAME, else the
    only running instance (as every other vlte command)."""
    if name is None:
        inst = ctl.select(ctl.discover(), None, None)
    else:
        inst = _live(name)
        if inst is None:
            raise UsimError(3, "instance %s is not running" % name)
    with ctl.Client(inst.path, timeout) as client:
        return client.request(*words)


def _print(args, res, line):
    if args.json:
        import json
        print(json.dumps(res, separators=(",", ":"), ensure_ascii=False))
    else:
        print(line)


def _need_confirm(words, count):
    if len(words) != count or words[-1] != "confirm":
        raise UsimError(2, "%s: give its arguments, then confirm (nothing was "
                        "changed)" % " ".join(words[:1]))


# ---- verbs -----------------------------------------------------------------

def v_status(args, words):
    if len(words) != 1:
        raise UsimError(2, "usage: vlte usim status")
    res = _ctl(args.instance, ["usim", "status"], args.timeout)
    _print(args, res, "\n".join("%s: %s" % (key, str(val).lower() if isinstance(val, bool)
                                            else val) for key, val in res.items()))
    return 0


def v_aka_reset(args, words):
    if len(words) > 2:
        raise UsimError(2, "usage: vlte usim aka-reset [REALM]")
    res = _ctl(args.instance, ["usim"] + words, args.timeout)
    _print(args, res, "learned AKAv2 preferences reset (%s)" %
           (words[1] if len(words) == 2 else "every realm"))
    return 0


def v_provision(args, words):
    _need_confirm(words, 4)
    how, imsi = words[1], words[2]
    if how not in ("--new-usim", "--lab-zero-sqn"):
        raise UsimError(2, "provision: --new-usim or --lab-zero-sqn, then one IMSI")
    if not IMSI_RE.match(imsi):
        raise UsimError(2, "provision: one IMSI (digits), never a list or a pattern")
    name, conf = _instance_conf(args, imsi)
    if how == "--new-usim" and _live(name):
        res = _ctl(name, ["usim", "provision", "new-usim", imsi, "confirm"],
                   args.timeout)
        _print(args, res, "provisioned (new-declared): usim_state %s"
               % res.get("usim_state"))
        return 0
    return run_admin(["provision", how, imsi, "confirm"], [(name, conf)], args.state_dir)


def v_recover(args, words):
    if len(words) >= 2 and words[1] == "--rebuild-registry":
        _need_confirm(words, 3)
        insts = [(nm, path) for nm, path, _ in configured()]
        return run_admin(["recover", "--rebuild-registry", "confirm"], insts)
    if len(words) == 3 and words[2] == "confirm":
        raise UsimError(2, "recover: an operator SQN is not a recover source (only "
                        "the registry's lease is): vlte usim recover confirm")
    _need_confirm(words, 2)
    name, conf = _instance_conf(args)
    if _live(name):
        res = _ctl(name, ["usim", "recover", "confirm"], args.timeout)
        _print(args, res, "recovered: usim_state %s" % res.get("usim_state"))
        return 0
    return run_admin(["recover", "confirm"], [(name, conf)], args.state_dir)


def v_reprovision(args, words):
    _need_confirm(words, 3)
    if words[1] != "--new-secrets":
        raise UsimError(2, "usage: vlte usim reprovision --new-secrets confirm")
    name, conf = _instance_conf(args)
    return run_admin(["reprovision", "--new-secrets", "confirm"], [(name, conf)], args.state_dir)


def v_transfer(args, words):
    _need_confirm(words, 3)
    if args.instance is not None and args.instance != words[1]:
        raise UsimError(2, "transfer: the instance is %s, not -i %s" % (words[1], args.instance))
    args.instance = words[1]
    name, conf = _instance_conf(args)
    return run_admin(["transfer", "confirm"], [(name, conf)], args.state_dir)


def v_evict(args, words):
    _need_confirm(words, 3)
    if not IMSI_RE.match(words[1]):
        raise UsimError(2, "evict: one IMSI")
    name, conf = _instance_conf(args, words[1])
    return run_admin(["evict", words[1], "confirm"], [(name, conf)], args.state_dir)


def v_setup_host(args, words):
    if len(words) != 1:
        raise UsimError(2, "usage: vlte usim setup-host (one shot, no USIM seeded)")
    return run_admin(["setup-host"])


# ---- migrate ---------------------------------------------------------------

def parse_sqn_file(path):
    """{imsi: (sqn_hex, semantics, source)}: lines `IMSI SQN_HEX
    last-used|next-to-use SOURCE`, '#' comments. Any other line refuses."""
    out = {}
    try:
        sqn_fh = open(path)
    except OSError as err:
        raise UsimError(1, "migrate: --sqn-file %s: %s" % (path, err))
    with sqn_fh:
        for lineno, raw in enumerate(sqn_fh, 1):
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            parts = line.split()
            if (len(parts) != 4 or not IMSI_RE.match(parts[0]) or
                    not SQN_RE.match(parts[1]) or parts[2] not in SEMANTICS or
                    not re.match(r"[A-Za-z0-9._-]{1,32}\Z", parts[3])):
                raise UsimError(2, "migrate: %s:%d: want `IMSI SQN_HEX "
                                "last-used|next-to-use SOURCE`" % (path, lineno))
            if parts[0] in out:
                raise UsimError(2, "migrate: %s:%d: imsi %s listed twice"
                                % (path, lineno, parts[0]))
            out[parts[0]] = (parts[1].lower(), parts[2], parts[3])
    return out


def active_units():
    """Active virtuallte@ units (Linux with systemd), else []."""
    if not shutil.which("systemctl"):
        return []
    try:
        out = subprocess.run(
            ["systemctl", "list-units", "--plain", "--no-legend",
             "--state=active,activating,reloading,deactivating", "virtuallte@*"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            universal_newlines=True, timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        raise UsimError(1, "migrate: systemctl failed: cannot prove no instance runs")
    return [row.split()[0] for row in out.splitlines() if row.strip()]


def live_sockets():
    """Control sockets that accept a connection, under every runtime base
    (an old daemon included: no hello needed)."""
    out = []
    for base in ctl.runtime_dirs():
        try:
            names = os.listdir(base)
        except OSError:
            continue
        for inst in names:
            path = os.path.join(base, inst, ctl.CONTROL_NAME)
            if not os.path.lexists(path):
                continue
            sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sock.settimeout(2.0)
            try:
                sock.connect(path)
                out.append(path)
            except PermissionError:
                out.append(path)        # held, not ours to talk to
            except OSError:
                pass
            finally:
                sock.close()
    return out


def live_pids():
    """Live `virtuallte` processes (pgrep -x), else []."""
    if not shutil.which("pgrep"):
        raise UsimError(1, "migrate: pgrep not found: cannot prove no instance runs")
    proc = subprocess.run(["pgrep", "-x", "virtuallte"], stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, universal_newlines=True)
    return proc.stdout.split()


def _migrate_options(words):
    """(sqn_file, note, excluded) of `migrate ... confirm`."""
    if not words or words[-1] != "confirm":
        raise UsimError(2, "migrate: give its arguments, then confirm (nothing was "
                        "changed)")
    sqn_file, note, excluded = None, None, []
    idx = 1
    while idx < len(words) - 1:
        opt = words[idx]
        if opt in ("--upgrade", "--all-configured"):
            raise UsimError(2, "migrate: %s is not an option" % opt)
        if idx + 1 >= len(words) - 1:
            raise UsimError(2, "migrate: %s needs a value" % opt)
        val = words[idx + 1]
        if opt == "--sqn-file":
            sqn_file = val
        elif opt == "--exclude":
            if not IMSI_RE.match(val):
                raise UsimError(2, "migrate: --exclude takes one IMSI")
            excluded.append(val)
        elif opt == "--semantics-verified-by":
            note = val
        else:
            raise UsimError(2, "migrate: unknown option %s" % opt)
        idx += 2
    if not sqn_file:
        raise UsimError(2, "migrate: --sqn-file FILE is required (no SQN file, no "
                        "migration: provision --new-usim or --lab-zero-sqn per USIM)")
    return sqn_file, note, excluded


def _migrate_coverage(lines, excluded, sqn_file):
    """G4: {imsi: (name, conf)}, every configured IMSI listed or excluded,
    nothing else."""
    imsis = {}
    for name, path, imsi in configured():
        if imsi in imsis:
            raise UsimError(2, "migrate: imsi %s is configured twice" % imsi)
        imsis[imsi] = (name, path)
    both = sorted(set(lines) & set(excluded))
    if both:
        raise UsimError(2, "migrate: %s both listed and excluded" % ", ".join(both))
    unlisted = sorted(set(imsis) - set(lines) - set(excluded))
    if unlisted:
        raise UsimError(2, "migrate: configured but neither in %s nor --exclude: %s"
                        % (sqn_file, ", ".join(unlisted)))
    unknown = sorted((set(lines) | set(excluded)) - set(imsis))
    if unknown:
        raise UsimError(2, "migrate: not configured under %s: %s"
                        % (conf_dir(), ", ".join(unknown)))
    return imsis


def _migrate_stopped():
    """G5: no daemon, old or new, is live."""
    held = (["unit " + unit for unit in active_units()] +
            ["control socket " + path for path in live_sockets()] +
            ["pid " + pid for pid in live_pids()])
    if held:
        raise UsimError(1, "migrate: stop every instance first (%s)" % "; ".join(held))


def _migrate_sources(lines, note):
    """{imsi: stored provenance}: the core, the semantics, the note."""
    out = {}
    for imsi, (_, sem, src) in lines.items():
        out[imsi] = "%s %s" % (src, sem) + ("; %s" % note if note else "")
        if len(out[imsi]) > SOURCE_MAX:
            raise UsimError(2, "migrate: imsi %s: the source and the note take at "
                            "most %d characters" % (imsi, SOURCE_MAX))
    return out


def v_migrate(args, words):
    sqn_file, note, excluded = _migrate_options(words)
    lines = parse_sqn_file(sqn_file)
    unverified = sorted({(src, sem) for _, sem, src in lines.values()} -
                        VERIFIED_SEMANTICS)
    if unverified and not note:
        raise UsimError(2, "migrate: semantics not on the verified list of "
                        "docs/upgrade.md (%s): give --semantics-verified-by NOTE"
                        % ", ".join("%s %s" % pair for pair in unverified))
    imsis = _migrate_coverage(lines, excluded, sqn_file)
    _migrate_stopped()
    sources = _migrate_sources(lines, note)
    for imsi in sorted(lines):
        # The value as the core gave it: next-to-use is never decremented
        # (a one-step error is a resync, never an acceptance).
        code = run_admin(["migrate-usim", imsi, lines[imsi][0], sources[imsi], "confirm"],
                         [imsis[imsi]])
        if code != 0:
            print("error: migrate stopped at imsi %s: migration not done (a re-run "
                  "names the state found)" % imsi, file=sys.stderr)
            return code
    commit = ["migrate-commit"]
    for imsi in sorted(lines):
        commit += ["--migrated", imsi]
    for imsi in sorted(excluded):
        commit += ["--excluded", imsi]
    return run_admin(commit + ["confirm"])


VERBS = {
    "status": v_status,
    "aka-reset": v_aka_reset,
    "provision": v_provision,
    "recover": v_recover,
    "reprovision": v_reprovision,
    "transfer": v_transfer,
    "evict": v_evict,
    "setup-host": v_setup_host,
    "migrate": v_migrate,
}


class Args:
    def __init__(self, instance=None, json=False, timeout=10.0, config=None,
                 state_dir=None):
        self.instance = instance
        self.json = json
        self.timeout = timeout
        self.config = config
        self.state_dir = state_dir


def split_options(words, args):
    """-i NAME, --json, --config FILE, --timeout S anywhere among the usim
    words; the rest in order."""
    out = []
    idx = 0
    while idx < len(words):
        word = words[idx]
        if word in ("-i", "--instance", "--config", "--timeout", "--state-dir"):
            if idx + 1 >= len(words):
                raise UsimError(2, "%s needs a value" % word)
            if word == "--config":
                args.config = words[idx + 1]
            elif word == "--state-dir":
                args.state_dir = words[idx + 1]
            elif word == "--timeout":
                args.timeout = float(words[idx + 1])
            else:
                args.instance = words[idx + 1]
            idx += 2
            continue
        if word == "--json":
            args.json = True
        else:
            out.append(word)
        idx += 1
    return out


def main(words, args):
    try:
        words = split_options(words, args)
        if not words or words[0] in ("-h", "--help", "help"):
            print(USAGE)
            return 0 if words else 2
        verb = VERBS.get(words[0])
        if verb is None:
            raise UsimError(2, "unknown usim verb %r\n%s" % (words[0], USAGE))
        if args.instance is None and os.environ.get("VLTE_INSTANCE"):
            args.instance = os.environ["VLTE_INSTANCE"]
        return verb(args, words)
    except ctl.SelectError as err:
        print("error: %s" % err.message, file=sys.stderr)
        return err.code
    except ctl.CtlError as err:
        print("error: %s" % err, file=sys.stderr)
        return 1
    except ctl.Denied as err:
        print("error: %s" % err, file=sys.stderr)
        return 5
    except ctl.Unreachable as err:
        print("error: %s" % err, file=sys.stderr)
        return 4
    except UsimError as err:
        print("%s: %s" % ("usage error" if err.code == 2 else "error", err.message),
              file=sys.stderr)
        return err.code
    except ValueError as err:
        print("usage error: %s" % err, file=sys.stderr)
        return 2
