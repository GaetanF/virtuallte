"""vlte usim: the durable USIM state (design §9.8, plan S3-5e).

Through the instance's control socket (the daemon's own state, as its uid,
behind the daemon's peer check):
  status, aka-reset [REALM], and while the instance runs, recover confirm.
On the host, by virtuallte-usim (never setuid; root where it says so):
  setup-host, declare-new IMSI confirm (root, when the instance is created:
  the unit provisions that USIM as new at its first start, once),
  provision --new-usim|--lab-zero-sqn IMSI confirm (root: it
  records the USIM in registry.meta first, review I-2), reprovision
  --new-secrets confirm, recover confirm (instance stopped), recover
  --rebuild-registry confirm, transfer INSTANCE confirm, evict IMSI confirm,
  migrate --sqn-file FILE [--exclude IMSI]... [--semantics-verified-by NOTE]
  [--resume] confirm (its guards G4, G5 and G11 are virtuallte-usim's own).

One USIM per call, never implicit; no host-wide zero path. An operator SQN
is never a recover source. As root, VLTE_USIM_ADMIN and VLTE_CONF_DIR are
ignored: root runs the build tree's or the installed virtuallte-usim (never
one an environment variable names) on the canonical configurations.
"""

import os
import re
import subprocess
import sys

from vlte import ctl

ADMIN_NAME = "virtuallte-usim"
SYSTEM_ADMIN = "/usr/sbin/virtuallte-usim"
IMSI_RE = re.compile(r"[0-9]{5,15}\Z")

USAGE = """usage: vlte usim status
       vlte usim aka-reset [REALM]
       vlte usim declare-new IMSI confirm                     (root, before the first start)
       vlte usim provision --new-usim IMSI confirm            (root)
       vlte usim provision --lab-zero-sqn IMSI confirm        (root, lab only)
       vlte usim recover confirm
       vlte usim recover --rebuild-registry confirm           (root)
       vlte usim reprovision --new-secrets confirm            (root)
       vlte usim transfer INSTANCE confirm                    (root)
       vlte usim evict IMSI confirm                           (root)
       vlte usim setup-host                                   (root)
       vlte usim migrate --sqn-file FILE [--exclude IMSI]... \\
                 [--semantics-verified-by NOTE] [--resume] confirm   (root)
options: -i NAME (the instance), --config FILE (its configuration, default
/etc/virtuallte/NAME.conf), --state-dir DIR (its state directory, when root
acts on an instance whose directory is not the default one: a non-root
daemon's $XDG_STATE_HOME/virtuallte/NAME; with --rebuild-registry, that of
the instance -i NAME), --json"""


class UsimError(Exception):
    def __init__(self, code, message):
        Exception.__init__(self, message)
        self.code = code
        self.message = message


def conf_dir():
    """VLTE_CONF_DIR, except as root (the canonical directory)."""
    env = os.environ.get("VLTE_CONF_DIR")
    return env if env and os.geteuid() != 0 else ctl.CONF_DIR


def admin_path():
    """VLTE_USIM_ADMIN (never as root: it names the program root would run),
    else the build tree's, else the installed one."""
    env = os.environ.get("VLTE_USIM_ADMIN")
    if env and os.geteuid() != 0:
        return env
    here = os.path.dirname(os.path.realpath(__file__))
    tree = os.path.join(here, "..", "..", "..", ADMIN_NAME)
    if os.path.isfile(tree) and os.access(tree, os.X_OK):
        return os.path.normpath(tree)
    return SYSTEM_ADMIN             # never a PATH lookup: root runs it


def configured():
    """Every configured instance with a SIM: [(name, conf path, imsi)]. The
    IMSI is the daemon's own reading of the file (virtuallte-usim imsi:
    defaults, op= and every other rule included), never a parse here."""
    base = conf_dir()
    try:
        names = sorted(os.listdir(base))
    except OSError:
        names = []
    insts = [(fname[:-5], os.path.join(base, fname)) for fname in names
             if fname.endswith(".conf") and ctl.valid_name(fname[:-5])]
    if not insts:
        return []
    argv = [admin_path()]
    for name, path in insts:
        argv += ["--config", path, "--instance", name]
    try:
        proc = subprocess.run(argv + ["imsi"], stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, universal_newlines=True)
    except OSError as err:
        raise UsimError(1, "%s: %s" % (argv[0], err))
    if proc.returncode != 0:
        raise UsimError(1, proc.stderr.strip() or "virtuallte-usim imsi failed")
    imsis = dict(row.split() for row in proc.stdout.splitlines() if row.strip())
    return [(name, path, imsis[name]) for name, path in insts
            if imsis.get(name, "-") != "-"]


def run_admin(words, insts=(), state_dir=None, state_dir_of=None):
    """virtuallte-usim [--config C --instance N [--state-dir D]]... WORDS:
    its exit code. state_dir: the one instance's (--state-dir), or only
    instance state_dir_of's when several are given."""
    argv = [admin_path()]
    for name, path in insts:
        argv += ["--config", path, "--instance", name]
        if state_dir and state_dir_of in (None, name):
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
    # Root's, through virtuallte-usim only (review I-2): the daemon never
    # provisions; a running one opens the state at its next radio on.
    return run_admin(["provision", how, imsi, "confirm"], [(name, conf)], args.state_dir)


def v_declare_new(args, words):
    """Root's statement that the instance's K/OPc never authenticated
    anywhere, made when the instance is created: the unit's pre-start step
    uses it once (docs/upgrade.md). Nothing of the USIM is written here."""
    _need_confirm(words, 3)
    imsi = words[1]
    if not IMSI_RE.match(imsi):
        raise UsimError(2, "declare-new: one IMSI (digits), never a list or a pattern")
    name, conf = _instance_conf(args, imsi)
    return run_admin(["declare-new", imsi, "confirm"], [(name, conf)])


def v_recover(args, words):
    if len(words) >= 2 and words[1] == "--rebuild-registry":
        _need_confirm(words, 3)
        insts = [(nm, path) for nm, path, _ in configured()]
        # Re-review R-M4: the state directory of one instance, where root
        # does not look (it proves the host was set up); never all of them.
        owner = None
        if args.state_dir:
            owner = args.instance
            if owner is None and len(insts) == 1:
                owner = insts[0][0]
            if owner is None:
                raise UsimError(2, "recover --rebuild-registry: --state-dir is one "
                                "instance's: give it with -i NAME")
            if owner not in [nm for nm, _ in insts]:
                raise UsimError(2, "recover --rebuild-registry: %s is not a configured "
                                "instance with a SIM under %s" % (owner, conf_dir()))
        return run_admin(["recover", "--rebuild-registry", "confirm"], insts,
                         args.state_dir, owner)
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

def v_migrate(args, words):
    """virtuallte-usim migrate, which reads every configured instance and
    enforces G4, G5 and G11 itself (review I-4, M-3): nothing to check here
    that it would not."""
    if not words or words[-1] != "confirm":
        raise UsimError(2, "migrate: give its arguments, then confirm (nothing was "
                        "changed)")
    return run_admin(["migrate"] + list(words[1:]))


VERBS = {
    "status": v_status,
    "aka-reset": v_aka_reset,
    "provision": v_provision,
    "declare-new": v_declare_new,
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
