"""tools/vlte for the CLI tests run as real root (the Lima VM).

As root, vlte ignores VLTE_USIM_ADMIN and VLTE_CONF_DIR (item 11): it would
run the build tree's or the installed virtuallte-usim on /etc/virtuallte.
Here, and only here, the two are pointed back at the test build and the
test's configurations, so that a root test run never reaches the host's
registry, configurations or instances. vlte's own logic is unchanged."""

import os
import runpy
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
TOP = os.path.normpath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(TOP, "tools", "python"))
from vlte import usim  # noqa: E402

ADMIN = os.environ["VLTE_USIM_ADMIN"]
CONF = os.environ["VLTE_CONF_DIR"]
if not ADMIN.endswith("/tests/virtuallte-usim-test") or CONF.startswith("/etc"):
    sys.exit("vlte_as_test_root: the test build and a scratch configuration only")
usim.admin_path = lambda: ADMIN
usim.conf_dir = lambda: CONF
sys.argv[0] = os.path.join(TOP, "tools", "vlte")
runpy.run_path(sys.argv[0], run_name="__main__")
