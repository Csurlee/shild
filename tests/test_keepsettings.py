"""Saved per-network settings must survive a save even if nothing
read them (see plugins/Shild/keepsettings.py). Each run is its own process,
like a bot restart, because Limnoria's registry is global."""
import subprocess
import sys
from pathlib import Path

MODULE = Path(__file__).resolve().parents[1] / "plugins" / "Shild" / "keepsettings.py"

BOT = r'''
import importlib.util, sys
import supybot.registry as registry
import supybot.conf as conf
import supybot.world as world

registry.open_registry("t.conf")
spec = importlib.util.spec_from_file_location("keepsettings", sys.argv[1])
keepsettings = importlib.util.module_from_spec(spec)
spec.loader.exec_module(keepsettings)

world.flushers[:] = [lambda: registry.close(conf.supybot, "t.conf")]
if sys.argv[2] == "fixed":
    keepsettings.install()
    keepsettings.install()
    assert len(world.flushers) == 2

# registered after install(), like a plugin loaded later than Shild
group = conf.registerGroup(conf.supybot.plugins, "T")
conf.registerNetworkValue(group, "relay", registry.String("", "help"))
conf.registerChannelValue(group, "enable", registry.Boolean(False, "help"))
for flush in world.flushers:
    flush()
'''

SAVED = [
    r"supybot.plugins.T.relay.\:libera: ##relay",
    r"supybot.plugins.T.relay.\:darkworld: #relay",
    r"supybot.plugins.T.enable.#windrop: True",
    r"supybot.plugins.T.enable.\:libera.#eq: True",
]


def restart(tmp_path, mode):
    (tmp_path / "t.conf").write_text(
        "supybot.plugins.T.relay: \nsupybot.plugins.T.enable: False\n"
        + "".join(line + "\n" for line in SAVED)
        + "supybot.plugins.NotLoaded.value: 1\n", encoding="utf-8")
    subprocess.run([sys.executable, "-c", BOT, str(MODULE), mode],
                   cwd=tmp_path, check=True)
    return (tmp_path / "t.conf").read_text(encoding="utf-8").splitlines()


def test_limnoria_alone_drops_unread_network_values(tmp_path):
    """The bug itself: per-network values go, channel values happen to stay."""
    saved = restart(tmp_path, "plain")
    assert [line for line in SAVED if line in saved] == SAVED[2:]


def test_unread_values_are_saved(tmp_path):
    saved = restart(tmp_path, "fixed")
    assert [line for line in SAVED if line not in saved] == []
