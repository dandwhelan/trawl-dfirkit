"""Remote access programs that are ordinary software more often than not.

The programs intruders are known for are in ``remote-tools`` in ``artefacts.py`` and are loud. Those here are
the rest: what an IT team, a support firm or a software maker puts on a machine so it can be looked after from
elsewhere. Each is worth one quiet question, "does this belong here?".

This is the only list of them. The file rule ``remote-other``, the Prefetch rule ``pf-remote-other`` and the
worker's ``ev-remote-other`` are all made from it, so a new program is one line here and then
``tools/build_static.py``. The names were picked by hand from LOLRMM (Apache-2.0); ``THREAT-DATA.md`` says how.

A line is the program's name, its files, and the words it goes by in the list of installed programs or as a
service.

- A file is one that says which program it is: the service or the main window, not every part of it. A plain
  name such as ``agent.exe`` is written with the end of the folder it installs to, and only means anything there.
- The program's name is what a mark on an ``ev-remote-other`` finding is kept by, so do not change one that is here.
- Words are matched as whole words, in small letters, with every sign turned into a space ("n-able" is "n able").
  There are none where ``TOOLS`` in ``docs/worker.js`` has the name already, where the program's name is an
  ordinary word, or where it is not known how it is listed.

Never put a name here that a machine has for another reason, or one a louder rule has (tests/test_remote.py).
"""

from __future__ import annotations

# (program, files, words)
TOOLS: list[tuple[str, tuple[str, ...], tuple[str, ...]]] = [
    ("247ithelp (ConnectWise)", ("remote workforce client.exe",), ("remote workforce client",)),
    ("Absolute (Computrace)", ("rpcnet.exe", "cteshostsvc.exe"), ("computrace", "absolute persistence")),
    ("Acronis Cyber Protect Connect (Remotix)", ("acroniscyberprotectconnectagent.exe",), ("acronis cyber protect connect", "remotix")),
    ("Allocentra", ("allocentra-agent.exe",), ("allocentra",)),
    ("Alpemix", ("alpemix.exe", "alpemixservice.exe"), ("alpemix",)),
    ("Anyplace Control", ("apc_host.exe",), ("anyplace control",)),
    ("AnySupport", (), ("anysupport",)),
    ("Aspia", ("aspia_host.exe", "aspia_client.exe"), ("aspia",)),
    ("Auvik", ("auvik.agent.exe", "auvik.engine.exe"), ("auvik",)),
    ("baramundi Management Agent", ("bsag/bma/bma.exe",), ("baramundi",)),
    ("Beacon", ("beacon/beacon-agent.exe",), ()),
    ("BeamYourScreen", ("beamyourscreen.exe", "beamyourscreen-host.exe"), ("beamyourscreen",)),
    ("Bitvise SSH Server", ("bvsshserver.exe",), ("bitvise ssh server",)),
    ("Bluetrait", ("bluetrait msp agent.exe", "bluetraituseragent.exe"), ("bluetrait",)),
    ("Borealis", ("borealis/agent.exe",), ()),
    ("Breeze", ("breeze-agent.exe", "pixoit-agent.exe"), ()),
    ("Controlio", ("weinstsvc.exe", "wemonc.exe"), ("controlio",)),
    ("ControlR", ("controlr.agent.exe", "controlr.desktopclient.exe"), ("controlr",)),
    ("CrossLoop", ("crossloopservice.exe", "crossloopconnect.exe"), ("crossloop",)),
    ("CrossTec Remote Control", (), ("crosstec remote control",)),
    ("DeskDay", (), ("deskday",)),
    ("DeskRoll (SkyFex)", ("deskroll.exe", "deskrollua.exe"), ("deskroll", "skyfex")),
    ("DesktopNow", ("desktopnow.exe",), ("desktopnow",)),
    ("Distant Desktop", ("distant-desktop.exe",), ("distant desktop",)),
    ("Domotz", ("domotz.exe", "domotz_bash.exe"), ("domotz",)),
    ("Duet Display", ("duet display/duet.exe",), ("duet display",)),
    ("EMCO Remote Console", (), ("emco remote console",)),
    ("Ericom Connect", ("ericomconnectconfigurationtool.exe",), ("ericom connect", "ericom accessnow")),
    ("ezHelp", ("ezhelpclient.exe", "ezhelpmanager.exe"), ("ezhelp",)),
    ("Faronics Core", ("faronicscoreagent.exe",), ("faronics core",)),
    ("Faronics Deploy", ("faronicsdeployagent.exe", "fwaservice.exe"), ("faronics deploy",)),
    ("Faronics Insight", ("fistudentagent.exe", "fistudentsvc.exe"), ("faronics insight",)),
    ("FastViewer", ("fastviewer.exe",), ("fastviewer",)),
    ("FixMe.IT", ("fixmeitclient.exe", "fixmeit client.exe", "ticlientcore.exe"), ("fixme it",)),
    ("GatherPlace", (), ("gatherplace",)),
    ("Go Mini RMM", ("rmm/agent.exe",), ()),
    ("Gorelo", ("gorelo.remotemanagement.agent.exe", "gorelo.remotemanagement.shell.exe"), ("gorelo",)),
    ("GoToAssist", ("g2ax_comm_customer.exe", "gotoassist.exe"), ()),
    ("Goverlan Reach", ("govsrv.exe", "govagentx64.exe", "govreachclient.exe"), ("goverlan",)),
    ("GxM", ("gxm.agent.exe",), ()),
    ("HeartbeatRM", ("hbrm-x64.exe",), ("heartbeatrm",)),
    ("HelpBeam", (), ("helpbeam",)),
    ("HelpU", ("helpumanager.exe",), ("helpu",)),
    ("HelpWire", ("helpwire.exe", "helpwire quick.exe"), ("helpwire",)),
    ("I'm InTouch", (), ("i m intouch",)),
    ("ImmyBot", ("immyagent.exe", "immybot.agent.ephemeral.exe"), ("immybot",)),
    ("Impero", ("imperoclientsvc.exe",), ("impero client", "impero education pro")),
    ("Instant Housecall", ("instanthousecall.exe", "ihcserver.exe"), ("instant housecall",)),
    ("IntelliAdmin", ("intelliadmin.exe",), ("intelliadmin",)),
    ("InvGate", ("invgate-ed.exe", "invgaterd.exe"), ("invgate",)),
    ("Iperius Remote", ("iperiusremote.exe",), ("iperius remote",)),
    ("ISL Online", ("isllight.exe", "isllightclient.exe", "isllightservice.exe", "islalwaysonmonitor.exe"), ()),
    ("IT Agent", ("itagentrmmsender.exe",), ()),
    ("ITSupport247", ("saazapsc.exe",), ("itsupport247",)),
    ("Ivanti Remote Control", ("ivantiremotecontrol.exe", "agentlessrc.exe"), ("ivanti remote control",)),
    ("Jump Desktop Connect", ("jumpconnect.exe",), ("jump desktop connect",)),
    ("JumpCloud", ("jumpcloud-agent.exe",), ("jumpcloud",)),
    ("Kabuto", ("kabuto.app.runner.exe",), ("kabuto",)),
    ("KHelpDesk", ("khelpdesk.exe",), ("khelpdesk",)),
    ("Kickidler", (), ("kickidler",)),
    ("LANDesk", ("issuser.exe", "landeskagentbootstrap.exe"), ("landesk",)),
    ("Laplink Everywhere", ("laplinkeverywhere.exe", "llrcservice.exe"), ("laplink everywhere",)),
    ("Laplink Gold", ("tsircusr.exe", "laplink.exe"), ("laplink gold",)),
    ("Lavawall", ("lavawallwin.exe",), ("lavawall",)),
    ("Level", ("program files/level/level.exe",), ()),
    ("LS RMM", ("ls rmm.exe", "ls rmm worker.exe"), ("ls rmm",)),
    ("Lunixar", ("lunixar.exe", "lunixarremote.exe"), ("lunixar",)),
    ("ManageEngine Endpoint Central", (), ("manageengine endpoint central", "manageengine desktop central", "manageengine uems",
                                           "manageengine rmm central", "manageengine remote access plus", "desktop central agent")),
    ("Microsoft Dev Tunnels", ("devtunnel.exe",), ()),
    ("Mikogo", ("mikogo.exe", "mikogo-service.exe"), ("mikogo",)),
    ("Mini RMM", ("minirmmagent.exe",), ("minirmm",)),
    ("MioNet", ("mionet.exe", "mionetmanager.exe"), ("mionet",)),
    ("Miradore", (), ("miradore",)),
    ("Monitic", ("monitic/agent.exe",), ("monitic",)),
    ("Mremote", ("mremote-agent.exe", "mremote/agent.exe"), ()),
    ("MSP360 Connect", ("rmm.agent.exe", "cloudraservice.exe"), ("msp360 connect", "msp360 rmm", "msp360 remote desktop", "cloudberry remote assistant")),
    ("MyGreenPC", ("mygreenpc.exe",), ("mygreenpc",)),
    ("MyIVO", ("myivomgr.exe", "myivomanager.exe"), ("myivo",)),
    ("N-able", ("n-able technologies/windows agent/bin/agent.exe", "msp-agent-core.exe", "advanced monitoring agent/winagent.exe",
                "advanced monitoring agent gp/winagent.exe"), ("n able", "n central", "advanced monitoring agent")),
    ("Naverisk", (), ("naverisk",)),
    ("Net Monitor for Employees", ("nmep_ctrlagentsvc.exe", "nmep_ctrlagent.exe"), ("net monitor for employees",)),
    ("NetLock RMM", ("netlock_rmm_user_process.exe",), ("netlock rmm",)),
    ("NetMaster", ("netmaster_client.exe",), ()),
    ("Neturo", ("neturo.exe",), ("neturo",)),
    ("Netviewer", (), ("netviewer support", "netviewer meet")),
    ("Nexus RMM", ("nexusrmm.exe",), ("nexus rmm", "nexusrmm")),
    ("NoMachine", ("nxplayer.exe", "nomachine/bin/nxd.exe"), ()),
    ("NTRsupport", ("ntrsupportpro_en.exe",), ("ntrsupport",)),
    ("Obliance", ("obliance-agent.exe",), ("obliance",)),
    ("Opale", ("opale-agent.exe",), ()),
    ("OpenDesk RMM", ("opendesk-rmm-agent.exe",), ("opendesk rmm",)),
    ("OpenUEM", (), ("openuem",)),
    ("OpsBridge", ("opsbridgeagent.exe",), ()),
    ("OptiTune", ("optitune/otservice.exe",), ("optitune",)),
    ("Panorama9", (), ("panorama9",)),
    ("Parallels Access", ("prl_deskctl_agent.exe",), ("parallels access",)),
    ("pcAnywhere", ("awhost32.exe", "winaw32.exe"), ("pcanywhere",)),
    ("PCHelpWare", ("pchelpware_viewer.exe",), ("pchelpware",)),
    ("PCNow", ("webexpcnow.exe", "pcnmgr.exe"), ("webex pcnow",)),
    ("pcvisit", ("pcvisit.exe", "pcvisit_service_client.exe", "pcvisit-easysupport.exe"), ("pcvisit",)),
    ("Pilixo", (), ("pilixo",)),
    ("Ping32", ("nsecrts.exe",), ("ping32",)),
    ("PocketCloud", ("pocketcloudservice.exe",), ("pocketcloud",)),
    ("ProxiPort", ("proxiport.exe",), ("proxiport",)),
    ("Quest KACE", ("konea.exe",), ("quest kace", "dell kace", "kace agent")),
    ("RdViewer", ("rdpro/rdservice.exe", "rdviewer/rdservice.exe"), ("rdviewer",)),
    ("Remobo", ("remobo.exe", "remobo_client.exe"), ("remobo",)),
    ("Remote.It", ("remote.it.exe", "remoteit.exe"), ()),
    ("RemoteCall", ("rcengmgru.exe", "rcstartsupport.exe", "rxstartsupport.exe"), ("remotecall",)),
    ("RemotePass", ("remotepass-access.exe", "rpaccess.exe"), ("remotepass",)),
    ("RemotePulse", ("remotepulseagent/installcore.exe",), ("remotepulse",)),
    ("RemoteView", ("rvagent.exe", "rvagtray.exe"), ("remoteview",)),
    ("RemSupp", ("remsupp.exe",), ("remsupp",)),
    ("RES Automation Manager", (), ("res automation manager",)),
    ("RG Supervision", ("rg_supervision.exe",), ("rg supervision",)),
    ("RMMmax", ("rmmmaxagentservice.exe",), ("rmmmax",)),
    ("Rocket Remote Desktop", (), ("rocket remote desktop",)),
    ("Roster", ("program files/roster/agent.exe",), ()),
    ("Royal Server", ("royalserver.exe",), ("royal server",)),
    ("RuDesktop", ("rudesktop/rd.exe",), ("rudesktop",)),
    ("ScreenMeet", ("screenmeetsupport.exe", "screenmeet.support.exe"), ("screenmeet",)),
    ("Seetrol", ("seetrolclient.exe", "seetrolmyservice.exe"), ("seetrol",)),
    ("Senso", ("sensoclient.exe", "sensoservice.exe"), ("senso client", "senso cloud")),
    ("Server-Eye", ("serviceproxylocalsys.exe",), ("server eye",)),
    ("SetMe", ("setme_client.exe", "tinunattendedmodule.exe", "tinclientdesktopapplication.exe"), ()),
    ("ShowMyPC", ("showmypc.exe",), ("showmypc",)),
    ("SpyAnywhere", (), ("spyanywhere",)),
    ("StifleR", ("stifler.clientapp.exe",), ("stifler",)),
    ("SysAid", ("sysaid/ilias.exe",), ("sysaid",)),
    ("Syspectr", ("oosyspectr.exe", "syspectr.exe"), ("syspectr",)),
    ("Tanium", ("taniumclient.exe",), ("tanium",)),
    ("TeleDesktop", ("ptdskhost.exe", "ptdskclient.exe"), ("teledesktop",)),
    ("Teramind", ("tmagentsvc.exe",), ("teramind",)),
    ("TiFLUX", ("tiflux/tiservice.exe",), ("tiflux",)),
    ("TigerVNC", ("winvnc4.exe",), ("tigervnc",)),
    ("Total Software Deployment", ("tniwinagent.exe",), ("total software deployment",)),
    ("TurboMeeting", ("turbomeeting.exe",), ("turbomeeting",)),
    ("UniSystem", ("unirmm.exe",), ()),
    ("Veyon", ("veyon-server.exe", "veyon-service.exe"), ("veyon",)),
    ("Vicarius", ("topiad.exe",), ("vicarius",)),
    ("WebRDP", ("webrdp.exe",), ("webrdp",)),
    ("Weezo", ("weezo.exe", "weezohttpd.exe"), ("weezo",)),
    ("Zecurit", ("zecuritagentservice.exe", "zecuritremotetools.exe"), ("zecurit",)),
]

# Plain names, with the folders each has to be in, as the end of a whole path: "beacon\beacon-agent.exe".
PLACES: dict[str, list[str]] = {}
# The names that say enough by themselves.
NAMES: list[str] = []
for _tool, _files, _words in TOOLS:
    for _file in _files:
        if "/" in _file:
            PLACES.setdefault(_file.rpartition("/")[2], []).append(_file.replace("/", "\\"))
        else:
            NAMES.append(_file)


def table() -> list[dict]:
    """The list as the worker gets it: a finding's program is looked up in it by the end of its path."""
    return [{"tool": tool, "files": [f.replace("/", "\\") for f in files], "words": list(words)} for tool, files, words in TOOLS]


_BY_FILE = {f: row["tool"] for row in table() for f in row["files"]}
_BY_PREFETCH = {name[:29]: _BY_FILE[name] for name in NAMES}


def in_place(folder: str, name: str, places: dict[str, list[str]]) -> bool:
    """Whether a plain name is in a folder it means something in. Both in small letters. The worker's ``inPlace``."""
    return name not in places or ("\\" + folder + "\\" + name).endswith(tuple("\\" + p for p in places[name]))


def tool_of(path: str) -> str:
    """The program a file or its Prefetch file belongs to, or nothing. The worker's ``remoteOf``."""
    low = path.lower()
    name = low.rpartition("\\")[2]
    if name.endswith(".pf"):
        return _BY_PREFETCH.get(name.rpartition("-")[0], "")
    if name in PLACES:
        return next((_BY_FILE[p] for p in PLACES[name] if ("\\" + low).endswith("\\" + p)), "")
    return _BY_FILE.get(name, "")
