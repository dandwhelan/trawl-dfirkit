// What to do about it: the steps on the Respond page and in the case report. Words and links only. docs/worker.js picks
// the steps ("what to do about it"), from the findings that stand, and says beside each which findings it is there for.
//
// A step: { id, phase, title, say: [...], on: "rule ids, one with * at the end is a start", links: [[name, address]] }
//   always   it is there whenever anything is marked "Look at first"
//   needs    how strong one of its findings has to be: 2 (Worth a look) unless it says 3
//   none     what is said when there are strong findings and none of the step's own
//   list     what the worker lists under it: accounts, hosts, things, holes, stay, sent, personal, before, cut
//   each     its title when the logs of other computers are in the case and have findings of their own
// The ids are kept with a case (as "plan-" + id) and in saved reviews, so never change one. Every address here was opened
// in December 2026. Nothing is fetched: a link opens a page when somebody presses it.
"use strict";
window.TRAWL_RESPOND = (() => {
  const CISA = ["CISA: #StopRansomware Guide", "https://www.cisa.gov/stopransomware/ransomware-guide"], NCSC = ["NCSC: dealing with malware and ransomware", "https://www.ncsc.gov.uk/guidance/mitigating-malware-and-ransomware-attacks"];
  const KRBTGT = ["Microsoft: resetting krbtgt", "https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/forest-recovery-guide/ad-forest-recovery-reset-the-krbtgt-password"];
  const REVOKE = ["Microsoft: taking an account's access away", "https://learn.microsoft.com/en-us/entra/identity/users/users-revoke-access"], MAIL = ["Microsoft: a mailbox somebody got into", "https://learn.microsoft.com/en-us/defender-office-365/responding-to-a-compromised-email-account"];
  const KEV = ["CISA: holes known to be used", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"], SHELLS = ["NSA: web shells", "https://github.com/nsacyber/Mitigating-Web-Shells"];
  const NIST = ["NIST: forensics in incident response", "https://csrc.nist.gov/pubs/sp/800/86/final"], EVICT = ["CISA: getting an intruder out", "https://www.cisa.gov/eviction-strategies-tool"];
  const RANSOM = "ransom-note encrypted-files note-like esxi-encryptor esxi-disk-renamed ev-note-opened ev-ransom-message ev-renamed-many ev-encryptor ev-encrypt-prep ev-esxi-encrypt ev-esxi-note ev-nas-ransom";
  return {
    phases: [["now", "First, and fast"], ["keep", "Keep what shows it"], ["far", "Find out how far it went"], ["clean", "Clean up"], ["back", "Get going again"], ["tell", "Tell who has to know"]],
    steps: [
      { id: "isolate", phase: "now", always: true, list: "cut", title: "Take this machine off the network, and leave it switched on", each: "Take each of these machines off the network, and leave it switched on",
        say: ["Pull the cable, switch off its Wi-Fi, or put it on a network of its own. What is only in its memory, such as keys and programs that were never saved, is gone once it is switched off.",
          "If files are being encrypted now and you cannot cut it off, switch it off. For a virtual machine, cut its network in the hypervisor and take a snapshot with its memory."], links: [CISA, NCSC] },
      { id: "block", phase: "now", list: "things", title: "Block these addresses, sites and files everywhere else",
        say: ["Take the list to your firewall, mail filter and virus protection, and look for the same ones on other machines. An address can be shared by many sites, so look each one up before you block it."], links: [] },
      { id: "accounts", phase: "now", list: "accounts", title: "Give the accounts involved new passwords, and end their sessions",
        say: ["A new password does not end a session that is open. Sign the account out everywhere, take back its sign-in tokens, and look at its second factor: an intruder may have added their own.",
          "Do it from a machine you know is clean, and ask each person whether these times were them."], links: [REVOKE] },
      { id: "domain", phase: "now", on: "ntds-copy ev-ntds ev-dcsync ticket-file ev-cert-san ev-sid-history ev-directory ev-dsrm-password ev-anon-computer-password", needs: 3, title: "Treat every password in the domain as known",
        say: ["Whoever has the domain's password database can sign in as anybody, and can make tickets of their own. Change administrators' and service accounts' passwords first, then everybody's.",
          "Reset the krbtgt account twice. Microsoft's page says how long to wait in between. If certificates were misused, revoke them too: they work after a password is changed."], links: [KRBTGT, EVICT] },
      { id: "remote", phase: "now", on: "anydesk teamviewer screenconnect* remote-tools netsupport-kept code-tunnel pf-remote pf-quick-assist nix-tunnel ev-remote-in ev-installed ev-hidden-remote ev-remote-command ev-tunnel ev-tunnel-command ev-safe-remote ev-quick-assist ev-remote-ran ev-port-forward ev-nix-tunnel ev-dns-tunnel ev-rdp-tunnel", title: "Stop the remote control programs that are not yours",
        say: ["Ask IT which remote control programs they use and with which account. Stop and remove the others, and block their sites. An intruder often leaves two or three, so that one can be found.",
          "If yours was misused, change its passwords and look at its own list of who connected to which machine."], links: [] },
      { id: "guard", phase: "now", on: "tool-blind ev-defender-off ev-firewall ev-cannot-start ev-records-off ev-blind-command ev-weakened ev-loosened-command ev-plain-passwords ev-hosts-blocked ev-sysmon-defense-off ev-audit-policy ev-nix-guard-off ev-esxi-guard-off ev-esxi-open ev-cloud-logging-off ev-cloud-policy ev-fw-logs ev-av-off ev-nas-guard-off ev-device-logging ev-hosts-sent", title: "Switch protection and logging back on",
        say: ["Put back what was switched off or loosened, and take out exceptions nobody can explain. Check it is still on an hour later: something may switch it off again.",
          "Then look for the same change on other machines. If it came by Group Policy, it is on all of them."], links: [] },
      { id: "copy", phase: "keep", always: true, title: "Copy it before anything is cleaned or restored",
        say: ["Take an image of the disk or a snapshot, and keep the collection you gave Trawl. Write down who took it, when, and its hash. Cleaning, restoring and even updating write over what shows how it was done.",
          "Full logs start again from the front. Collect from the other machines now, before you know whether you need it."], links: [NIST] },
      { id: "logs", phase: "keep", on: "ev-log-cleared ev-cover-command pf-cover ev-forget-command ev-prefetch-wiped nix-no-history ev-nix-logs ev-nix-blanked ev-nix-history ev-fw-logs ev-nas-logs ev-any-gap", title: "Get the lost records from somewhere else",
        say: ["Something was cleared here. Look for another copy: a log server, the virus protection's console, the firewall, the domain controllers, the backup from the night before, and the other machine of each connection."], links: [] },
      { id: "door", phase: "far", list: "holes", title: "Find the way in, and close it",
        on: "ev-rdp-outside ev-net-outside* ev-server-outside ev-ssh-outside ev-ssh-guessed ev-ssh-many ev-mesh-in ev-gateway-outside ev-web-attack ev-web-ran ev-web-sent ev-web-login ev-web-far-in ev-served-linux ev-server-command ev-nix-web-run exchange-shell sharepoint-shell cert-request-page web-shell-spot outlook-opened double-ending turned-ending lure-name fake-interview ev-clickfix ev-download-tool ev-download-flagged ev-hole-* ev-cloud-signed-in ev-cloud-password-in ev-fw-in ev-fw-login-far ev-fw-vpn-guessed ev-device-exploit ev-device-named ev-device-firmware ev-device-outside-signin ev-sensor-broke-in ev-sensor-mail* ev-sensor-signin* ev-nas-signin* ev-macros list-in",
        say: ["These findings may be how somebody got in. Until that is closed they can come back the same way, whatever else you clean.",
          "Take the oldest of them, and look at what happened just before. If it was a password, ask where else that password is used."],
        none: ["Nothing Trawl found says how they got in. Ask for the VPN's, the firewall's and the mail filter's logs for the days before the first strong finding, and look at the machine that connected to this one.",
          "Until you know, take it that the way in is still open."], links: [KEV] },
      { id: "others", phase: "far", list: "hosts", on: "psexec-key tool-psexec rdp-cache ev-rdp-in ev-rdp-out ev-admin-share ev-control-pipe ev-remote-output ev-sent-here ev-attack-service ev-remote-shell-* ev-task-psexec ev-sensor-inside ev-fw-scan gpo-tasks sysvol-program ev-gpo ev-mapped domain-map tool-scan", title: "Look at the machines this one talked to", each: "Look at the other machines too",
        say: ["Collect from the machine they came from and from the ones they went to, and open each in Trawl. Start with the domain controllers, the file servers and the backup server.",
          "Look for the same accounts, files and addresses there, at the same times."], links: [] },
      { id: "left", phase: "far", list: "sent", on: "rclone pf-transfer tool-transfer transfer-config staged-archive pf-archive public-list ev-sent* ev-transfer-setup ev-remote-files ev-remote-saved ev-visit-share ev-gather-command ev-web-big ev-dns-out ev-nix-sent ev-fw-big ev-sensor-dns ev-sensor-big ev-cloud-mail-taken ev-cloud-bulk ev-cloud-forwarding ev-usb list-out", title: "Work out what was taken",
        say: ["Hold how much was sent against the size of the archives and folders here. The firewall's log can say how much went to which address, and when.",
          "A copy made with a USB drive or a remote session leaves less behind. Finding nothing does not show that nothing left."], links: [] },
      { id: "cloud", phase: "far", on: "ev-cloud-* ev-mail-command cloud-keys npm-worm ev-nix-creds ev-extension", title: "Check the mail and cloud accounts too",
        say: ["Look at each account's sign-ins, mail rules, forwarding, and the apps it gave access to. Make new keys for anything whose keys were in a file here, and take the old ones back."], links: [MAIL, ["AWS: response playbooks", "https://github.com/aws-samples/aws-incident-response-playbooks"]] },
      { id: "stay", phase: "clean", list: "stay", title: "Take out everything that starts again or lets them back in",
        say: ["Take out all of them in one go, on every machine, after the copies are made. One left behind is enough to undo the rest.",
          "Anything here can be ordinary. Ask who set it up before you take it out."], links: [["CISA: getting an intruder out", EVICT[1]]] },
      { id: "webshell", phase: "clean", on: "web-shell-spot exchange-shell cert-request-page sharepoint-shell nix-upload-code ev-web-shell ev-web-page ev-server-command ev-served-linux ev-served-switch ev-nix-web-run", title: "Take the web shell out, and mend the site that let it in",
        say: ["Copy the page first: its name and times say when it was put there. Then hold every script of the site against a clean copy, because there is often more than one.",
          "Change the passwords and keys in the site's settings. For Exchange, SharePoint and other ASP.NET sites, make new machine keys as well."], links: [SHELLS] },
      { id: "device", phase: "clean", on: "ev-device-* ev-fw-account ev-fw-changed-far ev-fw-login-far ev-nas-*", title: "Set the network device or storage box up afresh",
        say: ["Follow what its maker says for a device somebody got into. An update by itself does not take out what they left. After it, change every password and key the device held, the VPN's too."], links: [KEV] },
      { id: "rebuild", phase: "clean", on: "nix-rootkit nix-dev-file driver-abuse ev-driver-harmful ev-nix-hidden ev-nix-module preload hidden-vm borrowed-dll mock-windows ev-load-point ev-hole-inside esxi-backdoor ev-esxi-package ntds-copy ev-ntds ev-dcsync", needs: 2, title: "Build this machine again instead of cleaning it",
        say: ["Something here can hide from the system it runs on, or had every right on it. Nobody can say for certain that such a machine is clean.",
          "Install it from new, bring back only data, and update it before it goes back on the network."], links: [NCSC] },
      { id: "ransom", phase: "back", on: RANSOM, needs: 2, title: "Before you restore or answer the ransom note",
        say: ["Find out which ransomware it is: a tool that undoes it may be free. Keep the encrypted files and the note in any case, because one can come out later.",
          "Paying does not make sure you get files back or that copies are deleted, and can be against the law where the group is under sanctions. Speak to the police and your insurer first."],
        links: [["No More Ransom: free tools", "https://www.nomoreransom.org/en/index.html"], ["ID Ransomware: which one is it", "https://id-ransomware.malwarehunterteam.com/"], ["Ransomware.live: who they are", "https://www.ransomware.live/"], ["CISA: I've been hit", "https://www.cisa.gov/stopransomware/ive-been-hit-ransomware"], ["NCSC: ransomware", "https://www.ncsc.gov.uk/ransomware/home"]] },
      { id: "backups", phase: "back", list: "before", on: RANSOM + " ev-recovery ev-esxi-snapshots ev-esxi-wipe ev-nas-destroyed ev-nas-files ev-nix-wipe ev-cloud-deleted", needs: 2, title: "Check the backups before you need them",
        say: ["See that they are whole, that the intruder could not reach them, and that one is off the network. Restore one somewhere apart and look inside it.",
          "Restore from before the break-in began, and only data."], links: [CISA] },
      { id: "people", phase: "tell", list: "personal", on: RANSOM + " rclone pf-transfer tool-transfer staged-archive public-list ev-sent-most ev-transfer-setup ev-remote-files ev-web-big ev-dns-out ev-nix-sent ev-fw-big ev-sensor-big ev-cloud-mail-taken ev-cloud-bulk ev-cloud-forwarding ev-nas-ransom", needs: 2, title: "Work out whose personal data was here",
        say: ["Under UK and EU law a breach that is a risk to people has to be reported to the data protection authority within 72 hours of finding out about it. Files being locked away can count, and not only files being taken.",
          "Triage shows which folders are likely to hold personal data. This is no legal advice: ask whoever gives you that."],
        links: [["ICO: report a breach (UK)", "https://ico.org.uk/for-organisations/report-a-breach/"], ["Data protection authorities (EU)", "https://www.edpb.europa.eu/about-edpb/our-members_en"]] },
      { id: "report", phase: "tell", always: true, title: "Report it",
        say: ["Tell the people in your organisation who decide, your insurer, and the authority for where you are. Some sectors have a time limit of their own.",
          "Say what you know, what you do not, and which times are UTC."],
        links: [["UK: where to report", "https://www.gov.uk/guidance/where-to-report-a-cyber-incident"], ["US: CISA", "https://www.cisa.gov/report"], ["US: FBI", "https://www.ic3.gov/"], ["Canada: Cyber Centre", "https://www.cyber.gc.ca/en/incident-management"], ["Elsewhere: response teams by country", "https://www.first.org/members/teams/"]] },
    ],
    // Whole guides, for when a plan is wanted and not a step.
    books: [
      ["CERT Société Générale", "short sheets for each kind of incident", "https://github.com/certsocietegenerale/IRM/tree/main/EN"],
      ["Counteractive", "a response plan to fill in, with playbooks", "https://github.com/counteractive/incident-response-plan-template/tree/master/playbooks"],
      ["Microsoft", "playbooks for phishing, password spraying and stolen tokens", "https://learn.microsoft.com/en-us/security/zero-trust/security-operations-incident-response-playbooks"],
      ["GuardSight", "one card for each kind of attack", "https://github.com/guardsight/gsvsoc_cirt-playbook-battle-cards"],
      ["AWS", "playbooks for its cloud", "https://github.com/aws-samples/aws-incident-response-playbooks"],
      ["NCSC", "how to be ready, and how to run an incident", "https://www.ncsc.gov.uk/collection/incident-management"],
      ["NIST SP 800-61", "the guide many others are built on", "https://csrc.nist.gov/pubs/sp/800/61/r3/final"],
      ["Awesome Incident Response", "a long list of tools and reading", "https://github.com/meirwah/awesome-incident-response"],
    ],
  };
})();
