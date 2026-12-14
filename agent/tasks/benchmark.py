"""Benchmark de durcissement (inspiré des CIS Benchmarks), en LECTURE SEULE.

Chaque contrôle renvoie pass / fail / unknown (droits insuffisants, outil absent),
avec la preuve observée et la remédiation recommandée. Aucun réglage n'est modifié.
"""
from __future__ import annotations

import glob
import os
import platform
import re
import stat
from typing import Any, Callable, Dict, List, Tuple

from ..collectors.base import OS_NAME
from .util import FAIL, PASS, UNKNOWN, check, is_root, powershell, read_file, run

Probe = Callable[[], Tuple[str, str]]
REMOTE_PORTS = {22: "SSH", 445: "SMB", 548: "AFP", 3283: "Apple Remote Desktop", 3389: "RDP",
                5900: "VNC / Partage d'écran", 23: "Telnet", 21: "FTP"}


# ---------------------------------------------------------------- réseau (tous OS)
def listening_ports() -> List[Tuple[str, int]]:
    """Ports TCP en écoute : (adresse, port)."""
    out: List[Tuple[str, int]] = []
    if OS_NAME == "windows":
        _, txt = powershell("Get-NetTCPConnection -State Listen | ForEach-Object { \"$($_.LocalAddress) $($_.LocalPort)\" }")
        for line in txt.splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[1].isdigit():
                out.append((parts[0], int(parts[1])))
        return out
    if OS_NAME == "linux":
        _, txt = run(["ss", "-Hltn"])
        for line in txt.splitlines():
            cols = line.split()
            if len(cols) >= 4:
                addr, _, port = cols[3].rpartition(":")
                if port.isdigit():
                    out.append((addr.strip("[]"), int(port)))
        return out
    _, txt = run(["netstat", "-anv", "-p", "tcp"])
    for line in txt.splitlines():
        cols = line.split()
        if len(cols) >= 6 and cols[5] == "LISTEN":
            addr, _, port = cols[3].rpartition(".")
            if port.isdigit():
                out.append((addr, int(port)))
    return out


def _is_exposed(addr: str) -> bool:
    return not (addr.startswith("127.") or addr in ("::1", "localhost") or addr.startswith("fe80"))


def probe_remote_services() -> Tuple[str, str]:
    ports = listening_ports()
    if not ports:
        return UNKNOWN, "impossible de lister les ports en écoute"
    exposed = sorted({f"{REMOTE_PORTS[p]} (port {p})" for a, p in ports if p in REMOTE_PORTS and _is_exposed(a)})
    if exposed:
        return FAIL, "Services d'accès distant exposés : " + ", ".join(exposed)
    return PASS, "Aucun service d'accès distant (SSH, SMB, RDP, VNC…) exposé sur le réseau"


def probe_exposed_ports() -> Tuple[str, str]:
    ports = listening_ports()
    if not ports:
        return UNKNOWN, "impossible de lister les ports en écoute"
    exposed = sorted({p for a, p in ports if _is_exposed(a)})
    if exposed:
        return FAIL, f"{len(exposed)} port(s) en écoute sur toutes les interfaces : {', '.join(map(str, exposed[:20]))}"
    return PASS, "Tous les services en écoute sont limités à la boucle locale"


def probe_ssh_key_perms() -> Tuple[str, str]:
    keys = [k for k in glob.glob(os.path.expanduser("~/.ssh/*"))
            if os.path.isfile(k) and not k.endswith((".pub", "known_hosts", "config", "authorized_keys"))
            and "known_hosts" not in k]
    if not keys:
        return PASS, "Aucune clé privée SSH dans ~/.ssh"
    bad = [f"{os.path.basename(k)} ({oct(os.stat(k).st_mode & 0o777)})" for k in keys
           if os.stat(k).st_mode & (stat.S_IRWXG | stat.S_IRWXO)]
    if bad:
        return FAIL, "Clés privées lisibles par d'autres utilisateurs : " + ", ".join(bad)
    return PASS, f"{len(keys)} clé(s) privée(s) correctement protégée(s) (600)"


# ---------------------------------------------------------------- macOS
def _defaults(domain: str, key: str, current_host: bool = False) -> str:
    cmd = ["defaults"] + (["-currentHost"] if current_host else []) + ["read", domain, key]
    code, out = run(cmd)
    return out.strip() if code == 0 else ""


def mac_checks() -> List[Dict[str, Any]]:
    fw = "/usr/libexec/ApplicationFirewall/socketfilterfw"

    def filevault():
        _, out = run(["fdesetup", "status"])
        return (PASS if "FileVault is On" in out else FAIL if "Off" in out else UNKNOWN), out

    def sip():
        _, out = run(["csrutil", "status"])
        return (PASS if "enabled." in out else FAIL if "disabled" in out else UNKNOWN), out

    def gatekeeper():
        _, out = run(["spctl", "--status"])
        return (PASS if "assessments enabled" in out else FAIL if "disabled" in out else UNKNOWN), out

    def firewall():
        _, out = run([fw, "--getglobalstate"])
        return (PASS if "enabled" in out.lower() and "disabled" not in out.lower() else FAIL if "disabled" in out.lower() else UNKNOWN), out

    def stealth():
        _, out = run([fw, "--getstealthmode"])
        return (PASS if " on" in out.lower() or "enabled" in out.lower() else FAIL if "off" in out.lower() else UNKNOWN), out

    def security_responses():
        crit = _defaults("/Library/Preferences/com.apple.SoftwareUpdate", "CriticalUpdateInstall")
        conf = _defaults("/Library/Preferences/com.apple.SoftwareUpdate", "ConfigDataInstall")
        ev = f"CriticalUpdateInstall={crit or 'défaut'}, ConfigDataInstall={conf or 'défaut'}"
        return (FAIL if "0" in (crit, conf) else PASS), ev

    def auto_os():
        v = _defaults("/Library/Preferences/com.apple.SoftwareUpdate", "AutomaticallyInstallMacOSUpdates")
        dl = _defaults("/Library/Preferences/com.apple.SoftwareUpdate", "AutomaticDownload")
        ev = f"AutomaticDownload={dl or 'défaut'}, AutomaticallyInstallMacOSUpdates={v or 'défaut'}"
        return (PASS if v == "1" else FAIL), ev

    def screen_lock():
        _, out = run(["sysadminctl", "-screenLock", "status"])
        m = re.search(r"screenLock delay is (\d+) seconds", out)
        if "immediate" in out:
            return PASS, "Mot de passe exigé immédiatement après la mise en veille / l'économiseur d'écran"
        if m:
            secs = int(m.group(1))
            return (PASS if secs <= 5 else FAIL), f"Mot de passe exigé {secs} s après la mise en veille"
        if "off" in out.lower():
            return FAIL, "Aucun mot de passe exigé à la sortie de veille"
        return UNKNOWN, out

    def guest():
        v = _defaults("/Library/Preferences/com.apple.loginwindow", "GuestEnabled")
        return (FAIL if v == "1" else PASS), f"GuestEnabled={v or 'non défini (désactivé)'}"

    def autologin():
        v = _defaults("/Library/Preferences/com.apple.loginwindow", "autoLoginUser")
        return (FAIL, f"Connexion automatique activée pour « {v} »") if v else (PASS, "Connexion automatique désactivée")

    return [
        check("mac-filevault", "Chiffrement du disque (FileVault)", "high", "Chiffrement",
              "Réglages Système › Confidentialité et sécurité › FileVault › Activer.", filevault, ["T1005", "T1025"], "CIS macOS 2.6.6"),
        check("mac-sip", "Protection de l'intégrité du système (SIP)", "high", "Intégrité",
              "Démarrer en mode de récupération et exécuter `csrutil enable`.", sip, ["T1562.001"], "CIS macOS 5.1.2"),
        check("mac-gatekeeper", "Gatekeeper actif", "high", "Exécution d'applications",
              "`sudo spctl --master-enable`", gatekeeper, ["T1553.001"], "CIS macOS 2.6.4"),
        check("mac-firewall", "Pare-feu applicatif activé", "medium", "Réseau",
              "Réglages Système › Réseau › Coupe-feu › Activer (ou `sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate on`).",
              firewall, ["T1046", "T1133"], "CIS macOS 2.2.1"),
        check("mac-firewall-stealth", "Mode furtif du pare-feu", "low", "Réseau",
              "Coupe-feu › Options › Activer le mode furtif (`--setstealthmode on`).", stealth, ["T1046"], "CIS macOS 2.2.2"),
        check("mac-security-responses", "Réponses de sécurité et fichiers système installés automatiquement", "high", "Mises à jour",
              "Réglages Système › Général › Mise à jour logicielle › Mises à jour automatiques › Installer les réponses de sécurité et fichiers système.",
              security_responses, ["T1203"], "CIS macOS 1.5"),
        check("mac-auto-os-updates", "Installation automatique des mises à jour macOS", "low", "Mises à jour",
              "Mise à jour logicielle › Mises à jour automatiques › Installer les mises à jour macOS.", auto_os, ["T1203"], "CIS macOS 1.4"),
        check("mac-screen-lock", "Mot de passe exigé dès la sortie de veille (≤ 5 s)", "medium", "Accès physique",
              "Réglages Système › Écran verrouillé › Exiger le mot de passe : « Immédiatement ».", screen_lock, ["T1078"], "CIS macOS 2.11.2"),
        check("mac-guest", "Compte invité désactivé", "medium", "Comptes",
              "Réglages Système › Utilisateurs et groupes › Utilisateur invité › Désactiver.", guest, ["T1078.001"], "CIS macOS 2.12.1"),
        check("mac-autologin", "Connexion automatique désactivée", "high", "Comptes",
              "Réglages Système › Utilisateurs et groupes › Se connecter automatiquement : Désactivé.", autologin, ["T1078"], "CIS macOS 2.12.3"),
    ]


# ---------------------------------------------------------------- Linux
def _sshd_option(name: str) -> Tuple[str, str]:
    conf = read_file("/etc/ssh/sshd_config")
    if conf is None:
        return "absent", ""
    for line in conf.splitlines():
        m = re.match(rf"^\s*{name}\s+(\S+)", line, re.IGNORECASE)
        if m:
            return "set", m.group(1).lower()
    return "default", ""


def _sysctl(path: str) -> str:
    return (read_file(path) or "").strip()


def linux_checks() -> List[Dict[str, Any]]:
    def root_login():
        state, val = _sshd_option("PermitRootLogin")
        if state == "absent":
            return PASS, "Serveur SSH non installé"
        ok = val in ("no", "prohibit-password", "without-password")
        return (PASS if ok else FAIL), f"PermitRootLogin={val or 'défaut (prohibit-password)'}" if state == "set" else "PermitRootLogin par défaut (prohibit-password)"

    def password_auth():
        state, val = _sshd_option("PasswordAuthentication")
        if state == "absent":
            return PASS, "Serveur SSH non installé"
        return (PASS if val == "no" else FAIL), f"PasswordAuthentication={val or 'défaut (yes)'}"

    def firewall():
        for svc in ("ufw", "firewalld", "nftables"):
            code, out = run(["systemctl", "is-active", svc])
            if out.strip() == "active":
                return PASS, f"Service pare-feu actif : {svc}"
        code, _ = run(["systemctl", "--version"])
        return (FAIL, "Aucun pare-feu actif (ufw, firewalld, nftables)") if code == 0 else (UNKNOWN, "systemd absent")

    def auto_updates():
        conf = read_file("/etc/apt/apt.conf.d/20auto-upgrades") or ""
        if re.search(r'Unattended-Upgrade\s+"1"', conf):
            return PASS, "unattended-upgrades activé"
        _, out = run(["systemctl", "is-active", "dnf-automatic.timer"])
        if out.strip() == "active":
            return PASS, "dnf-automatic actif"
        return FAIL, "Ni unattended-upgrades ni dnf-automatic actif"

    def aslr():
        v = _sysctl("/proc/sys/kernel/randomize_va_space")
        return (PASS if v == "2" else FAIL if v else UNKNOWN), f"kernel.randomize_va_space={v or '?'}"

    def lsm():
        if _sysctl("/sys/module/apparmor/parameters/enabled") == "Y":
            return PASS, "AppArmor activé"
        _, out = run(["getenforce"])
        if out.strip() == "Enforcing":
            return PASS, "SELinux en mode Enforcing"
        return FAIL, f"Ni AppArmor ni SELinux en application ({out.strip() or 'getenforce absent'})"

    def shadow_perms():
        try:
            mode = os.stat("/etc/shadow").st_mode
        except OSError as exc:
            return UNKNOWN, str(exc)
        return (FAIL if mode & stat.S_IRWXO else PASS), f"/etc/shadow : {oct(mode & 0o777)}"

    def suid_dump():
        v = _sysctl("/proc/sys/fs/suid_dumpable")
        return (PASS if v == "0" else FAIL if v else UNKNOWN), f"fs.suid_dumpable={v or '?'}"

    return [
        check("lin-ssh-root", "Connexion SSH root par mot de passe interdite", "high", "Accès distant",
              "Dans /etc/ssh/sshd_config : `PermitRootLogin no`, puis redémarrer sshd.", root_login, ["T1021.004", "T1110"], "CIS Linux 5.2.10"),
        check("lin-ssh-password", "Authentification SSH par mot de passe désactivée", "medium", "Accès distant",
              "`PasswordAuthentication no` dans sshd_config (clés uniquement).", password_auth, ["T1110"], "CIS Linux 5.2.x"),
        check("lin-firewall", "Pare-feu hôte actif", "medium", "Réseau",
              "`sudo ufw enable` (ou firewalld/nftables) avec une politique d'entrée restrictive.", firewall, ["T1046"], "CIS Linux 3.5"),
        check("lin-auto-updates", "Mises à jour de sécurité automatiques", "medium", "Mises à jour",
              "`sudo apt install unattended-upgrades && sudo dpkg-reconfigure unattended-upgrades` (ou dnf-automatic).",
              auto_updates, ["T1203"], "CIS Linux 1.9"),
        check("lin-aslr", "ASLR complet activé", "medium", "Noyau",
              "`kernel.randomize_va_space = 2` dans /etc/sysctl.d/.", aslr, ["T1203"], "CIS Linux 1.5.3"),
        check("lin-lsm", "AppArmor ou SELinux en application", "medium", "Noyau",
              "Activer AppArmor (Debian/Ubuntu) ou SELinux en Enforcing (RHEL).", lsm, ["T1068"], "CIS Linux 1.6"),
        check("lin-shadow-perms", "/etc/shadow non lisible par tous", "high", "Comptes",
              "`sudo chmod 640 /etc/shadow`", shadow_perms, ["T1003.008"], "CIS Linux 6.1.x"),
        check("lin-suid-dumpable", "Core dumps des binaires SUID désactivés", "low", "Noyau",
              "`fs.suid_dumpable = 0` dans /etc/sysctl.d/.", suid_dump, ["T1003"], "CIS Linux 1.5.1"),
    ]


# ---------------------------------------------------------------- Windows
def _ps_value(script: str) -> str:
    code, out = powershell(script)
    return out.strip() if code == 0 else ""


def windows_checks() -> List[Dict[str, Any]]:
    def defender():
        out = _ps_value("$s=Get-MpComputerStatus; \"$($s.AntivirusEnabled) $($s.RealTimeProtectionEnabled)\"")
        if not out:
            return UNKNOWN, "Get-MpComputerStatus indisponible (autre antivirus ?)"
        return (PASS if out == "True True" else FAIL), f"AntivirusEnabled / RealTimeProtection : {out}"

    def firewall():
        out = _ps_value("Get-NetFirewallProfile | ForEach-Object { \"$($_.Name)=$($_.Enabled)\" }")
        if not out:
            return UNKNOWN, "Get-NetFirewallProfile indisponible"
        return (FAIL if "False" in out else PASS), out.replace("\n", ", ")

    def bitlocker():
        out = _ps_value("(Get-BitLockerVolume -MountPoint $env:SystemDrive).ProtectionStatus")
        if not out:
            return UNKNOWN, "Statut BitLocker illisible (droits administrateur requis)"
        return (PASS if out == "On" else FAIL), f"ProtectionStatus={out}"

    def reg(path: str, name: str) -> str:
        return _ps_value(f"(Get-ItemProperty -Path '{path}' -Name '{name}' -ErrorAction SilentlyContinue).{name}")

    def uac():
        v = reg(r"HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA")
        return (FAIL if v == "0" else PASS), f"EnableLUA={v or 'défaut (1)'}"

    def smb1():
        out = _ps_value("(Get-SmbServerConfiguration).EnableSMB1Protocol")
        return (FAIL if out == "True" else PASS if out == "False" else UNKNOWN), f"EnableSMB1Protocol={out or '?'}"

    def rdp():
        deny = reg(r"HKLM:\System\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections")
        if deny == "1" or deny == "":
            return PASS, "Bureau à distance désactivé"
        nla = reg(r"HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp", "UserAuthentication")
        return (PASS if nla == "1" else FAIL), f"RDP activé, NLA={'oui' if nla == '1' else 'non'}"

    def autoupdate():
        v = reg(r"HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU", "NoAutoUpdate")
        return (FAIL if v == "1" else PASS), f"NoAutoUpdate={v or 'non défini (mises à jour actives)'}"

    def guest():
        _, out = run(["net", "user", "guest"])
        if re.search(r"(Account active|Compte actif)\s+(Yes|Oui)", out, re.I):
            return FAIL, "Compte Invité actif"
        return PASS, "Compte Invité inactif"

    return [
        check("win-defender", "Antivirus Microsoft Defender actif (temps réel)", "high", "Protection",
              "Sécurité Windows › Protection contre les virus et menaces › Activer la protection en temps réel.",
              defender, ["T1562.001"], "CIS Windows 18.10.43"),
        check("win-firewall", "Pare-feu Windows actif sur tous les profils", "high", "Réseau",
              "`Set-NetFirewallProfile -All -Enabled True`", firewall, ["T1046"], "CIS Windows 9.x"),
        check("win-bitlocker", "Chiffrement du disque système (BitLocker)", "high", "Chiffrement",
              "Panneau de configuration › Chiffrement de lecteur BitLocker › Activer.", bitlocker, ["T1005", "T1025"], "CIS Windows 18.10.9"),
        check("win-uac", "Contrôle de compte d'utilisateur (UAC) actif", "high", "Privilèges",
              "Remettre EnableLUA à 1 et redémarrer.", uac, ["T1548.002"], "CIS Windows 2.3.17"),
        check("win-smb1", "SMBv1 désactivé", "high", "Réseau",
              "`Set-SmbServerConfiguration -EnableSMB1Protocol $false`", smb1, ["T1210"], "CIS Windows 18.4"),
        check("win-rdp", "Bureau à distance désactivé ou protégé par NLA", "medium", "Accès distant",
              "Désactiver RDP ou exiger l'authentification au niveau du réseau (NLA).", rdp, ["T1021.001"], "CIS Windows 18.10.57"),
        check("win-autoupdate", "Windows Update automatique non désactivé", "medium", "Mises à jour",
              "Supprimer la stratégie NoAutoUpdate.", autoupdate, ["T1203"], "CIS Windows 18.10.93"),
        check("win-guest", "Compte Invité désactivé", "medium", "Comptes",
              "`net user guest /active:no`", guest, ["T1078.001"], "CIS Windows 2.3.1"),
    ]


# ---------------------------------------------------------------- point d'entrée
def run_benchmark(_params: Dict[str, Any]) -> Dict[str, Any]:
    per_os = {"macos": mac_checks, "linux": linux_checks, "windows": windows_checks}.get(OS_NAME)
    if per_os is None:
        raise RuntimeError(f"OS non pris en charge : {OS_NAME}")
    checks = per_os()
    checks += [
        check("net-remote-services", "Aucun service d'accès distant exposé", "medium", "Réseau",
              "Désactiver les services de partage/accès distant inutiles, ou les restreindre par pare-feu.",
              probe_remote_services, ["T1021", "T1133"], "CIS Controls 4.8"),
        check("net-exposed-ports", "Pas de port en écoute sur toutes les interfaces", "low", "Réseau",
              "Lier les services locaux à 127.0.0.1 ou bloquer les ports entrants au pare-feu.",
              probe_exposed_ports, ["T1046"], "CIS Controls 4.4"),
    ]
    if OS_NAME != "windows":
        checks.append(check("ssh-key-perms", "Clés privées SSH protégées (600)", "medium", "Identifiants",
                            "`chmod 600 ~/.ssh/<clé>`", probe_ssh_key_perms, ["T1552.004"], "CIS Controls 3.3"))
    return {
        "benchmark": f"AI-EDR {OS_NAME} baseline v1",
        "os": OS_NAME, "os_version": platform.platform(),
        "privileged": is_root() if OS_NAME != "windows" else None,
        "checks": checks,
    }
