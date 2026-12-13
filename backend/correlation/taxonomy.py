# correlation/taxonomy.py
"""
Taxonomie des constats Docker : relie les regles de scanners differents au meme "sujet" (topic).

  * TOPICS      : titre, categorie, severite de reference, portee ('file' = une occurrence logique par fichier,
                  'line' = une par instruction), CWE, conseil de remediation, exemple de correctif ;
  * RULES       : identifiants de regles (normalises) -> topic ;
  * NAME_PATTERNS : repli par mots-cles sur le nom de la regle pour les scanners sans identifiants stables (KICS).

Les correspondances d'identifiants sont un point de depart : a completer au fil de vos tests (voir tests/).
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable, Optional


@dataclass(frozen=True)
class Topic:
    id: str
    title: str
    category: str
    severity: str
    scope: str                       # "file" | "line"
    hint: str
    cwe: tuple = ()
    example: str = ""


def canon_rule_id(rule_id: str) -> str:
    """AVD-DS-0002 / DS002 / DS-0002 -> DS2 ; DKL-DI-0006 -> DKL-DI6 ; DL3002, CKV_DOCKER_8 inchanges."""
    r = (rule_id or "").strip().upper()
    r = re.sub(r"^AVD-", "", r)
    m = re.fullmatch(r"([A-Z]+(?:-[A-Z]+)*)-?0*(\d+)", r)
    return f"{m.group(1)}{int(m.group(2))}" if m else r


_T: list[Topic] = [
    # ---- Dockerfile
    Topic("unpinned_latest_tag", "Image non epinglee (tag latest ou absent)", "supply_chain_image", "MEDIUM", "line",
          "Remplacer ':latest' (ou l'absence de tag) par une version explicite, idealement epinglee par digest (image@sha256:...).",
          ("CWE-1104",), "FROM python:3.12-slim@sha256:<digest>"),
    Topic("root_user", "Conteneur execute en root", "privilege", "HIGH", "file",
          "Creer un utilisateur non-root dedie (UID >= 1000) et l'activer avec USER avant CMD/ENTRYPOINT.",
          ("CWE-250",), "RUN useradd -r -u 10001 app\nUSER 10001"),
    Topic("missing_healthcheck", "HEALTHCHECK absent", "resilience_config", "LOW", "file",
          "Ajouter une instruction HEALTHCHECK adaptee au service pour verifier sa sante.", (),
          "HEALTHCHECK --interval=30s CMD curl -f http://localhost:8080/health || exit 1"),
    Topic("apt_pin_version", "Versions apt non figees", "supply_chain_image", "LOW", "line",
          "Figer les versions : 'apt-get install <pkg>=<version>' lorsque c'est pertinent."),
    Topic("apt_no_install_recommends", "apt-get sans --no-install-recommends", "supply_chain_image", "LOW", "line",
          "Ajouter '--no-install-recommends' a 'apt-get install' pour eviter les paquets superflus.", (),
          "RUN apt-get install -y --no-install-recommends curl"),
    Topic("apt_clean_cache", "Cache apt non nettoye", "supply_chain_image", "LOW", "line",
          "Enchainer 'rm -rf /var/lib/apt/lists/*' dans la meme instruction RUN que l'installation."),
    Topic("apk_no_cache", "apk add sans --no-cache", "supply_chain_image", "LOW", "line",
          "Utiliser 'apk add --no-cache' pour ne pas conserver l'index dans la couche."),
    Topic("apk_pin_version", "Versions apk non figees", "supply_chain_image", "LOW", "line",
          "Figer les versions des paquets apk lorsque c'est possible."),
    Topic("pip_no_cache", "pip sans --no-cache-dir", "supply_chain_image", "LOW", "line",
          "Utiliser 'pip install --no-cache-dir' pour alleger la couche."),
    Topic("pip_pin_version", "Versions pip non figees", "supply_chain_image", "LOW", "line",
          "Figer les versions (pkg==x.y.z) ou utiliser un fichier de dependances verrouille."),
    Topic("npm_pin_version", "Versions npm non figees", "supply_chain_image", "LOW", "line",
          "Figer les versions ou utiliser 'npm ci' avec un lockfile."),
    Topic("add_instead_of_copy", "ADD utilise a la place de COPY", "supply_chain_image", "LOW", "line",
          "Utiliser COPY (ADD telecharge/decompresse implicitement et peut introduire du contenu non verifie)."),
    Topic("update_alone", "Instruction update utilisee seule", "supply_chain_image", "LOW", "line",
          "Regrouper 'apt-get update && apt-get install ...' dans un seul RUN pour eviter un cache de couche perime."),
    Topic("ssh_exposed", "Port SSH (22) expose", "network_exposure", "HIGH", "line",
          "Ne pas exposer SSH dans un conteneur ; utiliser docker exec / un acces d'administration dedie.", ("CWE-668",)),
    Topic("sudo_usage", "Utilisation de sudo", "privilege", "MEDIUM", "line",
          "Supprimer sudo : le build s'execute deja avec l'utilisateur courant ; gerer les droits via USER."),
    Topic("maintainer_deprecated", "MAINTAINER obsolete", "code_quality", "INFO", "line",
          "Remplacer MAINTAINER par LABEL maintainer=\"...\"."),
    Topic("workdir_misuse", "WORKDIR relatif ou 'cd' dans RUN", "code_quality", "LOW", "line",
          "Utiliser WORKDIR avec un chemin absolu plutot que 'cd'."),
    Topic("pipefail_missing", "Pipe sans pipefail", "code_quality", "LOW", "line",
          "Utiliser SHELL [\"/bin/bash\",\"-o\",\"pipefail\",\"-c\"] ou 'set -o pipefail' avant un pipe dans RUN."),
    Topic("pipe_to_shell", "Script distant execute sans verification (curl | sh)", "supply_chain_image", "HIGH", "line",
          "Telecharger, verifier le checksum/la signature, puis executer ; eviter 'curl ... | sh'.", ("CWE-494",)),
    Topic("secret_in_env", "Secret code en dur (ENV/ARG)", "secrets", "HIGH", "line",
          "Ne pas stocker de secret dans l'image : BuildKit secrets (RUN --mount=type=secret) ou injection au runtime.",
          ("CWE-798",), "RUN --mount=type=secret,id=token ./install.sh"),
    Topic("trusted_base_image", "Image de base non fiable", "supply_chain_image", "MEDIUM", "file",
          "Utiliser des images officielles/verifiees et les epingler par digest."),
    Topic("content_trust", "Content trust non active", "supply_chain_image", "LOW", "file",
          "Activer DOCKER_CONTENT_TRUST=1 lors des pull/build."),
    Topic("setuid_files", "Fichiers setuid/setgid presents", "privilege", "MEDIUM", "file",
          "Retirer les bits setuid/setgid : find / -perm /6000 -type f -exec chmod a-s {} +"),
    # ---- Compose (KICS)
    Topic("compose_privileged", "Service en mode privileged", "privilege", "HIGH", "line",
          "Retirer 'privileged: true' ; ajouter uniquement les capabilities necessaires (cap_add).", ("CWE-250",)),
    Topic("compose_docker_socket", "Socket Docker monte dans un conteneur", "privilege", "HIGH", "line",
          "Ne pas monter /var/run/docker.sock (equivalent a root sur l'hote) ; utiliser un proxy de socket en lecture seule.",
          ("CWE-250",)),
    Topic("compose_host_network", "Reseau/namespace de l'hote partage", "network_exposure", "MEDIUM", "line",
          "Supprimer network_mode/pid/ipc: host ; utiliser un reseau bridge et publier les ports utiles."),
    Topic("compose_sensitive_mount", "Repertoire sensible de l'hote monte", "privilege", "HIGH", "line",
          "Ne pas monter /, /etc, /proc, /sys, /boot ou /dev ; monter des volumes dedies en lecture seule."),
    Topic("compose_capabilities", "Capabilities non restreintes", "privilege", "MEDIUM", "line",
          "cap_drop: [ALL] puis cap_add du strict necessaire.", ("CWE-250",)),
    Topic("compose_no_new_privileges", "no-new-privileges absent", "privilege", "MEDIUM", "line",
          "Ajouter security_opt: [\"no-new-privileges:true\"]."),
    Topic("compose_resource_limits", "Limites de ressources absentes", "resilience_config", "LOW", "line",
          "Definir mem_limit / cpus / pids_limit (deploy.resources.limits)."),
    Topic("compose_ports_all_interfaces", "Port publie sur toutes les interfaces", "network_exposure", "MEDIUM", "line",
          "Lier le port a 127.0.0.1 s'il n'a pas vocation a etre expose."),
    Topic("compose_restart_policy", "Politique de redemarrage absente", "resilience_config", "INFO", "line",
          "Definir restart: unless-stopped (ou on-failure:N)."),
    # ---- Image
    Topic("cve_vulnerability", "Vulnerabilite connue (CVE)", "vulnerability", "MEDIUM", "line",
          "Mettre a jour le paquet vulnerable ou choisir une image de base corrigee (verifier compatibilite et digest).",
          ("CWE-1104",)),
    Topic("secret_in_image", "Secret present dans une couche de l'image", "secrets", "HIGH", "line",
          "Retirer le secret, le revoquer/renouveler, reconstruire l'image (un secret supprime reste dans les couches precedentes).",
          ("CWE-798",)),
]
TOPICS: dict[str, Topic] = {t.id: t for t in _T}


def _rules(topic: str, ids: str) -> dict[str, str]:
    return {canon_rule_id(i): topic for i in ids.split()}


RULES: dict[str, str] = {}
for _topic, _ids in [
    ("unpinned_latest_tag", "DL3006 DL3007 DS-0001 CKV_DOCKER_7 DKL-DI-0006"),
    ("root_user", "DL3002 DS-0002 CKV_DOCKER_8 CKV_DOCKER_3 CIS-DI-0001"),
    ("missing_healthcheck", "DS-0026 CKV_DOCKER_2 CIS-DI-0006"),
    ("apt_pin_version", "DL3008"), ("apt_no_install_recommends", "DL3015 DS-0029"),
    ("apt_clean_cache", "DL3009 DKL-DI-0005"), ("apk_no_cache", "DL3019 DKL-DI-0004"),
    ("apk_pin_version", "DL3018"), ("pip_no_cache", "DL3042"), ("pip_pin_version", "DL3013"),
    ("npm_pin_version", "DL3016"), ("add_instead_of_copy", "DL3020 DS-0005 CKV_DOCKER_4 CIS-DI-0009"),
    ("update_alone", "DS-0017 CKV_DOCKER_5 CIS-DI-0007"), ("ssh_exposed", "CKV_DOCKER_1 DS-0004"),
    ("sudo_usage", "DL3004 DKL-DI-0001"), ("maintainer_deprecated", "CKV_DOCKER_6 DS-0022"),
    ("workdir_misuse", "DL3000 DL3003"), ("pipefail_missing", "DL4006"),
    ("secret_in_env", "CIS-DI-0010 DS-0031"), ("trusted_base_image", "CIS-DI-0002"), ("content_trust", "CIS-DI-0005"),
    ("setuid_files", "CIS-DI-0008"),
]:
    RULES.update(_rules(_topic, _ids))

# Scanners sans identifiants stables : mots-cles sur le NOM de la regle (ordre = priorite)
NAME_PATTERNS: list[tuple[re.Pattern, str]] = [(re.compile(p, re.I), t) for p, t in [
    (r"docker\.?sock|docker socket", "compose_docker_socket"),
    (r"sensitive host dir|sensitive (host )?(path|mount)|volume has sensitive", "compose_sensitive_mount"),
    (r"privileged (containers?|mode)|privileged enabled|^privileged$", "compose_privileged"),
    (r"host (network|pid|ipc|namespace)|shared host", "compose_host_network"),
    (r"no.?new.?privileges|security.?opt", "compose_no_new_privileges"),
    (r"capabilit", "compose_capabilities"),
    (r"(memory|cpu|pids?).{0,20}(limit|not (limited|set))|not limited", "compose_resource_limits"),
    (r"(bound to|all) (host )?interfaces?|host interface|0\.0\.0\.0", "compose_ports_all_interfaces"),
    (r"restart", "compose_restart_policy"),
    (r"health ?check", "missing_healthcheck"),
    (r"image (version|tag).{0,25}(not explicit|latest|missing)|latest tag|untagged", "unpinned_latest_tag"),
    (r"hardcoded (secret|password)|secret.{0,20}(plain|clear|hardcoded)|password in", "secret_in_env"),
]]


def topic_for(scanner: str, rule_id: str, rule_name: str = "", message: str = "",
              cve_ids: Iterable[str] = ()) -> str:
    """Topic canonique d'un constat ; 'rule:<scanner>:<id>' si inconnu (jamais de fusion hasardeuse)."""
    cves = list(cve_ids)
    canon = canon_rule_id(rule_id)
    if canon in RULES:
        return RULES[canon]
    if re.match(r"CVE-\d{4}-\d+", rule_id or "", re.I):
        return "cve_vulnerability"
    if scanner == "kics" or not canon:                      # pas d'identifiant stable : mots-cles sur le nom
        for pattern, topic in NAME_PATTERNS:
            if pattern.search(rule_name or "") or pattern.search(message or ""):
                return topic
    if scanner == "trivy" and not cves and re.search(r"secret", f"{rule_id} {rule_name}", re.I):
        return "secret_in_image"
    fallback = canon or re.sub(r"\s+", " ", (message or "").strip().lower())[:80]
    return "rule:" + scanner + ":" + fallback


def topic_info(topic: str) -> Optional[Topic]:
    return TOPICS.get(topic)
