# AI-EDR : agent EDR multi-OS et console SOC supervisée par une IA

Projet de lab cyber : un **agent EDR** léger collecte la télémétrie des postes (macOS, Linux, Windows) et l'envoie à une **console** qui la stocke, la passe dans un **moteur de détection** inspiré de Sigma (mappé sur MITRE ATT&CK) et confie le tri des alertes à un **analyste IA** (Claude ou un LLM local via Ollama).

```
┌──────────── Endpoint ────────────┐        HTTPS + jeton        ┌──────────────────── Console ────────────────────┐
│ agent/edr_agent.py               │ ──────────────────────────▶ │ /api/v1/ingest  →  SQLite (events, alerts)       │
│  ├ processus (exe, cmdline, hash)│   lots JSON, spool local    │        │                                         │
│  ├ connexions réseau             │   si la console est KO      │        ▼                                         │
│  ├ intégrité fichiers sensibles  │                             │ Moteur de règles YAML (19 règles, ATT&CK)        │
│  ├ persistance (Launch*/cron/Run)│                             │        │ alertes dédupliquées                    │
│  └ authentification (sudo, ssh…) │                             │        ▼                                         │
└──────────────────────────────────┘                             │ Analyste IA (thread de fond)                     │
                                                                 │  ├ triage : verdict, sévérité, récit, remédiation│
                                                                 │  └ chasse : repère ce que les règles ratent      │
                                                                 │        ▼                                         │
                                                                 │ Tableau de bord SOC (http://127.0.0.1:8000)      │
                                                                 └──────────────────────────────────────────────────┘
```

## Ce que fait l'IA

L'IA ne lit pas tout le flux brut, ce qui serait coûteux et bruyant. Elle intervient à deux niveaux :

1. **Triage des alertes** : pour chaque alerte, la console reconstruit le contexte (événements déclencheurs, ascendance des processus, activité de l'hôte ±10 min, alertes récentes). L'IA rend une sortie structurée (JSON Schema) : verdict *vrai positif / à investiguer / bénin*, confiance, sévérité, techniques ATT&CK, scénario reconstitué, preuves référencées, hypothèses de faux positif et actions de réponse.
2. **Chasse aux menaces** (toutes les `HUNT_INTERVAL_MINUTES`) : un condensé agrégé par hôte (processus rares ou « jamais vus », destinations réseau, persistance, authentification) lui est soumis pour trouver ce que les règles statiques ont manqué. Ses constats deviennent des alertes `source=ai_hunt`.

**Sécurité de l'analyste.** Les logs contiennent des chaînes contrôlées par un attaquant : lignes de commande, chemins, messages. Ils sont isolés dans des balises `<telemetry>`, toute balise de fermeture injectée est neutralisée, et le prompt système interdit d'y suivre une instruction. Une tentative d'injection est elle-même traitée comme un indicateur de compromission. Le tableau de bord échappe aussi toutes les données affichées (anti-XSS). Ces deux protections sont couvertes par les tests.

**Maîtrise des coûts.** `AI_MAX_PER_HOUR` plafonne les appels, `AI_MIN_LEVEL` filtre les alertes à trier, la déduplication regroupe les alertes répétées (même règle, même hôte) et les alertes les plus graves passent en premier.

## Conformité : benchmark de sécurité et patch management

Depuis l'onglet **Conformité** de la console, on lance sur une machine :

- **Un benchmark de durcissement** inspiré des CIS Benchmarks, avec 11 à 13 contrôles par OS. Exemples : FileVault, BitLocker, SIP, Gatekeeper, pare-feu, Defender, UAC, SMBv1, configuration SSH, ASLR, AppArmor/SELinux, verrouillage d'écran, comptes invités, services exposés, permissions des clés SSH. Le résultat est un score pondéré par la sévérité, avec pour chaque contrôle la preuve observée, la remédiation et le mapping MITRE ATT&CK.
- **Un scan des correctifs**, côté évaluation : macOS (`softwareupdate`, Homebrew, fraîcheur des définitions XProtect), Linux (apt, dnf) et Windows (Windows Update). Les correctifs de sécurité de l'OS et du navigateur sont distingués des simples montées de version majeures et des logiciels tiers.

Les contrôles en échec et les correctifs manquants deviennent des **alertes à état** : elles restent ouvertes tant que le problème existe et **se clôturent automatiquement** au scan suivant une fois corrigé. L'IA en tire une **synthèse priorisée** : niveau de risque, priorités classées selon le rapport bénéfice/effort, points forts.

**Choix de sécurité**

- *Mode pull.* La console ne se connecte jamais à l'agent : c'est l'agent qui demande son travail (`GET /api/v1/tasks`).
- *Liste blanche de tâches.* L'agent n'exécute que `benchmark` et `patch_scan`, en lecture seule. La console ne peut pas lui faire lancer une commande arbitraire : même compromise, elle ne devient pas un outil de prise de contrôle du parc.
- *Garde-fou sur les conseils de l'IA* (`console/app/safety.py`). Lors des essais, le modèle local a proposé `sudo spctl --master-disable` pour « activer le pare-feu », une commande qui désactive en réalité Gatekeeper. Deux protections en découlent. D'une part, l'IA reçoit désormais les remédiations vérifiées et a l'interdiction d'inventer des commandes. D'autre part, un filtre déterministe, indépendant du modèle, signale toute commande qui désactiverait une protection.

## Démarrage rapide

Prérequis : Python 3.10 ou plus pour la console (3.12 recommandé), Python 3.9 ou plus pour l'agent.

```bash
python3.12 -m venv .venv
.venv/bin/pip install -r console/requirements.txt -r agent/requirements.txt
cp console/.env.example console/.env    # puis renseigne EDR_TOKEN
```

**IA avec Claude.** Authentifie-toi d'abord :

```bash
ant auth login   # ou: export ANTHROPIC_API_KEY=...
```

Si Claude Code signale que son propre `/login` expire ou a expiré, relance `/login` avant de continuer. Sinon, Claude Code peut basculer sur cette connexion sans te le demander : la conversation serait alors envoyée à l'organisation Console et facturée sur ce compte.

**IA en local avec Ollama.** Dans `.env`, mets `AI_PROVIDER=ollama` et `OLLAMA_MODEL=qwen2.5:7b` (ou un autre modèle), puis lance `ollama pull qwen2.5:14b`.

**Sans IA.** Mets `AI_PROVIDER=none`.

```bash
# 1. Console
cd console && ../.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000

# 2. Agent sur la machine à surveiller (même jeton que la console)
.venv/bin/python -m agent.edr_agent --console http://127.0.0.1:8000 --token $EDR_TOKEN
#    → sudo / administrateur pour voir tous les processus, connexions et journaux d'authentification

# 3. Démo : scénarios d'attaque SYNTHÉTIQUES (rien n'est exécuté)
.venv/bin/python scripts/simulate_attack.py --token $EDR_TOKEN
```

Le simulateur crée quatre hôtes fictifs :
- un serveur web Linux compromis : webshell, téléchargement, reconnaissance, C2 sur le port 4444, reverse shell, cron, clé SSH, effacement de traces ;
- une attaque SSH par force brute réussie ;
- un poste Windows victime de phishing : macro Word, PowerShell encodé, certutil, clé Run, dump LSASS ;
- un Mac de développeur au comportement **bénin** (installation de Homebrew, LaunchAgent PostgreSQL), qui sert à vérifier que l'IA écarte les faux positifs.

## Règles de détection

Les règles sont des fichiers YAML dans `console/app/rules/`. Par exemple :

```yaml
id: auth-bruteforce
title: Force brute sur l'authentification
level: high                     # low | medium | high | critical
mitre: [T1110.001]
category: auth
action: login_failed
threshold: {count: 5, window_seconds: 120, group_by: data.ip}
```

Modificateurs disponibles : `contains`, `startswith`, `endswith`, `re`, `in`, `gte`, `lte`. On peut aussi utiliser `condition: any`, `not:` et `os: [windows]`.

## Tests

```bash
cd console && ../.venv/bin/python -m pytest -q
```

Les tests (28) couvrent :
- la détection : règles, seuils temporels, déduplication ;
- l'ingestion : authentification des agents ;
- l'IA : isolation des logs dans le prompt, stockage des verdicts ;
- la conformité : canal de tâches (liste blanche, résultat déposé par un autre agent), alertes de posture auto-clôturées, analyseurs de correctifs ;
- le garde-fou contre les commandes dangereuses.

## Limites connues et feuille de route

- **Télémétrie par sondage.** L'agent interroge l'état du système toutes les N secondes, donc les processus très brefs (`whoami`, `id`) peuvent lui échapper. Étape suivante : des sources noyau, à savoir Endpoint Security Framework sur macOS, eBPF ou auditd sur Linux, ETW ou Sysmon sur Windows.
- **Transport.** Le jeton est aujourd'hui partagé entre tous les agents. Il faudra des jetons par agent, du TLS et du mTLS, et une authentification sur le tableau de bord. En l'état, la console n'écoute que sur 127.0.0.1.
- **Réponse.** Prévoir des actions pilotées depuis la console (tuer un processus, isoler l'hôte, mettre un fichier en quarantaine), avec validation humaine.
- **Déploiement des correctifs.** Le patch management couvre aujourd'hui l'inventaire et l'évaluation. Le déploiement (installation planifiée, redémarrage, retour arrière) demandera des droits administrateur, une validation humaine et des tâches signées.
- **Benchmark.** Les contrôles indéterminés sans droits administrateur (BitLocker, journaux) demandent de lancer l'agent en administrateur. Il reste aussi à importer des profils CIS ou OpenSCAP complets.
- **Échelle.** SQLite suffit pour un lab. Au-delà : PostgreSQL ou OpenSearch, une file de messages, Docker Compose.
- **Règles.** Import de règles Sigma officielles, et boucle de retour : les verdicts « faux positif » des analystes alimenteraient les exclusions.
