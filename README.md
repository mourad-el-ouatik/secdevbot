# SecDevBot

Analyse et remédiation assistée de la sécurité des projets Docker, avec un LLM local.
État : prototype (projet académique).

## Installation (Ubuntu 24.04)
Testé avec 3,8 Go de RAM, 2 cœurs, sans GPU.

    sudo apt install -y git python3-venv pipx docker.io wget gnupg
    sudo usermod -aG docker $USER      # droits équivalents à root ; se reconnecter ensuite

Ollama et le modèle :

    curl -fsSL https://ollama.com/install.sh | sh
    ollama pull qwen2.5-coder:3b

Hadolint et Checkov :

    id=$(docker create hadolint/hadolint)
    sudo docker cp "$id":/bin/hadolint /usr/local/bin/hadolint && docker rm "$id"
    pipx install checkov && pipx ensurepath
    export PATH="$HOME/.local/bin:$PATH"   # ou ouvrir un nouveau terminal

Trivy : suivre https://trivy.dev/docs/dev/getting-started/installation/

Projet :

    python3 -m venv .venv && source .venv/bin/activate
    pip install -r requirements.txt

## Utilisation (depuis la racine du dépôt)

| Commande | Rôle |
|---|---|
| `python -m backend.pipeline CHEMIN/Dockerfile` | analyse et corrections avec approbation |
| `python -m backend.ai.base_image CHEMIN/Dockerfile` | image slim épinglée par digest |
| `python -m backend.ai.priority IMAGE` | CVE triées par KEV puis EPSS |
| `python backend/orchestrator.py CHEMIN` | analyse seule |

Attention : une correction approuvée construit et exécute l'image. N'utiliser que des projets de confiance.

## Tests

    PYTHONPATH=backend pytest tests/scanners -q
    python -m tests.evaluate
    python -m tests.evaluate_rag
    python -m tests.demo_proposals

## Résultats mesurés
- Correction de `latest` : 10/10 sur des cas simples (dont 3 refus attendus).
- DL3025 et DL3000 : 6/6, par règles Python (sans LLM).
- python:latest vers 3.13-slim : de 4468 à 256 vulnérabilités, de 1 à 0 KEV (13/12/2026).
- Priorisation ML : voir `docs/modele-priorisation.md`.

## Limites
- Corrections automatiques : DL3007, DL3025, DL3000 et utilisateur non-root.
- Images autorisées : python:3.13 et python:3.13-slim.
- Le contrôle d'exécution suppose un script qui se termine, pas un serveur.
- Docker Compose : analysé par les scanners, non corrigé.
- Dockle et KICS non installés.
- Pas encore d'API, de dashboard, de CLI `secdevbot` ni d'historique SQLite.
- Le scan et la mise à jour des bases nécessitent Internet.

## Répartition
Scanners et corrélation : étudiant 1. IA et remédiation : étudiant 2.
Plateforme et dashboard : étudiant 3. Voir `docs/api.md`.
