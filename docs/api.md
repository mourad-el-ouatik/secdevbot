# Contrat API SecDevBot (proposition v0)

## Structure
backend/
  api/
    main.py        # application FastAPI            (étudiant 3)
    routes.py      # endpoints et WebSocket         (étudiant 3)
    schemas.py     # modèles Pydantic partagés      (étudiant 3, revue commune)
  services/
    analysis.py    # lance scanners + corrélation   (étudiants 1 et 3)
    proposals.py   # propositions de patch          (étudiant 2)
    validation.py  # snapshot, build, rescan        (étudiant 3)
  ai/  scanners/  correlation/

## Endpoints
| Méthode | Route                          | Rôle                                   |
|---------|--------------------------------|----------------------------------------|
| POST    | /api/analyses                  | lance une analyse, renvoie analysis_id |
| GET     | /api/analyses/{id}             | statut, findings, propositions         |
| POST    | /api/proposals/{id}/approve    | applique puis valide                   |
| POST    | /api/proposals/{id}/reject     | rejette                                |
| WS      | /api/ws/{analysis_id}          | progression en temps réel              |

## Exemple de réponse : GET /api/analyses/{id}
{
  "analysis_id": "a1",
  "status": "done",
  "complete": true,
  "findings": [{
    "fingerprint": "cb9556183e60",
    "topic": "root_user",
    "severity": "HIGH",
    "rule_ids": ["CKV_DOCKER_3", "DS-0002"],
    "line": 3,
    "explanation": "...",
    "proposal": {"id": "p1", "diff": "...", "status": "pending"}
  }]
}
"proposal" vaut null si la vérification est manuelle.

## Statuts d'une proposition
pending -> rejected
pending -> applying -> validated | restored
pending -> stale (fichier modifié depuis l'analyse)

## Règles de sécurité
- Écoute sur 127.0.0.1 uniquement.
- Jeton de session exigé et en-tête Host vérifié (même en local).
- Le client ne fournit ni contenu de fichier ni chemin hors du projet.
- Une proposition ne s'applique qu'une fois, si le hash du fichier est inchangé.
- Un seul build à la fois.
