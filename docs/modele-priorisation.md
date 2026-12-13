# Priorisation des CVE : expérimentation

- Données : NVD 2019-2025 avec CVSS v3.1 (187 460 CVE), étiquette CISA KEV (1 136 positifs, 0,61 %)
- Découpage : choix des paramètres sur 2023 (entraînement <= 2022), test sur 2024-2025 (entraînement <= 2023)
- Modèle retenu : régression logistique, TF-IDF de la description + CVSS + CWE, C=1

| Test 2024-2025 | PR-AUC | Top 100 | Rappel@1000 |
|---|---|---|---|
| CVSS seul | 0,013 | 5 | 7,9 % |
| Sans texte | 0,016 | 6 | 8,7 % |
| Avec texte | 0,064 | 14 | 26,5 % |
| EPSS (indicatif) | 0,448 | 83 | 60,6 % |

## Limites
- Absence de KEV ne prouve pas l'absence d'exploitation.
- Descriptions et CVSS sont ceux d'aujourd'hui : une fuite d'information reste possible malgré le filtrage.
- EPSS actuel a été calculé après les faits : comparaison non équitable.
- Décision : prioriser avec KEV puis EPSS ; ce modèle reste expérimental.
