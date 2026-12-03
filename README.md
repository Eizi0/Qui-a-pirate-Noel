# Qui a piraté Noël ? — règles de détection

Règles [Sigma](https://sigmahq.io) complètes de la série vidéo **« Qui a piraté Noël ? »** (chaîne Defensys) : 24 épisodes courts qui racontent une seule intrusion fictive, du mail piégé au rançongiciel, une technique MITRE ATT&CK par jour, et surtout **comment la détecter**.

Les vidéos affichent des versions simplifiées pour rester lisibles en une minute. Ce dépôt contient les versions complètes : métadonnées, étiquettes ATT&CK, références, faux positifs, et crédit des règles d'origine.

## Règles

| Jour | Technique | Étape | Règle | Journal | Origine |
|---|---|---|---|---|---|
| 1 | [T1566.001](https://attack.mitre.org/techniques/T1566/001/) | Phishing avec pièce jointe | [Pièce jointe à risque écrite dans le dossier temporaire d'Outlook](regles/j01-piece-jointe-outlook.yml) | Sysmon 11 | dérivée de SigmaHQ |
| 2 | [T1204.002](https://attack.mitre.org/techniques/T1204/002/) | Exécution par l'utilisateur | [Application Office qui lance un interpréteur de commandes](regles/j02-office-lance-interpreteur.yml) | Sysmon 1 | dérivée de SigmaHQ |
| 3 | [T1059.001](https://attack.mitre.org/techniques/T1059/001/) | PowerShell | [Script PowerShell qui télécharge un fichier avec WebClient](regles/j03-powershell-telechargement.yml) | PowerShell 4104 | dérivée de SigmaHQ |

## Statut

Toutes les règles sont en `status: experimental` :

- **validées** syntaxiquement avec `sigma check` (aucune erreur, aucun avertissement) ;
- **converties** sans erreur en requêtes Splunk (`pysigma-backend-splunk`, corrélation du jour 13 comprise) ;
- **non testées** sur des journaux réels en laboratoire. Les journaux montrés dans les vidéos sont des reconstitutions.

Avant une mise en production : tester sur vos propres journaux et ajuster les exclusions (champ `falsepositives`).

## Journaux nécessaires

| Source | Événements | À activer |
|---|---|---|
| Sysmon | 1, 3, 8, 11, 13 | Une configuration qui couvre ces événements |
| PowerShell/Operational | 4104 | Journalisation des blocs de script (GPO) |
| Sécurité | 4698 | Audit « Autres événements d'accès aux objets » |
| Sécurité (contrôleurs de domaine) | 4771 | Audit « Service d'authentification Kerberos » (échecs) |
| Microsoft Defender/Operational | 5001 | Actif par défaut |

## Utilisation

```bash
pip install sigma-cli pysigma-backend-splunk
sigma check regles/
sigma convert -t splunk -p splunk_windows regles/
```

## Licence et crédits

Règles publiées sous la [Detection Rule License (DRL) 1.1](LICENSE.md).

La plupart des règles sont **dérivées de règles du dépôt [SigmaHQ](https://github.com/SigmaHQ/sigma)** : chaque règle dérivée garde l'identifiant de l'originale (`related: derived`) et le nom de ses auteurs dans le champ `author`, comme l'exige la DRL. Les règles des jours 11 et 13 sont des règles maison.

Les identifiants ATT&CK suivent la version actuelle de MITRE ATT&CK (tactiques « Stealth » et « Defense Impairment » ; T1562.001 est devenu T1685).

## Avertissement

Sapinière & Fils, ses employés, ses machines et le transporteur « Vellaret » sont fictifs. Les adresses IP utilisées appartiennent aux plages réservées à la documentation. Les cas réels cités dans les vidéos renvoient à des sources publiques (CISA, MITRE ATT&CK, Microsoft) indiquées dans le champ `references` de chaque règle.
