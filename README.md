# Qui a piraté Noël ? — règles de détection

Règles [Sigma](https://sigmahq.io) complètes de la série vidéo **« Qui a piraté Noël ? »** (chaîne Defensys) : 24 épisodes courts qui racontent une seule intrusion fictive, du mail piégé au rançongiciel, une technique MITRE ATT&CK par jour, et surtout **comment la détecter**.

Les vidéos affichent des versions simplifiées pour rester lisibles en une minute. Ce dépôt contient les versions complètes : métadonnées, étiquettes ATT&CK, références, faux positifs, et crédit des règles d'origine.

## Règles

| Jour | Technique | Étape | Règle | Journal | Origine |
|---|---|---|---|---|---|
| 1 | [T1566.001](https://attack.mitre.org/techniques/T1566/001/) | Phishing avec pièce jointe | [Pièce jointe à risque écrite dans le dossier temporaire d'Outlook](regles/j01-piece-jointe-outlook.yml) | Sysmon 11 | dérivée de SigmaHQ |
| 2 | [T1204.002](https://attack.mitre.org/techniques/T1204/002/) | Exécution par l'utilisateur | [Application Office qui lance un interpréteur de commandes](regles/j02-office-lance-interpreteur.yml) | Sysmon 1 | dérivée de SigmaHQ |
| 3 | [T1059.001](https://attack.mitre.org/techniques/T1059/001/) | PowerShell | [Script PowerShell qui télécharge un fichier avec WebClient](regles/j03-powershell-telechargement.yml) | PowerShell 4104 | dérivée de SigmaHQ |
| 4 | [T1027.010](https://attack.mitre.org/techniques/T1027/010/) | Obfuscation de commandes | [PowerShell lancé avec une commande encodée en base64](regles/j04-powershell-commande-encodee.yml) | Sysmon 1 | dérivée de SigmaHQ |
| 5 | [T1071.001](https://attack.mitre.org/techniques/T1071/001/) | C2 sur protocole web | [rundll32.exe qui se connecte à une adresse hors du réseau local](regles/j05-rundll32-internet.yml) | Sysmon 3 | dérivée de SigmaHQ |
| 6 | [T1547.001](https://attack.mitre.org/techniques/T1547/001/) | Clés de registre Run | [Clé de registre Run qui lance un fichier d'AppData ou rundll32](regles/j06-cle-run-appdata.yml) | Sysmon 13 | dérivée de SigmaHQ |
| 7 | [T1053.005](https://attack.mitre.org/techniques/T1053/005/) | Tâche planifiée | [Tâche planifiée qui exécute un fichier d'AppData ou d'un dossier temporaire](regles/j07-tache-planifiee-appdata.yml) | Sécurité 4698 | dérivée de SigmaHQ |
| 8 | [T1087.002](https://attack.mitre.org/techniques/T1087/002/) | Découverte des comptes du domaine | [Reconnaissance des groupes d'administrateurs avec net.exe](regles/j08-reconnaissance-admins-net.yml) | Sysmon 1 | dérivée de SigmaHQ |
| 9 | [T1018](https://attack.mitre.org/techniques/T1018/) | Découverte des systèmes distants | [Exécution du scanner réseau SoftPerfect (netscan)](regles/j09-scanner-softperfect.yml) | Sysmon 1 | dérivée de SigmaHQ |
| 10 | [T1548.002](https://attack.mitre.org/techniques/T1548/002/) | Contournement de l'UAC | [Contournement de l'UAC : commande écrite dans la clé ms-settings](regles/j10-uac-cle-ms-settings.yml) | Sysmon 1 et 13 | dérivée de SigmaHQ |
| 10 | [T1548.002](https://attack.mitre.org/techniques/T1548/002/) | Contournement de l'UAC | [Contournement de l'UAC : fodhelper.exe lance un processus](regles/j10-uac-fodhelper.yml) | Sysmon 1 et 13 | dérivée de SigmaHQ |
| 11 | [T1055](https://attack.mitre.org/techniques/T1055/) | Injection de processus | [Thread distant créé par un binaire de proxy dans un processus système](regles/j11-thread-distant-suspect.yml) | Sysmon 8 | maison |
| 12 | [T1685](https://attack.mitre.org/techniques/T1685/) | Désactivation d'outils (ex-T1562.001) | [Protection en temps réel de Microsoft Defender désactivée](regles/j12-defender-temps-reel-desactive.yml) | Defender 5001, PowerShell 4104 | dérivée de SigmaHQ |
| 12 | [T1685](https://attack.mitre.org/techniques/T1685/) | Désactivation d'outils (ex-T1562.001) | [PowerShell qui désactive des protections de Microsoft Defender](regles/j12-set-mppreference.yml) | Defender 5001, PowerShell 4104 | dérivée de SigmaHQ |
| 13 | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) | Pulvérisation de mots de passe | [Échec de pré-authentification Kerberos : mauvais mot de passe](regles/j13-pulverisation-kerberos.yml) | Sécurité 4771 | maison |
| 14 | [T1558.003](https://attack.mitre.org/techniques/T1558/003/) | Kerberoasting | [Ticket de service Kerberos demandé en RC4 (Kerberoasting)](regles/j14-kerberoasting-rc4.yml) | Sécurité 4769 | dérivée de SigmaHQ |
| 15 | [T1021.001](https://attack.mitre.org/techniques/T1021/001/) | Bureau à distance (RDP) | [Session Bureau à distance ouverte par un compte de service](regles/j15-rdp-compte-de-service.yml) | Sécurité 4624 | dérivée de SigmaHQ |
| 16 | [T1003.006](https://attack.mitre.org/techniques/T1003/006/) | DCSync | [Réplication Active Directory demandée par un compte qui n'est pas une machine](regles/j16-dcsync-compte-humain.yml) | Sécurité 4662 | dérivée de SigmaHQ |
| 17 | [T1136.002](https://attack.mitre.org/techniques/T1136/002/) | Création d'un compte de domaine | [Membre ajouté à un groupe à privilèges du domaine](regles/j17-ajout-groupe-privilegie.yml) | Sécurité 4728, 4732, 4756 | maison |
| 18 | [T1560.001](https://attack.mitre.org/techniques/T1560/001/) | Archivage avec un utilitaire | [Compression récursive avec mot de passe par rar.exe](regles/j18-rar-compression-gourmande.yml) | Sysmon 1 | dérivée de SigmaHQ |
| 19 | [T1567.002](https://attack.mitre.org/techniques/T1567/002/) | Exfiltration vers un stockage cloud | [Exécution de Rclone vers un stockage distant](regles/j19-rclone.yml) | Sysmon 1 | dérivée de SigmaHQ |
| 20 | [T1569.002](https://attack.mitre.org/techniques/T1569/002/) | Exécution par service (PsExec) | [Exécution du service PsExec (PSEXESVC)](regles/j20-psexec-service.yml) | Sysmon 1, Système 7045 | dérivée de SigmaHQ |
| 21 | [T1490](https://attack.mitre.org/techniques/T1490/) | Empêcher la restauration | [Suppression des clichés instantanés ou du catalogue de sauvegarde](regles/j21-suppression-cliches.yml) | Sysmon 1 | dérivée de SigmaHQ |
| 22 | [T1685.005](https://attack.mitre.org/techniques/T1685/005/) | Effacement des journaux (ex-T1070.001) | [Journal de sécurité Windows effacé](regles/j22-journal-securite-efface.yml) | Sécurité 1102 | dérivée de SigmaHQ |
| 22 | [T1685.005](https://attack.mitre.org/techniques/T1685/005/) | Effacement des journaux (ex-T1070.001) | [Effacement de journaux avec wevtutil ou PowerShell](regles/j22-wevtutil-effacement.yml) | Sysmon 1 | dérivée de SigmaHQ |
| 23 | [T1489](https://attack.mitre.org/techniques/T1489/) | Arrêt de services | [Arrêt de services de sauvegarde, de base de données ou de sécurité](regles/j23-arret-services-sensibles.yml) | Sysmon 1 | dérivée de SigmaHQ |
| 24 | [T1486](https://attack.mitre.org/techniques/T1486/) | Chiffrement des données | [Extension ajoutée à des documents (chiffrement par rançongiciel)](regles/j24-extension-ajoutee.yml) | Renommage de fichier (Kernel-File) | dérivée de SigmaHQ |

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
