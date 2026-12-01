# SOC Home Lab - Active Directory + SIEM/EDR + IDS/IPS + SOAR

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Lab de détection et de réponse construit de A à Z pour comprendre concrètement comment une attaque Active Directory est vue, corrélée et traitée par une stack SOC complète.

> 📖 Ce README se concentre sur les points les plus intéressants. Le détail complet de **tous** les problèmes rencontrés (18 au total, diagnostic et correctif) est dans [TROUBLESHOOTING.md](TROUBLESHOOTING.md). Les règles de détection écrites pour ce lab (Wazuh, Suricata, SPL) sont dans [detections/](detections/), les fichiers de déploiement (`docker-compose`, config Wazuh/Shuffle, script de patch) dans [docker/](docker/), [config/](config/) et [scripts/](scripts/).

## Pourquoi ce projet

Après 3 ans en alternance chez EDF sur la sécurisation d'Active Directory (130 000 comptes, 12 contrôleurs de domaine), je voulais faire le pont entre cette expertise côté *défense statique* de l'AD et une approche *détection/réponse* typique d'un SOC. Ce lab simule une attaque réelle contre un environnement AD et la fait transiter à travers les 4 briques qu'on retrouve dans la majorité des SOC : un SIEM, un EDR, un IDS/IPS réseau, et un SOAR.

## Architecture

```mermaid
flowchart LR
    A[Kali Linux<br/>192.168.171.5] -->|Kerberoasting<br/>Impacket GetUserSPNs.py| B[Windows Server AD DC<br/>192.168.171.20]
    B -->|Windows Event Log<br/>agent Wazuh| C[Wazuh<br/>SIEM + EDR]
    B -->|Universal Forwarder| D[Splunk]
    A <-->|Trafic réseau Kerberos| E[Suricata<br/>IDS/IPS]
    E -->|eve.json| C
    E -->|eve.json| D
    C -->|Intégration native<br/>webhook| F[Shuffle<br/>SOAR]
```

Trois VMs VirtualBox sur un réseau host-only isolé (`192.168.171.0/24`), chaque machine ayant une seconde carte NAT pour l'accès internet :

| Machine | Rôle | IP |
|---|---|---|
| Kali Linux | Attaquant | 192.168.171.5 |
| Windows Server 2022 | Contrôleur de domaine cible | 192.168.171.20 |
| Ubuntu Server | Hôte Docker (Wazuh, Splunk, Suricata, Shuffle) | 192.168.171.4 |

<p align="center">
  <img src="docs/screenshots/01-architecture-reseau-hostonly.png" alt="Réseau host-only VirtualBox dédié au lab" width="650"/>
  <br/><sub>Réseau host-only isolé (192.168.171.0/24) créé dans VirtualBox pour cloisonner le lab</sub>
</p>

## Stack technique

| Brique | Outil | Rôle |
|---|---|---|
| SIEM / EDR | Wazuh 4.14.7 (Docker) | Agrégation de logs Windows, détection par règles, agent endpoint |
| SIEM complémentaire | Splunk 8.2.12 (Docker) + Universal Forwarder 9.3 sur le DC | Détections et corrélation hôte + réseau en SPL, alertes planifiées |
| IDS/IPS | Suricata 8.0.8 (Docker, `network_mode: host`) | Détection réseau, parsing protocolaire Kerberos natif |
| SOAR | Shuffle (Docker) | Automatisation déclenchée par les alertes Wazuh |

## Scénario d'attaque : Kerberoasting

Un attaquant authentifié dans le domaine (`yves`) cible un compte de service (`test`, SPN `MSSQLSvc/dc01.lab.local:1433`) pour en récupérer le hash Kerberos et tenter de le casser offline — [MITRE ATT&CK T1558.003](https://attack.mitre.org/techniques/T1558/003/). Trois comptes de service supplémentaires (`svc-web`, `svc-sql2`, `svc-backup`) ont ensuite été ajoutés pour tester les détections basées sur le volume de SPN demandés.

```bash
python3 GetUserSPNs.py lab.local/yves:Azerty1234! -dc-ip 192.168.171.20 -request
```

<p align="center">
  <img src="docs/screenshots/00-attaque-getuserspns-hash.png" alt="Lancement de l'attaque Kerberoasting avec GetUserSPNs.py" width="600"/>
  <br/><sub>Récupération du hash Kerberos (<code>$krb5tgs$</code>) du compte de service <code>test</code> depuis Kali, prêt pour un crack offline</sub>
</p>

### Détection côté Wazuh (EDR/SIEM)
- Event Windows **4769** (demande de ticket de service), avec `TicketEncryptionType: 0x17` (RC4 : signal fort de Kerberoasting, les comptes modernes utilisant AES)
- **Le ruleset par défaut ne le détecte pas** : la règle parente 92651 (niveau 0) absorbe toute authentification venant d'une IP distante (voir [TROUBLESHOOTING.md, point 2](TROUBLESHOOTING.md#2-kerberoasting-invisible-dans-les-alertes-wazuh-règle-parente-92651))
- **Règle custom 100100** ([`detections/wazuh/local_rules.xml`](detections/wazuh/local_rules.xml)) : 4769 en RC4, hors comptes machine et `krbtgt`, niveau 12, taguée MITRE `T1558.003`, une alerte par compte de service visé
- Règle native **92652** (NTLM / possible pass-the-hash) sur le mouvement latéral associé, taguée MITRE `T1550.002`

<p align="center">
  <img src="docs/screenshots/02-attaque-event4769-rc4.png" alt="Event Viewer Windows - Event 4769 avec TicketEncryptionType RC4" width="600"/>
  <br/><sub>Event 4769 côté DC : ticket demandé pour le SPN `test` avec chiffrement RC4 (0x17), la signature du Kerberoasting</sub>
</p>

```
$ docker exec single-node-wazuh.manager-1 grep '"id":"100100"' /var/ossec/logs/alerts/alerts.json \
    | jq -c '{level: .rule.level, svc: .data.win.eventdata.serviceName, ip: .data.win.eventdata.ipAddress}'
{"level":12,"svc":"test","ip":"::ffff:192.168.171.5"}
{"level":12,"svc":"svc-web","ip":"::ffff:192.168.171.5"}
{"level":12,"svc":"svc-backup","ip":"::ffff:192.168.171.5"}
{"level":12,"svc":"svc-sql2","ip":"::ffff:192.168.171.5"}
```
<p align="center"><sub>Règle custom 100100 : les 4 comptes de service visés par l'attaque, depuis l'IP de Kali</sub></p>

<p align="center">
  <img src="docs/screenshots/08-wazuh-regle-92652-dashboard.png" alt="Alerte Wazuh règle 92652 dans le dashboard" width="650"/>
  <br/><sub>Règle Wazuh 92652 déclenchée dans le dashboard : "Successful Remote Logon Detected - User:\yves - NTLM authentication, possible pass-the-hash attack"</sub>
</p>

### Détection côté Suricata (IDS réseau)
- **SID 2226001** : `SURICATA Kerberos 5 weak encryption parameters` : détecte le chiffrement RC4 faible directement sur le câble, indépendamment des logs Windows
- **SID 2019922** : `ET EXPLOIT Possible GoldenPac Priv Esc in-use` : signature plus large qui matche aussi la structure des requêtes Impacket
- **SID 1000001 (règle custom)** ([`detections/suricata/local.rules`](detections/suricata/local.rules)) : TGS-REP dont le ticket est chiffré en RC4, via le parseur Kerberos natif de Suricata. Elle se déclenche **une fois par ticket délivré**, ce qui donne directement le nombre de comptes visés

<p align="center">
  <img src="docs/screenshots/03-suricata-sid-2226001.png" alt="Alerte Suricata SID 2226001 sur trafic krb5" width="500"/>
  <br/><sub>Alerte Suricata (SID 2226001) déclenchée sur le trafic Kerberos capturé en direct sur le câble</sub>
</p>

```
$ grep 1000001 logs/fast.log
12/01/2026-11:23:57.518543  [**] [1:1000001:2] LAB Kerberoasting - ticket de service chiffre en RC4 [**] ... {TCP} 192.168.171.20:88 -> 192.168.171.5:41950
12/01/2026-11:23:57.527998  [**] [1:1000001:2] LAB Kerberoasting - ticket de service chiffre en RC4 [**] ... {TCP} 192.168.171.20:88 -> 192.168.171.5:41966
12/01/2026-11:23:57.528417  [**] [1:1000001:2] LAB Kerberoasting - ticket de service chiffre en RC4 [**] ... {TCP} 192.168.171.20:88 -> 192.168.171.5:41970
12/01/2026-11:23:57.528402  [**] [1:1000001:2] LAB Kerberoasting - ticket de service chiffre en RC4 [**] ... {TCP} 192.168.171.20:88 -> 192.168.171.5:41968
```
<p align="center"><sub>Règle custom 1000001 : 4 alertes en 10 ms, une par ticket RC4 délivré par le DC (sens DC → Kali)</sub></p>

### Détection côté Splunk (SPL)
Les logs Security du DC arrivent via un **Universal Forwarder** (index `wineventlog`) et les alertes Suricata via `eve.json` (index `suricata`). Trois requêtes ([`detections/splunk/kerberoasting.spl`](detections/splunk/kerberoasting.spl)), dont deux sauvegardées en alertes planifiées toutes les 5 minutes :

| Requête | Ce qu'elle détecte | Pourquoi |
|---|---|---|
| 1. Tickets RC4 | 4769 avec `Ticket_Encryption_Type=0x17` | La signature : les outils de Kerberoasting demandent du RC4 |
| 2. Volume de SPN | Un compte qui demande plus de 3 services en 5 min | Le comportement : marche aussi si l'attaquant demande de l'AES pour être discret |
| 3. Corrélation | Même IP vue par Windows **et** par Suricata | Haute fiabilité : deux sources indépendantes confirment |

<p align="center">
  <img src="docs/screenshots/11-splunk-event4769-forwarder.png" alt="Event 4769 dans Splunk" width="500"/>
  <br/><sub>L'event 4769 de l'attaque dans Splunk : demandé par <code>yves@LAB.LOCAL</code> depuis <code>192.168.171.5</code> (Kali)</sub>
</p>

<p align="center">
  <img src="docs/screenshots/12-splunk-suricata-sid-2226001.png" alt="Alerte Suricata 2226001 dans Splunk" width="650"/>
  <img src="docs/screenshots/13-splunk-suricata-sid-2019922.png" alt="Alerte Suricata 2019922 dans Splunk" width="650"/>
  <br/><sub>Les alertes Suricata dans Splunk. Attention au sens : 2226001 est la <b>réponse</b> du DC (.20 → .5), 2019922 la <b>requête</b> de Kali (.5 → .20). L'IP de l'attaquant n'est donc pas dans le même champ selon la règle</sub>
</p>

<p align="center">
  <img src="docs/screenshots/14-splunk-requete-rc4.png" alt="Requête SPL tickets RC4" width="650"/>
  <br/><sub>Requête 1 : ticket RC4 pour le compte de service <code>test</code></sub>
</p>

<p align="center">
  <img src="docs/screenshots/15-splunk-requete-volume-spn.png" alt="Requête SPL volume de SPN" width="650"/>
  <br/><sub>Requête 2 : <code>yves</code> demande 4 services différents en moins de 5 minutes, l'empreinte de GetUserSPNs</sub>
</p>

### Corrélation croisée
La requête 3 regroupe dans une même fenêtre de 5 minutes les 4769 en RC4 et les alertes Suricata, ramène l'IP de l'attaquant dans un champ commun (en gérant le préfixe `::ffff:` de Windows et le sens des flux), et ne garde que ce que **l'hôte et le réseau** voient tous les deux. C'est le principe d'une règle de corrélation SIEM : beaucoup moins de faux positifs qu'une source seule.

<p align="center">
  <img src="docs/screenshots/16-splunk-correlation-hote-reseau.png" alt="Corrélation hôte + réseau dans Splunk" width="700"/>
  <br/><sub>Requête 3 : 4 tickets RC4 côté Windows + 3 signatures Suricata (dont la règle custom) sur la même IP attaquante</sub>
</p>

### Réponse automatisée (SOAR)
L'intégration native Wazuh → Shuffle déclenche un workflow dès que la règle 92652 se déclenche, transmettant l'alerte complète (règle, agent, données Windows brutes) vers un webhook Shuffle qui peut ensuite enrichir, notifier ou escalader automatiquement.

<p align="center">
  <img src="docs/screenshots/04-shuffle-workflow.png" alt="Workflow Shuffle kerberoasting-response" width="650"/>
  <br/><sub>Workflow Shuffle "kerberoasting-response" : Webhook déclenché par Wazuh → traitement de l'alerte</sub>
</p>

<p align="center">
  <img src="docs/screenshots/07-soar-chaine-complete-succes.png" alt="Exécution Shuffle terminée avec la vraie alerte Wazuh" width="500"/>
  <br/><sub>Chaîne complète confirmée de bout en bout : l'alerte Wazuh réelle (règle 92652, données Windows) arrive dans Shuffle, pas un payload de test</sub>
</p>

## Ce que ce projet démontre (au-delà d'un tutoriel)

La majorité du travail sur ce lab a été du **troubleshooting réel**, pas de la config qui marche du premier coup, ce qui, à mon sens, est la partie la plus proche de ce que vit un analyste SOC au quotidien :

- **Trou de couverture dans le ruleset Wazuh** : l'event 4769 de l'attaque n'alertait pas, alors que des 4769 locaux remontaient. Ma première hypothèse (une perte d'events par l'agent, déduite de trous dans les `eventRecordID` de `alerts.json`) était fausse : je l'ai invalidée en voyant le même event arriver dans Splunk, puis dans `archives.json` côté Wazuh. En remontant l'arbre des règles, j'ai trouvé qu'une règle parente silencieuse (92651, niveau 0) absorbe toute authentification venant d'une IP distante. J'ai écrit la règle custom 100100 pour combler ce trou

<p align="center">
  <img src="docs/screenshots/09-diagnostic-event4769-windows.png" alt="Event Viewer filtré sur l'event 4769" width="420"/>
  <img src="docs/screenshots/10-diagnostic-event4769-wazuh.png" alt="Wazuh Discover filtré sur l'event 4769" width="420"/>
  <br/><sub>Le point de départ : 394 events 4769 côté Windows contre 24 alertes Wazuh, toutes avec <code>ipAddress: ::1</code>. L'écart ne venait pas d'une perte mais du ruleset, qui passe les demandes distantes au niveau 0</sub>
</p>

```
60103  audit Windows réussi                      niveau 0
 └─ 60106  "Windows Logon Success" (4624, 4769)  niveau 3   ← alerte pour les demandes locales (::1)
     └─ 92651  "Successful Remote Logon"          niveau 0   ← capte toute IPv4 distante : Kerberoasting masqué
         └─ 100100  règle custom Kerberoasting    niveau 12  ← ajoutée
```

- **Isolation réseau host-only** : le switch virtuel VirtualBox ne réplique pas le trafic unicast entre deux VMs invitées vers une troisième : Suricata ne voyait aucun paquet Kerberos tant que le mode promiscuité n'était pas activé des deux côtés (hyperviseur + interface Linux)

```
$ sudo tcpdump -i enp0s8 port 88 -n -v
11:07:20.330396 IP 192.168.171.5.56758 > 192.168.171.20.88: Flags [S] ...
11:07:20.330396 IP 192.168.171.20.88 > 192.168.171.5.56758: Flags [S.] ...
11:07:20.330396 IP 192.168.171.5.56758 > 192.168.171.20.88: Flags [P.], length 174   # requête TGS Kerberos
11:07:20.330396 IP 192.168.171.20.88 > 192.168.171.5.56758: Flags [P.], length 179   # réponse du DC
27 packets captured, 0 packets dropped by kernel
```
<p align="center"><sub>Trafic Kerberos (port 88) enfin visible sur l'interface <code>enp0s8</code> une fois le mode promiscuité activé</sub></p>

- **Dérive d'horloge Kerberos** : `KRB_AP_ERR_SKEW` entre Kali et le DC après plusieurs redémarrages de VM, corrigé par synchronisation NTP manuelle

- **Incompatibilité matérielle silencieuse** : Splunk récent plante en boucle sur un CPU sans AVX à cause de son MongoDB interne (KVStore) : un comportement non documenté clairement, découvert en lisant les logs Ansible internes du conteneur
  
- **Vérification SSL codée en dur** : l'intégration native Wazuh → Shuffle échouait silencieusement sur le certificat auto-signé de Shuffle ; corrigé en patchant directement le script Python (`verify=False`) après avoir tracé l'erreur jusqu'au niveau debug du module d'intégration
  
- **VM saturée sans raison apparente** : load average de 40 sur 8 cœurs. En cause, des services Docker Swarm restés d'un essai de debug, qui relançaient des workers Shuffle en boucle, plus un `eve.json` bruyant lu par deux outils. Load ramené à 1,6 après nettoyage

- **Mauvaise configuration Swarm** : Shuffle configuré par défaut pour Docker Swarm sans qu'aucun cluster Swarm n'existe, bloquant silencieusement l'exécution des workflows

<p align="center">
  <img src="docs/screenshots/06-bug-shuffle-swarm-failure.png" alt="Node Shuffle en échec à cause du mode Swarm" width="420"/>
  <br/><sub>Premier symptôme : le nœud "Change Me" échoue systématiquement : Orborus tentait de dispatcher en mode Swarm sans cluster configuré</sub>
</p>


## Structure du dépôt

```
.
├── README.md                     # ce fichier
├── TROUBLESHOOTING.md             # journal complet des 18 problèmes rencontrés
├── LICENSE
├── docker/
│   ├── splunk/docker-compose.yml       # Splunk 8.2.12, prêt à l'emploi
│   ├── suricata/docker-compose.yml     # Suricata en network_mode: host
│   ├── wazuh/README.md                 # déploiement + overrides sur wazuh-docker officiel
│   └── shuffle/README.md               # déploiement + overrides sur Shuffle officiel
├── detections/
│   ├── wazuh/local_rules.xml           # règle custom 100100 (Kerberoasting)
│   ├── suricata/local.rules            # règle custom SID 1000001 (TGS-REP RC4)
│   └── splunk/kerberoasting.spl        # 3 requêtes SPL (RC4, volume de SPN, corrélation)
├── config/
│   └── wazuh/ossec-shuffle-integration.xml   # bloc d'intégration Wazuh → Shuffle
└── scripts/
    └── patch-shuffle-ssl.sh          # patch du certificat auto-signé Shuffle
```

## Compétences mobilisées

- Administration Active Directory (comptes de service, SPN, stratégies d'audit avancées, Kerberos)
- Déploiement et troubleshooting Docker/Docker Compose multi-services
- Lecture et interprétation de logs bas niveau (Windows Event Log, OpenSearch, Ansible, Python)
- Détection réseau (signatures Suricata, protocole Kerberos)
- Écriture de règles de détection : Wazuh (XML, arbre de règles `if_sid`), Suricata (mots-clés `krb5`), Splunk (SPL)
- Corrélation multi-sources (SIEM/EDR/IDS)
- Automatisation SOAR (intégrations natives, webhooks, workflows)

## Prochaines étapes possibles

- Ajouter Sysmon sur le DC pour une télémétrie EDR plus riche (processus, connexions réseau, accès à LSASS)
- Étendre les scénarios AD : AS-REP Roasting, password spraying, énumération BloodHound
- Passer Suricata en mode IPS pour bloquer l'attaque au lieu de seulement la détecter
- Enrichir le workflow Shuffle avec une app d'enrichissement IOC (AbuseIPDB, VirusTotal)
- Étendre le scénario à DCSync et au mouvement latéral complet
