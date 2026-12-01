# Journal de troubleshooting

Le [README](README.md) ne retient que les points les plus intéressants. Ce fichier détaille
les problèmes les plus instructifs rencontrés en construisant ce lab, dans l'ordre où ils
sont apparus : symptôme, diagnostic, cause racine, correctif.

## Sommaire

1. [Kerberoasting invisible dans les alertes Wazuh (règle parente 92651)](#1-kerberoasting-invisible-dans-les-alertes-wazuh-règle-parente-92651)
2. [Fausse piste : "perte d'events sous charge" (eventRecordID)](#2-fausse-piste--perte-devents-sous-charge-eventrecordid)
3. [Suricata ne voit aucun trafic Kerberos](#3-suricata-ne-voit-aucun-trafic-kerberos)
4. [Dérive d'horloge Kerberos (KRB_AP_ERR_SKEW)](#4-dérive-dhorloge-kerberos-krb_ap_err_skew)
5. [Corruption de la stack après un clone dupliqué imbriqué](#5-corruption-de-la-stack-après-un-clone-dupliqué-imbriqué)
6. [Shuffle : workflows bloqués sur EXECUTING indéfiniment](#6-shuffle--workflows-bloqués-sur-executing-indéfiniment)
7. [Intégration Wazuh → Shuffle : aucune activité dans integrations.log](#7-intégration-wazuh--shuffle--aucune-activité-dans-integrationslog)
8. [Wazuh → Shuffle : échec sur le certificat auto-signé de Shuffle](#8-wazuh--shuffle--échec-sur-le-certificat-auto-signé-de-shuffle)
9. [VM saturée (load average 40) : restes de Shuffle et Swarm](#9-vm-saturée-load-average-40--restes-de-shuffle-et-swarm)

---

## 1. Kerberoasting invisible dans les alertes Wazuh (règle parente 92651)

**Symptôme** : l'attaque fonctionne (hash récupéré côté Kali) et l'event 4769 est bien
présent dans l'Event Viewer du DC, mais aucune alerte Wazuh n'apparaît pour
`serviceName: test`. Pourtant, d'autres events 4769 (compte machine `WIN-SGUVTVKSIH4$`,
`krbtgt`, `Administrator`) remontent normalement dans `wazuh-alerts-*`.

<p align="center">
  <img src="docs/screenshots/09-diagnostic-event4769-windows.png" alt="Event Viewer filtré sur l'event 4769" width="420"/>
  <img src="docs/screenshots/10-diagnostic-event4769-wazuh.png" alt="Wazuh Discover filtré sur l'event 4769" width="420"/>
  <br/><sub>394 events 4769 côté Windows, 24 dans les alertes Wazuh, et tous ceux visibles à droite ont <code>ipAddress: ::1</code> (demandes locales du DC)</sub>
</p>

**Première hypothèse (fausse)** : une perte d'events par l'agent Windows sous rafale.
Voir le [point 2](#2-fausse-piste--perte-devents-sous-charge-eventrecordid) pour
comprendre pourquoi ce raisonnement ne tenait pas.

**Diagnostic** :

1. **Une deuxième source invalide l'hypothèse.** Le Splunk Universal Forwarder, qui lit le
   même canal Security sur le même DC pendant la même rafale, remonte l'event 4769
   `test` sans problème. Une limite de lecture de l'eventchannel l'aurait touché aussi.

<p align="center">
  <img src="docs/screenshots/11-splunk-event4769-forwarder.png" alt="Event 4769 test reçu dans Splunk" width="550"/>
  <br/><sub>Le même 4769 (<code>yves@LAB.LOCAL</code>, depuis <code>192.168.171.5</code>) arrive sans problème dans Splunk</sub>
</p>

2. **L'event arrive bien au manager Wazuh.** Activation temporaire de `logall_json` pour
   écrire **tous** les events reçus dans `archives.json`, avec ou sans règle :
   ```bash
   docker exec single-node-wazuh.manager-1 tail -f /var/ossec/logs/archives/archives.json \
     | grep --line-buffered '"serviceName":"test"'
   ```
   L'event apparaît, décodé par `windows_eventchannel`, avec `ticketEncryptionType: 0x17`
   et `ipAddress: ::ffff:192.168.171.5`. L'agent ne perd donc rien : c'est le moteur de
   règles qui ne le fait pas alerter.

3. **Remonter l'arbre des règles.** Recherche des règles qui traitent le 4769, puis de
   leurs enfants :
   ```bash
   docker exec single-node-wazuh.manager-1 grep -rn "4769" /var/ossec/ruleset/rules/
   docker exec single-node-wazuh.manager-1 grep -rn -B1 -A6 "<if_sid>60106" /var/ossec/ruleset/rules/
   ```
   La chaîne suivie par l'event est :
   - `60103` : audit Windows réussi (niveau 0)
   - `60106` : "Windows Logon Success", matche 4624 **et 4769**, **niveau 3** (alerte)
   - `92651` : enfant de 60106, "Successful Remote Logon", **niveau 0**, qui matche dès
     que `ipAddress` contient une IPv4 autre que 127.0.0.1

   Wazuh retient la règle la plus spécifique qui matche. `::ffff:192.168.171.5` contient
   une IPv4, donc l'event descend sur 92651 et retombe au niveau 0 : pas d'alerte.

4. **Confirmation par les alertes existantes** : tous les 4769 alertés sont restés sur
   60106, et aucun ne vient du réseau :
   ```
   $ grep '"eventID":"4769"' alerts.json | jq -c '{id: .rule.id, svc: .data.win.eventdata.serviceName}' | sort | uniq -c
         3 {"id":"60106","svc":"krbtgt"}
        13 {"id":"60106","svc":"WIN-SGUVTVKSIH4$"}
   ```

**Cause racine** : un trou de couverture du ruleset par défaut, pas un bug. La règle
92651 sert de parente silencieuse aux détections de mouvement latéral (dont la 92652,
pass-the-hash), mais elle a un effet de bord : **toute demande de ticket Kerberos venant
du réseau est ramenée au niveau 0**. Or le Kerberoasting vient forcément du réseau.

**Correctif** : règle custom `100100` branchée sur 60106 **et** 92651
([`detections/wazuh/local_rules.xml`](detections/wazuh/local_rules.xml)), qui filtre
sur le 4769 en RC4 hors comptes machine et `krbtgt`, niveau 12, taguée MITRE
`T1558.003`. Résultat après une nouvelle attaque :
```
{"level":12,"svc":"test","ip":"::ffff:192.168.171.5"}
{"level":12,"svc":"svc-web","ip":"::ffff:192.168.171.5"}
{"level":12,"svc":"svc-backup","ip":"::ffff:192.168.171.5"}
{"level":12,"svc":"svc-sql2","ip":"::ffff:192.168.171.5"}
```

**Leçon** : quand un event "n'apparaît pas", vérifier séparément les trois étages :
**collecte** (l'event arrive-t-il ? → `logall_json`), **décodage** (bon décodeur ?) et
**règles** (quelle règle le prend en dernier, et à quel niveau ?).


---

## 2. Fausse piste : "perte d'events sous charge" (eventRecordID)

**Ce qui avait été conclu au départ** : en observant `alerts.json` en direct pendant
l'attaque, la séquence des `eventRecordID` présentait des trous (`12359, 12362, 12364`,
il manquait `12360, 12361, 12363`) pile dans la fenêtre de l'attaque. Conclusion tirée :
l'agent Windows perd des events sous rafale.

**Pourquoi c'était faux** :
- `alerts.json` ne contient **que** les events qui déclenchent une règle de niveau ≥ 3
  (`log_alert_level`). Un event reçu mais classé au niveau 0 n'y est jamais écrit. Un trou
  dans la séquence des `eventRecordID` y est donc **normal** et ne prouve aucune perte.
- La configuration par défaut de l'agent Windows exclut en plus plusieurs event IDs du
  canal Security (4656, 4658, 4663, 5156...), ce qui crée d'autres trous attendus.
- Le Splunk Universal Forwarder lit le même canal sans rien perdre.

**Méthode correcte** : pour savoir si un event est arrivé au manager, regarder
`archives.json` (`logall_json`), qui contient tout ce qui est reçu, et non `alerts.json`.
La vraie cause est décrite au [point 1](#1-kerberoasting-invisible-dans-les-alertes-wazuh-règle-parente-92651).

**Ce que j'en retiens** : une hypothèse cohérente n'est pas une preuve. Il faut savoir
exactement ce que contient la source qu'on observe avant d'interpréter une absence.


---

## 3. Suricata ne voit aucun trafic Kerberos

**Symptôme** : les compteurs `krb5_tcp` / `krb5_udp` de Suricata restent à 0 malgré
des attaques Kerberoasting lancées en boucle.

**Diagnostic** : `tcpdump -i enp0s8 port 88` sur la VM Ubuntu (hôte Suricata) ne capture
strictement rien pendant que l'attaque tourne sur Kali.

**Cause racine** : le switch virtuel host-only de VirtualBox ne réplique pas par défaut
le trafic unicast entre deux VMs invitées (Kali, DC) vers une troisième VM (Ubuntu) qui
n'est ni source ni destination du paquet — contrairement à un vrai switch physique en
mode miroir, ou à un hub.

**Correctif** : activer le mode promiscuité des deux côtés :
- Dans VirtualBox : Réglages de la VM → Réseau → Carte host-only → Mode promiscuité →
  **Tout autoriser**
- Dans la VM Ubuntu : `sudo ip link set enp0s8 promisc on`

Confirmé ensuite par `tcpdump -i enp0s8 port 88 -n -v` montrant le handshake TCP puis
l'échange Kerberos (voir le README pour l'extrait de capture).


---

## 4. Dérive d'horloge Kerberos (KRB_AP_ERR_SKEW)

**Symptôme** : `GetUserSPNs.py` échoue avec une erreur `KRB_AP_ERR_SKEW` après
plusieurs redémarrages successifs des VMs.

**Cause** : Kerberos refuse toute authentification si l'écart d'horloge entre le
client et le contrôleur de domaine dépasse la tolérance configurée (5 minutes par
défaut) — un simple drift d'horloge après suspension/reprise de VM suffit à le
déclencher.

**Correctif** : resynchroniser manuellement l'horloge de Kali sur celle du DC :
```bash
sudo ntpdate 192.168.171.20
```


---

## 5. Corruption de la stack après un clone dupliqué imbriqué

**Symptôme** (survenu après une migration vers un nouveau PC) : l'indexer Wazuh
refuse de démarrer, avec d'abord une erreur de version de codec Lucene
(`Lucene912` introuvable), puis une erreur fatale `cannot downgrade a node from
version [2.19.6] to version [2.19.5]`. En parallèle, des erreurs TLS
`unknown_ca` apparaissent entre le manager, l'indexer et le dashboard.

**Diagnostic** :
```bash
grep "image:" docker-compose.yml
```
révèle deux versions différentes de l'image Wazuh (4.9.2 et 4.14.7) référencées dans
deux `docker-compose.yml` différents, qui pointaient en réalité vers les **mêmes**
volumes Docker.

**Cause racine** : un clone de `wazuh-docker` avait été accidentellement dupliqué de
façon imbriquée (un second clone du dépôt à l'intérieur du dossier `single-node` du
premier), chacun avec sa propre version d'image. Les deux stacks avaient tourné à des
moments différents sur les mêmes volumes partagés, désynchronisant les certificats
TLS et corrompant les métadonnées de l'indexer OpenSearch (incompatibilité de version
entre les segments écrits par les deux versions).

**Correctif** : reset complet plutôt qu'une réparation ciblée, jugée trop incertaine :
1. Suppression du dossier dupliqué entier
2. Nouveau `git clone` propre de `wazuh-docker` sur le tag `v4.14.7`
3. Régénération complète des certificats (`generate-indexer-certs.yml`)
4. Démarrage sur des volumes vierges (`docker compose down -v` puis `up -d`)
5. Vérification : `curl -k -u admin:<password> https://127.0.0.1:9200/_cluster/health`
   → `"status":"green"`

**Leçon** : toujours vérifier `docker compose config` ou `grep image: docker-compose.yml`
après une migration de machine, avant de relancer une stack multi-services qui partage
des volumes persistants.


---

## 6. Shuffle : workflows bloqués sur EXECUTING indéfiniment

**Symptôme** : toute exécution de workflow reste bloquée sur le statut `EXECUTING`,
avec dans les logs d'Orborus :
```
Worker dispatch timeout
network shuffle_swarm_executions not found
This node is not a swarm manager
```

**Première piste (fausse)** : initialiser un vrai cluster Docker Swarm
(`docker swarm init`, création du réseau overlay `shuffle_swarm_executions`). Cela ne
résout pas le problème : Orborus tente ensuite sa propre initialisation interne du
Swarm, qui échoue à son tour sur une erreur d'adresse d'advertise.

**Cause racine réelle** (trouvée via `grep -A 30 "orborus:" docker-compose.yml | grep -i swarm`) :
la variable d'environnement `SHUFFLE_SWARM_CONFIG=run` du service `orborus`, prévue
pour des déploiements multi-nœuds à l'échelle, forçait une dépendance Docker Swarm
totalement inutile pour un lab mono-nœud.

**Correctif** : vider la variable plutôt que de monter un vrai Swarm :
```yaml
environment:
  - SHUFFLE_SWARM_CONFIG=
```
puis `docker compose up -d --force-recreate orborus`. Orborus fonctionne alors
normalement en Docker simple, sans aucune machinerie Swarm.


---

## 7. Intégration Wazuh → Shuffle : aucune activité dans integrations.log

**Symptôme** : après configuration de l'intégration native `shuffle` dans
`ossec.conf`, `/var/ossec/logs/integrations.log` reste totalement vide, même en
déclenchant la règle manuellement.

**Diagnostic** :
- `wazuh-control status` montre `wazuh-integratord not running...`
- Lancer `wazuh-integratord -f` en premier plan affiche :
  `"Remote integrations not configured. Clean exit."`
- Cela révèle que le fichier `ossec.conf` édité sur l'hôte n'avait **jamais** été
  copié dans le conteneur en cours d'exécution : ce fichier n'est copié
  automatiquement qu'au tout premier démarrage d'un conteneur, pas à chaque
  `docker compose up -d`.

**Correctif** :
```bash
docker cp config/wazuh_cluster/wazuh_manager.conf \
  single-node-wazuh.manager-1:/var/ossec/etc/ossec.conf
docker exec single-node-wazuh.manager-1 /var/ossec/bin/wazuh-control restart
```
(un restart de processus dans le conteneur, pas une recréation du conteneur).


---

## 8. Wazuh → Shuffle : échec sur le certificat auto-signé de Shuffle

**Symptôme** : toujours aucune alerte côté Shuffle, mais `integrations.log` reste
silencieux même avec l'intégration correctement chargée.

**Diagnostic** : activation du mode debug (`integrator.debug=2` dans
`local_internal_options.conf` + restart), qui révèle dans les logs :
```
SSLCertVerificationError(1, '[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify
failed: self-signed certificate')
```
Lecture du script `/var/ossec/integrations/shuffle.py` : l'appel HTTP est codé en dur
`requests.post(url, data=msg, headers=headers, timeout=10)`, sans option de
vérification TLS exposée via la config XML (le tag `<options>` ne fait qu'ajouter des
champs JSON au message, il ne touche pas à la requête elle-même).

**Correctif** : patch direct du script dans le conteneur (voir
[`scripts/patch-shuffle-ssl.sh`](scripts/patch-shuffle-ssl.sh)) :
```bash
docker exec -it single-node-wazuh.manager-1 sed -i \
  "s/requests.post(url, data=msg, headers=headers, timeout=10)/requests.post(url, data=msg, headers=headers, timeout=10, verify=False)/" \
  /var/ossec/integrations/shuffle.py
docker exec -it single-node-wazuh.manager-1 /var/ossec/bin/wazuh-control restart
```

**Limite connue** : ce patch vit uniquement dans la couche writable du conteneur en
cours d'exécution, pas dans un volume monté — il est donc perdu si le conteneur
`wazuh.manager` est recréé (`--force-recreate`, `down`/`up`, montée de version...) et
doit être réappliqué à chaque fois. Une vraie correction pérenne utiliserait un
certificat signé par une CA côté Shuffle.


---

## 9. VM saturée (load average 40) : restes de Shuffle et Swarm

**Symptôme** : dashboard Wazuh et session SSH très lents, et `docker compose restart`
du manager Wazuh qui ne va pas au bout.

**Diagnostic** :
```bash
free -h; df -h; uptime; docker stats --no-stream
```
- RAM : 4,6 Go disponibles, pas d'OOM, donc ce n'est pas la mémoire
- `load average: 39.93` pour `nproc` = 8 : le CPU est demandé 5 fois plus qu'il ne peut fournir
- `docker stats` : `tenzir-node` (moteur de pipelines lancé par Orborus) à plus de 200 %,
  `shuffle-opensearch` à 86 %, et des dizaines de conteneurs `shuffle-tools_1-2-0.1.xxx`,
  `.2.xxx`, `.3.xxx` qui tournent sans workflow actif

**Cause racine** : les noms en `.1/.2/.3` sont des **services Docker Swarm à 3 réplicas**.
Le `docker swarm init` fait pendant le debug du [point 6](#6-shuffle--workflows-bloqués-sur-executing-indéfiniment)
n'avait jamais été annulé : Swarm relançait ces workers en permanence, même Shuffle
arrêté. En parallèle, `eve.json` était lu en continu par **deux** outils (Wazuh et
Splunk), avec beaucoup de bruit (events `flow` et `stats`).

**Correctif** :
```bash
cd ~/shuffle-docker/Shuffle && docker compose stop
docker swarm leave --force
docker stop tenzir-node && docker update --restart=no tenzir-node
```
puis, dans `suricata.yaml`, désactivation des types `flow` et `stats` dans `eve-log`
(on garde `alert`, `anomaly` et les protocoles AD : `krb5`, `dns`, `ldap`, `smb`, `dcerpc`).

Résultat : load average de **40 à 1,6** en quelques minutes.

**Leçon** : un `docker swarm init` "pour tester" laisse un état persistant. Toujours
annuler les essais qui n'ont pas résolu le problème.

