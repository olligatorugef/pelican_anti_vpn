# Anti-VPN

![Anti-VPN](https://raw.githubusercontent.com/olligatorugef/pelican_anti_vpn/main/docs/cover.fr.png)

Bloquez les connexions par VPN, Tor, proxy, datacenter, IP malveillantes ou depuis un pays non autorisé sur votre panel Pelican, l'API client et le SFTP. La détection tourne sur votre propre panel avec des listes d'IP gratuites : rien n'est envoyé à qui que ce soit, sauf si vous activez un service externe.

🇬🇧 [Read in English](https://github.com/olligatorugef/pelican_anti_vpn/blob/main/README.md)

![Journal des détections](https://raw.githubusercontent.com/olligatorugef/pelican_anti_vpn/main/docs/screen-1.fr.png)

![Réglages](https://raw.githubusercontent.com/olligatorugef/pelican_anti_vpn/main/docs/screen-2.fr.png)

## Fonctionnalités

- **7 catégories** : Tor, VPN, proxy, datacenter / hébergeur, IP malveillantes, pays et votre propre liste noire. Pour chacune, choisissez **Ignorer**, **Journaliser** ou **Bloquer**.
- **Journalisation seule par défaut** : installez-le, regardez les détections pendant quelques jours, puis bloquez ce que vous voulez. Seule la liste noire manuelle est en « Bloquer » dès l'installation.
- **Vérifié en local** : sorties Tor (torproject.org, rafraîchies toutes les heures), plages IPv4/IPv6 VPN et datacenter (X4BNet), FireHOL niveau 1 et plages IPv4/IPv6 par pays (ipdeny.com), téléchargées sur le panel et rafraîchies chaque nuit. Les plages sont stockées en JSON puis gardées dans le cache du processus ; la recherche dichotomique est rapide.
- **Filtre par pays** : signalez une liste de pays, ou n'autorisez qu'une liste de pays. IPv4 et IPv6.
- **Panel, API et SFTP** : pages et actions Livewire des panels client et serveur, API client, et connexions SFTP (Wings transmet l'IP du client au panel).
- **Page de connexion aussi** : choisissez des catégories (Tor par exemple) à bloquer avant la connexion, sur les pages de connexion et de mot de passe oublié, OAuth et les passkeys. Désactivé par défaut.
- **Tor via Cloudflare** : les visiteurs servis par l'Onion Routing de Cloudflare n'utilisent aucun nœud de sortie, et sont quand même détectés comme Tor.
- **Listes blanche et noire** : IP et plages toujours autorisées (absentes des détections et des alertes), liste noire manuelle, utilisateurs exemptés, et admins jamais bloqués (activé par défaut). IPv4 et IPv6, avec ou sans /masque.
- **Services externes en option** : proxycheck.io (VPN, proxy, Tor, pays, fournisseur), [VPNDetection](https://vpndetection.io/) (VPN, Tor, pays) et AbuseIPDB (IP signalées, score d'abus). Les clés sont chiffrées avec votre APP_KEY.
- **Alertes Discord** : un message pour chaque connexion bloquée, ou pour chaque détection, avec l'IP, l'utilisateur, les catégories et le pays.
- **Journal des détections** : chaque connexion signalée avec sa date, son IP, son pays, l'utilisateur, les catégories, l'endroit (connexion, panel, API, SFTP) et les sources. Filtres, « toujours autoriser » ou « ajouter à la liste noire » en un clic, et statistiques sur 24 heures et 7 jours.
- **Page de blocage** : les utilisateurs bloqués voient un message clair avec un bouton « réessayer », dans leur langue.
- **Français et anglais**, selon la langue de chaque utilisateur.

## Permissions et Pelican MCP

Anti-VPN ajoute son propre groupe dans **Admin → Rôles**, pour le confier à des admins qui ne sont pas root :

| Permission | Permet |
| --- | --- |
| `view antiVpn` | Voir le journal des détections et les statistiques |
| `manage antiVpn` | Autoriser ou bloquer une IP, la revérifier, supprimer des détections |
| `settings antiVpn` | Modifier les réglages, clés d'API et webhook Discord compris |

Les admins root les ont toujours.

Avec le plugin [Pelican MCP](https://github.com/olligatorugef/pelican_mcp), les assistants IA reçoivent aussi `avpn_check_ip`, `avpn_detections`, `avpn_stats` (scope `admin:read`, demande `view antiVpn`) et `avpn_list_ip` pour autoriser ou bloquer une IP (scope `admin:write`, demande `manage antiVpn`).

## Installation

1. Téléchargez `anti-vpn.zip` depuis la [dernière version](https://github.com/olligatorugef/pelican_anti_vpn/releases/latest) et importez-le dans **Admin → Plugins**, ou décompressez-le dans `/var/www/pelican/plugins/anti-vpn`.
2. Cliquez sur **Installer**. Les deux tables (`anti_vpn_settings`, `anti_vpn_detections`) sont créées.
3. Téléchargez les listes une première fois, le planificateur les rafraîchira ensuite :

   ```bash
   cd /var/www/pelican
   sudo -u www-data php artisan anti-vpn:refresh-lists
   ```

4. Ouvrez **Admin → Anti-VPN → Réglages**.

Les listes sont rafraîchies par le planificateur du panel (Tor toutes les heures à :07, les autres chaque nuit à 04:23), et les détections plus anciennes que la durée de conservation sont supprimées chaque nuit à 04:40. Si le téléchargement ou la validation d'une source échoue, la dernière copie JSON valide reste active ; la commande signale l'échec au lieu de la remplacer par une liste incomplète. Les pays sont gardés un par un : un pays en échec garde sa dernière bonne liste pendant que les autres sont mis à jour, et un pays qui n'en a jamais eu met « Autoriser uniquement » en pause au lieu de bloquer ses utilisateurs (la page des réglages indique lequel). Après une mise à jour depuis une version utilisant des caches PHP, relancez une fois la commande de rafraîchissement avant d'activer le blocage. La tâche cron du panel (`php artisan schedule:run` chaque minute) doit tourner, comme sur toute installation de Pelican.

## Derrière un proxy inverse (Cloudflare, Nginx, Traefik…)

Le plugin vérifie l'IP que voit le panel. Si le panel est derrière un proxy, ajoutez ce proxy à `TRUSTED_PROXIES` dans `.env`, sinon tous les visiteurs ont l'IP du proxy et rien n'est détecté. La page de réglages vous prévient quand elle voit une IP privée.

```env
# Exemple pour Cloudflare (voir https://www.cloudflare.com/ips/)
TRUSTED_PROXIES="173.245.48.0/20,103.21.244.0/22,…"
```

## Commandes

| Commande | Ce qu'elle fait |
|---|---|
| `php artisan anti-vpn:refresh-lists` | Télécharge et compile toutes les listes |
| `php artisan anti-vpn:refresh-lists --only=tor` | Une seule liste : `tor`, `vpn`, `datacenter`, `malicious` ou `countries` |
| `php artisan anti-vpn:check 203.0.113.10 --fresh` | Affiche les catégories, le pays, les sources et la décision pour une IP |

## Bloqué dehors ?

Ajoutez cette ligne à `.env` : plus rien n'est bloqué, les détections restent journalisées.

```env
ANTI_VPN_DISABLE_BLOCKING=true
```

Les admins ne sont jamais bloqués, sauf si vous désactivez cette option ou choisissez des catégories à bloquer sur la page de connexion, où personne n'est encore reconnu. Dans ce cas, autorisez votre IP ou utilisez la ligne ci-dessus. De plus, si une vérification échoue, la connexion est autorisée.

## Vie privée

- Les listes gratuites sont vérifiées sur votre panel : aucune IP de visiteur n'en sort.
- proxycheck.io, VPNDetection et AbuseIPDB, si vous les activez, reçoivent l'IP à vérifier, une fois par IP et par période de cache (6 heures par défaut).
- VPNDetection garde une trace de chaque requête (l'IP, la date et le compte de la clé) pendant 13 mois, comme l'indique sa [politique de confidentialité](https://vpndetection.io/privacy).
- Les alertes Discord contiennent l'IP, le nom d'utilisateur, les catégories et le pays.
- Le journal des détections est gardé 90 jours par défaut (réglable).

## Limites

Seuls les accès au panel, à l'API et au SFTP sont filtrés. Les flux VPN et datacenter couvrent IPv4 et IPv6 ; les listes de pays sont également chargées pour les deux familles d'adresses. Les joueurs qui rejoignent un serveur de jeu se connectent directement au serveur et ne passent jamais par le panel.

## Prérequis

- Pelican Panel 1.0.0 ou plus récent
- Extension PHP `intl` pour les noms de pays (facultative, sans elle les codes sont affichés)
- Accès HTTPS sortant vers torproject.org, raw.githubusercontent.com et ipdeny.com

## Support

Ouvrez une issue sur [GitHub](https://github.com/olligatorugef/pelican_anti_vpn/issues).

---

Fait par **X_olli** · Licence MIT
