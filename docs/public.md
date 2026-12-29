# Tunnel public réel (domaine GhassanStore)

Le tunnel ne crée pas le DNS : il faut un domaine enregistré dont le
enregistrement **A** pointe vers la machine qui lance l'Edge.
(`ghassanstore.ma` retournait NXDOMAIN lors des derniers tests DNS :
enregistrer le domaine et créer les enregistrements ci-dessous.)

## Topologie

```
Internet ──443/TLS──> nginx (VPS, certificat public)
                         │  http loopback
                         ▼
                    Edge 127.0.0.1:8080  (ghassan-mux ou ghassan-edge)
                         ▲  pool TLS mTLS sortant (9443, certs privés)
                         │
                    Agent (machine origine / 4G / maison)
                         ▼
                    app locale 127.0.0.1:9000
```

Seul l'agent établit des connexions sortantes vers l'Edge ; aucun port
n'a besoin d'être ouvert sur la machine origine (box/4G).

## DNS (chez le registrar du domaine)

```
ghassanstore.ma        A   <IP publique du VPS>
www.ghassanstore.ma    A   <IP publique du VPS>
```

## VPS — Edge

1. Certificats privés de tunnel (CA dédiée, pas les clés de démo) :
   place `ca.crt`, `edge.crt`/`edge.key` sur le VPS, `agent.crt`/`agent.key`
   sur la machine origine.
2. `config/mux-edge.yaml` adapté : `tunnel_ip: 0.0.0.0`, `tunnel_port: 9443`,
   `local_port: 8080`, `tls_tickets: true`.
   Les hôtes acceptent IP **ou nom DNS** partout (`tunnel_ip`, `ingress_ip`) :
   résolution à chaque dial/bind, un changement d'enregistrement A est
   donc pris en compte à la reconnexion suivante, sans redémarrage.
   Sans nginx, mets directement `ingress_ip: 0.0.0.0` sur l'Edge (VPS)
   pour exposer le port ingress sur l'IP publique ; avec nginx (HTTPS),
   garde le loopback et laisse nginx terminer le TLS.
3. Firewall VPS : ouvrir `9443/tcp` (tunnel mTLS, authentifié par certificat)
   et `443/tcp` (nginx). Ne pas exposer le port ingress en clair.
4. Lancer : `./ghassan-mux config/mux-edge.yaml` (ou le build CMake).

## Machine origine — Agent

`config/mux-agent.yaml` adapté : `tunnel_ip: ghassanstore.ma`
(ou l'IP publique du VPS — le nom est résolu en DNS à chaque reconnexion),
`tunnel_port: 9443`, `local_port: <port de ton app>`, `warm_tunnels: 1`.
Lancer : `./ghassan-mux config/mux-agent.yaml`.

## HTTPS public devant l'Edge (nginx + Let's Encrypt)

```nginx
server {
    listen 443 ssl;
    server_name ghassanstore.ma www.ghassanstore.ma;
    ssl_certificate     /etc/letsencrypt/live/ghassanstore.ma/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/ghassanstore.ma/privkey.pem;
    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_http_version 1.1;
    }
}
server {
    listen 80;
    server_name ghassanstore.ma www.ghassanstore.ma;
    return 301 https://$host$request_uri;
}
```

`certbot --nginx -d ghassanstore.ma -d www.ghassanstore.ma` obtient et
renouvelle le certificat. Le tunnel mTLS reste l'authentification entre
Edge et Agent ; nginx ne fait que terminer le TLS public.

Test : `curl https://ghassanstore.ma/` doit servir ton app locale.

## Domaine assigné façon ngrok — mais le tien, pas ngrok

Pas besoin d'un service tiers type ngrok pour avoir un domaine public :

1. Une fois chez ton registrar : wildcard DNS `*.ghassansteam.com A <IP VPS>`.
   Tous les sous-domaines pointent déjà vers ton Edge.
2. `scripts/assign-domain.sh <label|""> <IP VPS> <port ingress Edge>` :
   génère/vérifie un label **sans collision** (registry `domains.tsv`),
   réserve le FQDN, et imprime les champs YAML de l'agent + le bloc nginx.
3. Côté agent, la config peut contenir plusieurs candidats et un pin :

```yaml
tunnel_ip: boutique.ghassansteam.com   # domaine choisi/réel...
fallback_ip: 203.0.113.10               # ...secours si le DNS tombe
expected_ip: 203.0.113.10               # accord IP/DNS exigé: si le nom
                                         # résout ailleurs, on essaie le suivant
dns_server: 1.1.1.1                     # résolveur explicite (vide = système)
```

Le tunnel résout à chaque reconnexion, saute les candidats qui ne
correspondent pas à `expected_ip`, et retombe sur `fallback_ip` —
aucun domaine « en collision » ne peut détourner le trafic.
Le même mécanisme marche avec un **domaine réel enregistré** par le
client (son propre A record) ou un sous-domaine assigné par toi.

## Domaine par domaine (plusieurs apps, plusieurs origines)

Un Edge = une origine. Pour héberger plusieurs domaines/apps : un couple
Edge+Agent par app (ports ingress distincts, ex. 8080, 8081, 8082…), et
nginx route chaque `server_name` vers le port de son tunnel :

```nginx
server { listen 443 ssl; server_name ghassanstore.ma;
         ...cert...
         location / { proxy_pass http://127.0.0.1:8080; proxy_set_header Host $host; } }
server { listen 443 ssl; server_name api.ghassanstore.ma;
         ...cert...
         location / { proxy_pass http://127.0.0.1:8081; proxy_set_header Host $host; } }
```

Chaque tunnel garde son IP/domaine propres (DNS A par sous-domaine) ;
changer l'IP du VPS = changer les enregistrements A, les agents
reconnectent tout seuls (backoff exponentiel).

## UDP / HTTP3 / QUIC

Avec `udp_port` défini (mux), les datagrammes traversent le tunnel
(HTTP/3 et QUIC d'une origine UDP, DNS-over-UDP vers ton résolveur,
WireGuard…). Exposer l'UDP publiquement via nginx stream :

```nginx
stream {
    server { listen 443 udp; proxy_pass 127.0.0.1:8443; }
}
```

avec `udp_port: 8443` côté Edge et le port UDP réel de l'origine côté Agent.
FCM/APNs/messagerie ne sont pas des fonctions du tunnel : ton serveur
appelle les API Google/Apple en HTTPS normal, le tunnel transporte juste
ces flux TCP (ou UDP) de façon transparente.
