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
3. Firewall VPS : ouvrir `9443/tcp` (tunnel mTLS, authentifié par certificat)
   et `443/tcp` (nginx). Ne pas exposer le port ingress en clair.
4. Lancer : `./ghassan-mux config/mux-edge.yaml` (ou le build CMake).

## Machine origine — Agent

`config/mux-agent.yaml` adapté : `tunnel_ip: <IP publique du VPS>`,
`tunnel_port: 9443`, `local_port: <port de ton app>`, `warm_tunnels: 2`.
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
