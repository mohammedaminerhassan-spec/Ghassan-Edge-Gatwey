# Étude cloudflared (repo cloudflare/cloudflared) vs Ghassan

Sources lues : README du repo, `ingress/ingress.go` (master), doc officielle
« Protocols for published applications » et « tunnel with firewall ».

## Comment cloudflared fonctionne (résumé fidèle)

- **Transport edge** : QUIC (UDP/7844) par défaut — streams multiplexés,
  migration de connexion — ou HTTP/2 sur TCP (443/7844), WebSocket pour les
  origines TCP (`tcp://`, `ssh://`, `rdp://`, `smb://`). Fallback auto
  QUIC→HTTP2, backoff exponentiel, plusieurs connexions HA en parallèle.
- **Ingress rules** : liste ordonnée `hostname` (+ `path` regex) → `service`.
  Wildcard uniquement en préfixe sous-domaine (`*.example.com`), dernière
  règle obligatoirement catch-all. Services : `http://`, `https://`
  (origine TLS, option `noTLSVerify`), `unix:` / `unix+tls:`,
  `tcp/ssh/rdp/smb://` (streamés sur WebSocket), `bastion`, `socks-proxy`
  (règles IP CIDR), `warp-routing` (réseau privé CIDR TCP/UDP/ICMP via
  client WARP), `http_status:<code>`, `hello_world`.
- **OriginRequest** : délais (connect/tls/keepalive), `httpHostHeader`,
  `noHappyEyeballs`, Access JWT (Zero Trust) en middleware.
- **Métriques** : endpoint local `/metrics` + `/ready` (port 20241).
- **DNS** : les hostnames publics pointent (CNAME Cloudflare) vers le tunnel.

## Mapping vers ce repo

| cloudflared | ghassan-edge (0.3.x) | ghassan-mux |
| --- | --- | --- |
| QUIC streams vers edge | 1 connexion TLS/stream (pool warm) | frames multiplexées sur pool TLS persistantes |
| HA connections | workers + warm tunnels | pool agent (`warm_tunnels`) round-robin |
| HTTP/HTTPS origine | transparent TCP (l'origine parle HTTP) | transparent TCP |
| WebSocket eyeball→origine | transparent (testé) | transparent TCP |
| TCP/SSH/RDP/SMB | transparent TCP (testé WS) | transparent TCP |
| UDP (warp-routing, QUIC origine) | non | **datagrammes UDP** (`udp_port`, pseudo-stream par client, idle 120 s) |
| HTTP/3 | non (TCP only) | transport UDP seulement : l'origine QUIC/HTTP3 doit parler UDP à `udp_port` chez l'agent |
| Ingress hostname/path rules | origine fixe unique | origine fixe unique (roadmap ci-dessous) |
| **FCM / messaging / push** | **n'existe pas dans cloudflared** : ce sont des API HTTPS de ton serveur vers Google/Apple. Le tunnel les transporte en TCP/UDP transparent, aucun code messaging dans le tunnel. Si ton app a besoin de réveiller un appareil, c'est FCM/APNs côté serveur, pas le tunnel. | idem |
| Access JWT/ZTNA | non (mTLS = auth machine) | non (mTLS) |
| Métriques | compteurs SIGUSR1/worker | compteurs SIGUSR1 (streams/frames/bytes) |
| DNS/domingues | DNS externe (A→VPS) + nginx | idem, domaine par domaine via nginx (voir public.md) |

## Roadmap honnête (pas encore fait)

1. **Ingress par hostname** : plusieurs origines derrière un Edge, routage
   sur Host/SNI — aujourd'hui : 1 Edge+Agent par origine, nginx route par
   domaine vers le port ingress de chaque tunnel (fonctionne tel quel).
2. **QUIC natif** (quiche/nghttp3) pour remplacer TCP+TLS sur mauvaises
   liaisons 4G (perte de paquets) ; en attendant, le pool TLS + fenêtres
   bornent la RAM et évitent les handshakes répétés.
3. **unix socket** origine : `endpoint()` ne sait faire que TCP loopback.

Ce qui est **plus fort ici que chez cloudflared** : mTLS par certificat
(pas de token longue durée en clair dans la config), zéro dépendance
runtime hors OpenSSL, inventaire de mémoire borné par slots/buffers.
(Aucun code de serveur HTTP/framework dans ce repo : tunnel seulement.)
