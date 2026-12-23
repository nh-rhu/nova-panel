# Nova Host Panel (test build)
Run: `ADMIN_EMAIL=you@example.com ADMIN_PASSWORD='12+ characters' COOKIE_SECURE=false cargo run`, then open http://127.0.0.1:8080
Linux only (needs `tar`). Build needs a C compiler.
Optional settings: BIND, SITES_DIR, BACKUP_DIR, ALERT_CPU, ALERT_RAM, ALERT_DISK, PVE_URL, PVE_TOKEN ('user@realm!id=secret'), PVE_CA_FILE.
Tracker snippet for a site:
`<script>navigator.sendBeacon('https://PANEL/t/collect',JSON.stringify({domain:location.hostname,path:location.pathname,referrer:document.referrer}))</script>`
Country and visitor IP come from Cloudflare headers. Run the panel behind Cloudflare Tunnel; the tracker is public and unthrottled.

## Not done yet
Disk I/O and network speed cards, runtime service cards (MySQL, PHP, Node, Python), email, cron jobs; public domains, SSL and certificate alerts; restart, logs; file manager; database management; audit logs; notifications; per-site CPU, RAM, bandwidth and database rankings; Proxmox start/stop; PostgreSQL; automated test files.

## Serving sites
The panel serves all live sites on SITES_BIND (default 127.0.0.1:8081), chosen by domain. No Nginx needed for static sites.
In Cloudflare Tunnel, point each site's domain to http://localhost:8081 and keep the Host header unchanged. Tunnel also provides HTTPS.
Build the small fast version with `cargo build --release`.

