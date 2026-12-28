use crate::{fail, App, User};
use axum::{extract::{Path, Query, State}, http::{header, HeaderMap, StatusCode}, response::Html, Json};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::Row;
use std::{collections::HashMap, time::Duration};

type R = Result<Json<Value>, StatusCode>;
fn admin(u: &User) -> Result<(), StatusCode> { if u.role == "admin" { Ok(()) } else { Err(StatusCode::FORBIDDEN) } }
fn dir(var: &str, d: &str) -> String { std::env::var(var).unwrap_or_else(|_| d.into()) }

pub async fn page() -> Html<&'static str> { Html(include_str!("index.html")) }

// Public tracker. No IP is stored, only a hash that changes daily.
pub async fn collect(State(app): State<App>, h: HeaderMap, body: String) -> Result<StatusCode, StatusCode> {
    if body.len() > 2048 { return Err(StatusCode::PAYLOAD_TOO_LARGE); }
    let v: Value = serde_json::from_str(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
    let get = |n: &str| h.get(n).and_then(|x| x.to_str().ok()).unwrap_or("");
    let site: i64 = sqlx::query_scalar("SELECT id FROM websites WHERE domain = ?").bind(v["domain"].as_str().unwrap_or(""))
        .fetch_optional(&app.db).await.map_err(fail)?.ok_or(StatusCode::NOT_FOUND)?;
    sqlx::query("INSERT OR IGNORE INTO salts (day) VALUES (unixepoch()/86400)").execute(&app.db).await.map_err(fail)?;
    sqlx::query("DELETE FROM salts WHERE day < unixepoch()/86400").execute(&app.db).await.map_err(fail)?;
    let salt: Vec<u8> = sqlx::query_scalar("SELECT salt FROM salts WHERE day = unixepoch()/86400").fetch_one(&app.db).await.map_err(fail)?;
    let ua = get("user-agent");
    let hash = Sha256::new().chain_update(salt).chain_update(site.to_le_bytes()).chain_update(get("cf-connecting-ip")).chain_update(ua).finalize();
    let visitor: String = hash.iter().take(16).map(|b| format!("{b:02x}")).collect();
    sqlx::query("INSERT INTO views (website_id, path, referrer, country, device, visitor) VALUES (?,?,?,?,?,?)")
        .bind(site).bind(v["path"].as_str().unwrap_or("/")).bind(v["referrer"].as_str()).bind(get("cf-ipcountry"))
        .bind(if ua.contains("Mobi") { "mobile" } else { "desktop" }).bind(visitor)
        .execute(&app.db).await.map_err(fail)?;
    Ok(StatusCode::NO_CONTENT)
}

fn since(q: &HashMap<String, String>) -> i64 {
    match q.get("range").map(String::as_str) { Some("1h") => 3600, Some("7d") => 604800, Some("30d") => 2592000, _ => 86400 }
}

pub async fn analytics(u: User, State(app): State<App>, Path(id): Path<i64>, Query(q): Query<HashMap<String, String>>) -> R {
    sqlx::query("SELECT 1 FROM websites WHERE id = ? AND (? OR owner_id = ?)").bind(id).bind(u.role == "admin").bind(u.id)
        .fetch_optional(&app.db).await.map_err(fail)?.ok_or(StatusCode::NOT_FOUND)?;
    let from = since(&q);
    let t = sqlx::query("SELECT COUNT(*) v, COUNT(DISTINCT visitor) u FROM views WHERE website_id = ? AND at > unixepoch() - ?")
        .bind(id).bind(from).fetch_one(&app.db).await.map_err(fail)?;
    let mut out = json!({"page_views": t.get::<i64,_>("v"), "unique_daily_visitors": t.get::<i64,_>("u")});
    for col in ["path", "referrer", "country", "device"] {
        let sql = format!("SELECT COALESCE({col}, '') k, COUNT(*) n FROM views WHERE website_id = ? AND at > unixepoch() - ? GROUP BY k ORDER BY n DESC LIMIT 10");
        let rows = sqlx::query(&sql).bind(id).bind(from).fetch_all(&app.db).await.map_err(fail)?;
        out[col] = rows.iter().map(|r| json!([r.get::<String,_>("k"), r.get::<i64,_>("n")])).collect();
    }
    Ok(Json(out))
}

pub async fn rankings(u: User, State(app): State<App>, Query(q): Query<HashMap<String, String>>) -> R {
    admin(&u)?;
    let order = match q.get("by").map(String::as_str) { Some("response") => "ms", Some("errors") => "err", _ => "views" };
    let sql = format!("SELECT w.name, (SELECT COUNT(*) FROM views v WHERE v.website_id=w.id AND at > unixepoch()-?1) views,
      (SELECT AVG(response_ms) FROM site_checks c WHERE c.website_id=w.id AND checked_at > unixepoch()-?1) ms,
      (SELECT 100.0-100.0*AVG(is_up) FROM site_checks c WHERE c.website_id=w.id AND checked_at > unixepoch()-?1) err
      FROM websites w ORDER BY {order} DESC");
    let rows = sqlx::query(&sql).bind(since(&q)).fetch_all(&app.db).await.map_err(fail)?;
    Ok(Json(rows.iter().map(|r| json!({"name": r.get::<String,_>("name"), "views": r.get::<i64,_>("views"),
        "avg_response_ms": r.get::<Option<f64>,_>("ms"), "error_percent": r.get::<Option<f64>,_>("err")})).collect()))
}

pub async fn alerts(u: User, State(app): State<App>) -> R {
    admin(&u)?;
    let limit = |v: &str, d: f64| std::env::var(v).ok().and_then(|x| x.parse().ok()).unwrap_or(d);
    let mut list: Vec<String> = sqlx::query_scalar("SELECT 'Website offline: ' || domain FROM websites w WHERE status='online' AND
        (SELECT is_up FROM site_checks c WHERE c.website_id=w.id ORDER BY id DESC LIMIT 1) = 0").fetch_all(&app.db).await.map_err(fail)?;
    if let Some(r) = sqlx::query("SELECT cpu_percent c, 100.0*ram_used/ram_total r, 100.0*disk_used/disk_total d FROM server_stats ORDER BY id DESC LIMIT 1")
        .fetch_optional(&app.db).await.map_err(fail)? {
        for (col, name, var, d) in [("c","CPU","ALERT_CPU",85.0), ("r","RAM","ALERT_RAM",85.0), ("d","Disk","ALERT_DISK",90.0)] {
            let now: f64 = r.try_get(col).unwrap_or(0.0);
            if now > limit(var, d) { list.push(format!("{name} at {now:.0}%")); }
        }
    }
    Ok(Json(json!(list)))
}

async fn tar(args: &[&str]) -> bool {
    tokio::process::Command::new("tar").args(args).output().await.is_ok_and(|o| o.status.success())
}

// Every backup is a new file, so a good one is never overwritten.
async fn backup_all(app: &App) -> Result<Vec<String>, StatusCode> {
    let (root, out) = (dir("SITES_DIR", "sites"), dir("BACKUP_DIR", "backups"));
    tokio::fs::create_dir_all(&out).await.map_err(fail)?;
    let stamp: i64 = sqlx::query_scalar("SELECT CAST(unixepoch('subsec')*1000 AS INTEGER)").fetch_one(&app.db).await.map_err(fail)?;
    let db = format!("{out}/db-{stamp}.sqlite");
    sqlx::query("VACUUM INTO ?").bind(&db).execute(&app.db).await.map_err(fail)?;
    let mut made = vec![db];
    let ids: Vec<i64> = sqlx::query_scalar("SELECT website_id FROM releases WHERE is_live=1").fetch_all(&app.db).await.map_err(fail)?;
    for id in ids {
        let file = format!("{out}/site{id}-{stamp}.tar.gz");
        if !tar(&["-czf", &file, "-C", &format!("{root}/{id}/current/"), "."]).await || !tar(&["-tzf", &file]).await { return Err(StatusCode::INTERNAL_SERVER_ERROR); }
        made.push(file);
    }
    Ok(made)
}

pub fn start_backups(app: App) {
    tokio::spawn(async move {
        let mut every = tokio::time::interval(Duration::from_secs(86400));
        loop { every.tick().await; if let Err(e) = backup_all(&app).await { eprintln!("scheduled backup failed: {e}"); } }
    });
}
pub async fn backup(u: User, State(app): State<App>) -> R { admin(&u)?; Ok(Json(json!(backup_all(&app).await?))) }
pub async fn backups(u: User) -> R {
    admin(&u)?;
    let mut names = vec![];
    if let Ok(mut d) = tokio::fs::read_dir(dir("BACKUP_DIR", "backups")).await {
        while let Some(e) = d.next_entry().await.map_err(fail)? { names.push(e.file_name().to_string_lossy().into_owned()); }
    }
    names.sort();
    Ok(Json(json!(names)))
}

// Restore makes a new release. Press Deploy to put it live.
pub async fn restore(u: User, State(app): State<App>, Path((id, name)): Path<(i64, String)>) -> R {
    admin(&u)?;
    if !name.starts_with(&format!("site{id}-")) || name.contains('/') { return Err(StatusCode::BAD_REQUEST); }
    let file = format!("{}/{name}", dir("BACKUP_DIR", "backups"));
    if !tar(&["-tzf", &file]).await { return Err(StatusCode::NOT_FOUND); }
    let rel = sqlx::query("INSERT INTO releases (website_id) VALUES (?)").bind(id).execute(&app.db).await.map_err(fail)?.last_insert_rowid();
    let target = format!("{}/{id}/releases/{rel}", dir("SITES_DIR", "sites"));
    tokio::fs::create_dir_all(&target).await.map_err(fail)?;
    if !tar(&["-xzf", &file, "-C", &target]).await { return Err(StatusCode::INTERNAL_SERVER_ERROR); }
    Ok(Json(json!({"release": rel})))
}

// Read-only. The token stays on the server.
pub async fn proxmox(u: User) -> R {
    admin(&u)?;
    let (Ok(url), Ok(token)) = (std::env::var("PVE_URL"), std::env::var("PVE_TOKEN")) else { return Ok(Json(json!({"configured": false}))) };
    let mut b = reqwest::Client::builder().timeout(Duration::from_secs(10));
    if let Ok(ca) = std::env::var("PVE_CA_FILE") {
        b = b.add_root_certificate(reqwest::Certificate::from_pem(&std::fs::read(ca).map_err(fail)?).map_err(fail)?);
    }
    let res = b.build().map_err(fail)?.get(format!("{url}/api2/json/cluster/resources"))
        .header(header::AUTHORIZATION.as_str(), format!("PVEAPIToken={token}")).send().await.map_err(|_| StatusCode::BAD_GATEWAY)?;
    if !res.status().is_success() { return Err(StatusCode::BAD_GATEWAY); }
    let text = res.text().await.map_err(fail)?;
    Ok(Json(serde_json::from_str(&text).map_err(fail)?))
}

pub async fn overview(u: User, State(app): State<App>, Query(q): Query<HashMap<String, String>>) -> R {
    admin(&u)?;
    let from = since(&q);
    let step = if from <= 3600 { 300 } else if from <= 86400 { 3600 } else { 86400 };
    let t = sqlx::query("SELECT at/?1*?1 t, COUNT(*) n, COUNT(DISTINCT visitor) u FROM views WHERE at > unixepoch()-?2 GROUP BY t ORDER BY t")
        .bind(step).bind(from).fetch_all(&app.db).await.map_err(fail)?;
    let c = sqlx::query("SELECT COALESCE(status_code/100, 0) k, COUNT(*) n FROM site_checks WHERE checked_at > unixepoch()-? GROUP BY k")
        .bind(from).fetch_all(&app.db).await.map_err(fail)?;
    Ok(Json(json!({"from": from, "step": step,
        "traffic": t.iter().map(|r| json!([r.get::<i64,_>("t"), r.get::<i64,_>("n"), r.get::<i64,_>("u")])).collect::<Vec<_>>(),
        "codes": c.iter().map(|r| json!([r.get::<i64,_>("k"), r.get::<i64,_>("n")])).collect::<Vec<_>>()})))
}

// The browser asks for confirmation first. Existing backups are kept.
pub async fn delete_site(u: User, State(app): State<App>, Path(id): Path<i64>) -> Result<StatusCode, StatusCode> {
    admin(&u)?;
    let n = sqlx::query("DELETE FROM websites WHERE id = ?").bind(id).execute(&app.db).await.map_err(fail)?.rows_affected();
    if n == 0 { return Err(StatusCode::NOT_FOUND); }
    let _ = tokio::fs::remove_dir_all(format!("{}/{id}", dir("SITES_DIR", "sites"))).await;
    Ok(StatusCode::NO_CONTENT)
}

fn esc(s: &str) -> String { s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;") }

#[derive(serde::Deserialize)]
pub struct Product { name: String, price: String, photo: String, phone: String }

// Saves the product, rebuilds the shop page as a new release and puts it live.
pub async fn launch(u: User, State(app): State<App>, Path(id): Path<i64>, Json(p): Json<Product>) -> Result<StatusCode, StatusCode> {
    admin(&u)?;
    let phone: String = p.phone.chars().filter(char::is_ascii_digit).collect();
    if p.name.trim().is_empty() || p.price.trim().is_empty() || phone.len() < 7
        || !(p.photo.is_empty() || p.photo.starts_with("data:image/")) || p.photo.len() > 1_500_000 { return Err(StatusCode::BAD_REQUEST); }
    let title: String = sqlx::query_scalar("SELECT name FROM websites WHERE id = ?").bind(id)
        .fetch_optional(&app.db).await.map_err(fail)?.ok_or(StatusCode::NOT_FOUND)?;
    sqlx::query("INSERT INTO products (website_id, name, price, photo, phone) VALUES (?,?,?,?,?)")
        .bind(id).bind(p.name.trim()).bind(p.price.trim()).bind(p.photo).bind(&phone).execute(&app.db).await.map_err(fail)?;
    let rows = sqlx::query("SELECT name, price, photo FROM products WHERE website_id = ? ORDER BY id DESC")
        .bind(id).fetch_all(&app.db).await.map_err(fail)?;
    let cards: String = rows.iter().map(|r| {
        let (n, price, photo): (String, String, String) = (r.get("name"), r.get("price"), r.get("photo"));
        let img = if photo.is_empty() { String::new() } else { format!("<img src=\"{}\" alt=\"\">", esc(&photo)) };
        let msg: String = format!("I want to order: {n}").bytes().map(|b| format!("%{b:02X}")).collect();
        format!("<article>{img}<h2>{}</h2><p>{}</p><a href=\"https://wa.me/{phone}?text={msg}\">Order on WhatsApp</a></article>", esc(&n), esc(&price))
    }).collect();
    let html = format!("<!doctype html><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>{t}</title><style>body{{font:16px system-ui;max-width:900px;margin:auto;padding:16px}}main{{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:16px}}article{{border:1px solid #ddd;border-radius:10px;padding:12px}}img{{width:100%;aspect-ratio:1;object-fit:cover}}a{{display:inline-block;background:#127a3d;color:#fff;padding:10px 14px;border-radius:6px;text-decoration:none}}</style><h1>{t}</h1><main>{cards}</main>", t = esc(&title));
    let rel = sqlx::query("INSERT INTO releases (website_id) VALUES (?)").bind(id).execute(&app.db).await.map_err(fail)?.last_insert_rowid();
    let target = format!("{}/{id}/releases/{rel}", dir("SITES_DIR", "sites"));
    tokio::fs::create_dir_all(&target).await.map_err(fail)?;
    tokio::fs::write(format!("{target}/index.html"), html).await.map_err(fail)?;
    crate::sites::deploy(u, State(app), Path(id)).await
}

// Serves every live site from one small listener, picked by domain name.
pub async fn serve_sites(app: App) {
    use axum::{extract::Request, response::IntoResponse, Router};
    use tower::ServiceExt;
    let router = Router::new().fallback(move |req: Request| {
        let db = app.db.clone();
        async move {
            let host = req.headers().get(header::HOST).and_then(|h| h.to_str().ok()).unwrap_or("").split(':').next().unwrap_or("").to_lowercase();
            let id: Option<i64> = sqlx::query_scalar("SELECT id FROM websites WHERE domain = ? AND status = 'online'")
                .bind(host).fetch_optional(&db).await.ok().flatten();
            let Some(id) = id else { return StatusCode::NOT_FOUND.into_response() };
            let root = format!("{}/{id}/current", dir("SITES_DIR", "sites"));
            tower_http::services::ServeDir::new(root).oneshot(req).await.into_response()
        }
    });
    let addr = dir("SITES_BIND", "127.0.0.1:8081");
    match tokio::net::TcpListener::bind(&addr).await {
        Ok(l) => { if let Err(e) = axum::serve(l, router).await { eprintln!("site server stopped: {e}"); } }
        Err(e) => eprintln!("cannot serve sites on {addr}: {e}"),
    }
}
