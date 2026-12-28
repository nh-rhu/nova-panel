use crate::{fail, App, User};
use axum::{extract::State, http::StatusCode, Json};
use serde::Serialize;
use sqlx::Row;
use std::time::{Duration, Instant};
use sysinfo::{Disks, System};

pub fn start(app: App) {
    tokio::spawn(site_checker(app.clone()));
    tokio::spawn(server_sampler(app));
}

async fn site_checker(app: App) {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::limited(3))
        .build()
        .expect("http client");
    loop {
        if let Ok(rows) = sqlx::query("SELECT id, domain FROM websites WHERE status = 'online'").fetch_all(&app.db).await {
            for r in rows {
                let id: i64 = r.get("id");
                let domain: String = r.get("domain");
                let started = Instant::now();
                let result = client.get(format!("https://{domain}/")).send().await;
                let ms = started.elapsed().as_millis() as i64;
                let (up, code) = match result {
                    Ok(resp) => (resp.status().as_u16() < 500, Some(resp.status().as_u16() as i64)),
                    Err(_) => (false, None),
                };
                let _ = sqlx::query("INSERT INTO site_checks (website_id, is_up, status_code, response_ms) VALUES (?, ?, ?, ?)")
                    .bind(id).bind(up).bind(code).bind(ms).execute(&app.db).await;
            }
        }
        // keep 30 days of history
        let _ = sqlx::query("DELETE FROM site_checks WHERE checked_at < unixepoch() - 2592000").execute(&app.db).await;
        tokio::time::sleep(Duration::from_secs(60)).await;
    }
}

async fn server_sampler(app: App) {
    let mut sys = System::new();
    let mut disks = Disks::new_with_refreshed_list();
    loop {
        // CPU needs two readings a moment apart to mean anything
        sys.refresh_cpu_usage();
        tokio::time::sleep(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL).await;
        sys.refresh_cpu_usage();
        sys.refresh_memory();
        disks.refresh(true);

        let cpu = sys.global_cpu_usage() as f64;
        let disk_total: u64 = disks.list().iter().map(|d| d.total_space()).sum();
        let disk_free: u64 = disks.list().iter().map(|d| d.available_space()).sum();
        let _ = sqlx::query("INSERT INTO server_stats (cpu_percent, ram_used, ram_total, disk_used, disk_total, uptime_seconds) VALUES (?, ?, ?, ?, ?, ?)")
            .bind(cpu)
            .bind(sys.used_memory() as i64)
            .bind(sys.total_memory() as i64)
            .bind(disk_total.saturating_sub(disk_free) as i64)
            .bind(disk_total as i64)
            .bind(System::uptime() as i64)
            .execute(&app.db).await;
        let _ = sqlx::query("DELETE FROM server_stats WHERE sampled_at < unixepoch() - 2592000").execute(&app.db).await;
        tokio::time::sleep(Duration::from_secs(30)).await;
    }
}

#[derive(Serialize)]
pub struct ServerNow {
    cpu_percent: f64,
    ram_used: i64,
    ram_total: i64,
    disk_used: i64,
    disk_total: i64,
    uptime_seconds: i64,
    sampled_at: i64,
}

#[derive(Serialize)]
pub struct SiteHealth {
    website_id: i64,
    name: String,
    domain: String,
    status: String,
    is_up: Option<bool>,
    last_status_code: Option<i64>,
    last_response_ms: Option<i64>,
    last_checked_at: Option<i64>,
    uptime_percent_24h: Option<f64>,
}

#[derive(Serialize)]
pub struct Dashboard {
    total_websites: i64,
    online: i64,
    offline: i64,
    // null until the first reading exists
    server: Option<ServerNow>,
    sites: Vec<SiteHealth>,
    errors_last_24h: i64,
}

pub async fn dashboard(u: User, State(app): State<App>) -> Result<Json<Dashboard>, StatusCode> {
    let admin = u.role == "admin";
    let sites = sqlx::query(
        "SELECT w.id, w.name, w.domain, w.status,
           (SELECT is_up FROM site_checks c WHERE c.website_id = w.id ORDER BY c.id DESC LIMIT 1) AS is_up,
           (SELECT status_code FROM site_checks c WHERE c.website_id = w.id ORDER BY c.id DESC LIMIT 1) AS code,
           (SELECT response_ms FROM site_checks c WHERE c.website_id = w.id ORDER BY c.id DESC LIMIT 1) AS ms,
           (SELECT checked_at FROM site_checks c WHERE c.website_id = w.id ORDER BY c.id DESC LIMIT 1) AS at,
           (SELECT 100.0 * SUM(is_up) / COUNT(*) FROM site_checks c WHERE c.website_id = w.id AND c.checked_at > unixepoch() - 86400) AS up24
         FROM websites w WHERE (? = 1 OR w.owner_id = ?)")
        .bind(admin).bind(u.id).fetch_all(&app.db).await.map_err(fail)?;

    let list: Vec<SiteHealth> = sites.iter().map(|r| SiteHealth {
        website_id: r.get("id"),
        name: r.get("name"),
        domain: r.get("domain"),
        status: r.get("status"),
        is_up: r.get::<Option<i64>, _>("is_up").map(|v| v == 1),
        last_status_code: r.get("code"),
        last_response_ms: r.get("ms"),
        last_checked_at: r.get("at"),
        uptime_percent_24h: r.get("up24"),
    }).collect();

    let online = list.iter().filter(|s| s.is_up == Some(true)).count() as i64;
    let offline = list.iter().filter(|s| s.is_up == Some(false)).count() as i64;

    let errors: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM site_checks c JOIN websites w ON w.id = c.website_id
         WHERE c.is_up = 0 AND c.checked_at > unixepoch() - 86400 AND (? = 1 OR w.owner_id = ?)")
        .bind(admin).bind(u.id).fetch_one(&app.db).await.map_err(fail)?;

    // server health is private to the admin
    let server = if admin {
        sqlx::query("SELECT cpu_percent, ram_used, ram_total, disk_used, disk_total, uptime_seconds, sampled_at FROM server_stats ORDER BY id DESC LIMIT 1")
            .fetch_optional(&app.db).await.map_err(fail)?
            .map(|r| ServerNow {
                cpu_percent: r.get("cpu_percent"),
                ram_used: r.get("ram_used"),
                ram_total: r.get("ram_total"),
                disk_used: r.get("disk_used"),
                disk_total: r.get("disk_total"),
                uptime_seconds: r.get("uptime_seconds"),
                sampled_at: r.get("sampled_at"),
            })
    } else { None };

    Ok(Json(Dashboard { total_websites: list.len() as i64, online, offline, server, sites: list, errors_last_24h: errors }))
}
