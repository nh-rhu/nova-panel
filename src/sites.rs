use crate::{fail, App, User};
use axum::{extract::{Multipart, Path, State}, http::StatusCode, Json};
use serde::{Deserialize, Serialize};
use sqlx::Row;
use std::{io::Cursor, path::PathBuf};

#[derive(Serialize)]
pub struct Website { id: i64, owner_id: i64, name: String, domain: String, status: String }

#[derive(Deserialize)]
pub struct NewSite { owner_id: i64, name: String, domain: String }

fn sites_root() -> PathBuf {
    std::env::var("SITES_DIR").unwrap_or_else(|_| "sites".into()).into()
}

fn valid_domain(d: &str) -> bool {
    d.len() < 254 && d.contains('.') && d.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
}

fn only_admin(u: &User) -> Result<(), StatusCode> {
    if u.role == "admin" { Ok(()) } else { Err(StatusCode::FORBIDDEN) }
}

async fn can_see(app: &App, u: &User, site_id: i64) -> Result<(), StatusCode> {
    let owner: i64 = sqlx::query_scalar("SELECT owner_id FROM websites WHERE id = ?")
        .bind(site_id).fetch_optional(&app.db).await.map_err(fail)?.ok_or(StatusCode::NOT_FOUND)?;
    if u.role == "admin" || owner == u.id { Ok(()) } else { Err(StatusCode::NOT_FOUND) }
}

pub async fn create(u: User, State(app): State<App>, Json(n): Json<NewSite>) -> Result<StatusCode, StatusCode> {
    only_admin(&u)?;
    let domain = n.domain.to_lowercase();
    if n.name.trim().is_empty() || !valid_domain(&domain) { return Err(StatusCode::BAD_REQUEST); }
    sqlx::query("INSERT INTO websites (id, owner_id, name, domain) VALUES ((SELECT 1+MAX(COALESCE((SELECT MAX(id) FROM websites),0), COALESCE((SELECT MAX(id) FROM used_ids),0))), ?, ?, ?)")
        .bind(n.owner_id).bind(n.name.trim()).bind(domain)
        .execute(&app.db).await.map_err(|_| StatusCode::CONFLICT)?;
    Ok(StatusCode::CREATED)
}

pub async fn list(u: User, State(app): State<App>) -> Result<Json<Vec<Website>>, StatusCode> {
    let rows = if u.role == "admin" {
        sqlx::query("SELECT id, owner_id, name, domain, status FROM websites").fetch_all(&app.db).await
    } else {
        sqlx::query("SELECT id, owner_id, name, domain, status FROM websites WHERE owner_id = ?").bind(u.id).fetch_all(&app.db).await
    }.map_err(fail)?;
    Ok(Json(rows.iter().map(|r| Website {
        id: r.get("id"), owner_id: r.get("owner_id"), name: r.get("name"), domain: r.get("domain"), status: r.get("status"),
    }).collect()))
}

// Upload a zip. Unpacks into a new release folder. Does not go live until Deploy.
pub async fn upload(u: User, State(app): State<App>, Path(site_id): Path<i64>, mut form: Multipart) -> Result<Json<i64>, StatusCode> {
    only_admin(&u)?;
    can_see(&app, &u, site_id).await?;
    let field = form.next_field().await.map_err(|_| StatusCode::BAD_REQUEST)?.ok_or(StatusCode::BAD_REQUEST)?;
    let bytes = field.bytes().await.map_err(|_| StatusCode::BAD_REQUEST)?;

    let release_id = sqlx::query("INSERT INTO releases (website_id) VALUES (?)")
        .bind(site_id).execute(&app.db).await.map_err(fail)?.last_insert_rowid();
    let dir = sites_root().join(site_id.to_string()).join("releases").join(release_id.to_string());

    let target = dir.clone();
    let unpacked = tokio::task::spawn_blocking(move || -> Result<(), String> {
        std::fs::create_dir_all(&target).map_err(|e| e.to_string())?;
        let mut zip = zip::ZipArchive::new(Cursor::new(bytes)).map_err(|e| e.to_string())?;
        for i in 0..zip.len() {
            let mut file = zip.by_index(i).map_err(|e| e.to_string())?;
            // enclosed_name blocks paths like ../../etc
            let Some(rel) = file.enclosed_name() else { return Err("unsafe path in zip".into()) };
            let out = target.join(rel);
            if file.is_dir() {
                std::fs::create_dir_all(&out).map_err(|e| e.to_string())?;
            } else {
                if let Some(p) = out.parent() { std::fs::create_dir_all(p).map_err(|e| e.to_string())?; }
                let mut f = std::fs::File::create(&out).map_err(|e| e.to_string())?;
                std::io::copy(&mut file, &mut f).map_err(|e| e.to_string())?;
            }
        }
        Ok(())
    }).await.map_err(fail)?;

    if unpacked.is_err() {
        let _ = std::fs::remove_dir_all(&dir);
        sqlx::query("DELETE FROM releases WHERE id = ?").bind(release_id).execute(&app.db).await.map_err(fail)?;
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(Json(release_id))
}

async fn point_current(site_id: i64, release_id: i64) -> std::io::Result<()> {
    let base = sites_root().join(site_id.to_string());
    let tmp = base.join("current.tmp");
    let _ = tokio::fs::remove_file(&tmp).await;
    tokio::fs::symlink(format!("releases/{release_id}"), &tmp).await?;
    // rename replaces the old link in one step, so the site never has a gap
    tokio::fs::rename(&tmp, base.join("current")).await
}

async fn go_live(app: &App, site_id: i64, release_id: i64) -> Result<(), StatusCode> {
    let exists: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM releases WHERE id = ? AND website_id = ?")
        .bind(release_id).bind(site_id).fetch_one(&app.db).await.map_err(fail)?;
    if exists == 0 { return Err(StatusCode::NOT_FOUND); }
    point_current(site_id, release_id).await.map_err(fail)?;
    sqlx::query("UPDATE releases SET is_live = (id = ?) WHERE website_id = ?")
        .bind(release_id).bind(site_id).execute(&app.db).await.map_err(fail)?;
    sqlx::query("UPDATE websites SET status = 'online' WHERE id = ?")
        .bind(site_id).execute(&app.db).await.map_err(fail)?;
    Ok(())
}

// Deploy the newest release.
pub async fn deploy(u: User, State(app): State<App>, Path(site_id): Path<i64>) -> Result<StatusCode, StatusCode> {
    only_admin(&u)?;
    can_see(&app, &u, site_id).await?;
    let newest: i64 = sqlx::query_scalar("SELECT id FROM releases WHERE website_id = ? ORDER BY id DESC LIMIT 1")
        .bind(site_id).fetch_optional(&app.db).await.map_err(fail)?.ok_or(StatusCode::NOT_FOUND)?;
    go_live(&app, site_id, newest).await?;
    Ok(StatusCode::NO_CONTENT)
}

// Rollback: go live on the release just before the current one.
pub async fn rollback(u: User, State(app): State<App>, Path(site_id): Path<i64>) -> Result<StatusCode, StatusCode> {
    only_admin(&u)?;
    can_see(&app, &u, site_id).await?;
    let live: i64 = sqlx::query_scalar("SELECT id FROM releases WHERE website_id = ? AND is_live = 1")
        .bind(site_id).fetch_optional(&app.db).await.map_err(fail)?.ok_or(StatusCode::CONFLICT)?;
    let previous: i64 = sqlx::query_scalar("SELECT id FROM releases WHERE website_id = ? AND id < ? ORDER BY id DESC LIMIT 1")
        .bind(site_id).bind(live).fetch_optional(&app.db).await.map_err(fail)?.ok_or(StatusCode::NOT_FOUND)?;
    go_live(&app, site_id, previous).await?;
    Ok(StatusCode::NO_CONTENT)
}

// Stop: mark the site stopped and remove the live link.
pub async fn stop(u: User, State(app): State<App>, Path(site_id): Path<i64>) -> Result<StatusCode, StatusCode> {
    only_admin(&u)?;
    can_see(&app, &u, site_id).await?;
    let _ = tokio::fs::remove_file(sites_root().join(site_id.to_string()).join("current")).await;
    sqlx::query("UPDATE websites SET status = 'stopped' WHERE id = ?").bind(site_id).execute(&app.db).await.map_err(fail)?;
    sqlx::query("UPDATE releases SET is_live = 0 WHERE website_id = ?").bind(site_id).execute(&app.db).await.map_err(fail)?;
    Ok(StatusCode::NO_CONTENT)
}
