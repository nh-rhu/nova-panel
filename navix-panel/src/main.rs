mod monitor;
mod sites;
mod extra;

use argon2::password_hash::{rand_core::{OsRng, RngCore}, PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use axum::{extract::{FromRequestParts, State}, http::{header, request::Parts, StatusCode}, response::IntoResponse, routing::{get, post}, Json, Router};
use serde::{Deserialize, Serialize};
use sqlx::{sqlite::{SqliteConnectOptions, SqlitePool}, Row};
use std::{collections::HashMap, str::FromStr, sync::{Arc, Mutex}, time::{Duration, Instant}};

#[derive(Clone)]
pub struct App {
    pub db: SqlitePool,
    fails: Arc<Mutex<HashMap<String, (u32, Instant)>>>,
    secure: bool,
}

#[derive(Serialize)]
pub struct User { pub id: i64, pub email: String, pub role: String }

#[derive(Deserialize)]
struct Creds { email: String, password: String }

pub fn fail<E>(_: E) -> StatusCode { StatusCode::INTERNAL_SERVER_ERROR }

fn session_token(parts: &Parts) -> Option<String> {
    let cookies = parts.headers.get(header::COOKIE)?.to_str().ok()?;
    cookies.split(';').find_map(|c| c.trim().strip_prefix("sid=").map(String::from))
}

impl FromRequestParts<App> for User {
    type Rejection = StatusCode;
    async fn from_request_parts(parts: &mut Parts, app: &App) -> Result<Self, StatusCode> {
        let token = session_token(parts).ok_or(StatusCode::UNAUTHORIZED)?;
        let row = sqlx::query("SELECT u.id, u.email, u.role FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token = ? AND s.expires_at > unixepoch()")
            .bind(token).fetch_optional(&app.db).await.map_err(fail)?
            .ok_or(StatusCode::UNAUTHORIZED)?;
        Ok(User { id: row.get("id"), email: row.get("email"), role: row.get("role") })
    }
}

async fn hash(password: String) -> Result<String, StatusCode> {
    tokio::task::spawn_blocking(move || {
        let salt = SaltString::generate(&mut OsRng);
        Argon2::default().hash_password(password.as_bytes(), &salt).map(|h| h.to_string())
    }).await.map_err(fail)?.map_err(fail)
}

async fn verify(password: String, stored: String) -> bool {
    tokio::task::spawn_blocking(move || {
        PasswordHash::new(&stored).is_ok_and(|h| Argon2::default().verify_password(password.as_bytes(), &h).is_ok())
    }).await.unwrap_or(false)
}

async fn add_user(db: &SqlitePool, c: Creds, role: &str) -> Result<(), StatusCode> {
    if !c.email.contains('@') || c.password.len() < 12 { return Err(StatusCode::BAD_REQUEST); }
    let h = hash(c.password).await?;
    sqlx::query("INSERT INTO users (email, password_hash, role) VALUES (?, ?, ?)")
        .bind(c.email.to_lowercase()).bind(h).bind(role)
        .execute(db).await.map_err(|_| StatusCode::CONFLICT)?;
    Ok(())
}

async fn login(State(app): State<App>, Json(c): Json<Creds>) -> Result<impl IntoResponse, StatusCode> {
    let email = c.email.to_lowercase();
    {
        // 5 tries per email in 15 minutes
        let mut fails = app.fails.lock().map_err(fail)?;
        fails.retain(|_, v| v.1.elapsed() < Duration::from_secs(900));
        let entry = fails.entry(email.clone()).or_insert((0, Instant::now()));
        if entry.0 >= 5 { return Err(StatusCode::TOO_MANY_REQUESTS); }
        entry.0 += 1;
    }
    let row = sqlx::query("SELECT id, password_hash FROM users WHERE email = ?")
        .bind(&email).fetch_optional(&app.db).await.map_err(fail)?
        .ok_or(StatusCode::UNAUTHORIZED)?;
    if !verify(c.password, row.get("password_hash")).await { return Err(StatusCode::UNAUTHORIZED); }
    app.fails.lock().map_err(fail)?.remove(&email);

    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    let token: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    sqlx::query("INSERT INTO sessions (token, user_id, expires_at) VALUES (?, ?, unixepoch() + 28800)")
        .bind(&token).bind(row.get::<i64, _>("id")).execute(&app.db).await.map_err(fail)?;
    let secure = if app.secure { "; Secure" } else { "" };
    let cookie = format!("sid={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800{secure}");
    Ok(([(header::SET_COOKIE, cookie)], StatusCode::NO_CONTENT))
}

async fn logout(State(app): State<App>, parts: Parts) -> Result<StatusCode, StatusCode> {
    if let Some(t) = session_token(&parts) {
        sqlx::query("DELETE FROM sessions WHERE token = ?").bind(t).execute(&app.db).await.map_err(fail)?;
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn me(user: User) -> Json<User> { Json(user) }

async fn create_customer(user: User, State(app): State<App>, Json(c): Json<Creds>) -> Result<StatusCode, StatusCode> {
    if user.role != "admin" { return Err(StatusCode::FORBIDDEN); }
    add_user(&app.db, c, "customer").await?;
    Ok(StatusCode::CREATED)
}

async fn list_customers(user: User, State(app): State<App>) -> Result<Json<Vec<User>>, StatusCode> {
    if user.role != "admin" { return Err(StatusCode::FORBIDDEN); }
    let rows = sqlx::query("SELECT id, email, role FROM users WHERE role = 'customer'")
        .fetch_all(&app.db).await.map_err(fail)?;
    Ok(Json(rows.iter().map(|r| User { id: r.get("id"), email: r.get("email"), role: r.get("role") }).collect()))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let opts = SqliteConnectOptions::from_str("sqlite://panel.db")?.create_if_missing(true).foreign_keys(true);
    let db = SqlitePool::connect_with(opts).await?;
    sqlx::migrate!().run(&db).await?;

    let admins: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE role = 'admin'").fetch_one(&db).await?;
    if admins == 0 {
        let c = Creds { email: std::env::var("ADMIN_EMAIL")?, password: std::env::var("ADMIN_PASSWORD")? };
        add_user(&db, c, "admin").await.map_err(|s| format!("admin setup failed: {s}"))?;
    }

    let secure = std::env::var("COOKIE_SECURE").map_or(true, |v| v != "false");
    let app = App { db, fails: Default::default(), secure };
    monitor::start(app.clone());
    extra::start_backups(app.clone());
    tokio::spawn(extra::serve_sites(app.clone()));
    let router = Router::new()
        .route("/api/login", post(login))
        .route("/api/logout", post(logout))
        .route("/api/me", get(me))
        .route("/api/customers", get(list_customers).post(create_customer))
        .route("/api/customers/{id}/password", post(reset_password))
        .route("/api/websites", get(sites::list).post(sites::create))
        .route("/api/websites/{id}/upload", post(sites::upload))
        .route("/api/websites/{id}/deploy", post(sites::deploy))
        .route("/api/websites/{id}/rollback", post(sites::rollback))
        .route("/api/websites/{id}/stop", post(sites::stop))
        .route("/api/dashboard", get(monitor::dashboard))
        .route("/", get(extra::page))
        .route("/t/collect", post(extra::collect))
        .route("/api/websites/{id}/analytics", get(extra::analytics))
        .route("/api/websites/{id}/restore/{name}", post(extra::restore))
        .route("/api/rankings", get(extra::rankings))
        .route("/api/alerts", get(extra::alerts))
        .route("/api/websites/{id}/products", post(extra::launch))
        .route("/api/overview", get(extra::overview))
        .route("/api/websites/{id}", axum::routing::delete(extra::delete_site))
        .route("/api/backups", get(extra::backups).post(extra::backup))
        .route("/api/proxmox", get(extra::proxmox))
        .layer(axum::extract::DefaultBodyLimit::max(100 * 1024 * 1024))
        .with_state(app);
    let addr = std::env::var("BIND").unwrap_or_else(|_| "127.0.0.1:8080".into());
    axum::serve(tokio::net::TcpListener::bind(addr).await?, router).await?;
    Ok(())
}

// Admin only. Also signs the customer out everywhere.
async fn reset_password(user: User, State(app): State<App>, axum::extract::Path(id): axum::extract::Path<i64>, Json(v): Json<HashMap<String, String>>) -> Result<StatusCode, StatusCode> {
    if user.role != "admin" { return Err(StatusCode::FORBIDDEN); }
    let password = v.get("password").filter(|p| p.len() >= 12).ok_or(StatusCode::BAD_REQUEST)?;
    let h = hash(password.clone()).await?;
    let row = sqlx::query("UPDATE users SET password_hash = ? WHERE id = ? AND role = 'customer' RETURNING email")
        .bind(h).bind(id).fetch_optional(&app.db).await.map_err(fail)?.ok_or(StatusCode::NOT_FOUND)?;
    sqlx::query("DELETE FROM sessions WHERE user_id = ?").bind(id).execute(&app.db).await.map_err(fail)?;
    app.fails.lock().map_err(fail)?.remove(&row.get::<String, _>("email"));
    Ok(StatusCode::NO_CONTENT)
}
