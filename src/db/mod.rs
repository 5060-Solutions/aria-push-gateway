use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePool, SqlitePoolOptions};

use crate::sip::SipAccountConfig;

/// Make the database file, and any journal beside it, readable by its owner
/// only. SQLite gives a new journal the database file's mode.
fn restrict_to_owner(file: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    for suffix in ["", "-journal", "-wal", "-shm"] {
        let mut name = file.as_os_str().to_owned();
        name.push(suffix);
        let path = std::path::PathBuf::from(name);
        if !path.is_file() {
            continue;
        }
        if let Err(e) = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)) {
            tracing::error!(path = %path.display(), "Cannot restrict the database file: {e}");
        }
    }
}

#[derive(Clone)]
pub struct Database {
    pool: SqlitePool,
}

#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct DeviceRecord {
    pub id: String,
    pub user_id: String,
    pub platform: String, // "ios", "android", "watchos" or "wearos"
    pub push_token: String,
    pub bundle_id: Option<String>,
    /// The token for ordinary (alert) notifications. On iOS this is the
    /// regular APNs device token, which is not the PushKit token in
    /// `push_token`; on Android the same FCM token serves both. `None` for an
    /// app that has not sent one. On Android an explicit empty value
    /// opts this registration out of ordinary alerts only.
    pub alert_token: Option<String>,
    /// The app can place a call itself when the PBX asks (`originate` at
    /// registration). Its REGISTER Contact then carries `+aria-refer`.
    pub originate: bool,
    /// The device's model as the app reported it ("Pixel 8 Pro"); validated by
    /// `validate::is_valid_device_label`. `None` for an app that has not sent one.
    pub device_model: Option<String>,
    /// The app's version as the app reported it ("1.4.2"); same validation.
    pub app_version: Option<String>,

    // SIP credentials (encrypted at rest in production)
    pub sip_username: String,
    pub sip_password: String,
    pub sip_domain: String,
    pub sip_registrar: Option<String>,
    pub sip_transport: String,
    pub sip_port: i64,
    pub sip_auth_username: Option<String>,
    pub sip_display_name: String,

    pub active: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub last_register_at: Option<DateTime<Utc>>,
}

impl DeviceRecord {
    pub fn sip_config(&self) -> SipAccountConfig {
        SipAccountConfig {
            username: self.sip_username.clone(),
            password: self.sip_password.clone(),
            domain: self.sip_domain.clone(),
            registrar: self.sip_registrar.clone(),
            transport: self.sip_transport.clone(),
            port: self.sip_port as u16,
            auth_username: self.sip_auth_username.clone(),
            display_name: self.sip_display_name.clone(),
            platform: self.platform.clone(),
            device_model: self.device_model.clone(),
            app_version: self.app_version.clone(),
            originate: self.originate,
        }
    }
}

impl Database {
    /// Open the database, bringing its schema up to date first.
    ///
    /// The schema steps run on one connection of their own, closed before the
    /// serving pool opens. sqlx prepares a statement against the schema its
    /// connection loaded earlier, and SQLite only notices another
    /// connection's `ALTER TABLE` when the statement runs: `SELECT *` then
    /// yields more columns than sqlx recorded and its worker panics. A serving
    /// connection opened after the last schema change cannot hold a stale
    /// schema, whatever columns a later release adds.
    pub async fn connect(url: &str) -> anyhow::Result<Self> {
        // Overwrite deleted rows: a call's row holds its SRTP keys.
        let options = SqliteConnectOptions::from_str(url)?.pragma("secure_delete", "ON");
        let schema_pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options.clone())
            .await?;
        // Before anything is written: the file holds SIP passwords.
        restrict_to_owner(options.get_filename());
        Self::migrate(&schema_pool).await?;
        schema_pool.close().await;

        let pool = SqlitePoolOptions::new()
            .max_connections(5)
            .connect_with(options)
            .await?;
        Ok(Self { pool })
    }

    /// Take the database for this process until the returned file is
    /// dropped. A second gateway on it would restore, and act on, the same
    /// calls and registrations.
    pub fn lock_exclusive(url: &str) -> anyhow::Result<Option<std::fs::File>> {
        let options = SqliteConnectOptions::from_str(url)?;
        let database = options.get_filename();
        if database.as_os_str() == ":memory:" {
            return Ok(None);
        }
        let mut path = database.as_os_str().to_owned();
        path.push(".lock");
        let file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
            .map_err(|e| anyhow::anyhow!("cannot open the database lock {path:?}: {e}"))?;
        file.try_lock()
            .map_err(|e| anyhow::anyhow!("another gateway is using {database:?}: {e}"))?;
        Ok(Some(file))
    }

    /// A private in-memory database (single connection, so it isn't lost).
    #[cfg(test)]
    pub async fn connect_in_memory() -> anyhow::Result<Self> {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .idle_timeout(None)
            .max_lifetime(None)
            .connect("sqlite::memory:")
            .await?;
        Self::migrate(&pool).await?;
        Ok(Self { pool })
    }

    async fn migrate(pool: &SqlitePool) -> anyhow::Result<()> {
        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS devices (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                platform TEXT NOT NULL CHECK(platform IN ('ios', 'android', 'watchos', 'wearos')),
                push_token TEXT NOT NULL,
                bundle_id TEXT,

                sip_username TEXT NOT NULL,
                sip_password TEXT NOT NULL,
                sip_domain TEXT NOT NULL,
                sip_registrar TEXT,
                sip_transport TEXT NOT NULL DEFAULT 'udp',
                sip_port INTEGER NOT NULL DEFAULT 5060,
                sip_auth_username TEXT,
                sip_display_name TEXT NOT NULL DEFAULT '',

                active BOOLEAN NOT NULL DEFAULT TRUE,
                created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                last_register_at TIMESTAMP
            )
            "#,
        )
        .execute(pool)
        .await?;

        // Added after the first release: an existing database has no column.
        let has_alert_token: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM pragma_table_info('devices') WHERE name = 'alert_token'",
        )
        .fetch_one(pool)
        .await?;
        if has_alert_token == 0 {
            sqlx::query("ALTER TABLE devices ADD COLUMN alert_token TEXT")
                .execute(pool)
                .await?;
        }

        // Added with originate-from-device: older apps stay unmarked.
        let has_originate: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM pragma_table_info('devices') WHERE name = 'originate'",
        )
        .fetch_one(pool)
        .await?;
        if has_originate == 0 {
            sqlx::query("ALTER TABLE devices ADD COLUMN originate BOOLEAN NOT NULL DEFAULT FALSE")
                .execute(pool)
                .await?;
        }

        // Added with the watch apps: a database created before them has a
        // CHECK that refuses `watchos` and `wearos`, and SQLite cannot alter a
        // CHECK in place, so the table is rebuilt once, keeping every row.
        let table_sql: String = sqlx::query_scalar(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'devices'",
        )
        .fetch_one(pool)
        .await?;
        if !table_sql.contains("'watchos'") {
            let mut tx = pool.begin().await?;
            for sql in [
                "ALTER TABLE devices RENAME TO devices_before_watch",
                "CREATE TABLE devices (
                    id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    platform TEXT NOT NULL CHECK(platform IN ('ios', 'android', 'watchos', 'wearos')),
                    push_token TEXT NOT NULL,
                    bundle_id TEXT,
                    sip_username TEXT NOT NULL,
                    sip_password TEXT NOT NULL,
                    sip_domain TEXT NOT NULL,
                    sip_registrar TEXT,
                    sip_transport TEXT NOT NULL DEFAULT 'udp',
                    sip_port INTEGER NOT NULL DEFAULT 5060,
                    sip_auth_username TEXT,
                    sip_display_name TEXT NOT NULL DEFAULT '',
                    active BOOLEAN NOT NULL DEFAULT TRUE,
                    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    last_register_at TIMESTAMP,
                    alert_token TEXT,
                    originate BOOLEAN NOT NULL DEFAULT FALSE
                )",
                "INSERT INTO devices (id, user_id, platform, push_token, bundle_id, sip_username,
                    sip_password, sip_domain, sip_registrar, sip_transport, sip_port,
                    sip_auth_username, sip_display_name, active, created_at, updated_at,
                    last_register_at, alert_token, originate)
                 SELECT id, user_id, platform, push_token, bundle_id, sip_username,
                    sip_password, sip_domain, sip_registrar, sip_transport, sip_port,
                    sip_auth_username, sip_display_name, active, created_at, updated_at,
                    last_register_at, alert_token, originate
                 FROM devices_before_watch",
                "DROP TABLE devices_before_watch",
            ] {
                sqlx::query(sql).execute(&mut *tx).await?;
            }
            tx.commit().await?;
        }

        // Added with the device model in the REGISTER's User-Agent; after the
        // rebuild above so it covers a rebuilt table as well. An existing row
        // has none until its app registers again.
        for (column, alter) in [
            (
                "device_model",
                "ALTER TABLE devices ADD COLUMN device_model TEXT",
            ),
            (
                "app_version",
                "ALTER TABLE devices ADD COLUMN app_version TEXT",
            ),
        ] {
            let present: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM pragma_table_info('devices') WHERE name = ?",
            )
            .bind(column)
            .fetch_one(pool)
            .await?;
            if present == 0 {
                sqlx::query(alter).execute(pool).await?;
            }
        }

        sqlx::query("CREATE INDEX IF NOT EXISTS idx_devices_user_id ON devices(user_id)")
            .execute(pool)
            .await?;

        sqlx::query(
            "CREATE TABLE IF NOT EXISTS active_calls (
                call_id TEXT PRIMARY KEY,
                data TEXT NOT NULL
            )",
        )
        .execute(pool)
        .await?;
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS ended_calls (
                token TEXT PRIMARY KEY,
                data TEXT NOT NULL,
                ended_at INTEGER NOT NULL
            )",
        )
        .execute(pool)
        .await?;

        Ok(())
    }

    pub async fn save_call(&self, call_id: &str, data: &str) -> anyhow::Result<()> {
        sqlx::query("INSERT OR REPLACE INTO active_calls (call_id, data) VALUES (?, ?)")
            .bind(call_id)
            .bind(data)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Every saved active call as `(call_id, data)`.
    pub async fn list_calls(&self) -> anyhow::Result<Vec<(String, String)>> {
        Ok(
            sqlx::query_as::<_, (String, String)>("SELECT call_id, data FROM active_calls")
                .fetch_all(&self.pool)
                .await?,
        )
    }

    /// In one transaction: remove `call_id`'s row, record each
    /// `(token, data, ended_at)` as ended, and forget those ended before
    /// `cutoff`.
    pub async fn end_call(
        &self,
        call_id: Option<&str>,
        ended: &[(&str, String, i64)],
        cutoff: i64,
    ) -> anyhow::Result<()> {
        let mut tx = self.pool.begin().await?;
        if let Some(call_id) = call_id {
            sqlx::query("DELETE FROM active_calls WHERE call_id = ?")
                .bind(call_id)
                .execute(&mut *tx)
                .await?;
        }
        for (token, data, ended_at) in ended {
            sqlx::query(
                "INSERT OR REPLACE INTO ended_calls (token, data, ended_at) VALUES (?, ?, ?)",
            )
            .bind(*token)
            .bind(data.as_str())
            .bind(*ended_at)
            .execute(&mut *tx)
            .await?;
        }
        sqlx::query("DELETE FROM ended_calls WHERE ended_at < ?")
            .bind(cutoff)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Calls that ended at or after `cutoff`, as `(token, data)`.
    pub async fn list_ended_calls(&self, cutoff: i64) -> anyhow::Result<Vec<(String, String)>> {
        Ok(sqlx::query_as::<_, (String, String)>(
            "SELECT token, data FROM ended_calls WHERE ended_at >= ?",
        )
        .bind(cutoff)
        .fetch_all(&self.pool)
        .await?)
    }

    /// Make every later query fail (tests).
    #[cfg(test)]
    pub async fn break_for_test(&self) {
        self.pool.close().await;
    }

    pub async fn upsert_device(&self, device: &DeviceRecord) -> anyhow::Result<()> {
        sqlx::query(
            r#"
            INSERT INTO devices (
                id, user_id, platform, push_token, bundle_id, alert_token, originate,
                sip_username, sip_password, sip_domain, sip_registrar,
                sip_transport, sip_port, sip_auth_username, sip_display_name,
                active, created_at, updated_at, device_model, app_version
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                push_token = excluded.push_token,
                alert_token = excluded.alert_token,
                originate = excluded.originate,
                sip_username = excluded.sip_username,
                sip_password = excluded.sip_password,
                sip_domain = excluded.sip_domain,
                sip_registrar = excluded.sip_registrar,
                sip_transport = excluded.sip_transport,
                sip_port = excluded.sip_port,
                sip_auth_username = excluded.sip_auth_username,
                sip_display_name = excluded.sip_display_name,
                active = excluded.active,
                updated_at = excluded.updated_at,
                device_model = COALESCE(excluded.device_model, devices.device_model),
                app_version = COALESCE(excluded.app_version, devices.app_version)
            "#,
        )
        .bind(&device.id)
        .bind(&device.user_id)
        .bind(&device.platform)
        .bind(&device.push_token)
        .bind(&device.bundle_id)
        .bind(&device.alert_token)
        .bind(device.originate)
        .bind(&device.sip_username)
        .bind(&device.sip_password)
        .bind(&device.sip_domain)
        .bind(&device.sip_registrar)
        .bind(&device.sip_transport)
        .bind(device.sip_port)
        .bind(&device.sip_auth_username)
        .bind(&device.sip_display_name)
        .bind(device.active)
        .bind(device.created_at)
        .bind(device.updated_at)
        .bind(&device.device_model)
        .bind(&device.app_version)
        .execute(&self.pool)
        .await?;

        Ok(())
    }

    pub async fn get_device(&self, id: &str) -> anyhow::Result<Option<DeviceRecord>> {
        Ok(
            sqlx::query_as::<_, DeviceRecord>("SELECT * FROM devices WHERE id = ?")
                .bind(id)
                .fetch_optional(&self.pool)
                .await?,
        )
    }

    /// The caller's most recently updated active device registered for this
    /// SIP account (`sip_username` exact, `sip_domain` case-insensitive).
    pub async fn find_active_device_for_account(
        &self,
        user_id: &str,
        sip_username: &str,
        sip_domain: &str,
    ) -> anyhow::Result<Option<DeviceRecord>> {
        Ok(sqlx::query_as::<_, DeviceRecord>(
            "SELECT * FROM devices \
             WHERE user_id = ? AND sip_username = ? AND sip_domain = ? COLLATE NOCASE \
               AND active = TRUE \
             ORDER BY updated_at DESC LIMIT 1",
        )
        .bind(user_id)
        .bind(sip_username)
        .bind(sip_domain)
        .fetch_optional(&self.pool)
        .await?)
    }

    /// Every active device. Errors, rather than returning fewer, when the rows
    /// read are not the rows counted: sqlx ends a result early, with no error,
    /// when its worker thread panics mid-read (a stale statement, a corrupt
    /// value), and the caller would take the short list for the whole table.
    pub async fn list_active_devices(&self) -> anyhow::Result<Vec<DeviceRecord>> {
        let devices =
            sqlx::query_as::<_, DeviceRecord>("SELECT * FROM devices WHERE active = TRUE")
                .fetch_all(&self.pool)
                .await?;
        let expected: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM devices WHERE active = TRUE")
            .fetch_one(&self.pool)
            .await?;
        if i64::try_from(devices.len()).ok() != Some(expected) {
            anyhow::bail!(
                "read {} of {} active devices: the read ended early",
                devices.len(),
                expected
            );
        }
        Ok(devices)
    }

    /// The user's active devices.
    pub async fn list_active_devices_for_user(
        &self,
        user_id: &str,
    ) -> anyhow::Result<Vec<DeviceRecord>> {
        Ok(sqlx::query_as::<_, DeviceRecord>(
            "SELECT * FROM devices WHERE user_id = ? AND active = TRUE ORDER BY created_at",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await?)
    }

    pub async fn deactivate_device(&self, id: &str) -> anyhow::Result<()> {
        sqlx::query(
            "UPDATE devices SET active = FALSE, updated_at = CURRENT_TIMESTAMP WHERE id = ?",
        )
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// `user_id`'s active devices of `platform`, narrowed to `push_token` when
    /// one is given (a device with no token is matched only by platform).
    pub async fn active_devices_matching(
        &self,
        user_id: &str,
        platform: &str,
        push_token: Option<&str>,
    ) -> anyhow::Result<Vec<String>> {
        Ok(sqlx::query_scalar(
            "SELECT id FROM devices WHERE user_id = ? AND platform = ? AND active = TRUE \
               AND (? IS NULL OR push_token = ?)",
        )
        .bind(user_id)
        .bind(platform)
        .bind(push_token)
        .bind(push_token)
        .fetch_all(&self.pool)
        .await?)
    }

    /// Update last_register_at timestamp for a device (heartbeat/keepalive).
    pub async fn touch_device(&self, id: &str) -> anyhow::Result<()> {
        sqlx::query("UPDATE devices SET last_register_at = CURRENT_TIMESTAMP, updated_at = CURRENT_TIMESTAMP WHERE id = ?")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// The id of `user_id`'s device with this push token, active or not: the
    /// phone's earlier registration, whose id (and so `+sip.instance`) a new
    /// registration keeps, so one phone is one device at the PBX however
    /// often its app starts.
    pub async fn device_id_for_token(
        &self,
        user_id: &str,
        push_token: &str,
    ) -> anyhow::Result<Option<String>> {
        if push_token.is_empty() {
            return Ok(None);
        }
        Ok(sqlx::query_scalar(
            "SELECT id FROM devices WHERE user_id = ? AND push_token = ? \
             ORDER BY updated_at DESC LIMIT 1",
        )
        .bind(user_id)
        .bind(push_token)
        .fetch_optional(&self.pool)
        .await?)
    }

    /// Deactivate `user_id`'s active devices with this push token, so one
    /// physical device isn't registered as several of the user's extensions.
    /// Other users' devices are never touched.
    pub async fn deactivate_user_devices_for_token(
        &self,
        user_id: &str,
        push_token: &str,
    ) -> anyhow::Result<Vec<String>> {
        if push_token.is_empty() {
            return Ok(Vec::new());
        }
        let ids: Vec<String> = sqlx::query_scalar(
            "UPDATE devices SET active = FALSE, updated_at = CURRENT_TIMESTAMP \
             WHERE user_id = ? AND push_token = ? AND active = TRUE RETURNING id",
        )
        .bind(user_id)
        .bind(push_token)
        .fetch_all(&self.pool)
        .await?;
        if !ids.is_empty() {
            tracing::info!(
                user = %user_id,
                deactivated = ids.len(),
                "deactivated old device registrations by push token"
            );
        }
        Ok(ids)
    }

    /// Deactivate `user_id`'s active devices for a SIP username. Called before
    /// registering a new device to prevent stale registrations. Other users'
    /// devices are never touched. A watch is its own device next to the
    /// extension's phone: `watch` limits the replacement to devices of the same
    /// kind, so registering a watch never retires the phone, nor the reverse.
    /// In the same way an app of `[push.apps]` (`other_apps`, by bundle id) and
    /// the main app are separate: only devices of the app `bundle_id` belongs
    /// to are replaced.
    pub async fn deactivate_user_devices_for_sip_user(
        &self,
        user_id: &str,
        sip_username: &str,
        watch: bool,
        bundle_id: Option<&str>,
        other_apps: &[String],
    ) -> anyhow::Result<Vec<String>> {
        // The listed app this device belongs to; '' is the main app, which is
        // every bundle id that is not listed, and none.
        let app = bundle_id
            .filter(|b| other_apps.iter().any(|a| a == b))
            .unwrap_or_default();
        let ids: Vec<String> = sqlx::query_scalar(
            "UPDATE devices SET active = FALSE, updated_at = CURRENT_TIMESTAMP \
             WHERE user_id = ? AND sip_username = ? AND active = TRUE \
               AND (platform IN ('watchos', 'wearos')) = ? \
               AND (CASE WHEN bundle_id IN (SELECT value FROM json_each(?)) \
                         THEN bundle_id ELSE '' END) = ? \
             RETURNING id",
        )
        .bind(user_id)
        .bind(sip_username)
        .bind(watch)
        .bind(serde_json::to_string(other_apps)?)
        .bind(app)
        .fetch_all(&self.pool)
        .await?;
        if !ids.is_empty() {
            tracing::info!(
                user = %user_id,
                sip_user = %sip_username,
                deactivated = ids.len(),
                "deactivated old device registrations"
            );
        }
        Ok(ids)
    }

    /// How many active devices of users other than `user_id` carry this push
    /// token.
    pub async fn count_other_users_devices_for_token(
        &self,
        user_id: &str,
        push_token: &str,
    ) -> anyhow::Result<i64> {
        if push_token.is_empty() {
            return Ok(0);
        }
        let (count,): (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM devices WHERE user_id <> ? AND push_token = ? AND active = TRUE",
        )
        .bind(user_id)
        .bind(push_token)
        .fetch_one(&self.pool)
        .await?;
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::sqlite::SqliteConnectOptions;
    use sqlx::{ConnectOptions, Connection};

    /// A database file as the build before `originate` left it: the original
    /// table plus `alert_token`, one active device in it.
    async fn old_database(path: &std::path::Path) {
        let mut conn = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(true)
            .connect()
            .await
            .unwrap();
        for sql in [
            "CREATE TABLE devices (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                platform TEXT NOT NULL CHECK(platform IN ('ios', 'android')),
                push_token TEXT NOT NULL,
                bundle_id TEXT,
                sip_username TEXT NOT NULL,
                sip_password TEXT NOT NULL,
                sip_domain TEXT NOT NULL,
                sip_registrar TEXT,
                sip_transport TEXT NOT NULL DEFAULT 'udp',
                sip_port INTEGER NOT NULL DEFAULT 5060,
                sip_auth_username TEXT,
                sip_display_name TEXT NOT NULL DEFAULT '',
                active BOOLEAN NOT NULL DEFAULT TRUE,
                created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                last_register_at TIMESTAMP
            )",
            "ALTER TABLE devices ADD COLUMN alert_token TEXT",
            "INSERT INTO devices (id, user_id, platform, push_token, sip_username, \
             sip_password, sip_domain) VALUES ('d1', 'u1', 'ios', 'tok', 'u', 'p', 'example.com')",
        ] {
            sqlx::query(sql).execute(&mut conn).await.unwrap();
        }
        conn.close().await.unwrap();
    }

    #[tokio::test]
    async fn first_start_after_a_column_was_added_reads_every_device() {
        let dir = std::env::temp_dir().join(format!("aria-pgw-addcol-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("gateway.db");
        let _ = std::fs::remove_file(&path);
        old_database(&path).await;

        // Exactly what main does: connect (which migrates), read the active devices.
        let db = Database::connect(&format!("sqlite:{}?mode=rwc", path.display()))
            .await
            .unwrap();
        let devices = db.list_active_devices().await.unwrap();

        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].id, "d1");
        assert!(!devices[0].originate);
        assert_eq!(devices[0].alert_token, None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A read cut short by sqlx is an error, never an empty list: the shape of
    /// the production failure, a connection that loaded the schema before
    /// another connection altered it.
    #[tokio::test]
    async fn a_read_that_ends_early_is_an_error_not_an_empty_list() {
        let dir = std::env::temp_dir().join(format!("aria-pgw-early-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("gateway.db");
        let _ = std::fs::remove_file(&path);
        old_database(&path).await;
        let url = format!("sqlite:{}?mode=rwc", path.display());

        // A serving connection that already knows the old schema.
        let stale = Database {
            pool: SqlitePoolOptions::new()
                .max_connections(1)
                .connect(&url)
                .await
                .unwrap(),
        };
        let _: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM devices")
            .fetch_one(&stale.pool)
            .await
            .unwrap();
        // Another connection adds the column.
        let other = SqlitePoolOptions::new().connect(&url).await.unwrap();
        Database::migrate(&other).await.unwrap();
        other.close().await;

        assert!(stale.list_active_devices().await.is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn an_old_table_is_rebuilt_to_accept_watch_platforms_and_keeps_its_rows() {
        let dir = std::env::temp_dir().join(format!("aria-pgw-watch-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("gateway.db");
        let _ = std::fs::remove_file(&path);
        old_database(&path).await;
        let url = format!("sqlite://{}", path.display());

        let db = Database::connect(&url).await.unwrap();
        let kept = db.list_active_devices().await.unwrap();
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].id, "d1");
        assert_eq!(kept[0].platform, "ios");
        let mut watch = kept[0].clone();
        watch.id = "w1".into();
        watch.platform = "watchos".into();
        db.upsert_device(&watch).await.unwrap();
        assert_eq!(db.list_active_devices().await.unwrap().len(), 2);
        let mut bad = kept[0].clone();
        bad.id = "x".into();
        bad.platform = "tablet".into();
        assert!(db.upsert_device(&bad).await.is_err());
        drop(db);
        // A second start finds the table already rebuilt.
        let db = Database::connect(&url).await.unwrap();
        assert_eq!(db.list_active_devices().await.unwrap().len(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
