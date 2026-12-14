"""Dual-engine database layer supporting Supabase PostgreSQL (DATABASE_URL) and local SQLite."""

import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4
from dotenv import load_dotenv

from security import hash_password

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")


def is_postgres() -> bool:
    url = os.getenv("DATABASE_URL", "").strip()
    return url.startswith("postgres://") or url.startswith("postgresql://")


def get_db_path() -> str:
    raw_path = os.getenv("DATABASE_PATH", "rentloop.db")
    p = Path(raw_path)
    if not p.is_absolute():
        p = BASE_DIR / p
    return str(p)


_PG_POOL = None


def _get_pg_pool():
    global _PG_POOL
    if _PG_POOL is None:
        from psycopg_pool import ConnectionPool
        from psycopg.rows import dict_row

        url = os.getenv("DATABASE_URL", "").strip()
        _PG_POOL = ConnectionPool(
            conninfo=url,
            min_size=1,
            max_size=int(os.getenv("DB_POOL_MAX", "10")),
            kwargs={"row_factory": dict_row, "connect_timeout": 10},
        )
    return _PG_POOL


class _PostgresConnectionWrapper:
    """Thin adapter exposing sqlite3-compatible execute/executemany/commit/close over psycopg."""

    def __init__(self, pg_conn, pool=None):
        self._conn = pg_conn
        self._pool = pool

    @staticmethod
    def _translate_sql(sql: str) -> str:
        # Translate SQLite ? placeholders and INSERT OR IGNORE to PostgreSQL equivalents
        out = sql.replace("?", "%s")
        if "INSERT OR IGNORE INTO" in out.upper():
            out = out.replace("INSERT OR IGNORE INTO", "INSERT INTO").replace(
                "insert or ignore into", "INSERT INTO"
            )
            if "ON CONFLICT" not in out.upper():
                out = out.rstrip().rstrip(";") + " ON CONFLICT DO NOTHING"
        return out

    def execute(self, sql: str, params=()):
        stripped = sql.strip().upper()
        if stripped == "BEGIN IMMEDIATE":
            return self._conn.execute("BEGIN TRANSACTION ISOLATION LEVEL SERIALIZABLE")
        if stripped in ("COMMIT", "ROLLBACK"):
            return self._conn.execute(stripped)
        return self._conn.execute(self._translate_sql(sql), tuple(params) if params else ())

    def executemany(self, sql: str, seq_of_params):
        translated = self._translate_sql(sql)
        with self._conn.cursor() as cur:
            cur.executemany(translated, [tuple(p) for p in seq_of_params])

    def commit(self):
        self._conn.commit()

    def rollback(self):
        self._conn.rollback()

    def close(self):
        if self._pool is not None:
            try:
                if not self._conn.autocommit:
                    self._conn.rollback()
                self._conn.autocommit = False
            except Exception:
                pass
            self._pool.putconn(self._conn)
        else:
            self._conn.close()


def get_connection(isolation_level: str | None = ""):
    if is_postgres():
        try:
            pool = _get_pg_pool()
            pg_conn = pool.getconn()
            pg_conn.autocommit = isolation_level is None
            return _PostgresConnectionWrapper(pg_conn, pool=pool)
        except ImportError:
            import psycopg
            from psycopg.rows import dict_row

            url = os.getenv("DATABASE_URL", "").strip()
            pg_conn = psycopg.connect(
                url,
                row_factory=dict_row,
                autocommit=(isolation_level is None),
                connect_timeout=10,
            )
            return _PostgresConnectionWrapper(pg_conn)

    conn = sqlite3.connect(
        get_db_path(),
        timeout=10.0,
        isolation_level=isolation_level,
        check_same_thread=False,
    )
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA busy_timeout = 5000;")
    conn.execute("PRAGMA synchronous = NORMAL;")
    conn.execute("PRAGMA temp_store = MEMORY;")
    conn.execute("PRAGMA cache_size = -16000;")
    return conn


def record_audit_log(
    conn,
    *,
    actor_id: str | None,
    action: str,
    resource_type: str,
    resource_id: str | None = None,
    outcome: str = "success",
    detail: str = "",
    request_id: str | None = None,
) -> None:
    conn.execute(
        """
        INSERT INTO audit_logs (
            id, actor_id, action, resource_type, resource_id,
            outcome, detail, request_id, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            f"aud-{uuid4().hex[:12]}",
            actor_id,
            action,
            resource_type,
            resource_id,
            outcome,
            detail[:500],
            request_id,
            datetime.now(timezone.utc).isoformat(),
        ),
    )


SCHEMA_STATEMENTS = [
    """
    CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        email TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        city TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT 'user',
        is_verified INTEGER NOT NULL DEFAULT 0,
        email_verified INTEGER NOT NULL DEFAULT 0,
        kyc_status TEXT NOT NULL DEFAULT 'none',
        kyc_note TEXT NOT NULL DEFAULT '',
        is_active INTEGER NOT NULL DEFAULT 1,
        token_version INTEGER NOT NULL DEFAULT 1,
        google_sub TEXT,
        created_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS items (
        id TEXT PRIMARY KEY,
        owner_id TEXT NOT NULL,
        title TEXT NOT NULL,
        category TEXT NOT NULL,
        price_per_day INTEGER NOT NULL,
        deposit INTEGER NOT NULL DEFAULT 0,
        area TEXT NOT NULL,
        city TEXT NOT NULL,
        lat REAL NOT NULL DEFAULT 12.9716,
        lng REAL NOT NULL DEFAULT 77.5946,
        distance_km REAL NOT NULL DEFAULT 1.5,
        rating REAL NOT NULL DEFAULT 5.0,
        reviews INTEGER NOT NULL DEFAULT 0,
        views_count INTEGER NOT NULL DEFAULT 0,
        description TEXT NOT NULL,
        image_url TEXT NOT NULL,
        badge TEXT NOT NULL DEFAULT 'Instant Rent',
        delivery_available INTEGER NOT NULL DEFAULT 0,
        delivery_fee INTEGER NOT NULL DEFAULT 0,
        is_available INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL,
        FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS bookings (
        id TEXT PRIMARY KEY,
        item_id TEXT NOT NULL,
        renter_id TEXT NOT NULL,
        start_date TEXT NOT NULL,
        end_date TEXT NOT NULL,
        total_price INTEGER NOT NULL,
        daily_rate_snapshot INTEGER NOT NULL DEFAULT 0,
        deposit_snapshot INTEGER NOT NULL DEFAULT 0,
        service_fee_snapshot INTEGER NOT NULL DEFAULT 0,
        delivery_mode TEXT NOT NULL DEFAULT 'pickup',
        delivery_fee_snapshot INTEGER NOT NULL DEFAULT 0,
        currency TEXT NOT NULL DEFAULT 'INR',
        status TEXT NOT NULL DEFAULT 'pending',
        pickup_otp TEXT NOT NULL DEFAULT '',
        return_otp TEXT NOT NULL DEFAULT '',
        pickup_verified_at TEXT,
        return_verified_at TEXT,
        handover_notes TEXT NOT NULL DEFAULT '',
        handover_photo_url TEXT NOT NULL DEFAULT '',
        return_notes TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        FOREIGN KEY (item_id) REFERENCES items(id) ON DELETE CASCADE,
        FOREIGN KEY (renter_id) REFERENCES users(id) ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS wishlist (
        user_id TEXT NOT NULL,
        item_id TEXT NOT NULL,
        PRIMARY KEY (user_id, item_id),
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
        FOREIGN KEY (item_id) REFERENCES items(id) ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS item_images (
        id TEXT PRIMARY KEY,
        item_id TEXT NOT NULL,
        image_url TEXT NOT NULL,
        sort_order INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        FOREIGN KEY (item_id) REFERENCES items(id) ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS conversations (
        id TEXT PRIMARY KEY,
        item_id TEXT NOT NULL,
        renter_id TEXT NOT NULL,
        owner_id TEXT NOT NULL,
        created_at TEXT NOT NULL,
        UNIQUE(item_id, renter_id),
        FOREIGN KEY (item_id) REFERENCES items(id) ON DELETE CASCADE,
        FOREIGN KEY (renter_id) REFERENCES users(id) ON DELETE CASCADE,
        FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS messages (
        id TEXT PRIMARY KEY,
        conversation_id TEXT NOT NULL,
        sender_id TEXT NOT NULL,
        body TEXT NOT NULL,
        is_read INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        FOREIGN KEY (conversation_id) REFERENCES conversations(id) ON DELETE CASCADE,
        FOREIGN KEY (sender_id) REFERENCES users(id) ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS reviews (
        id TEXT PRIMARY KEY,
        booking_id TEXT UNIQUE NOT NULL,
        item_id TEXT NOT NULL,
        reviewer_id TEXT NOT NULL,
        rating INTEGER NOT NULL CHECK(rating >= 1 AND rating <= 5),
        comment TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (booking_id) REFERENCES bookings(id) ON DELETE CASCADE,
        FOREIGN KEY (item_id) REFERENCES items(id) ON DELETE CASCADE,
        FOREIGN KEY (reviewer_id) REFERENCES users(id) ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS payments (
        id TEXT PRIMARY KEY,
        booking_id TEXT UNIQUE NOT NULL,
        payer_id TEXT NOT NULL,
        rental_amount INTEGER NOT NULL,
        deposit_amount INTEGER NOT NULL,
        service_fee INTEGER NOT NULL,
        total_charged INTEGER NOT NULL,
        payment_method TEXT NOT NULL,
        payment_status TEXT NOT NULL DEFAULT 'captured',
        refunded_amount INTEGER NOT NULL DEFAULT 0,
        deducted_amount INTEGER NOT NULL DEFAULT 0,
        deduction_reason TEXT NOT NULL DEFAULT '',
        dispute_status TEXT NOT NULL DEFAULT 'none',
        dispute_reason TEXT NOT NULL DEFAULT '',
        provider_ref TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (booking_id) REFERENCES bookings(id) ON DELETE CASCADE,
        FOREIGN KEY (payer_id) REFERENCES users(id) ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS revoked_tokens (
        jti TEXT PRIMARY KEY,
        expires_at INTEGER NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS idempotency_keys (
        user_id TEXT NOT NULL,
        operation TEXT NOT NULL,
        idem_key TEXT NOT NULL,
        request_hash TEXT NOT NULL,
        status_code INTEGER NOT NULL,
        response_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        PRIMARY KEY (user_id, operation, idem_key)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS audit_logs (
        id TEXT PRIMARY KEY,
        actor_id TEXT,
        action TEXT NOT NULL,
        resource_type TEXT NOT NULL,
        resource_id TEXT,
        outcome TEXT NOT NULL,
        detail TEXT,
        request_id TEXT,
        created_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS notifications (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        type TEXT NOT NULL,
        title TEXT NOT NULL,
        body TEXT NOT NULL,
        is_read INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS auth_tokens (
        token_hash TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        purpose TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        used_at TEXT,
        created_at TEXT NOT NULL,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS reports (
        id TEXT PRIMARY KEY,
        reporter_id TEXT NOT NULL,
        target_type TEXT NOT NULL,
        target_id TEXT NOT NULL,
        reason TEXT NOT NULL,
        details TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL DEFAULT 'open',
        created_at TEXT NOT NULL,
        FOREIGN KEY (reporter_id) REFERENCES users(id) ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS blocked_users (
        blocker_id TEXT NOT NULL,
        blocked_id TEXT NOT NULL,
        created_at TEXT NOT NULL,
        PRIMARY KEY (blocker_id, blocked_id),
        FOREIGN KEY (blocker_id) REFERENCES users(id) ON DELETE CASCADE,
        FOREIGN KEY (blocked_id) REFERENCES users(id) ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS offers (
        id TEXT PRIMARY KEY,
        conversation_id TEXT NOT NULL,
        item_id TEXT NOT NULL,
        renter_id TEXT NOT NULL,
        owner_id TEXT NOT NULL,
        proposed_price_per_day INTEGER NOT NULL,
        start_date TEXT NOT NULL,
        end_date TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'pending',
        counter_price INTEGER,
        booking_id TEXT,
        created_at TEXT NOT NULL,
        FOREIGN KEY (conversation_id) REFERENCES conversations(id) ON DELETE CASCADE,
        FOREIGN KEY (item_id) REFERENCES items(id) ON DELETE CASCADE,
        FOREIGN KEY (renter_id) REFERENCES users(id) ON DELETE CASCADE,
        FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS saved_searches (
        id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        query TEXT NOT NULL DEFAULT '',
        category TEXT NOT NULL DEFAULT 'all',
        max_price INTEGER,
        max_distance_km REAL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_items_category ON items(category)",
    "CREATE INDEX IF NOT EXISTS idx_items_city ON items(city)",
    "CREATE INDEX IF NOT EXISTS idx_items_avail_cat_city_price ON items(is_available, category, city, price_per_day)",
    "CREATE INDEX IF NOT EXISTS idx_items_owner_created ON items(owner_id, created_at)",
    "CREATE INDEX IF NOT EXISTS idx_bookings_item_dates ON bookings(item_id, start_date, end_date)",
    "CREATE INDEX IF NOT EXISTS idx_bookings_renter_created ON bookings(renter_id, created_at)",
    "CREATE INDEX IF NOT EXISTS idx_item_images_item ON item_images(item_id, sort_order)",
    "CREATE INDEX IF NOT EXISTS idx_conv_renter ON conversations(renter_id)",
    "CREATE INDEX IF NOT EXISTS idx_conv_owner ON conversations(owner_id)",
    "CREATE INDEX IF NOT EXISTS idx_msg_conv_created ON messages(conversation_id, created_at)",
    "CREATE INDEX IF NOT EXISTS idx_msg_unread ON messages(conversation_id, sender_id, is_read)",
    "CREATE INDEX IF NOT EXISTS idx_reviews_item ON reviews(item_id, created_at)",
    "CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at)",
    "CREATE INDEX IF NOT EXISTS idx_notif_user_created ON notifications(user_id, created_at)",
    "CREATE INDEX IF NOT EXISTS idx_reports_status ON reports(status, created_at)",
]


def init_db() -> None:
    conn = get_connection()
    try:
        for stmt in SCHEMA_STATEMENTS:
            conn.execute(stmt)

        if is_postgres():
            # Idempotent Postgres column migrations for existing Supabase deployments
            pg_migrations = [
                "ALTER TABLE users ADD COLUMN IF NOT EXISTS role TEXT NOT NULL DEFAULT 'user'",
                "ALTER TABLE users ADD COLUMN IF NOT EXISTS email_verified INTEGER NOT NULL DEFAULT 0",
                "ALTER TABLE users ADD COLUMN IF NOT EXISTS kyc_status TEXT NOT NULL DEFAULT 'none'",
                "ALTER TABLE users ADD COLUMN IF NOT EXISTS kyc_note TEXT NOT NULL DEFAULT ''",
                "ALTER TABLE users ADD COLUMN IF NOT EXISTS is_active INTEGER NOT NULL DEFAULT 1",
                "ALTER TABLE users ADD COLUMN IF NOT EXISTS token_version INTEGER NOT NULL DEFAULT 1",
                "ALTER TABLE users ADD COLUMN IF NOT EXISTS google_sub TEXT",
                "ALTER TABLE items ADD COLUMN IF NOT EXISTS lat REAL NOT NULL DEFAULT 12.9716",
                "ALTER TABLE items ADD COLUMN IF NOT EXISTS lng REAL NOT NULL DEFAULT 77.5946",
                "ALTER TABLE items ADD COLUMN IF NOT EXISTS views_count INTEGER NOT NULL DEFAULT 0",
                "ALTER TABLE items ADD COLUMN IF NOT EXISTS delivery_available INTEGER NOT NULL DEFAULT 0",
                "ALTER TABLE items ADD COLUMN IF NOT EXISTS delivery_fee INTEGER NOT NULL DEFAULT 0",
                "ALTER TABLE bookings ADD COLUMN IF NOT EXISTS daily_rate_snapshot INTEGER NOT NULL DEFAULT 0",
                "ALTER TABLE bookings ADD COLUMN IF NOT EXISTS deposit_snapshot INTEGER NOT NULL DEFAULT 0",
                "ALTER TABLE bookings ADD COLUMN IF NOT EXISTS service_fee_snapshot INTEGER NOT NULL DEFAULT 0",
                "ALTER TABLE bookings ADD COLUMN IF NOT EXISTS delivery_mode TEXT NOT NULL DEFAULT 'pickup'",
                "ALTER TABLE bookings ADD COLUMN IF NOT EXISTS delivery_fee_snapshot INTEGER NOT NULL DEFAULT 0",
                "ALTER TABLE bookings ADD COLUMN IF NOT EXISTS currency TEXT NOT NULL DEFAULT 'INR'",
                "ALTER TABLE bookings ADD COLUMN IF NOT EXISTS pickup_otp TEXT NOT NULL DEFAULT ''",
                "ALTER TABLE bookings ADD COLUMN IF NOT EXISTS return_otp TEXT NOT NULL DEFAULT ''",
                "ALTER TABLE bookings ADD COLUMN IF NOT EXISTS pickup_verified_at TEXT",
                "ALTER TABLE bookings ADD COLUMN IF NOT EXISTS return_verified_at TEXT",
                "ALTER TABLE bookings ADD COLUMN IF NOT EXISTS handover_notes TEXT NOT NULL DEFAULT ''",
                "ALTER TABLE bookings ADD COLUMN IF NOT EXISTS handover_photo_url TEXT NOT NULL DEFAULT ''",
                "ALTER TABLE bookings ADD COLUMN IF NOT EXISTS return_notes TEXT NOT NULL DEFAULT ''",
                "ALTER TABLE payments ADD COLUMN IF NOT EXISTS refunded_amount INTEGER NOT NULL DEFAULT 0",
                "ALTER TABLE payments ADD COLUMN IF NOT EXISTS deducted_amount INTEGER NOT NULL DEFAULT 0",
                "ALTER TABLE payments ADD COLUMN IF NOT EXISTS deduction_reason TEXT NOT NULL DEFAULT ''",
                "ALTER TABLE payments ADD COLUMN IF NOT EXISTS dispute_status TEXT NOT NULL DEFAULT 'none'",
                "ALTER TABLE payments ADD COLUMN IF NOT EXISTS dispute_reason TEXT NOT NULL DEFAULT ''",
            ]
            for mig in pg_migrations:
                conn.execute(mig)
        else:
            conn.execute("PRAGMA journal_mode = WAL;")
            # Safe additive migrations for existing local SQLite DBs
            user_cols = {
                r["name"] for r in conn.execute("PRAGMA table_info(users)").fetchall()
            }
            if "is_active" not in user_cols:
                conn.execute("ALTER TABLE users ADD COLUMN is_active INTEGER NOT NULL DEFAULT 1")
            if "token_version" not in user_cols:
                conn.execute("ALTER TABLE users ADD COLUMN token_version INTEGER NOT NULL DEFAULT 1")
            if "google_sub" not in user_cols:
                conn.execute("ALTER TABLE users ADD COLUMN google_sub TEXT")
            if "role" not in user_cols:
                conn.execute("ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'user'")
            if "email_verified" not in user_cols:
                conn.execute("ALTER TABLE users ADD COLUMN email_verified INTEGER NOT NULL DEFAULT 0")
            if "kyc_status" not in user_cols:
                conn.execute("ALTER TABLE users ADD COLUMN kyc_status TEXT NOT NULL DEFAULT 'none'")
            if "kyc_note" not in user_cols:
                conn.execute("ALTER TABLE users ADD COLUMN kyc_note TEXT NOT NULL DEFAULT ''")

            booking_cols = {
                r["name"] for r in conn.execute("PRAGMA table_info(bookings)").fetchall()
            }
            if "daily_rate_snapshot" not in booking_cols:
                conn.execute("ALTER TABLE bookings ADD COLUMN daily_rate_snapshot INTEGER NOT NULL DEFAULT 0")
            if "deposit_snapshot" not in booking_cols:
                conn.execute("ALTER TABLE bookings ADD COLUMN deposit_snapshot INTEGER NOT NULL DEFAULT 0")
            if "service_fee_snapshot" not in booking_cols:
                conn.execute("ALTER TABLE bookings ADD COLUMN service_fee_snapshot INTEGER NOT NULL DEFAULT 0")
            if "currency" not in booking_cols:
                conn.execute("ALTER TABLE bookings ADD COLUMN currency TEXT NOT NULL DEFAULT 'INR'")
            if "handover_notes" not in booking_cols:
                conn.execute("ALTER TABLE bookings ADD COLUMN handover_notes TEXT NOT NULL DEFAULT ''")
            if "handover_photo_url" not in booking_cols:
                conn.execute("ALTER TABLE bookings ADD COLUMN handover_photo_url TEXT NOT NULL DEFAULT ''")
            if "return_notes" not in booking_cols:
                conn.execute("ALTER TABLE bookings ADD COLUMN return_notes TEXT NOT NULL DEFAULT ''")
            if "pickup_otp" not in booking_cols:
                conn.execute("ALTER TABLE bookings ADD COLUMN pickup_otp TEXT NOT NULL DEFAULT ''")
            if "return_otp" not in booking_cols:
                conn.execute("ALTER TABLE bookings ADD COLUMN return_otp TEXT NOT NULL DEFAULT ''")
            if "pickup_verified_at" not in booking_cols:
                conn.execute("ALTER TABLE bookings ADD COLUMN pickup_verified_at TEXT")
            if "return_verified_at" not in booking_cols:
                conn.execute("ALTER TABLE bookings ADD COLUMN return_verified_at TEXT")
            if "delivery_mode" not in booking_cols:
                conn.execute("ALTER TABLE bookings ADD COLUMN delivery_mode TEXT NOT NULL DEFAULT 'pickup'")
            if "delivery_fee_snapshot" not in booking_cols:
                conn.execute("ALTER TABLE bookings ADD COLUMN delivery_fee_snapshot INTEGER NOT NULL DEFAULT 0")

            payment_cols = {
                r["name"] for r in conn.execute("PRAGMA table_info(payments)").fetchall()
            }
            if "refunded_amount" not in payment_cols:
                conn.execute("ALTER TABLE payments ADD COLUMN refunded_amount INTEGER NOT NULL DEFAULT 0")
            if "deducted_amount" not in payment_cols:
                conn.execute("ALTER TABLE payments ADD COLUMN deducted_amount INTEGER NOT NULL DEFAULT 0")
            if "deduction_reason" not in payment_cols:
                conn.execute("ALTER TABLE payments ADD COLUMN deduction_reason TEXT NOT NULL DEFAULT ''")
            if "dispute_status" not in payment_cols:
                conn.execute("ALTER TABLE payments ADD COLUMN dispute_status TEXT NOT NULL DEFAULT 'none'")
            if "dispute_reason" not in payment_cols:
                conn.execute("ALTER TABLE payments ADD COLUMN dispute_reason TEXT NOT NULL DEFAULT ''")

            item_cols = {
                r["name"] for r in conn.execute("PRAGMA table_info(items)").fetchall()
            }
            if "lat" not in item_cols:
                conn.execute("ALTER TABLE items ADD COLUMN lat REAL NOT NULL DEFAULT 12.9716")
            if "lng" not in item_cols:
                conn.execute("ALTER TABLE items ADD COLUMN lng REAL NOT NULL DEFAULT 77.5946")
            if "views_count" not in item_cols:
                conn.execute("ALTER TABLE items ADD COLUMN views_count INTEGER NOT NULL DEFAULT 0")
            if "delivery_available" not in item_cols:
                conn.execute("ALTER TABLE items ADD COLUMN delivery_available INTEGER NOT NULL DEFAULT 0")
            if "delivery_fee" not in item_cols:
                conn.execute("ALTER TABLE items ADD COLUMN delivery_fee INTEGER NOT NULL DEFAULT 0")

            # Enable doorstep delivery on a few seeded items for testing
            conn.execute(
                "UPDATE items SET delivery_available = 1, delivery_fee = 150 WHERE id IN ('item-1', 'item-3', 'item-5', 'item-6') AND delivery_available = 0"
            )

        coord_map = {
            "item-1": (12.9784, 77.6408),
            "item-2": (12.9352, 77.6245),
            "item-3": (12.9121, 77.6446),
            "item-4": (12.9698, 77.7500),
            "item-5": (13.0068, 77.5813),
            "item-6": (12.9308, 77.5838),
            "item-7": (12.9756, 77.6066),
            "item-8": (13.0031, 77.5643),
        }
        for item_id, (lat, lng) in coord_map.items():
            conn.execute(
                "UPDATE items SET lat = ?, lng = ? WHERE id = ? AND lat = 12.9716",
                (lat, lng, item_id),
            )
        conn.commit()
    finally:
        conn.close()


def seed_db() -> None:
    # Optional production-safe admin bootstrap via environment variables only
    boot_email = os.getenv("BOOTSTRAP_ADMIN_EMAIL", "").strip().lower()
    boot_pw = os.getenv("BOOTSTRAP_ADMIN_PASSWORD", "").strip()
    if boot_email and len(boot_pw) >= 12:
        conn = get_connection()
        try:
            exists = conn.execute(
                "SELECT id FROM users WHERE LOWER(email) = ?", (boot_email,)
            ).fetchone()
            if not exists:
                conn.execute(
                    """
                    INSERT INTO users (
                        id, name, email, password_hash, city, role,
                        is_verified, email_verified, kyc_status, created_at
                    ) VALUES (?, 'RentLoop Admin', ?, ?, 'Bengaluru, IN', 'admin', 1, 1, 'verified', ?)
                    """,
                    (
                        f"user-adm-{uuid4().hex[:8]}",
                        boot_email,
                        hash_password(boot_pw),
                        datetime.now(timezone.utc).isoformat(),
                    ),
                )
                conn.commit()
        finally:
            conn.close()

    is_prod_env = os.getenv("APP_ENV", "development").lower() == "production"
    allow_demo_seed = os.getenv("SEED_DEMO_DATA", "").strip().lower() == "true"
    if is_prod_env and not allow_demo_seed:
        return

    conn = get_connection()
    try:
        now = datetime.now(timezone.utc).isoformat()
        # Seed local development admin account (never in production)
        if not is_prod_env:
            admin_exists = conn.execute(
                "SELECT id FROM users WHERE LOWER(email) = 'admin@rentloop.app'"
            ).fetchone()
            if not admin_exists:
                conn.execute(
                    """
                    INSERT OR IGNORE INTO users (
                        id, name, email, password_hash, city, role,
                        is_verified, email_verified, kyc_status, created_at
                    ) VALUES (?, ?, ?, ?, ?, 'admin', 1, 1, 'verified', ?)
                    """,
                    (
                        "user-admin",
                        "RentLoop Admin",
                        "admin@rentloop.app",
                        hash_password("AdminLoop@2026"),
                        "Bengaluru, IN",
                        now,
                    ),
                )
                conn.commit()

        count = conn.execute("SELECT COUNT(*) AS cnt FROM items").fetchone()["cnt"]
        if count > 0:
            return

        import secrets as _secrets

        demo_pw_hash = hash_password(
            _secrets.token_urlsafe(32) if is_prod_env else "RentLoop@2026"
        )

        seed_users = [
            ("user-rohan", "Rohan Mehta", "rohan@rentloop.local", demo_pw_hash, "Bengaluru, IN", 1, now),
            ("user-vikram", "Vikram Nair", "vikram@rentloop.local", demo_pw_hash, "Bengaluru, IN", 1, now),
            ("user-ananya", "Ananya Rao", "ananya@rentloop.local", demo_pw_hash, "Bengaluru, IN", 1, now),
            ("user-kabir", "Kabir Sharma", "kabir@rentloop.local", demo_pw_hash, "Bengaluru, IN", 1, now),
            ("user-siddharth", "Siddharth Iyer", "siddharth@rentloop.local", demo_pw_hash, "Bengaluru, IN", 1, now),
            ("user-mahesh", "Mahesh Gowda", "mahesh@rentloop.local", demo_pw_hash, "Bengaluru, IN", 0, now),
            ("user-neha", "Neha Kulkarni", "neha@rentloop.local", demo_pw_hash, "Bengaluru, IN", 1, now),
            ("user-aarav", "Aarav Menon", "aarav@rentloop.local", demo_pw_hash, "Bengaluru, IN", 1, now),
        ]

        conn.executemany(
            """
            INSERT OR IGNORE INTO users (id, name, email, password_hash, city, is_verified, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            seed_users,
        )

        seed_items = [
            (
                "item-1", "user-rohan", "Sony A7 IV Camera Kit", "cameras", 1450, 5000,
                "Indiranagar", "Bengaluru, IN", 12.9784, 77.6408, 1.8, 4.9, 42,
                "Full-frame 33MP mirrorless camera paired with Sony FE 24-70mm f/2.8 GM lens, 2 batteries, dual charger, and 128GB CFexpress card. Ideal for weddings, commercial shoots, and travel films.",
                "https://images.unsplash.com/photo-1516035069371-29a1b244cc32?auto=format&fit=crop&w=800&q=80",
                "Instant Rent", 1, now,
            ),
            (
                "item-2", "user-vikram", "Royal Enfield Himalayan", "vehicles", 1200, 3000,
                "Koramangala", "Bengaluru, IN", 12.9352, 77.6245, 3.2, 4.8, 67,
                "Well-maintained 411cc adventure tourer with dual-channel ABS, phone mount, USB charger, and two ECE-certified helmets included. Ready for weekend highway or trail rides.",
                "https://images.unsplash.com/photo-1558981403-c5f9899a28bc?auto=format&fit=crop&w=800&q=80",
                "Instant Rent", 1, now,
            ),
            (
                "item-3", "user-ananya", "Herman Miller Aeron Chair", "furniture", 450, 2500,
                "HSR Layout", "Bengaluru, IN", 12.9121, 77.6446, 2.5, 4.9, 31,
                "Size B ergonomic mesh office chair with PostureFit SL lumbar support and fully adjustable 4D armrests. Perfect for remote work sprints or home office setups.",
                "https://images.unsplash.com/photo-1580480055273-228ff5388ef8?auto=format&fit=crop&w=800&q=80",
                "Instant Rent", 1, now,
            ),
            (
                "item-4", "user-kabir", "DJI Mavic 3 Pro Drone", "cameras", 2200, 8000,
                "Whitefield", "Bengaluru, IN", 12.9698, 77.7500, 6.4, 5.0, 19,
                "Triple-camera Hasselblad flagship drone with DJI RC Pro controller, 3 intelligent flight batteries (up to 43 min each), ND filter set, and hard-shell carrying case.",
                "https://images.unsplash.com/photo-1473968512647-3e447244af8f?auto=format&fit=crop&w=800&q=80",
                "Instant Rent", 1, now,
            ),
            (
                "item-5", "user-siddharth", "MacBook Pro M3 Max", "electronics", 1800, 7500,
                "Sadashivanagar", "Bengaluru, IN", 13.0068, 77.5813, 4.1, 4.9, 28,
                '16" Liquid Retina XDR display, Apple M3 Max chip, 36GB unified memory, 1TB SSD. Pre-configured clean guest profile for video editing, 3D rendering, or dev hackathons.',
                "https://images.unsplash.com/photo-1517336714731-489689fd1ca8?auto=format&fit=crop&w=800&q=80",
                "Instant Rent", 1, now,
            ),
            (
                "item-6", "user-mahesh", "Bosch Rotary Hammer Drill", "tools", 350, 1000,
                "Jayanagar", "Bengaluru, IN", 12.9308, 77.5838, 3.7, 4.7, 54,
                "Heavy-duty 800W SDS-Plus rotary hammer drill with masonry drill bit set (6mm-16mm), chisel attachment, and depth gauge inside original Bosch carrying case.",
                "https://images.unsplash.com/photo-1504148455328-c376907d081c?auto=format&fit=crop&w=800&q=80",
                "Available", 1, now,
            ),
            (
                "item-7", "user-neha", "2BHK Furnished Studio", "properties", 1900, 4000,
                "MG Road", "Bengaluru, IN", 12.9756, 77.6066, 2.1, 4.8, 23,
                "Sunlit, fully furnished modern apartment 4 mins from MG Road Metro. Includes 300 Mbps fiber Wi-Fi, smart TV, full kitchen, AC, and dedicated work desk.",
                "https://images.unsplash.com/photo-1522708323590-d24dbb6b0267?auto=format&fit=crop&w=800&q=80",
                "Instant Rent", 1, now,
            ),
            (
                "item-8", "user-aarav", "Trek Mountain Bike", "sports", 550, 1500,
                "Malleshwaram", "Bengaluru, IN", 13.0031, 77.5643, 5.0, 4.9, 38,
                "Trek Marlin 7 Gen 3 aluminum frame MTB with RockShox suspension fork, hydraulic disc brakes, and Shimano Deore 10-speed drivetrain. Helmet and lock included.",
                "https://images.unsplash.com/photo-1532298229144-0ec0c57515c7?auto=format&fit=crop&w=800&q=80",
                "Available", 1, now,
            ),
        ]

        conn.executemany(
            """
            INSERT INTO items (
                id, owner_id, title, category, price_per_day, deposit,
                area, city, lat, lng, distance_km, rating, reviews, description,
                image_url, badge, is_available, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            seed_items,
        )
        conn.execute(
            "UPDATE items SET delivery_available = 1, delivery_fee = 150 WHERE id IN ('item-1', 'item-3', 'item-5', 'item-6')"
        )
        conn.commit()
    finally:
        conn.close()
