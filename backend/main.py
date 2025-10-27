


from flask import Flask, request, jsonify
from flask_cors import CORS
import os
import jwt
import pymysql
from dotenv import load_dotenv
from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps
import boto3
from botocore.client import Config as BotoConfig
from werkzeug.utils import secure_filename
import uuid

# Images
from io import BytesIO
from PIL import Image, ImageOps, ImageDraw, ImageFont
from decimal import Decimal, InvalidOperation
from datetime import datetime as dt, timedelta, timezone

load_dotenv()

# ================== CONFIG ==================
DB_HOST = os.getenv("DB_HOST", "localhost")
DB_USER = os.getenv("DB_USER", "root")
DB_PASSWORD = os.getenv("DB_PASSWORD", "")
DB_NAME = os.getenv("DB_NAME", "photo_auction")
JWT_SECRET = os.getenv("JWT_SECRET", "supersecret-change-me")
JWT_ALG = "HS256"

# how many images allowed per post
MAX_IMAGES_PER_POST = 10

# how many bids per user per post
MAX_BIDS_PER_USER_PER_POST = 20




import os

config = {
    "aws": {
        "access_key_id":     os.getenv("AWS_ACCESS_KEY_ID"),  
        "secret_access_key": os.getenv("AWS_SECRET_ACCESS_KEY"),
        "region":            os.getenv("AWS_REGION"),
        "bucket":            os.getenv("AWS_BUCKET_NAME"),
        "folder":            os.getenv("AWS_S3_FOLDER")
    }
}
S3_BUCKET = config["aws"]["bucket"]
S3_REGION = config["aws"]["region"]
S3_FOLDER = config["aws"]["folder"]

s3 = boto3.client(
    "s3",
    aws_access_key_id=config["aws"]["access_key_id"],
    aws_secret_access_key=config["aws"]["secret_access_key"],
    region_name=S3_REGION,
    config=BotoConfig(signature_version="s3v4"),
)

app = Flask(__name__)
CORS(app)

# ================== DB ==================
def get_db():
    return pymysql.connect(
        host=DB_HOST,
        user=DB_USER,
        password=DB_PASSWORD,
        database=DB_NAME,
        charset="utf8mb4",
        cursorclass=pymysql.cursors.DictCursor,
        autocommit=True
    )

# ================== HELPERS ==================
def get_client_ip(req: request) -> str:
    xff = req.headers.get("X-Forwarded-For")
    if xff:
        return xff.split(",")[0].strip()
    return req.headers.get("X-Real-IP") or req.remote_addr or ""

def auth_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        auth = request.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return jsonify({"error": "Unauthorized"}), 401
        token = auth.split(" ", 1)[1]
        try:
            payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALG])
            request.user_id_int = payload["id"]
            request.user_role = payload["role"]
        except jwt.ExpiredSignatureError:
            return jsonify({"error": "Token expired"}), 401
        except jwt.InvalidTokenError:
            return jsonify({"error": "Invalid token"}), 401
        return f(*args, **kwargs)
    return wrapper

def admin_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if getattr(request, "user_role", None) != "admin":
            return jsonify({"error": "Admin privileges required"}), 403
        return f(*args, **kwargs)
    return wrapper

# ---------- Global settings helpers ----------
BIDDING_SETTING_KEY = "bidding_enabled"

def get_setting(key: str, default: str = "") -> str:
    try:
        conn = get_db()
        with conn.cursor() as cur:
            cur.execute("SELECT `value` FROM system_settings WHERE `key`=%s", (key,))
            row = cur.fetchone()
            return (row["value"] if row else default)
    except Exception:
        return default

def set_setting(key: str, value: str) -> None:
    conn = get_db()
    with conn.cursor() as cur:
        cur.execute("""
            INSERT INTO system_settings (`key`,`value`)
            VALUES (%s,%s)
            ON DUPLICATE KEY UPDATE `value`=VALUES(`value`)
        """, (key, value))

def is_bidding_enabled() -> bool:
    return get_setting(BIDDING_SETTING_KEY, "1") == "1"

# ================== ROUTES: AUTH ==================
@app.route("/api/health", methods=["GET"])
def health():
    return jsonify({"ok": True}), 200

@app.route("/api/register", methods=["POST"])
def register():
    """
    Registers a user with is_active=0 by default. role='customer'.
    """
    data = request.get_json(silent=True) or {}

    email = (data.get("email") or "").strip().lower()
    password = (data.get("password") or "").strip()
    full_name = (data.get("full_name") or "").strip()
    contact_number = (data.get("contact_number") or "").strip()

    extension   = (data.get("extension") or "").strip() or None
    address     = (data.get("address") or "").strip() or None
    department  = (data.get("department") or "").strip() or None
    designation = (data.get("designation") or "").strip() or None
    subsidiary  = (data.get("subsidiary") or "").strip() or None
    emp_no      = (data.get("emp_no") or "").strip() or None

    if not email or not password or not full_name or not contact_number:
        return jsonify({"error": "email, password, full_name, contact_number are required"}), 400

    pw_hash = generate_password_hash(password)
    client_ip = get_client_ip(request)

    try:
        conn = get_db()
        with conn.cursor() as cur:
            cur.execute("SELECT id FROM users WHERE email=%s", (email,))
            if cur.fetchone():
                return jsonify({"error": "Email already registered"}), 409

            cur.execute("""
                INSERT INTO users
                    (email, password_hash, role, full_name, contact_number,
                     extension, address, department, designation, subsidiary, emp_no,
                     last_login_ip, is_active)
                VALUES
                    (%s, %s, %s, %s, %s,
                     %s, %s, %s, %s, %s, %s,
                     %s, 0)
            """, (email, pw_hash, 'customer', full_name, contact_number,
                  extension, address, department, designation, subsidiary, emp_no,
                  client_ip))

            new_id = cur.lastrowid
            new_user_id = f"ASE{new_id:04d}"
            cur.execute("UPDATE users SET user_id=%s WHERE id=%s", (new_user_id, new_id))

            cur.execute("""
                SELECT user_id, email, role, full_name, contact_number, extension,
                       address, department, designation, subsidiary, emp_no, created_at, is_active
                FROM users WHERE id=%s
            """, (new_id,))
            row = cur.fetchone()

        return jsonify({"message": "Registered successfully. Await admin activation.", "user": row}), 201

    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/login", methods=["POST"])
def login():
    """
    Blocks login if is_active=0.
    """
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    password = (data.get("password") or "").strip()

    if not email or not password:
        return jsonify({"error": "email and password required"}), 400

    client_ip = get_client_ip(request)

    conn = None
    try:
        conn = get_db()
        with conn.cursor() as cur:
            cur.execute("""
                SELECT id, user_id, email, password_hash, role, is_active,
                       full_name, contact_number, extension, address, department, designation, subsidiary
                FROM users
                WHERE email=%s
            """, (email,))
            user = cur.fetchone()

            if not user or not check_password_hash(user["password_hash"], password):
                return jsonify({"error": "Invalid credentials"}), 401

            if user["is_active"] != 1:
                return jsonify({"error": "Account not active. Please contact admin."}), 403

            cur.execute("""
                UPDATE users SET last_login = NOW(), last_login_ip=%s WHERE id=%s
            """, (client_ip, user["id"]))
            conn.commit()

            payload = {
                "id": user["id"],
                "role": user["role"],
                "exp": dt.utcnow() + timedelta(hours=12)
            }
            token = jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALG)
            if isinstance(token, bytes):
                token = token.decode("utf-8")

            profile = {
                "user_id": user["user_id"],
                "email": user["email"],
                "full_name": user["full_name"],
                "subsidiary": user["subsidiary"],
                "department": user["department"],
                "contact_number": user["contact_number"],
                "role": user["role"],
            }

        return jsonify({"message": "Login successful", "token": token, "profile": profile}), 200

    except Exception as e:
        return jsonify({"error": str(e)}), 500

    finally:
        try:
            if conn is not None:
                conn.close()
        except Exception:
            pass

@app.route("/api/me", methods=["GET"])
@auth_required
def me():
    try:
        conn = get_db()
        with conn.cursor() as cur:
            cur.execute("""
                SELECT user_id, email, role, full_name, contact_number, extension,
                       address, department, designation, subsidiary, emp_no,
                       created_at, last_login, last_login_ip, is_active
                FROM users
                WHERE id=%s
            """, (request.user_id_int,))
            user = cur.fetchone()
            if not user:
                return jsonify({"error": "User not found"}), 404
        return jsonify({"user": user}), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500



# ================== ADMIN: USERS LISTING ==================
@app.route("/api/admin/users", methods=["GET"])
@auth_required
@admin_required
def admin_list_users():
    """
    List users (paginated).
    Query params:
      - page: int >=1
      - page_size: int 1..100
      - active: "0" | "1" | "all"  (default "0")
      - q: search string (matches email/full_name/user_id)
    """
    try:
        page = max(1, int(request.args.get("page", 1)))
    except ValueError:
        page = 1
    try:
        page_size = min(100, max(1, int(request.args.get("page_size", 12))))
    except ValueError:
        page_size = 12
    offset = (page - 1) * page_size

    active = (request.args.get("active") or "0").strip().lower()
    q = (request.args.get("q") or "").strip()

    where = []
    params = []

    if active in ("0", "1"):
        where.append("is_active = %s")
        params.append(1 if active == "1" else 0)

    if q:
        like = f"%{q}%"
        where.append("(email LIKE %s OR full_name LIKE %s OR user_id LIKE %s)")
        params.extend([like, like, like])

    where_sql = (" WHERE " + " AND ".join(where)) if where else ""

    try:
        conn = get_db()
        with conn.cursor() as cur:
            cur.execute(f"SELECT COUNT(*) AS c FROM users{where_sql}", tuple(params))
            total = int(cur.fetchone()["c"])

            cur.execute(f"""
                SELECT
                    id, user_id, email, role, full_name, contact_number, extension,
                    address, department, designation, subsidiary, emp_no,
                    last_login_ip, last_login, created_at, is_active
                FROM users
                {where_sql}
                ORDER BY is_active ASC, created_at DESC
                LIMIT %s OFFSET %s
            """, tuple(params + [page_size, offset]))
            rows = cur.fetchall()

        def normalize(row):
            obj = dict(row)
            for k, v in list(obj.items()):
                if isinstance(v, Decimal):
                    obj[k] = float(v)
            return obj

        items = [normalize(r) for r in rows]

        return jsonify({
            "items": items,
            "total": total,
            "page": page,
            "page_size": page_size
        }), 200

    except Exception as e:
        return jsonify({"error": f"DB fetch failed: {str(e)}"}), 500

# ================== ADMIN: ACTIVATE / DEACTIVATE ==================
@app.route("/api/admin/activate", methods=["POST"])
@auth_required
@admin_required
def admin_activate_user():
    try:
        data = request.get_json(force=True, silent=True) or {}
        user_id = (data.get("user_id") or "").strip()
        if not user_id:
            return jsonify({"error": "user_id is required"}), 400

        conn = get_db()
        with conn.cursor() as cur:
            cur.execute("UPDATE users SET is_active=1 WHERE user_id=%s", (user_id,))
            if cur.rowcount == 0:
                conn.rollback()
                return jsonify({"error": "not_found"}), 404
        conn.commit()
        return jsonify({"ok": True, "user_id": user_id, "is_active": 1}), 200
    except Exception as e:
        return jsonify({"error": f"activate failed: {str(e)}"}), 500

@app.route("/api/admin/deactivate", methods=["POST"])
@auth_required
@admin_required
def admin_deactivate_user():
    try:
        data = request.get_json(force=True, silent=True) or {}
        user_id = (data.get("user_id") or "").strip()
        if not user_id:
            return jsonify({"error": "user_id is required"}), 400

        conn = get_db()
        with conn.cursor() as cur:
            cur.execute("UPDATE users SET is_active=0 WHERE user_id=%s", (user_id,))
            if cur.rowcount == 0:
                conn.rollback()
                return jsonify({"error": "not_found"}), 404
        conn.commit()
        return jsonify({"ok": True, "user_id": user_id, "is_active": 0}), 200
    except Exception as e:
        return jsonify({"error": f"deactivate failed: {str(e)}"}), 500

# ================== PUBLIC: CHECK ACTIVE BY EMAIL (GET) ==================
@app.route("/api/user/active", methods=["GET"])
def user_is_active():
    """
    Check if a user is activated (is_active=1).
    Expects: ?email=<user_email>
    Returns: { "active": true/false }
    """
    try:
      email = (request.args.get("email") or "").strip().lower()
      if not email:
          return jsonify({"error": "email is required"}), 400

      conn = get_db()
      with conn.cursor() as cur:
          cur.execute("SELECT is_active FROM users WHERE email=%s", (email,))
          row = cur.fetchone()

      if not row:
          return jsonify({"active": False, "error": "not_found"}), 200

      return jsonify({"active": bool(row.get("is_active", 0))}), 200
    except Exception as e:
      return jsonify({"error": str(e)}), 500
  
  

# ================== IMAGE WATERMARK ==================
def _watermark_confidential_badge(img_file, ase_number):
    """
    Add a small semi-transparent 'CONFIDENTIAL · {ase_number}' badge to the image.
    Returns (buffer, pil_format, mime_type).
    """
    img = Image.open(img_file)
    img = ImageOps.exif_transpose(img)
    base = img.convert("RGBA")
    W, H = base.size

    fs = max(14, int(min(W, H) * 0.035))
    try:
        font = ImageFont.truetype("arial.ttf", fs)
    except Exception:
        font = ImageFont.load_default()

    overlay = Image.new("RGBA", base.size, (0, 0, 0, 0))
    draw = ImageDraw.Draw(overlay)

    label = f" · {ase_number}"
    try:
        bbox = draw.textbbox((0, 0), label, font=font)
        tw, th = bbox[2] - bbox[0], bbox[3] - bbox[1]
    except Exception:
        tw, th = draw.textsize(label, font=font)

    pad_x = max(10, fs // 2)
    pad_y = max(6, fs // 3)
    margin = max(12, fs // 2)

    x2 = W - margin
    y2 = H - margin
    x1 = x2 - (tw + 2 * pad_x)
    y1 = y2 - (th + 2 * pad_y)

    draw.rectangle([x1, y1, x2, y2], fill=(0, 0, 0, 140))
    draw.text((x1 + pad_x, y1 + pad_y), label, font=font, fill=(255, 255, 255, 255))

    stamped = Image.alpha_composite(base, overlay)

    fmt = (img.format or "").upper()
    if fmt not in ("PNG", "JPEG", "JPG", "WEBP"):
        fmt = "JPEG"
    if fmt in ("JPEG", "JPG"):
        stamped = stamped.convert("RGB")

    buf = BytesIO()
    if fmt in ("JPEG", "JPG"):
        stamped.save(buf, format="JPEG", quality=90, optimize=True)
        mime = "image/jpeg"
        fmt = "JPEG"
    elif fmt == "PNG":
        stamped.save(buf, format="PNG", optimize=True)
        mime = "image/png"
    elif fmt == "WEBP":
        stamped.save(buf, format="WEBP", quality=90, method=6)
        mime = "image/webp"
    else:
        stamped.save(buf, format="JPEG", quality=90, optimize=True)
        mime = "image/jpeg"
        fmt = "JPEG"

    buf.seek(0)
    return buf, fmt, mime



@app.route("/api/uploadpost", methods=["POST"])
def upload_post():
    """
    Create an auction post with watermarked images:
      - Required form fields: email, ase_number, phone_number, price_tag (low|medium|large)
      - Optional: image_description (<= 1400 chars)
      - Files: image1..image10 (at least one required)
      - Saves DB row with post_id=POST0001, used=0, publish=0
      - Attaches price_id, price_tag, auction_start_price from price_management
      - Adds 'CONFIDENTIAL · {ase_number}' badge to each uploaded image before sending to S3
    """
    email = (request.form.get("email") or "").strip().lower()
    ase_number = (request.form.get("ase_number") or "").strip()
    phone_number = (request.form.get("phone_number") or "").strip()
    price_tag = (request.form.get("price_tag") or "").strip().lower()  # low|medium|large

    # NEW: optional image description (trim to 1400)
    raw_desc = (request.form.get("image_description") or "").strip()
    image_description = raw_desc[:1400] if raw_desc else None

    # Collect up to MAX_IMAGES_PER_POST files image1..image10
    images = [request.files.get(f"image{i}") for i in range(1, MAX_IMAGES_PER_POST + 1)]

    if not email or not ase_number or not phone_number or not price_tag:
        return jsonify({"error": "email, ase_number, phone_number, price_tag are required"}), 400
    if price_tag not in {"low", "medium", "large"}:
        return jsonify({"error": "price_tag must be one of: low, medium, large"}), 400
    if not any(images):
        return jsonify({"error": f"At least one image (image1..image{MAX_IMAGES_PER_POST}) is required"}), 400

    client_ip = get_client_ip(request)

    # Look up price row
    try:
        conn = get_db()
        with conn.cursor() as cur:
            cur.execute("SELECT price_id, price FROM price_management WHERE price_tag=%s", (price_tag,))
            price_row = cur.fetchone()
            if not price_row:
                return jsonify({"error": f"price_tag '{price_tag}' not configured"}), 400
            price_id = price_row["price_id"]
            auction_start_price = price_row["price"]
    except Exception as e:
        return jsonify({"error": f"DB price lookup failed: {str(e)}"}), 500

    # Insert placeholder post to get auto ID (NEW: include image_description)
    try:
        conn = get_db()
        with conn.cursor() as cur:
            cur.execute("""
                INSERT INTO auction_posts
                    (email, ase_number, phone_number, image_description, client_ip, used, publish,
                     price_id, price_tag, auction_start_price)
                VALUES
                    (%s, %s, %s, %s, %s, 0, 0, %s, %s, %s)
            """, (email, ase_number, phone_number, image_description, client_ip,
                  price_id, price_tag, auction_start_price))
            auto_id = cur.lastrowid

            new_post_id = f"POST{auto_id:04d}"
            cur.execute("UPDATE auction_posts SET post_id=%s WHERE id=%s", (new_post_id, auto_id))
    except Exception as e:
        return jsonify({"error": f"DB insert failed: {str(e)}"}), 500

    # Watermark & upload
    uploaded_urls = [None] * MAX_IMAGES_PER_POST
    try:
        for idx, img in enumerate(images, start=1):
            if not img:
                continue
            buf, fmt, mime = _watermark_confidential_badge(img, image_description)
            safe_name = secure_filename(img.filename) or f"image{idx}.bin"
            s3_key = f"{S3_FOLDER}/{new_post_id}_{uuid.uuid4().hex}_{safe_name}"
            # (optional) keep description as S3 metadata (first 255 chars)
            extra = {"ContentType": mime}
            if image_description:
                extra["Metadata"] = {"imagedesc": image_description[:255]}
            s3.upload_fileobj(buf, S3_BUCKET, s3_key, ExtraArgs=extra)
            url = f"https://{S3_BUCKET}.s3.{S3_REGION}.amazonaws.com/{s3_key}"
            uploaded_urls[idx - 1] = url
    except Exception as e:
        return jsonify({"error": f"S3 upload failed: {str(e)}", "post_id": new_post_id}), 500

    # Update DB with image URLs (image1..image10)
    try:
        conn = get_db()
        with conn.cursor() as cur:
            sets = ", ".join([f"image{i}=%s" for i in range(1, MAX_IMAGES_PER_POST + 1)])
            sql = f"UPDATE auction_posts SET {sets} WHERE id=%s"
            params = [uploaded_urls[i] for i in range(MAX_IMAGES_PER_POST)] + [auto_id]
            cur.execute(sql, params)
    except Exception as e:
        return jsonify({"error": f"DB update failed: {str(e)}", "post_id": new_post_id}), 500

    return jsonify({
        "message": "Post created",
        "post": {
            "id": auto_id,
            "post_id": new_post_id,
            "email": email,
            "ase_number": ase_number,
            "phone_number": phone_number,
            "image_description": image_description,   # NEW: echo back
            "client_ip": client_ip,
            "used": 0,
            "publish": 0,
            "price_id": price_id,
            "price_tag": price_tag,
            "auction_start_price": float(auction_start_price),
            "images": uploaded_urls,
            "watermarked": True
        }
    }), 201


# ================== PRICE MGMT (ADMIN CRUD) ==================
VALID_TAGS = {"low", "medium", "large"}  # change if you want more tags

def _parse_price(v):
    try:
        d = Decimal(str(v))
        if d <= 0:
            raise InvalidOperation
        return d
    except (InvalidOperation, TypeError, ValueError):
        return None

@app.route("/api/admin/price-management", methods=["GET"])
@auth_required
@admin_required
def admin_pm_list():
    """List all price rows (no paging)."""
    try:
        conn = get_db()
        with conn.cursor() as cur:
            cur.execute("SELECT price_id, price_tag, price FROM price_management ORDER BY price_id ASC")
            rows = cur.fetchall()

        items = []
        for r in rows:
            p = r["price"]
            items.append({
                "price_id": int(r["price_id"]),
                "price_tag": r["price_tag"],
                "price": float(p) if p is not None else None
            })
        return jsonify({"items": items, "total": len(items)}), 200
    except Exception as e:
        return jsonify({"error": f"DB fetch failed: {str(e)}"}), 500

@app.route("/api/admin/price-management", methods=["POST"])
@auth_required
@admin_required
def admin_pm_create():
    """
    Body JSON:
      { "price_tag": "low|medium|large", "price": 1234.56 }
    """
    data = request.get_json(silent=True) or {}
    tag = (data.get("price_tag") or "").strip().lower()
    price_in = data.get("price")

    if not tag or tag not in VALID_TAGS:
        return jsonify({"error": f"price_tag required and must be one of: {', '.join(sorted(VALID_TAGS))}"}), 400

    price_val = _parse_price(price_in)
    if price_val is None:
        return jsonify({"error": "Invalid price (must be > 0)"}), 400

    try:
        conn = get_db()
        with conn.cursor() as cur:
            cur.execute("INSERT INTO price_management (price_tag, price) VALUES (%s, %s)", (tag, price_val))
            new_id = cur.lastrowid

        return jsonify({
            "message": "created",
            "price": {"price_id": int(new_id), "price_tag": tag, "price": float(price_val)}
        }), 201

    except pymysql.err.IntegrityError:
        return jsonify({"error": "price_tag already exists"}), 409
    except Exception as e:
        return jsonify({"error": f"DB insert failed: {str(e)}"}), 500

@app.route("/api/admin/price-management/<int:price_id>", methods=["PUT", "PATCH"])
@auth_required
@admin_required
def admin_pm_update(price_id: int):
    """
    Body JSON (any or both):
      { "price_tag": "low|medium|large", "price": 9999.99 }
    """
    data = request.get_json(silent=True) or {}
    new_tag = data.get("price_tag")
    new_price_raw = data.get("price")

    if new_tag is None and new_price_raw is None:
        return jsonify({"error": "Nothing to update"}), 400

    sets = []
    params = []

    if new_tag is not None:
        tag = (str(new_tag) or "").strip().lower()
        if tag not in VALID_TAGS:
            return jsonify({"error": f"price_tag must be one of: {', '.join(sorted(VALID_TAGS))}"}), 400
        sets.append("price_tag=%s")
        params.append(tag)

    if new_price_raw is not None:
        price_val = _parse_price(new_price_raw)
        if price_val is None:
            return jsonify({"error": "Invalid price (must be > 0)"}), 400
        sets.append("price=%s")
        params.append(price_val)

    if not sets:
        return jsonify({"error": "Nothing to update"}), 400

    try:
        conn = get_db()
        with conn.cursor() as cur:
            sql = f"UPDATE price_management SET {', '.join(sets)} WHERE price_id=%s"
            cur.execute(sql, (*params, price_id))
            if cur.rowcount == 0:
                return jsonify({"error": "price_id not found"}), 404

            cur.execute("SELECT price_id, price_tag, price FROM price_management WHERE price_id=%s", (price_id,))
            row = cur.fetchone()

        return jsonify({
            "message": "updated",
            "price": {
                "price_id": int(row["price_id"]),
                "price_tag": row["price_tag"],
                "price": float(row["price"]) if row["price"] is not None else None,
            }
        }), 200

    except pymysql.err.IntegrityError:
        return jsonify({"error": "price_tag already exists"}), 409
    except Exception as e:
        return jsonify({"error": f"DB update failed: {str(e)}"}), 500

@app.route("/api/admin/price-management/<int:price_id>", methods=["DELETE"])
@auth_required
@admin_required
def admin_pm_delete(price_id: int):
    try:
        conn = get_db()
        with conn.cursor() as cur:
            cur.execute("DELETE FROM price_management WHERE price_id=%s", (price_id,))
            if cur.rowcount == 0:
                return jsonify({"error": "price_id not found"}), 404
        return jsonify({"message": "deleted"}), 200
    except Exception as e:
        return jsonify({"error": f"DB delete failed: {str(e)}"}), 500

# Public price endpoints (unchanged)
@app.route("/api/price-management/<int:price_id>", methods=["GET"])
def get_price_management_row(price_id: int):
    try:
        conn = get_db()
        with conn.cursor() as cur:
            cur.execute("""
                SELECT price_id, price_tag, price
                  FROM price_management
                 WHERE price_id = %s
                 LIMIT 1
            """, (price_id,))
            r = cur.fetchone()

        if not r:
            return jsonify({"error": f"price_id {price_id} not found"}), 404

        price_val = r["price"]
        if isinstance(price_val, Decimal):
            price_val = float(price_val) if price_val is not None else None

        return jsonify({
            "price_id": int(r["price_id"]),
            "price_tag": r["price_tag"],
            "price": price_val
        }), 200

    except Exception as e:
        return jsonify({"error": f"DB fetch failed: {str(e)}"}), 500

@app.route("/api/price-management/<int:price_id>", methods=["PUT", "PATCH"])
def update_price_management(price_id: int):
    data = request.get_json(silent=True) or {}
    if "price" not in data:
        return jsonify({"error": "Missing field: price"}), 400

    try:
        new_price = Decimal(str(data["price"]))
        if new_price <= 0:
            return jsonify({"error": "Price must be greater than 0"}), 400
    except (InvalidOperation, TypeError, ValueError):
        return jsonify({"error": "Invalid price value"}), 400

    try:
        conn = get_db()
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE price_management SET price=%s WHERE price_id=%s",
                (new_price, price_id),
            )
            if cur.rowcount == 0:
                return jsonify({"error": f"price_id {price_id} not found"}), 404

        with conn.cursor() as cur:
            cur.execute(
                "SELECT price_id, price_tag, price FROM price_management WHERE price_id=%s",
                (price_id,),
            )
            row = cur.fetchone()

        return jsonify({
            "message": "updated",
            "price": {
                "price_id": int(row["price_id"]),
                "price_tag": row["price_tag"],
                "price": float(row["price"]) if row["price"] is not None else None,
            }
        }), 200

    except Exception as e:
        try:
            conn.rollback()
        except Exception:
            pass
        return jsonify({"error": f"DB update failed: {str(e)}"}), 500

@app.route("/api/prices", methods=["GET"])
def get_all_prices():
    try:
        conn = get_db()
        with conn.cursor() as cur:
            cur.execute("SELECT price_id, price_tag, price FROM price_management ORDER BY price_id ASC")
            rows = cur.fetchall()

        prices = []
        for r in rows:
            prices.append({
                "price_id": r["price_id"],
                "price_tag": r["price_tag"],
                "price": float(r["price"]) if r["price"] is not None else None
            })

        return jsonify({"prices": prices}), 200

    except Exception as e:
        return jsonify({"error": f"DB fetch failed: {str(e)}"}), 500


# ================== LIST POSTS ==================
@app.route("/api/posts", methods=["GET"])
def list_posts():
    """
    Returns posts with bidding stats. Includes image1..image10 and image_description.
    """
    publish = request.args.get("publish")
    q = (request.args.get("q") or "").strip()
    page = max(1, int(request.args.get("page", 1)))
    page_size = min(100, max(1, int(request.args.get("page_size", 20))))
    offset = (page - 1) * page_size

    order_by_whitelist = {
        "created_at": "p.created_at",
        "auction_start_price": "p.auction_start_price",
        "post_id": "p.post_id"
    }
    order_by = order_by_whitelist.get(request.args.get("order_by", "created_at"), "p.created_at")
    order_dir = "ASC" if (request.args.get("order_dir", "desc").lower() == "asc") else "DESC"

    filters = []
    params = []
    if publish in ("0", "1"):
        filters.append("p.publish = %s")
        params.append(int(publish))
    if q:
        like = f"%{q}%"
        filters.append("""(
              p.post_id LIKE %s OR p.email LIKE %s OR p.ase_number LIKE %s
           OR p.department LIKE %s OR p.subsidiary LIKE %s
        )""")
        params.extend([like, like, like, like, like])

    where_clause = ("WHERE " + " AND ".join(filters)) if filters else ""

    count_sql = f"""
        SELECT COUNT(*) AS total
          FROM auction_posts p
        {where_clause}
    """

    image_cols = ", ".join([f"p.image{i}" for i in range(1, MAX_IMAGES_PER_POST + 1)])

    rows_sql = f"""
        SELECT
            p.id,
            p.post_id,
            p.email,
            p.ase_number,
            p.phone_number,
            p.client_ip,
            {image_cols},
            p.image_description,          -- NEW: include description
            p.used,
            p.publish,
            p.created_at,
            p.price_id,
            p.price_tag,
            p.auction_start_price,
            COALESCE(bstats.max_bid, NULL) AS highest_bid,
            COALESCE(bstats.total_bids, 0) AS total_bids
        FROM auction_posts p
        LEFT JOIN (
            SELECT post_id, MAX(bid_amount) AS max_bid, COUNT(*) AS total_bids
            FROM auction_bids
            GROUP BY post_id
        ) bstats ON bstats.post_id = p.post_id
        {where_clause}
        ORDER BY {order_by} {order_dir}
        LIMIT %s OFFSET %s
    """

    try:
        conn = get_db()
        with conn.cursor() as cur:
            cur.execute(count_sql, tuple(params))
            total = cur.fetchone()["total"]

            cur.execute(rows_sql, tuple(params + [page_size, offset]))
            items = cur.fetchall()

        return jsonify({
            "page": page,
            "page_size": page_size,
            "total": total,
            "items": items
        }), 200

    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ================== VIEW BIDS BY ASE ==================
@app.route("/api/viewBITPOSTbyASENUMBER", methods=["GET"])
def view_bit_post_by_asenumber():
    ase_number = (request.args.get("ase_number") or "").strip()
    if not ase_number:
        return jsonify({"error": "ase_number is required"}), 400

    try:
        page = max(1, int(request.args.get("page", 1)))
    except ValueError:
        page = 1
    try:
        page_size = min(100, max(1, int(request.args.get("page_size", 20))))
    except ValueError:
        page_size = 20
    offset = (page - 1) * page_size

    image_cols = ", ".join([f"p.image{i}" for i in range(1, MAX_IMAGES_PER_POST + 1)])

    count_sql = """
        SELECT COUNT(*) AS total
          FROM auction_bids b
          JOIN auction_posts p ON p.post_id = b.post_id
         WHERE b.ase_number = %s
    """

    rows_sql = f"""
        SELECT
            b.id AS bid_id,
            b.post_id,
            b.ase_number,
            b.email,
            b.phone_number,
            b.department,
            b.subsidiary,
            b.bid_amount,
            b.created_at AS bid_time,

            p.auction_start_price,
            p.publish,
            p.used,
            p.created_at AS post_created_at,
            {image_cols}
        FROM auction_bids b
        JOIN auction_posts p ON p.post_id = b.post_id
        WHERE b.ase_number = %s
        ORDER BY b.post_id ASC, b.created_at ASC
        LIMIT %s OFFSET %s
    """

    try:
        conn = get_db()
        with conn.cursor() as cur:
            cur.execute(count_sql, (ase_number,))
            total = cur.fetchone()["total"] or 0

            cur.execute(rows_sql, (ase_number, page_size, offset))
            items = cur.fetchall()

        return jsonify({
            "ase_number": ase_number,
            "page": page,
            "page_size": page_size,
            "total": total,
            "items": items
        }), 200

    except Exception as e:
        return jsonify({"error": str(e)}), 500

# ================== PLACE A BID (GLOBAL SWITCH ENFORCED) ==================
@app.route("/api/bitimage", methods=["POST"])
def bit_image():
    """
    Place a bid on an auction post.
    - Global pause is enforced via system_settings (bidding_enabled)
    - Limit: MAX_BIDS_PER_USER_PER_POST per user per post
      (by email OR ase_number; fallback to phone_number if both missing)
    """
    # Global pause check (early)
    if not is_bidding_enabled():
        return jsonify({"error": "Bidding is currently paused by admin."}), 403

    data = request.get_json(silent=True) or request.form

    post_id = (data.get("post_id") or "").strip()
    bid_amount_raw = (data.get("bid_amount") or "").strip()
    phone_number = (data.get("phone_number") or "").strip()
    department = (data.get("department") or "").strip()
    subsidiary = (data.get("subsidiary") or "").strip()
    email = (data.get("email") or "").strip().lower() or None
    ase_number = (data.get("ase_number") or "").strip() or None

    if not post_id or not bid_amount_raw or not phone_number or not department or not subsidiary:
        return jsonify({"error": "post_id, bid_amount, phone_number, department, subsidiary are required"}), 400

    try:
        bid_amount = Decimal(bid_amount_raw)
        if bid_amount <= 0:
            raise InvalidOperation
    except (InvalidOperation, ValueError):
        return jsonify({"error": "bid_amount must be a positive number"}), 400

    client_ip = get_client_ip(request)

    conn = get_db()
    try:
        conn.begin()
        with conn.cursor() as cur:
            cur.execute("""
                SELECT post_id, auction_start_price
                  FROM auction_posts
                 WHERE post_id=%s
                 FOR UPDATE
            """, (post_id,))
            post = cur.fetchone()
            if not post:
                conn.rollback()
                return jsonify({"error": "Post not found"}), 404

            start_price = Decimal(str(post["auction_start_price"])) if post["auction_start_price"] is not None else Decimal("0")

            cur.execute("""
                SELECT MAX(bid_amount) AS max_bid
                  FROM auction_bids
                 WHERE post_id=%s
            """, (post_id,))
            row = cur.fetchone()
            current_high = Decimal(str(row["max_bid"])) if row and row["max_bid"] is not None else None

            if bid_amount < start_price:
                conn.rollback()
                return jsonify({
                    "error": "Bid too low",
                    "required_minimum": str(start_price),
                    "current_highest": str(current_high) if current_high is not None else None
                }), 400

            if current_high is not None and bid_amount <= current_high:
                conn.rollback()
                return jsonify({
                    "error": "Bid must be higher than current highest bid",
                    "current_highest": str(current_high)
                }), 400

            # Limit per identity
            if email:
                cur.execute("""
                    SELECT COUNT(*) AS cnt
                      FROM auction_bids
                     WHERE post_id=%s AND email=%s
                """, (post_id, email))
            elif ase_number:
                cur.execute("""
                    SELECT COUNT(*) AS cnt
                      FROM auction_bids
                     WHERE post_id=%s AND ase_number=%s
                """, (post_id, ase_number))
            else:
                cur.execute("""
                    SELECT COUNT(*) AS cnt
                      FROM auction_bids
                     WHERE post_id=%s AND phone_number=%s
                """, (post_id, phone_number))

            your_count = cur.fetchone()["cnt"] or 0
            if your_count >= MAX_BIDS_PER_USER_PER_POST:
                conn.rollback()
                return jsonify({"error": f"Bid limit reached (max {MAX_BIDS_PER_USER_PER_POST} bids for this post)"}), 403

            cur.execute("""
                INSERT INTO auction_bids
                    (post_id, ase_number, email, phone_number, department, subsidiary, bid_amount, client_ip)
                VALUES
                    (%s, %s, %s, %s, %s, %s, %s, %s)
            """, (post_id, ase_number, email, phone_number, department, subsidiary, str(bid_amount), client_ip))

            cur.execute("""
                SELECT MAX(bid_amount) AS max_bid, COUNT(*) AS total_bids
                  FROM auction_bids
                 WHERE post_id=%s
            """, (post_id,))
            after = cur.fetchone()
            new_high = Decimal(str(after["max_bid"])) if after and after["max_bid"] is not None else None
            total_bids = after["total_bids"] or 0

        conn.commit()

        remaining = max(0, (MAX_BIDS_PER_USER_PER_POST - 1) - your_count)

        return jsonify({
            "message": "Bid accepted",
            "post_id": post_id,
            "auction_start_price": str(start_price),
            "your_bid": str(bid_amount),
            "current_highest_bid": str(new_high) if new_high is not None else None,
            "your_remaining_bids_on_this_post": remaining,
            "total_bids_on_post": total_bids
        }), 201

    except Exception as e:
        try: conn.rollback()
        except Exception: pass
        return jsonify({"error": str(e)}), 500
    finally:
        try: conn.close()
        except Exception: pass




# ================== ADMIN: POSTS ==================
@app.route("/api/admin/posts", methods=["GET"])
@auth_required
@admin_required
def admin_list_posts():
    """
    List all posts ordered by post_id ASC (paginated).
    Includes image1..image10 and bidding stats:
      - highest_bid: MAX(bid_amount) from auction_bids for this post_id
      - total_bids:  COUNT(*)       from auction_bids for this post_id
    """
    try:
        page = max(1, int(request.args.get("page", 1)))
    except ValueError:
        page = 1
    try:
        page_size = min(100, max(1, int(request.args.get("page_size", 12))))
    except ValueError:
        page_size = 12
    offset = (page - 1) * page_size

    try:
        conn = get_db()
        with conn.cursor() as cur:
            # total rows (without join) for pagination
            cur.execute("SELECT COUNT(*) AS c FROM auction_posts")
            total = cur.fetchone()["c"]

            # image1..imageN
            image_cols = ", ".join([f"p.image{i}" for i in range(1, MAX_IMAGES_PER_POST + 1)])

            # join a pre-aggregated view of bids to get max + count per post_id
            cur.execute(f"""
                SELECT
                    p.id,
                    p.post_id,
                    p.email,
                    p.ase_number,
                    p.phone_number,
                    p.client_ip,
                    {image_cols},
                    p.used,
                    p.publish,
                    p.created_at,
                    p.price_id,
                    p.price_tag,
                    p.auction_start_price,
                    bstats.max_bid     AS highest_bid,
                    COALESCE(bstats.total_bids, 0) AS total_bids
                FROM auction_posts p
                LEFT JOIN (
                    SELECT post_id,
                           MAX(bid_amount) AS max_bid,
                           COUNT(*)        AS total_bids
                      FROM auction_bids
                     GROUP BY post_id
                ) bstats
                  ON bstats.post_id = p.post_id
                ORDER BY p.post_id ASC
                LIMIT %s OFFSET %s
            """, (page_size, offset))
            rows = cur.fetchall()

        # normalize Decimals to float for JSON
        def to_json(row):
            obj = dict(row)
            for k, v in list(obj.items()):
                if isinstance(v, Decimal):
                    obj[k] = float(v) if v is not None else None
            return obj

        items = [to_json(r) for r in rows]

        return jsonify({
            "items": items,
            "total": int(total or 0),
            "page": page,
            "page_size": page_size
        }), 200

    except Exception as e:
        return jsonify({"error": f"DB fetch failed: {str(e)}"}), 500


@app.route("/api/admin/approve_post", methods=["POST"])
@auth_required
@admin_required
def approve_post():
    data = request.get_json(silent=True) or request.form
    post_id = (data.get("post_id") or "").strip()

    if not post_id:
        return jsonify({"error": "post_id is required"}), 400

    try:
        conn = get_db()
        with conn.cursor() as cur:
            cur.execute("SELECT post_id, publish FROM auction_posts WHERE post_id=%s", (post_id,))
            post = cur.fetchone()
            if not post:
                return jsonify({"error": "Post not found"}), 404

            if post["publish"] == 1:
                return jsonify({"message": f"Post {post_id} already approved"}), 200

            cur.execute("UPDATE auction_posts SET publish=1 WHERE post_id=%s", (post_id,))

        conn.commit()
        return jsonify({"message": f"Post {post_id} approved successfully"}), 200

    except Exception as e:
        try:
            conn.rollback()
        except Exception:
            pass
        return jsonify({"error": str(e)}), 500
    finally:
        try:
            conn.close()
        except Exception:
            pass

@app.route("/api/admin/highest_bids", methods=["GET"])
@auth_required
@admin_required
def admin_highest_bids():
    """
    For each post_id: row with highest bid_amount (ties broken by greatest id).
    No time fields in result. Ordered by post_id ASC.
    """
    try:
        page = max(1, int(request.args.get("page", 1)))
    except ValueError:
        page = 1
    try:
        page_size = min(100, max(1, int(request.args.get("page_size", 20))))
    except ValueError:
        page_size = 20

    offset = (page - 1) * page_size

    try:
        conn = get_db()
        with conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) AS c FROM (SELECT post_id FROM auction_bids GROUP BY post_id) t")
            total = int(cur.fetchone()["c"] or 0)

            cur.execute("""
                SELECT b.post_id,
                       b.ase_number,
                       b.email,
                       b.phone_number,
                       b.bid_amount
                  FROM auction_bids b
                  JOIN (
                        SELECT post_id, MAX(bid_amount) AS max_amt
                          FROM auction_bids
                         GROUP BY post_id
                       ) m
                    ON b.post_id    = m.post_id
                   AND b.bid_amount = m.max_amt
             LEFT JOIN auction_bids b2
                    ON b2.post_id    = b.post_id
                   AND b2.bid_amount = b.bid_amount
                   AND b2.id         > b.id
                 WHERE b2.post_id IS NULL
              ORDER BY b.post_id ASC
                 LIMIT %s OFFSET %s
            """, (page_size, offset))
            rows = cur.fetchall()

        def to_json(row):
            obj = dict(row)
            if isinstance(obj.get("bid_amount"), Decimal):
                obj["bid_amount"] = float(obj["bid_amount"])
            return obj

        items = [to_json(r) for r in rows]

        now_iso = dt.now(timezone.utc).replace(microsecond=0).isoformat()
        resp = jsonify({
            "items": items,
            "total": total,
            "page": page,
            "page_size": page_size,
            "refreshed_at": now_iso
        })
        resp.headers["Cache-Control"] = "no-store, max-age=0"
        return resp, 200

    except Exception as e:
        return jsonify({"error": f"DB fetch failed: {str(e)}"}), 500





# NEW: GET /api/admin/posts_with_bids
@app.route("/api/admin/posts_with_bids", methods=["GET"])
@auth_required
@admin_required
def admin_posts_with_bids():
    """
    Paginated list of posts, each with all matching bids.
    - Posts from auction_posts (sortable by post_id or image_description).
    - Bids from auction_bids matched by post_id.
    - Bids list per post: ase_number, email, phone_number, bid_amount, created_at.

    Query params:
      page (int>=1)              default 1
      page_size (1..100)         default 20
      bid_order (asc|desc)       default asc (order within each post's bids by created_at)
      order_by (post_id|image_description)  default post_id
      order_dir (asc|desc)       default asc
    """
    # ---- paging params ----
    try:
        page = max(1, int(request.args.get("page", 1)))
    except ValueError:
        page = 1
    try:
        page_size = min(100, max(1, int(request.args.get("page_size", 20))))
    except ValueError:
        page_size = 20

    bid_order = (request.args.get("bid_order", "asc") or "asc").lower()
    bid_order_sql = "ASC" if bid_order != "desc" else "DESC"

    # ---- post ordering (whitelist to avoid SQL injection) ----
    order_by = (request.args.get("order_by", "post_id") or "post_id").lower()
    order_dir = (request.args.get("order_dir", "asc") or "asc").lower()

    allowed_cols = {"post_id": "post_id", "image_description": "image_description"}
    order_col_sql = allowed_cols.get(order_by, "post_id")
    order_dir_sql = "ASC" if order_dir != "desc" else "DESC"

    offset = (page - 1) * page_size

    try:
        conn = get_db()
        with conn.cursor() as cur:
            # total posts
            cur.execute("SELECT COUNT(*) AS c FROM auction_posts")
            total = int(cur.fetchone()["c"] or 0)

            # page of posts (NOTE: includes image_description and allows ordering)
            cur.execute(
                f"""
                SELECT
                    post_id,
                    email,
                    ase_number,
                    phone_number,
                    auction_start_price,
                    image_description,
                    image1, image2, image3, image4, image5,
                    image6, image7, image8, image9, image10
                FROM auction_posts
                ORDER BY {order_col_sql} {order_dir_sql}
                LIMIT %s OFFSET %s
                """,
                (page_size, offset),
            )
            post_rows = cur.fetchall()

            # nothing on this page
            if not post_rows:
                now_iso = dt.now(timezone.utc).replace(microsecond=0).isoformat()
                resp = jsonify({
                    "items": [],
                    "total": total,
                    "page": page,
                    "page_size": page_size,
                    "order_by": order_by,
                    "order_dir": order_dir,
                    "refreshed_at": now_iso
                })
                resp.headers["Cache-Control"] = "no-store, max-age=0"
                return resp, 200

            # collect ids then pull all bids for those posts in a single query
            post_ids = [r["post_id"] for r in post_rows]
            placeholders = ", ".join(["%s"] * len(post_ids))
            cur.execute(
                f"""
                SELECT
                    post_id,
                    ase_number,
                    email,
                    phone_number,
                    bid_amount,
                    created_at
                FROM auction_bids
                WHERE post_id IN ({placeholders})
                ORDER BY post_id ASC, created_at {bid_order_sql}, id {bid_order_sql}
                """,
                post_ids,
            )
            bid_rows = cur.fetchall()

        # ---- helpers to coerce JSON-safe values ----
        def to_money(v):
            if isinstance(v, Decimal):
                return float(v)
            return v

        def to_iso(ts):
            if hasattr(ts, "isoformat"):
                try:
                    return ts.replace(microsecond=0).isoformat()
                except Exception:
                    return ts.isoformat()
            return ts

        # group bids by post_id
        bids_by_post = {}
        for r in bid_rows:
            pid = r["post_id"]
            bids_by_post.setdefault(pid, []).append({
                "ase_number": r.get("ase_number"),
                "email": r.get("email"),
                "phone_number": r.get("phone_number"),
                "bid_amount": to_money(r.get("bid_amount")),
                "created_at": to_iso(r.get("created_at")),
            })

        # build response items
        items = []
        for r in post_rows:
            item = {
                "post_id": r.get("post_id"),
                "email": r.get("email"),
                "ase_number": r.get("ase_number"),
                "phone_number": r.get("phone_number"),
                "auction_start_price": to_money(r.get("auction_start_price")),
                "image_description": r.get("image_description"),   # <-- added
                "image1": r.get("image1"),
                "image2": r.get("image2"),
                "image3": r.get("image3"),
                "image4": r.get("image4"),
                "image5": r.get("image5"),
                "image6": r.get("image6"),
                "image7": r.get("image7"),
                "image8": r.get("image8"),
                "image9": r.get("image9"),
                "image10": r.get("image10"),
            }
            item["images"] = [item[f"image{i}"] for i in range(1, 11) if item.get(f"image{i}")]
            item["bids"] = bids_by_post.get(item["post_id"], [])
            items.append(item)

        now_iso = dt.now(timezone.utc).replace(microsecond=0).isoformat()
        resp = jsonify({
            "items": items,
            "total": total,
            "page": page,
            "page_size": page_size,
            "order_by": order_by,
            "order_dir": order_dir,
            "bid_order": bid_order,
            "refreshed_at": now_iso
        })
        resp.headers["Cache-Control"] = "no-store, max-age=0"
        return resp, 200

    except Exception as e:
        return jsonify({"error": f"DB fetch failed: {str(e)}"}), 500

@app.route("/api/post_status/<post_id>", methods=["GET"])
def post_status(post_id):
    conn = get_db()
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT post_id, auction_start_price FROM auction_posts WHERE post_id=%s", (post_id,))
            post = cur.fetchone()
            if not post:
                return jsonify({"error": "Post not found"}), 404
            start_price = str(post["auction_start_price"]) if post["auction_start_price"] is not None else None

            cur.execute("SELECT MAX(bid_amount) AS max_bid, COUNT(*) AS total_bids FROM auction_bids WHERE post_id=%s", (post_id,))
            row = cur.fetchone()
            highest = row["max_bid"]
            total = row["total_bids"] or 0

        return jsonify({
            "post_id": post_id,
            "auction_start_price": start_price,
            "current_highest_bid": str(highest) if highest is not None else None,
            "total_bids": total
        }), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500
    finally:
        try: conn.close()
        except: pass

# ================== ADMIN: BIDDING SWITCH ==================
@app.route("/api/admin/stopBid", methods=["POST"])
@auth_required
@admin_required
def admin_stop_bid():
    """
    Pauses all bidding globally.
    """
    try:
        set_setting(BIDDING_SETTING_KEY, "0")
        return jsonify({"message": "Bidding paused globally"}), 200
    except Exception as e:
        return jsonify({"error": f"Failed to pause bidding: {str(e)}"}), 500

@app.route("/api/admin/startBid", methods=["POST"])
@auth_required
@admin_required
def admin_start_bid():
    """
    Resumes all bidding globally.
    """
    try:
        set_setting(BIDDING_SETTING_KEY, "1")
        return jsonify({"message": "Bidding resumed globally"}), 200
    except Exception as e:
        return jsonify({"error": f"Failed to resume bidding: {str(e)}"}), 500






def get_identity_for_like(req: request, data: dict):
    """
    Resolve a stable identity for liking. Prefers logged-in user id; falls back to
    email, then client_id, then IP. Returns (user_key, user_email_or_none).
    """
    # 1) If logged in via JWT (auth_required would have set request.user_id_int)
    uid = getattr(request, "user_id_int", None)
    if uid:
        # You may also fetch email for convenience if you want
        return f"user:{uid}", data.get("email")

    # 2) Email from request
    email = (data.get("email") or "").strip().lower()
    if email:
        return f"email:{email}", email

    # 3) Client-generated id (recommended for logged-out persistence)
    client_id = req.headers.get("X-Client-Id") or (data.get("client_id") or "").strip()
    if client_id:
        return f"client:{client_id}", None

    # 4) Fallback to IP
    return f"ip:{get_client_ip(req)}", None


def _post_exists(conn, post_id: str) -> bool:
    with conn.cursor() as cur:
        cur.execute("SELECT 1 FROM auction_posts WHERE post_id=%s LIMIT 1", (post_id,))
        return cur.fetchone() is not None


@app.route("/api/likepost", methods=["POST"])
def like_post():
    """
    Set like/unlike for a post (login optional).
    Body (JSON or form):
      - post_id: string (required)
      - like: 1|0 or true|false (optional, default 1)
      - email: optional (if logged out)
      - client_id: optional (recommended for logged-out persistence)

    Also accepts header: X-Client-Id: <your-client-id>

    Returns:
      {
        "post_id": "POST0001",
        "your_status": 1,
        "total_likes": 12
      }
    """
    data = request.get_json(silent=True) or request.form or {}
    post_id = (data.get("post_id") or "").strip()
    if not post_id:
        return jsonify({"error": "post_id is required"}), 400

    like_raw = str(data.get("like", "1")).strip().lower()
    likeunlike = 1 if like_raw in ("1", "true", "yes", "on") else 0

    user_key, user_email = get_identity_for_like(request, data)
    if not user_key:
        return jsonify({"error": "Could not determine identity. Provide email or client_id."}), 400

    try:
        conn = get_db()
        if not _post_exists(conn, post_id):
            return jsonify({"error": "Post not found"}), 404

        with conn.cursor() as cur:
            # Upsert current status for this (post_id, user_key)
            cur.execute("""
                INSERT INTO LikeTbaleforPost (post_id, user_key, user_email, likeunlike)
                VALUES (%s, %s, %s, %s)
                ON DUPLICATE KEY UPDATE
                  likeunlike = VALUES(likeunlike),
                  user_email = VALUES(user_email),
                  updated_at = CURRENT_TIMESTAMP
            """, (post_id, user_key, user_email, likeunlike))

            # Count only active likes
            cur.execute("""
                SELECT COUNT(*) AS c
                  FROM LikeTbaleforPost
                 WHERE post_id=%s AND likeunlike=1
            """, (post_id,))
            total_likes = int(cur.fetchone()["c"] or 0)

        return jsonify({
            "post_id": post_id,
            "your_status": likeunlike,  # 1=liked, 0=unliked
            "total_likes": total_likes
        }), 200

    except Exception as e:
        return jsonify({"error": f"DB error: {str(e)}"}), 500


@app.route("/api/unlikepost", methods=["POST"])
def unlike_post():
    """
    Unlike a post (login optional).
    Body (JSON or form):
      - post_id: string (required)
      - email: optional (if logged out)
      - client_id: optional (or send header X-Client-Id)

    Returns:
      {
        "post_id": "POST0001",
        "your_status": 0,
        "total_likes": <int>
      }
    """
    data = request.get_json(silent=True) or request.form or {}
    post_id = (data.get("post_id") or "").strip()
    if not post_id:
        return jsonify({"error": "post_id is required"}), 400

    # resolve stable identity (uses your helper shown earlier)
    user_key, user_email = get_identity_for_like(request, data)
    if not user_key:
        return jsonify({"error": "Could not determine identity. Provide email or client_id."}), 400

    try:
        conn = get_db()
        if not _post_exists(conn, post_id):
            return jsonify({"error": "Post not found"}), 404

        with conn.cursor() as cur:
            # Upsert with likeunlike=0 (unliked)
            cur.execute("""
                INSERT INTO LikeTbaleforPost (post_id, user_key, user_email, likeunlike)
                VALUES (%s, %s, %s, 0)
                ON DUPLICATE KEY UPDATE
                  likeunlike = 0,
                  user_email = VALUES(user_email),
                  updated_at = CURRENT_TIMESTAMP
            """, (post_id, user_key, user_email))

            # Updated total likes (only rows with likeunlike=1)
            cur.execute("""
                SELECT COUNT(*) AS c
                  FROM LikeTbaleforPost
                 WHERE post_id=%s AND likeunlike=1
            """, (post_id,))
            total_likes = int(cur.fetchone()["c"] or 0)

        return jsonify({
            "post_id": post_id,
            "your_status": 0,
            "total_likes": total_likes
        }), 200

    except Exception as e:
        return jsonify({"error": f"DB error: {str(e)}"}), 500


@app.route("/api/likepost/status", methods=["GET"])
def like_post_status():
    """
    Query:
      - post_id (required)
      - email/client_id optional (or X-Client-Id header), login optional.

    Returns:
      {
        "post_id": "POST0001",
        "your_status": 1|0,
        "total_likes": 12
      }
    """
    post_id = (request.args.get("post_id") or "").strip()
    if not post_id:
        return jsonify({"error": "post_id is required"}), 400

    # We allow email/client_id in query for convenience
    data = {
        "email": request.args.get("email"),
        "client_id": request.args.get("client_id")
    }
    user_key, _ = get_identity_for_like(request, data)

    try:
        conn = get_db()
        if not _post_exists(conn, post_id):
            return jsonify({"error": "Post not found"}), 404

        with conn.cursor() as cur:
            # your status
            cur.execute("""
                SELECT likeunlike
                  FROM LikeTbaleforPost
                 WHERE post_id=%s AND user_key=%s
                 LIMIT 1
            """, (post_id, user_key))
            row = cur.fetchone()
            your_status = int(row["likeunlike"]) if row is not None else 0

            # total
            cur.execute("""
                SELECT COUNT(*) AS c
                  FROM LikeTbaleforPost
                 WHERE post_id=%s AND likeunlike=1
            """, (post_id,))
            total_likes = int(cur.fetchone()["c"] or 0)

        return jsonify({
            "post_id": post_id,
            "your_status": your_status,
            "total_likes": total_likes
        }), 200

    except Exception as e:
        return jsonify({"error": f"DB error: {str(e)}"}), 500



@app.route("/api/likepost/count", methods=["GET"])
def like_post_count():
    post_id = (request.args.get("post_id") or "").strip()
    if not post_id:
        return jsonify({"error": "post_id is required"}), 400
    try:
        conn = get_db()
        with conn.cursor() as cur:
            cur.execute("""
                SELECT COUNT(*) AS c
                  FROM LikeTbaleforPost
                 WHERE post_id=%s AND likeunlike=1
            """, (post_id,))
            total_likes = int(cur.fetchone()["c"] or 0)
        return jsonify({"post_id": post_id, "total_likes": total_likes}), 200
    except Exception as e:
        return jsonify({"error": f"DB error: {str(e)}"}), 500





@app.route("/api/admin/biddingStatus", methods=["GET"])
@auth_required
@admin_required
def admin_bidding_status():
    """
    Returns current global bidding status.
    """
    status = "enabled" if is_bidding_enabled() else "paused"
    return jsonify({"bidding": status, "enabled": is_bidding_enabled()}), 200





# ================== USER DIRECTORY LOOKUP (smart input) ==================
@app.route("/api/user-directory", methods=["GET"])
def user_directory_lookup():
    """
    Smart lookup for user_directory.

    Query params (all optional):
      - input: free text. If it looks like an email (contains '@'):
               1) exact LOWER(email) match first
               2) else partial LIKE over email/display_name
               If it doesn't look like email: partial LIKE over display_name/email.
      - email: exact match (case-insensitive)
      - display_name: partial LIKE match (case-insensitive)
      - q: general partial LIKE across email/display_name
      - page:      int >=1 (default 1)
      - page_size: 1..100 (default 20)
      - full:      "1" to include ALL columns. Defaults to 1 (all columns).

    Returns:
      {
        "items": [ { ... full row from user_directory ... }, ... ],
        "total": <int>,
        "page": <int>,
        "page_size": <int>
      }
    """

    # ---- inputs ----
    raw_input = (request.args.get("input") or "").strip()
    email     = (request.args.get("email") or "").strip().lower()
    disp      = (request.args.get("display_name") or "").strip()
    q         = (request.args.get("q") or "").strip()
    full      = (request.args.get("full") or "1").strip() == "1"

    try:
        page = max(1, int(request.args.get("page", 1)))
    except ValueError:
        page = 1
    try:
        page_size = min(100, max(1, int(request.args.get("page_size", 20))))
    except ValueError:
        page_size = 20
    offset = (page - 1) * page_size

    # ---- smart interpretation of `input` ----
    # We'll build a flexible WHERE with priorities:
    where = []
    params = []

    # 1) If explicit email provided -> exact match on LOWER(email)
    if email:
        where.append("LOWER(email) = %s")
        params.append(email)

    # 2) If explicit display_name provided -> partial match
    if disp:
        where.append("display_name LIKE %s")
        params.append(f"%{disp}%")

    # 3) If general q provided -> partial over email & display_name
    if q:
        where.append("(email LIKE %s OR display_name LIKE %s)")
        params.extend([f"%{q}%", f"%{q}%"])

    # 4) Smart `input` (only if none of the above were supplied)
    if not (email or disp or q) and raw_input:
        # email-ish if contains '@'
        if "@" in raw_input:
            # Try exact email first. If none, fallback to partial (implemented by UNION below).
            # We'll implement as a UNION that prioritizes exact first then partial,
            # and dedupe by email in the outer select.
            input_email = raw_input.lower()
            # We'll build after determining the query type.
            pass
        else:
            # Treat as name/text: partial match over display_name/email
            where.append("(display_name LIKE %s OR email LIKE %s)")
            params.extend([f"%{raw_input}%", f"%{raw_input}%"])



    select_cols = "*"

    # Base where
    base_where_sql = (" WHERE " + " AND ".join(where)) if where else ""

    if not (email or disp or q) and raw_input and "@" in raw_input:
        # Build a UNION: exact email match, then partial
        exact_sql = """
          SELECT * FROM user_directory
           WHERE LOWER(email) = %s
        """
        partial_sql = """
          SELECT * FROM user_directory
           WHERE (email LIKE %s OR display_name LIKE %s)
        """

        union_params = [raw_input.lower(), f"%{raw_input}%", f"%{raw_input}%"]

        union_sql = f"""
          SELECT {select_cols}
            FROM (
              ({exact_sql})
              UNION ALL
              ({partial_sql})
            ) t
          GROUP BY email
          ORDER BY email ASC
          LIMIT %s OFFSET %s
        """

        count_union_sql = f"""
          SELECT COUNT(*) AS c
            FROM (
              SELECT email FROM (
                ({exact_sql})
                UNION ALL
                ({partial_sql})
              ) u
              GROUP BY email
            ) x
        """

        try:
            conn = get_db()
            with conn.cursor() as cur:
                # count
                cur.execute(count_union_sql, tuple(union_params))
                total = int(cur.fetchone()["c"] or 0)

                # page
                cur.execute(union_sql, tuple(union_params + [page_size, offset]))
                items = cur.fetchall()

            return jsonify({
                "items": items if full else [
                    {
                        "display_name": r.get("display_name"),
                        "email": r.get("email"),
                        "job_title": r.get("job_title"),
                        "company_name": r.get("company_name"),
                    } for r in items
                ],
                "total": total,
                "page": page,
                "page_size": page_size
            }), 200

        except Exception as e:
            return jsonify({"error": f"DB fetch failed: {str(e)}"}), 500

    # Normal path (email/disp/q or empty -> first page)
    count_sql = f"SELECT COUNT(*) AS c FROM user_directory{base_where_sql}"

    rows_sql = f"""
      SELECT {select_cols}
        FROM user_directory
        {base_where_sql}
       GROUP BY email
       ORDER BY email ASC
       LIMIT %s OFFSET %s
    """

    try:
        conn = get_db()
        with conn.cursor() as cur:
            cur.execute(count_sql, tuple(params))
            total = int(cur.fetchone()["c"] or 0)

            cur.execute(rows_sql, tuple(params + [page_size, offset]))
            items = cur.fetchall()

        return jsonify({
            "items": items if full else [
                {
                    "display_name": r.get("display_name"),
                    "email": r.get("email"),
                    "job_title": r.get("job_title"),
                    "company_name": r.get("company_name"),
                } for r in items
            ],
            "total": total,
            "page": page,
            "page_size": page_size
        }), 200

    except Exception as e:
        return jsonify({"error": f"DB fetch failed: {str(e)}"}), 500



# server/routes_admin_images.py
import base64, re, requests
from flask import Blueprint, jsonify, request


bp_images = Blueprint("admin_images", __name__)

# allow only your S3 bucket host(s)
ALLOWED_IMG_HOSTS = {
    "aitkenspenceassets.s3.us-east-1.amazonaws.com",
    # add more if needed
}

IMG_URL_RE = re.compile(r"^https?://([^/]+)(/.*)$", re.IGNORECASE)

@bp_images.route("/api/admin/image_dataurl", methods=["POST"])
@auth_required
@admin_required
def admin_image_dataurl():
    data = request.get_json(silent=True) or {}
    url = (data.get("url") or "").strip()
    if not url:
        return jsonify({"error": "Missing url"}), 400

    m = IMG_URL_RE.match(url)
    if not m:
        return jsonify({"error": "Invalid URL"}), 400

    host = m.group(1).lower()
    if host not in ALLOWED_IMG_HOSTS:
        return jsonify({"error": "Host not allowed"}), 400

    try:
        # Fetch image server-side
        r = requests.get(url, timeout=10, stream=True)
        r.raise_for_status()
        ctype = r.headers.get("Content-Type", "image/jpeg").lower()
        if not ctype.startswith("image/"):
            return jsonify({"error": "Not an image"}), 400

        content = r.content
        b64 = base64.b64encode(content).decode("ascii")
        data_url = f"data:{ctype};base64,{b64}"
        # no caching
        resp = jsonify({"data_url": data_url})
        resp.headers["Cache-Control"] = "no-store, max-age=0"
        return resp, 200
    except requests.RequestException as e:
        return jsonify({"error": f"Fetch failed: {e}"}), 502

# register blueprint
app.register_blueprint(bp_images)


# # ================== MAIN ==================
# if __name__ == "__main__":
#     # For local dev
#     app.run(host="0.0.0.0", port=5000, debug=True)

# ================== MAIN ==================
if __name__ == "__main__":
    # Define the SSL context using your certificate and private key files
    ssl_context = ('certificate.crt', 'private.key')

    # Run the app over HTTPS on port 5000
    app.run(
        ssl_context=ssl_context,
        host="0.0.0.0",
        port=5000,
        debug=True
    )