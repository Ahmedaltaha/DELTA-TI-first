from datetime import datetime
import hashlib
import sqlite3
from typing import Optional
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel
import fastapi.telemetry._asgi as _asgi_tel
_asgi_tel._logs.get_logger = lambda *args, **kwargs: None
app = FastAPI(title="نظام إدارة مواد التعهدات والمستودعات")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

DB_PATH = "store.db"


def hash_pw(password: str) -> str:
  return hashlib.sha256(password.encode("utf-8")).hexdigest()


def get_db():
  conn = sqlite3.connect(DB_PATH)
  conn.row_factory = sqlite3.Row
  return conn


def init_db():
  with get_db() as conn:
    conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                full_name TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('manager', 'accountant', 'worker')),
                is_active INTEGER NOT NULL DEFAULT 1
            )
        """)
    conn.execute("""
            CREATE TABLE IF NOT EXISTS warehouses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                location TEXT DEFAULT '',
                status TEXT NOT NULL DEFAULT 'active'
            )
        """)
    conn.execute("""
            CREATE TABLE IF NOT EXISTS equipment (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                code_or_plate TEXT DEFAULT '',
                status TEXT NOT NULL DEFAULT 'working',
                assigned_site TEXT DEFAULT ''
            )
        """)
    conn.execute("""
            CREATE TABLE IF NOT EXISTS staff_office (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                category TEXT NOT NULL DEFAULT 'staff',
                role_or_desc TEXT DEFAULT '',
                phone TEXT DEFAULT ''
            )
        """)
    conn.execute("""
            CREATE TABLE IF NOT EXISTS materials (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                spec TEXT DEFAULT '',
                unit TEXT NOT NULL,
                cost_price REAL NOT NULL DEFAULT 0,
                sell_price REAL NOT NULL DEFAULT 0,
                min_alert REAL NOT NULL DEFAULT 0,
                UNIQUE(name, spec, unit)
            )
        """)
    conn.execute("""
            CREATE TABLE IF NOT EXISTS stock_balances (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                material_id INTEGER NOT NULL,
                warehouse_id INTEGER NOT NULL,
                quantity REAL NOT NULL DEFAULT 0,
                UNIQUE(material_id, warehouse_id),
                FOREIGN KEY (material_id) REFERENCES materials(id),
                FOREIGN KEY (warehouse_id) REFERENCES warehouses(id)
            )
        """)
    conn.execute("""
            CREATE TABLE IF NOT EXISTS movements (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                material_id INTEGER NOT NULL,
                move_type TEXT NOT NULL CHECK(move_type IN ('buy', 'sell', 'project_use', 'transfer')),
                from_warehouse_id INTEGER,
                to_warehouse_id INTEGER,
                project_name TEXT DEFAULT '',
                quantity REAL NOT NULL CHECK(quantity > 0),
                unit_price REAL NOT NULL DEFAULT 0,
                total_amount REAL NOT NULL DEFAULT 0,
                profit REAL NOT NULL DEFAULT 0,
                note TEXT DEFAULT '',
                actor_name TEXT DEFAULT '',
                created_at TEXT NOT NULL,
                FOREIGN KEY (material_id) REFERENCES materials(id),
                FOREIGN KEY (from_warehouse_id) REFERENCES warehouses(id),
                FOREIGN KEY (to_warehouse_id) REFERENCES warehouses(id)
            )
        """)
    conn.execute("""
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
        """)

    # حسابات افتراضية للتجربة السريعة (يمكن تغييرها أو إضافة غيرها من حساب المدير)
    default_users = [
        ("admin", "المدير العام", hash_pw("1234"), "manager", 1),
        ("acc", "المحاسب", hash_pw("1234"), "accountant", 1),
        ("worker", "عامل الميدان", hash_pw("1234"), "worker", 1),
    ]
    for u in default_users:
      conn.execute(
          """
                INSERT OR IGNORE INTO users (username, full_name, password_hash, role, is_active)
                VALUES (?, ?, ?, ?, ?)
                """,
          u,
      )

    default_warehouses = [
        ("المستودع الرئيسي", "المقر العام", "active"),
        ("مستودع المشاريع", "مواقع التعهدات", "active"),
    ]
    for w in default_warehouses:
      conn.execute(
          "INSERT OR IGNORE INTO warehouses (name, location, status) VALUES (?, ?, ?)",
          w,
      )

    conn.execute(
        "INSERT OR IGNORE INTO settings (key, value) VALUES ('whatsapp_enabled', '0')"
    )
    conn.execute(
        "INSERT OR IGNORE INTO settings (key, value) VALUES ('whatsapp_target', '')"
    )

    conn.commit()


init_db()


class LoginReq(BaseModel):
  username: str
  password: str


class UserCreate(BaseModel):
  username: str
  full_name: str
  password: str
  role: str


class UserToggle(BaseModel):
  is_active: int


class WarehouseCreate(BaseModel):
  name: str
  location: str = ""
  status: str = "active"


class EquipmentCreate(BaseModel):
  name: str
  code_or_plate: str = ""
  status: str = "working"
  assigned_site: str = ""


class StaffOfficeCreate(BaseModel):
  name: str
  category: str = "staff"
  role_or_desc: str = ""
  phone: str = ""


class MaterialCreate(BaseModel):
  name: str
  spec: str = ""
  unit: str
  cost_price: float = 0
  sell_price: float = 0
  min_alert: float = 0
  initial_warehouse_id: Optional[int] = None
  initial_qty: float = 0


class MovementCreate(BaseModel):
  material_id: int
  move_type: str  # "buy", "sell", "project_use", "transfer"
  from_warehouse_id: Optional[int] = None
  to_warehouse_id: Optional[int] = None
  project_name: str = ""
  quantity: float
  unit_price: float = 0
  note: str = ""
  actor_name: str = ""


class WhatsappConfig(BaseModel):
  enabled: bool
  target: str = ""


def require_role(conn, user_id: Optional[int], allowed_roles: list[str]):
  if not user_id:
    raise HTTPException(status_code=401, detail="يجب تسجيل الدخول أولاً")
  user = conn.execute(
      "SELECT id, role, is_active FROM users WHERE id = ?", (user_id,)
  ).fetchone()
  if not user or not user["is_active"]:
    raise HTTPException(
        status_code=403, detail="الحساب غير موجود أو متوقف عن العمل"
    )
  if user["role"] not in allowed_roles:
    raise HTTPException(
        status_code=403, detail="لا تملك صلاحية تنفيذ هذا الإجراء"
    )
  return user


def get_balance(conn, material_id: int, warehouse_id: int) -> float:
  row = conn.execute(
      "SELECT quantity FROM stock_balances WHERE material_id = ? AND warehouse_id = ?",
      (material_id, warehouse_id),
  ).fetchone()
  return float(row["quantity"]) if row else 0.0


def set_balance(conn, material_id: int, warehouse_id: int, qty: float):
  conn.execute(
      """
        INSERT INTO stock_balances (material_id, warehouse_id, quantity)
        VALUES (?, ?, ?)
        ON CONFLICT(material_id, warehouse_id)
        DO UPDATE SET quantity = excluded.quantity
        """,
      (material_id, warehouse_id, round(qty, 3)),
  )


def trigger_whatsapp_notification(conn, text_msg: str):
  enabled_row = conn.execute(
      "SELECT value FROM settings WHERE key = 'whatsapp_enabled'"
  ).fetchone()
  target_row = conn.execute(
      "SELECT value FROM settings WHERE key = 'whatsapp_target'"
  ).fetchone()
  if enabled_row and enabled_row["value"] == "1":
    target = target_row["value"] if target_row else ""
    # نقطة الربط الجاهزة لمزود WhatsApp API (مثل Twilio / Meta Cloud API)
    print(f"[WhatsApp Notification -> {target or 'Default'}]: {text_msg}")


@app.get("/")
def serve_home():
  return FileResponse("index.html")


@app.post("/api/login")
def login(req: LoginReq):
  with get_db() as conn:
    user = conn.execute(
        "SELECT id, username, full_name, role, is_active, password_hash FROM users WHERE username = ?",
        (req.username.strip(),),
    ).fetchone()
    if not user or user["password_hash"] != hash_pw(req.password):
      raise HTTPException(
          status_code=401, detail="اسم المستخدم أو كلمة المرور غير صحيحة"
      )
    if not user["is_active"]:
      raise HTTPException(
          status_code=403,
          detail="تم إيقاف هذا الحساب من قِبل الإدارة — تواصل مع المدير",
      )
    return {
        "id": user["id"],
        "username": user["username"],
        "full_name": user["full_name"],
        "role": user["role"],
    }


@app.get("/api/users")
def list_users(user_id: Optional[int] = None):
  with get_db() as conn:
    require_role(conn, user_id, ["manager"])
    rows = conn.execute(
        "SELECT id, username, full_name, role, is_active FROM users ORDER BY id ASC"
    ).fetchall()
    return [dict(r) for r in rows]


@app.post("/api/users")
def create_user(u: UserCreate, user_id: Optional[int] = None):
  if u.role not in ("manager", "accountant", "worker"):
    raise HTTPException(status_code=400, detail="دور المستخدم غير صحيح")
  with get_db() as conn:
    require_role(conn, user_id, ["manager"])
    try:
      cur = conn.execute(
          """
                INSERT INTO users (username, full_name, password_hash, role, is_active)
                VALUES (?, ?, ?, ?, 1)
                """,
          (u.username.strip(), u.full_name.strip(), hash_pw(u.password), u.role),
      )
      conn.commit()
      return {"id": cur.lastrowid, "message": "تم إنشاء الحساب بنجاح"}
    except sqlite3.IntegrityError:
      raise HTTPException(status_code=400, detail="اسم المستخدم مستخدم مسبقاً")


@app.patch("/api/users/{target_user_id}/status")
def toggle_user_status(
    target_user_id: int, body: UserToggle, user_id: Optional[int] = None
):
  with get_db() as conn:
    require_role(conn, user_id, ["manager"])
    conn.execute(
        "UPDATE users SET is_active = ? WHERE id = ?",
        (1 if body.is_active else 0, target_user_id),
    )
    conn.commit()
    return {"message": "تم تحديث حالة الحساب"}


@app.get("/api/warehouses")
def list_warehouses():
  with get_db() as conn:
    rows = conn.execute("SELECT * FROM warehouses ORDER BY id ASC").fetchall()
    return [dict(r) for r in rows]


@app.post("/api/warehouses")
def create_warehouse(w: WarehouseCreate, user_id: Optional[int] = None):
  with get_db() as conn:
    require_role(conn, user_id, ["manager"])
    if not w.name.strip():
      raise HTTPException(status_code=400, detail="اسم المستودع مطلوب")
    try:
      cur = conn.execute(
          "INSERT INTO warehouses (name, location, status) VALUES (?, ?, ?)",
          (w.name.strip(), w.location.strip(), w.status),
      )
      conn.commit()
      return {"id": cur.lastrowid, "message": "تمت إضافة المستودع"}
    except sqlite3.IntegrityError:
      raise HTTPException(status_code=400, detail="اسم المستودع مكرر")


@app.get("/api/equipment")
def list_equipment():
  with get_db() as conn:
    rows = conn.execute("SELECT * FROM equipment ORDER BY id DESC").fetchall()
    return [dict(r) for r in rows]


@app.post("/api/equipment")
def create_equipment(eq: EquipmentCreate, user_id: Optional[int] = None):
  with get_db() as conn:
    require_role(conn, user_id, ["manager"])
    if not eq.name.strip():
      raise HTTPException(status_code=400, detail="اسم الآلية مطلوب")
    cur = conn.execute(
        """
            INSERT INTO equipment (name, code_or_plate, status, assigned_site)
            VALUES (?, ?, ?, ?)
            """,
        (
            eq.name.strip(),
            eq.code_or_plate.strip(),
            eq.status,
            eq.assigned_site.strip(),
        ),
    )
    conn.commit()
    return {"id": cur.lastrowid, "message": "تمت إضافة الآلية"}


@app.get("/api/staff-office")
def list_staff_office():
  with get_db() as conn:
    rows = conn.execute("SELECT * FROM staff_office ORDER BY id DESC").fetchall()
    return [dict(r) for r in rows]


@app.post("/api/staff-office")
def create_staff_office(item: StaffOfficeCreate, user_id: Optional[int] = None):
  with get_db() as conn:
    require_role(conn, user_id, ["manager"])
    if not item.name.strip():
      raise HTTPException(status_code=400, detail="الاسم مطلوب")
    cur = conn.execute(
        """
            INSERT INTO staff_office (name, category, role_or_desc, phone)
            VALUES (?, ?, ?, ?)
            """,
        (
            item.name.strip(),
            item.category,
            item.role_or_desc.strip(),
            item.phone.strip(),
        ),
    )
    conn.commit()
    return {"id": cur.lastrowid, "message": "تمت الإضافة بنجاح"}


@app.get("/api/whatsapp-config")
def get_whatsapp_config():
  with get_db() as conn:
    en = conn.execute(
        "SELECT value FROM settings WHERE key = 'whatsapp_enabled'"
    ).fetchone()
    tg = conn.execute(
        "SELECT value FROM settings WHERE key = 'whatsapp_target'"
    ).fetchone()
    return {
        "enabled": (en["value"] == "1") if en else False,
        "target": tg["value"] if tg else "",
    }


@app.post("/api/whatsapp-config")
def set_whatsapp_config(cfg: WhatsappConfig, user_id: Optional[int] = None):
  with get_db() as conn:
    require_role(conn, user_id, ["manager"])
    conn.execute(
        "INSERT OR REPLACE INTO settings (key, value) VALUES ('whatsapp_enabled', ?)",
        ("1" if cfg.enabled else "0",),
    )
    conn.execute(
        "INSERT OR REPLACE INTO settings (key, value) VALUES ('whatsapp_target', ?)",
        (cfg.target.strip(),),
    )
    conn.commit()
    return {"message": "تم حفظ إعدادات إشعارات واتساب"}


@app.get("/api/stock")
def get_stock_overview():
  with get_db() as conn:
    materials = conn.execute(
        "SELECT * FROM materials ORDER BY name ASC"
    ).fetchall()
    warehouses = conn.execute(
        "SELECT * FROM warehouses ORDER BY id ASC"
    ).fetchall()
    balances = conn.execute("SELECT * FROM stock_balances").fetchall()

    bal_map = {
        (b["material_id"], b["warehouse_id"]): float(b["quantity"])
        for b in balances
    }

    result = []
    for m in materials:
      mid = m["id"]
      by_warehouse = []
      total_qty = 0.0
      for w in warehouses:
        q = bal_map.get((mid, w["id"]), 0.0)
        total_qty += q
        by_warehouse.append({
            "warehouse_id": w["id"],
            "warehouse_name": w["name"],
            "quantity": round(q, 3),
        })

      result.append({
          "id": mid,
          "name": m["name"],
          "spec": m["spec"],
          "unit": m["unit"],
          "cost_price": round(float(m["cost_price"]), 2),
          "sell_price": round(float(m["sell_price"]), 2),
          "min_alert": float(m["min_alert"]),
          "total_qty": round(total_qty, 3),
          "stock_value": round(total_qty * float(m["cost_price"]), 2),
          "is_low": total_qty <= float(m["min_alert"])
          and float(m["min_alert"]) > 0,
          "by_warehouse": by_warehouse,
      })

    return result


@app.post("/api/materials")
def add_material(mat: MaterialCreate, user_id: Optional[int] = None):
  with get_db() as conn:
    require_role(conn, user_id, ["manager", "accountant"])
    if not mat.name.strip() or not mat.unit.strip():
      raise HTTPException(status_code=400, detail="اسم المادة والوحدة مطلوبان")
    try:
      cur = conn.execute(
          """
                INSERT INTO materials (name, spec, unit, cost_price, sell_price, min_alert)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
          (
              mat.name.strip(),
              mat.spec.strip(),
              mat.unit.strip(),
              mat.cost_price,
              mat.sell_price,
              mat.min_alert,
          ),
      )
      mat_id = cur.lastrowid

      if mat.initial_qty > 0 and mat.initial_warehouse_id:
        set_balance(conn, mat_id, mat.initial_warehouse_id, mat.initial_qty)
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M")
        conn.execute(
            """
                    INSERT INTO movements (
                        material_id, move_type, to_warehouse_id, quantity,
                        unit_price, total_amount, profit, note, created_at
                    ) VALUES (?, 'buy', ?, ?, ?, ?, 0, 'رصيد افتتاحي', ?)
                    """,
            (
                mat_id,
                mat.initial_warehouse_id,
                mat.initial_qty,
                mat.cost_price,
                round(mat.initial_qty * mat.cost_price, 2),
                now_str,
            ),
        )

      trigger_whatsapp_notification(
          conn,
          f"إضافة مادة جديدة: {mat.name} ({mat.spec or '-'}) — كمية افتتاحية: {mat.initial_qty} {mat.unit}",
      )
      conn.commit()
      return {"id": mat_id, "message": "تمت إضافة المادة بنجاح"}
    except sqlite3.IntegrityError:
      raise HTTPException(
          status_code=400,
          detail="هذه المادة بنفس القياس والوحدة مسجلة مسبقاً",
      )


@app.get("/api/movements")
def list_movements():
  with get_db() as conn:
    rows = conn.execute("""
            SELECT mv.*,
                   m.name AS material_name,
                   m.spec AS material_spec,
                   m.unit AS material_unit,
                   wf.name AS from_warehouse_name,
                   wt.name AS to_warehouse_name
            FROM movements mv
            JOIN materials m ON mv.material_id = m.id
            LEFT JOIN warehouses wf ON mv.from_warehouse_id = wf.id
            LEFT JOIN warehouses wt ON mv.to_warehouse_id = wt.id
            ORDER BY mv.id DESC
            LIMIT 80
        """).fetchall()
    return [dict(r) for r in rows]


@app.post("/api/movements")
def create_movement(mv: MovementCreate, user_id: Optional[int] = None):
  if mv.move_type not in ("buy", "sell", "project_use", "transfer"):
    raise HTTPException(status_code=400, detail="نوع الحركة غير صالح")
  if mv.quantity <= 0:
    raise HTTPException(status_code=400, detail="الكمية يجب أن تكون أكبر من صفر")

  with get_db() as conn:
    user = require_role(conn, user_id, ["manager", "accountant", "worker"])
    mat = conn.execute(
        "SELECT * FROM materials WHERE id = ?", (mv.material_id,)
    ).fetchone()
    if not mat:
      raise HTTPException(status_code=404, detail="المادة غير موجودة")

    cost_price = float(mat["cost_price"])
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M")
    profit = 0.0
    total_amount = 0.0
    actor = mv.actor_name.strip() or str(user["id"])

    if mv.move_type == "buy":
      if not mv.to_warehouse_id:
        raise HTTPException(
            status_code=400, detail="اختر المستودع المستلم للشراء"
        )
      current_to = get_balance(conn, mv.material_id, mv.to_warehouse_id)
      all_bals = conn.execute(
          "SELECT quantity FROM stock_balances WHERE material_id = ?",
          (mv.material_id,),
      ).fetchall()
      total_before = sum(float(r["quantity"]) for r in all_bals)
      new_total = total_before + mv.quantity
      new_cost = (
          ((cost_price * total_before) + (mv.unit_price * mv.quantity))
          / new_total
          if new_total > 0
          else mv.unit_price
      )

      set_balance(conn, mv.material_id, mv.to_warehouse_id, current_to + mv.quantity)
      conn.execute(
          "UPDATE materials SET cost_price = ? WHERE id = ?",
          (round(new_cost, 2), mv.material_id),
      )
      total_amount = round(mv.quantity * mv.unit_price, 2)

    elif mv.move_type in ("sell", "project_use"):
      if not mv.from_warehouse_id:
        raise HTTPException(
            status_code=400, detail="اختر المستودع الذي ستُخرج منه المادة"
        )
      if mv.move_type == "project_use" and not mv.project_name.strip():
        raise HTTPException(
            status_code=400, detail="اكتب اسم المشروع الذي انشغلت فيه المادة"
        )

      current_from = get_balance(conn, mv.material_id, mv.from_warehouse_id)
      if current_from < mv.quantity:
        raise HTTPException(
            status_code=400,
            detail=f"الكمية المتوفرة ({current_from} {mat['unit']}) لا تكفي",
        )
      set_balance(
          conn, mv.material_id, mv.from_warehouse_id, current_from - mv.quantity
      )

      if mv.move_type == "sell":
        total_amount = round(mv.quantity * mv.unit_price, 2)
        profit = round((mv.unit_price - cost_price) * mv.quantity, 2)
      else:
        # صرف لمشروع: يحسب بتكلفة المادة التشغيلية وليس كبيع
        total_amount = round(mv.quantity * cost_price, 2)
        profit = 0.0

    elif mv.move_type == "transfer":
      if not mv.from_warehouse_id or not mv.to_warehouse_id:
        raise HTTPException(
            status_code=400, detail="اختر المستودع المرسل والمستقبل"
        )
      if mv.from_warehouse_id == mv.to_warehouse_id:
        raise HTTPException(
            status_code=400, detail="لا يمكن النقل إلى نفس المستودع"
        )
      current_from = get_balance(conn, mv.material_id, mv.from_warehouse_id)
      if current_from < mv.quantity:
        raise HTTPException(
            status_code=400,
            detail=f"الكمية المتوفرة في المستودع المرسل ({current_from} {mat['unit']}) لا تكفي",
        )
      current_to = get_balance(conn, mv.material_id, mv.to_warehouse_id)
      set_balance(
          conn, mv.material_id, mv.from_warehouse_id, current_from - mv.quantity
      )
      set_balance(
          conn, mv.material_id, mv.to_warehouse_id, current_to + mv.quantity
      )
      total_amount = round(mv.quantity * cost_price, 2)

    cur = conn.execute(
        """
            INSERT INTO movements (
                material_id, move_type, from_warehouse_id, to_warehouse_id,
                project_name, quantity, unit_price, total_amount, profit, note, actor_name, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
        (
            mv.material_id,
            mv.move_type,
            mv.from_warehouse_id,
            mv.to_warehouse_id,
            mv.project_name.strip(),
            mv.quantity,
            mv.unit_price,
            total_amount,
            profit,
            mv.note.strip(),
            actor,
            now_str,
        ),
    )

    label_map = {
        "buy": "شراء",
        "sell": "بيع",
        "project_use": f"صرف لمشروع ({mv.project_name.strip()})",
        "transfer": "نقل بين مستودعات",
    }
    trigger_whatsapp_notification(
        conn,
        f"حركة [{label_map[mv.move_type]}]: {mat['name']} ({mat['spec'] or '-'}) — {mv.quantity} {mat['unit']} بواسطة {actor}",
    )
    conn.commit()
    return {"id": cur.lastrowid, "message": "تم تسجيل الحركة بنجاح"}


@app.get("/api/summary")
def get_summary():
  with get_db() as conn:
    today = datetime.now().strftime("%Y-%m-%d")
    sales_row = conn.execute(
        """
            SELECT COALESCE(SUM(total_amount), 0) AS s_total,
                   COALESCE(SUM(profit), 0) AS p_total
            FROM movements
            WHERE move_type = 'sell' AND created_at LIKE ?
            """,
        (f"{today}%",),
    ).fetchone()

    project_use_row = conn.execute(
        """
            SELECT COALESCE(SUM(total_amount), 0) AS pu_total
            FROM movements
            WHERE move_type = 'project_use' AND created_at LIKE ?
            """,
        (f"{today}%",),
    ).fetchone()

    buys_row = conn.execute(
        """
            SELECT COALESCE(SUM(total_amount), 0) AS b_total
            FROM movements
            WHERE move_type = 'buy' AND created_at LIKE ?
            """,
        (f"{today}%",),
    ).fetchone()

    wh_cnt = conn.execute("SELECT COUNT(*) AS c FROM warehouses").fetchone()["c"]
    eq_cnt = conn.execute("SELECT COUNT(*) AS c FROM equipment").fetchone()["c"]
    stock_items = get_stock_overview()

    return {
        "sales_today": round(float(sales_row["s_total"]), 2),
        "profit_today": round(float(sales_row["p_total"]), 2),
        "project_use_today": round(float(project_use_row["pu_total"]), 2),
        "buys_today": round(float(buys_row["b_total"]), 2),
        "stock_value": round(sum(i["stock_value"] for i in stock_items), 2),
        "warehouses_count": wh_cnt,
        "equipment_count": eq_cnt,
        "low_stock_count": sum(1 for i in stock_items if i["is_low"]),
    }
