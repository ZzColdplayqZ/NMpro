"""网络访问控制（NAC）的数据访问层：SSH 账号库、命令模板、执行记录。

设备本身不在这里另起一张表：SSH 凭据直接落在设备监控的 devices 表上
（见 monitor_store.DEVICE_FIELDS 里的 ssh_* 字段），保证同一台交换机
永远只有一条记录，SNMP 指标和 SSH 凭据绑在一起。
"""

from __future__ import annotations

import json

from .database import Database
from .monitor_store import deobfuscate, now_text, now_ts, obfuscate

# 模板用途：本地认证建账号 / 白名单放行 / 配置备份（TFTP）/ 其它通用
KIND_MAC_BIND = "mac-bind"
KIND_MAC_WHITELIST = "mac-whitelist"
KIND_TFTP_BACKUP = "tftp-backup"
KIND_OTHER = "other"
TEMPLATE_KINDS = (KIND_MAC_BIND, KIND_MAC_WHITELIST, KIND_TFTP_BACKUP, KIND_OTHER)

KIND_LABELS = {
    KIND_MAC_BIND: "本地认证",
    KIND_MAC_WHITELIST: "白名单",
    KIND_TFTP_BACKUP: "配置备份",
    KIND_OTHER: "通用",
}

ACCOUNT_FIELDS = ("name", "username", "password", "port", "remark")
ACCOUNT_SECRET_FIELDS = ("password",)

SCHEMA = """
CREATE TABLE IF NOT EXISTS nac_accounts (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL DEFAULT '',
    username    TEXT NOT NULL DEFAULT '',
    password    TEXT NOT NULL DEFAULT '',
    port        INTEGER NOT NULL DEFAULT 22,
    remark      TEXT NOT NULL DEFAULT '',
    created_at  TEXT NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_nac_accounts_name ON nac_accounts(name);

CREATE TABLE IF NOT EXISTS nac_templates (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT NOT NULL DEFAULT '',
    kind        TEXT NOT NULL DEFAULT 'other',
    content     TEXT NOT NULL DEFAULT '',
    variables   TEXT NOT NULL DEFAULT '[]',
    builtin     INTEGER NOT NULL DEFAULT 0,
    builtin_ver INTEGER NOT NULL DEFAULT 0,
    remark      TEXT NOT NULL DEFAULT '',
    -- 「保存输出结果」：把设备回显写成本机文件；目录与文件名都支持 {变量}
    save_output INTEGER NOT NULL DEFAULT 0,
    save_dir    TEXT NOT NULL DEFAULT '',
    save_name   TEXT NOT NULL DEFAULT '',
    created_at  TEXT NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_nac_templates_name ON nac_templates(name);

CREATE TABLE IF NOT EXISTS nac_records (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    ts            INTEGER NOT NULL DEFAULT 0,
    kind          TEXT NOT NULL DEFAULT '',
    mac           TEXT NOT NULL DEFAULT '',
    device_id     INTEGER NOT NULL DEFAULT 0,
    device_name   TEXT NOT NULL DEFAULT '',
    device_ip     TEXT NOT NULL DEFAULT '',
    template_id   INTEGER NOT NULL DEFAULT 0,
    template_name TEXT NOT NULL DEFAULT '',
    commands      TEXT NOT NULL DEFAULT '',
    output        TEXT NOT NULL DEFAULT '',
    ok            INTEGER NOT NULL DEFAULT 1,
    error         TEXT NOT NULL DEFAULT '',
    save_path     TEXT NOT NULL DEFAULT '',
    operator      TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_nac_records_ts ON nac_records(ts);
CREATE INDEX IF NOT EXISTS idx_nac_records_mac ON nac_records(mac);

-- 命令模板的定时任务：到点自动下发，下一轮什么时候跑存在 next_ts 里。
CREATE TABLE IF NOT EXISTS nac_tasks (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    name             TEXT NOT NULL DEFAULT '',
    template_id      INTEGER NOT NULL DEFAULT 0,
    template_name    TEXT NOT NULL DEFAULT '',
    device_ids       TEXT NOT NULL DEFAULT '[]',
    var_values       TEXT NOT NULL DEFAULT '{}',
    freq             TEXT NOT NULL DEFAULT 'daily',
    at_time          TEXT NOT NULL DEFAULT '02:30',
    weekdays         TEXT NOT NULL DEFAULT '',
    day              INTEGER NOT NULL DEFAULT 1,
    once_ts          INTEGER NOT NULL DEFAULT 0,
    interval_minutes INTEGER NOT NULL DEFAULT 60,
    channels         TEXT NOT NULL DEFAULT '',
    notify           INTEGER NOT NULL DEFAULT 1,
    enabled          INTEGER NOT NULL DEFAULT 1,
    remark           TEXT NOT NULL DEFAULT '',
    last_ts          INTEGER NOT NULL DEFAULT 0,
    last_ok          INTEGER NOT NULL DEFAULT 0,
    last_error       TEXT NOT NULL DEFAULT '',
    last_total       INTEGER NOT NULL DEFAULT 0,
    last_success     INTEGER NOT NULL DEFAULT 0,
    next_ts          INTEGER NOT NULL DEFAULT 0,
    created_at       TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_nac_tasks_next ON nac_tasks(next_ts);

-- Portal 认证管理：一个「portal 服务器」= 一台设备 + 一个用户组（默认 system）。
-- 网页上每个选项卡就是一条记录；last_* 是最近一次同步的结果，由常驻线程每小时刷新。
CREATE TABLE IF NOT EXISTS nac_portals (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id     INTEGER NOT NULL DEFAULT 0,
    device_name   TEXT NOT NULL DEFAULT '',
    user_group    TEXT NOT NULL DEFAULT 'system',
    last_ts       INTEGER NOT NULL DEFAULT 0,
    last_ok       INTEGER NOT NULL DEFAULT 0,
    last_error    TEXT NOT NULL DEFAULT '',
    last_total    INTEGER NOT NULL DEFAULT 0,
    last_online   INTEGER NOT NULL DEFAULT 0,
    last_raw      TEXT NOT NULL DEFAULT '',
    created_at    TEXT NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_nac_portals_uniq ON nac_portals(device_id, user_group);

-- 同步回来的一行：用户名 + 一个 IP + 一个 MAC。
-- 同一个用户名的多行在界面上合并成一行（IP / MAC 各自换行列出）。
CREATE TABLE IF NOT EXISTS nac_portal_users (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    portal_id   INTEGER NOT NULL DEFAULT 0,
    username    TEXT NOT NULL DEFAULT '',
    ip          TEXT NOT NULL DEFAULT '',
    mac         TEXT NOT NULL DEFAULT '',
    online      INTEGER NOT NULL DEFAULT 0,
    in_group    INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_nac_portal_users_pid ON nac_portal_users(portal_id);

-- Portal 用户名 → 姓名对照（用户名基本都是拼音，界面上要显示中文姓名）。
-- 全局一份即可：同一个人在几台设备上都用同一个账号。由 Portal 页右上角「用户名映射」维护，
-- 也支持直接导入「姓名 / 拼音」对照表；name 为空表示这条映射删掉。
CREATE TABLE IF NOT EXISTS nac_portal_names (
    username   TEXT PRIMARY KEY,
    name       TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL DEFAULT ''
);

-- Portal 页的「操作」：把一条命令模板挂成用户行后面的按钮。
-- 命令里可以写 {用户名} {IP} {MAC} {用户组} 这些变量，点按钮时按当前行取值渲染，
-- 确认后下发。只存模板 id + 按钮文字，模板内容改了按钮跟着变；模板被删了按钮会提示重挂。
CREATE TABLE IF NOT EXISTS nac_portal_actions (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    label         TEXT NOT NULL DEFAULT '',
    template_id   INTEGER NOT NULL DEFAULT 0,
    template_name TEXT NOT NULL DEFAULT '',
    created_at    TEXT NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_nac_portal_actions_label
    ON nac_portal_actions(label);
"""

# 定时任务里可写的字段：前一段是界面填的计划，template_name 是服务端按模板
# 查出来的快照（模板删了也要知道这任务原来跑的是什么），其余执行状态字段
# （last_* / next_ts）只由 save_task_result / save_task_schedule 维护。
TASK_FIELDS = ("name", "template_id", "template_name", "device_ids", "var_values",
               "freq", "at_time", "weekdays", "day", "once_ts", "interval_minutes",
               "channels", "notify", "enabled", "remark")
TASK_JSON_FIELDS = ("device_ids", "var_values")

# 设备端实际执行的命令模板（内置，可复制成自定义模板后再改）。
# 变量命名规则：mac_hy_uc = AA-BB-CC-DD-EE-FF，mac_hy_lc = aa-bb-cc-dd-ee-ff，
# 两者是同一个 MAC 的两种写法 —— 交换机对用户名和密码大小写的宽容度不同，
# 所以模板里按设备实际需要挑对应的那个变量用。
_VARS_MAC_BOTH = json.dumps(
    [
        {"name": "mac_hy_uc", "label": "MAC（大写连字符）", "type": "mac",
         "format": "hy-uc", "mac_var": True, "required": True},
        {"name": "mac_hy_lc", "label": "MAC（小写连字符）", "type": "mac",
         "format": "hy-lc", "mac_var": False, "required": True},
    ],
    ensure_ascii=False,
)
_VARS_MAC_LC = json.dumps(
    [
        {"name": "mac_hy_lc", "label": "MAC（小写连字符）", "type": "mac",
         "format": "hy-lc", "mac_var": True, "required": True},
    ],
    ensure_ascii=False,
)
# TFTP 备份：服务器地址由系统按"跟目标设备同网段的本机地址"自动挑（本机常常
# 双网卡），文件名用设备自己的 IP，省得一堆 startup.cfg 混在一起分不清。
_VARS_TFTP_BACKUP = json.dumps(
    [
        {"name": "tftp_server", "label": "TFTP 服务器地址", "type": "tftp_server"},
        {"name": "dev_ip", "label": "设备地址（当备份文件名）", "type": "device",
         "device_field": "ip"},
    ],
    ensure_ascii=False,
)

# 内置模板的版本号：以后改了内置命令就把它 +1，启动时会把内置模板升级到最新
# 内容（用户自己新建的模板不受影响，内置模板被改过后也会被覆盖回默认，
# 所以界面上内置模板只读，要改请"另存为副本"）。
BUILTIN_TEMPLATE_VER = 2

# 注意：模板里故意不含 save —— 保存命令由使用者自己往模板里加（`save force`），
# 免得工具在没人盯着的时候把半截配置写进启动配置。
BUILTIN_TEMPLATES = (
    {
        "name": "本地认证建账号",
        "kind": KIND_MAC_BIND,
        "content": (
            "system-view\n"
            "local-user {mac_hy_uc} class network\n"
            "password simple {mac_hy_uc}\n"
            "service-type lan-access\n"
            "authorization-attribute user-role network-operator\n"
            "quit\n"
            "quit\n"
        ),
        "variables": _VARS_MAC_BOTH,
        "remark": "system-view 下直接敲；把 MAC 当账号名建本地用户。"
                  "要保存配置请自行加一条 save force。",
    },
    {
        "name": "白名单放行",
        "kind": KIND_MAC_WHITELIST,
        "content": (
            "system-view\n"
            "wlan whitelist mac-address {mac_hy_lc}\n"
            "quit\n"
        ),
        "variables": _VARS_MAC_LC,
        "remark": "system-view 下直接敲（不需要进 wlan 子视图），MAC 用小写连字符。"
                  "要保存配置请自行加一条 save force。",
    },
    {
        "name": "TFTP 备份配置文件",
        "kind": KIND_TFTP_BACKUP,
        "content": (
            "# 用 TFTP 把设备上的启动配置传到本机的 TFTP 服务，文件名用设备 IP\n"
            "tftp {tftp_server} put flash:/startup.cfg {dev_ip}.cfg\n"
        ),
        "variables": _VARS_TFTP_BACKUP,
        "remark": "用之前先在「管理 → TFTP 服务」里把服务开起来并允许写入。"
                  "服务器地址由系统自动挑：在本机多块网卡里选与目标设备同网段的那个"
                  "（先比 /24，再 /16、/8）；备份文件落在 TFTP 目录下按设备 IP 分的子目录里，"
                  "在 TFTP 页面就能下载。备份的是设备上「已保存」的启动配置，想连当前还没"
                  "保存的运行配置一起备份，就在模板最前面加一条 save force。"
                  "设备上的启动配置文件名默认是 flash:/startup.cfg，个别型号不一样，"
                  "改这条命令即可。",
    },
)


class NacStore:
    """NAC 的数据访问对象；连接复用 Database 的线程内连接。"""

    def __init__(self, db: Database, secret: str = ""):
        self.db = db
        self.secret = secret or "monitor-fallback-secret"

    def connect(self):
        return self.db.connect()

    def init_schema(self) -> None:
        conn = self.connect()
        with conn:
            conn.executescript(SCHEMA)
        self._migrate(conn)
        self.seed_templates()

    def _migrate(self, conn) -> None:
        """给早期版本建好的表补新列（老库首次打开时自动补齐）。"""
        existing = {row["name"] for row in conn.execute("PRAGMA table_info(nac_templates)")}
        if existing and "builtin_ver" not in existing:
            with conn:
                conn.execute(
                    "ALTER TABLE nac_templates ADD COLUMN builtin_ver INTEGER NOT NULL DEFAULT 0"
                )
        # 命令模板的「保存输出结果」与执行记录里的落盘路径，都是后加的列
        added = (
            ("nac_templates", "save_output", "INTEGER NOT NULL DEFAULT 0"),
            ("nac_templates", "save_dir", "TEXT NOT NULL DEFAULT ''"),
            ("nac_templates", "save_name", "TEXT NOT NULL DEFAULT ''"),
            ("nac_records", "save_path", "TEXT NOT NULL DEFAULT ''"),
            ("nac_portal_users", "in_group", "INTEGER NOT NULL DEFAULT 1"),
            # 命令模板定时任务支持"仅一次"：存具体执行时刻（epoch 秒）
            ("nac_tasks", "once_ts", "INTEGER NOT NULL DEFAULT 0"),
        )
        for table, column, ddl in added:
            columns = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})")}
            if columns and column not in columns:
                with conn:
                    conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")

    # ------------------------------------------------------------ 账号库
    def _account_row(self, row, reveal: bool) -> dict:
        item = dict(row)
        stored = item.get("password") or ""
        if reveal:
            item["password"] = deobfuscate(stored, self.secret)
        else:
            item["password"] = ""
            item["password_set"] = bool(stored)
        return item

    def list_accounts(self, reveal: bool = False) -> list:
        rows = self.connect().execute("SELECT * FROM nac_accounts ORDER BY id").fetchall()
        return [self._account_row(row, reveal) for row in rows]

    def get_account(self, account_id: int, reveal: bool = True) -> dict | None:
        row = self.connect().execute(
            "SELECT * FROM nac_accounts WHERE id = ?", (int(account_id or 0),)
        ).fetchone()
        if not row:
            return None
        item = dict(row)
        item["password"] = deobfuscate(item.get("password") or "", self.secret) if reveal else ""
        item["password_set"] = bool(row["password"])
        return item

    def save_account(self, data: dict, account_id: int | None = None) -> int:
        values = {}
        for key in ACCOUNT_FIELDS:
            if key not in data or data[key] is None:
                continue
            values[key] = data[key]
        name = str(values.get("name") or "").strip()
        if not name:
            raise ValueError("账号名称不能为空")
        if not str(values.get("username") or "").strip():
            raise ValueError("登录用户名不能为空")
        values["name"] = name
        if "port" in values:
            values["port"] = int(values["port"] or 22)
        # 空口令表示"保持原值"，避免编辑账号时把已存密码抹掉
        if not values.get("password"):
            values.pop("password", None)
        elif "password" in values:
            values["password"] = obfuscate(str(values["password"]), self.secret)

        conn = self.connect()
        if account_id:
            if not values:
                return int(account_id)
            with conn:
                conn.execute(
                    f"UPDATE nac_accounts SET {', '.join(k + ' = ?' for k in values)} WHERE id = ?",
                    list(values.values()) + [int(account_id)],
                )
            return int(account_id)
        values.setdefault("port", 22)
        values["created_at"] = now_text()
        with conn:
            cur = conn.execute(
                f"INSERT INTO nac_accounts ({', '.join(values)}) "
                f"VALUES ({', '.join('?' for _ in values)})",
                list(values.values()),
            )
        return int(cur.lastrowid)

    def delete_account(self, account_id: int) -> bool:
        conn = self.connect()
        with conn:
            # 引用该账号的设备解绑，回落到"未配置凭据"，而不是留个悬空 id
            conn.execute(
                "UPDATE devices SET ssh_account_id = 0 WHERE ssh_account_id = ?",
                (int(account_id),),
            )
            cur = conn.execute("DELETE FROM nac_accounts WHERE id = ?", (int(account_id),))
        return cur.rowcount > 0

    # ------------------------------------------------------ 设备 SSH 凭据
    def device_ssh_credentials(self, device: dict) -> dict:
        """把设备上的 SSH 凭据解析成真正要用的那一份。

        优先级：设备自己填的为空时用引用的账号；账号被删则视为未配置。
        """
        host = str(device.get("ip") or "").strip()
        port = int(device.get("ssh_port") or 22)
        username = str(device.get("ssh_user") or "").strip()
        password = str(device.get("ssh_pass") or "")
        source = "device" if (username or password) else ""
        account_id = int(device.get("ssh_account_id") or 0)
        if account_id:
            account = self.get_account(account_id, reveal=True)
            if account:
                if not username:
                    username = account.get("username") or ""
                if not password:
                    password = account.get("password") or ""
                if not device.get("ssh_port"):
                    port = int(account.get("port") or 22)
                source = source or "account"
        return {"host": host, "port": port, "username": username,
                "password": password, "source": source}

    def mark_device_ssh(self, device_id: int, ok: bool, error: str = "",
                        status: str = "") -> None:
        conn = self.connect()
        with conn:
            conn.execute(
                "UPDATE devices SET ssh_status = ?, ssh_last_ts = ?, ssh_last_error = ? "
                "WHERE id = ?",
                (status or ("ok" if ok else "fail"), now_ts(), (error or "")[:1000],
                 int(device_id)),
            )

    # ------------------------------------------------------------ 模板
    def list_templates(self) -> list:
        rows = self.connect().execute(
            "SELECT * FROM nac_templates ORDER BY builtin DESC, id"
        ).fetchall()
        return [self._template_row(row) for row in rows]

    def get_template(self, template_id: int) -> dict | None:
        row = self.connect().execute(
            "SELECT * FROM nac_templates WHERE id = ?", (int(template_id or 0),)
        ).fetchone()
        return self._template_row(row) if row else None

    @staticmethod
    def _template_row(row) -> dict:
        item = dict(row)
        try:
            item["variables"] = json.loads(item.get("variables") or "[]")
        except (ValueError, TypeError):
            item["variables"] = []
        item["kind_label"] = KIND_LABELS.get(item.get("kind"), "通用")
        # 库里存的是 0/1，这里换成真正的布尔，省得前端去认 "0" 这种字符串
        item["save_output"] = bool(item.get("save_output"))
        return item

    def save_template(self, data: dict, template_id: int | None = None) -> int:
        fields = ("name", "kind", "content", "remark",
                  "save_output", "save_dir", "save_name")
        values = {k: data[k] for k in fields if data.get(k) is not None}
        if "save_output" in values:
            values["save_output"] = 1 if values["save_output"] else 0
        for key in ("save_dir", "save_name"):
            if key in values:
                values[key] = str(values[key] or "").strip()
        name = str(values.get("name") or "").strip()
        if not name:
            raise ValueError("模板名称不能为空")
        if not str(values.get("content") or "").strip():
            raise ValueError("模板内容不能为空")
        values["name"] = name
        if values.get("kind") not in TEMPLATE_KINDS:
            values["kind"] = KIND_OTHER
        if "variables" in data and data["variables"] is not None:
            values["variables"] = json.dumps(data["variables"], ensure_ascii=False)
        conn = self.connect()
        if template_id:
            row = conn.execute(
                "SELECT builtin FROM nac_templates WHERE id = ?", (int(template_id),)
            ).fetchone()
            if row is None:
                raise ValueError("模板不存在")
            if row["builtin"]:
                # 内置模板被手工改过（例如自己加了 save force）：标记成"用户版本"，
                # 以后不再跟着内置升级走，免得改动被下一次升级冲掉。
                values["builtin_ver"] = -1
            if values:
                with conn:
                    conn.execute(
                        f"UPDATE nac_templates SET {', '.join(k + ' = ?' for k in values)} "
                        "WHERE id = ?",
                        list(values.values()) + [int(template_id)],
                    )
            return int(template_id)
        values["created_at"] = now_text()
        with conn:
            cur = conn.execute(
                f"INSERT INTO nac_templates ({', '.join(values)}) "
                f"VALUES ({', '.join('?' for _ in values)})",
                list(values.values()),
            )
        return int(cur.lastrowid)

    def delete_template(self, template_id: int) -> bool:
        conn = self.connect()
        with conn:
            cur = conn.execute(
                "DELETE FROM nac_templates WHERE id = ? AND builtin = 0", (int(template_id),)
            )
        return cur.rowcount > 0

    def seed_templates(self) -> int:
        """内置模板的补齐与升级。

        - 名称不存在 → 插入；
        - 存在且是内置、用户没改过、版本落后 → 覆盖成最新内容；
        - 用户改过的内置模板（builtin_ver = -1）与自建模板一律不碰。
        """
        changed = 0
        conn = self.connect()
        for tpl in BUILTIN_TEMPLATES:
            row = conn.execute(
                "SELECT id, builtin, builtin_ver FROM nac_templates WHERE name = ?",
                (tpl["name"],),
            ).fetchone()
            if row is None:
                with conn:
                    conn.execute(
                        "INSERT INTO nac_templates (name, kind, content, variables, builtin, "
                        "builtin_ver, remark, created_at) VALUES (?, ?, ?, ?, 1, ?, ?, ?)",
                        (tpl["name"], tpl["kind"], tpl["content"], tpl["variables"],
                         BUILTIN_TEMPLATE_VER, tpl["remark"], now_text()),
                    )
                changed += 1
                continue
            if not row["builtin"]:
                continue
            version = int(row["builtin_ver"] or 0)
            if version < 0 or version >= BUILTIN_TEMPLATE_VER:
                continue
            with conn:
                conn.execute(
                    "UPDATE nac_templates SET kind = ?, content = ?, variables = ?, "
                    "builtin_ver = ?, remark = ? WHERE id = ?",
                    (tpl["kind"], tpl["content"], tpl["variables"],
                     BUILTIN_TEMPLATE_VER, tpl["remark"], row["id"]),
                )
            changed += 1
        return changed

    # ------------------------------------------------------------ 定时任务
    def list_tasks(self) -> list:
        rows = self.connect().execute("SELECT * FROM nac_tasks ORDER BY id").fetchall()
        return [self._task_row(row) for row in rows]

    def get_task(self, task_id: int) -> dict | None:
        row = self.connect().execute(
            "SELECT * FROM nac_tasks WHERE id = ?", (int(task_id or 0),)
        ).fetchone()
        return self._task_row(row) if row else None

    @staticmethod
    def _task_row(row) -> dict:
        item = dict(row)
        for field in TASK_JSON_FIELDS:
            fallback = [] if field == "device_ids" else {}
            try:
                item[field] = json.loads(item.get(field) or json.dumps(fallback))
            except (ValueError, TypeError):
                item[field] = fallback
            if not isinstance(item[field], type(fallback)):
                item[field] = fallback
        return item

    def save_task(self, data: dict, task_id: int | None = None) -> int:
        """新建 / 保存任务。

        计划字段（周期、时间、星期…）先经 ``nac_tasks.normalize_task`` 夹好再进来，
        这里只管落库；下次执行时间由调度线程或接口在保存后另行推进。
        """
        values = {k: data[k] for k in TASK_FIELDS if data.get(k) is not None}
        for field in TASK_JSON_FIELDS:
            if field in values:
                values[field] = json.dumps(values[field], ensure_ascii=False)
        conn = self.connect()
        if task_id:
            row = conn.execute("SELECT id FROM nac_tasks WHERE id = ?",
                               (int(task_id),)).fetchone()
            if row is None:
                raise ValueError("任务不存在")
            if values:
                with conn:
                    conn.execute(
                        f"UPDATE nac_tasks SET {', '.join(k + ' = ?' for k in values)} "
                        "WHERE id = ?",
                        list(values.values()) + [int(task_id)],
                    )
            return int(task_id)
        values["created_at"] = now_text()
        with conn:
            cur = conn.execute(
                f"INSERT INTO nac_tasks ({', '.join(values)}) "
                f"VALUES ({', '.join('?' for _ in values)})",
                list(values.values()),
            )
        return int(cur.lastrowid)

    def delete_task(self, task_id: int) -> bool:
        conn = self.connect()
        with conn:
            cur = conn.execute("DELETE FROM nac_tasks WHERE id = ?", (int(task_id),))
        return cur.rowcount > 0

    def save_task_schedule(self, task_id: int, next_ts: int) -> None:
        """只挪下次执行时间：调度线程在开跑前先占位，跑得久也不会被重复触发。"""
        conn = self.connect()
        with conn:
            conn.execute("UPDATE nac_tasks SET next_ts = ? WHERE id = ?",
                         (int(next_ts or 0), int(task_id or 0)))

    def save_task_result(self, task_id: int, last_ts: int, ok: bool, error: str = "",
                         total: int = 0, success: int = 0) -> None:
        """记一次执行结果（下次执行时间由 save_task_schedule 单独推，这里不碰）。"""
        conn = self.connect()
        with conn:
            conn.execute(
                "UPDATE nac_tasks SET last_ts = ?, last_ok = ?, last_error = ?, "
                "last_total = ?, last_success = ? WHERE id = ?",
                (int(last_ts or 0), 1 if ok else 0, (error or "")[:1000],
                 int(total or 0), int(success or 0), int(task_id or 0)),
            )

    def update_task_template_name(self, task_id: int, name: str) -> None:
        """模板改名后同步任务上显示的快照名。"""
        conn = self.connect()
        with conn:
            conn.execute("UPDATE nac_tasks SET template_name = ? WHERE id = ?",
                         (str(name or ""), int(task_id or 0)))

    # ------------------------------------------------------------ 执行记录
    def add_record(self, data: dict) -> int:
        values = {
            "ts": int(data.get("ts") or now_ts()),
            "kind": str(data.get("kind") or ""),
            "mac": str(data.get("mac") or ""),
            "device_id": int(data.get("device_id") or 0),
            "device_name": str(data.get("device_name") or ""),
            "device_ip": str(data.get("device_ip") or ""),
            "template_id": int(data.get("template_id") or 0),
            "template_name": str(data.get("template_name") or ""),
            "commands": str(data.get("commands") or ""),
            "output": str(data.get("output") or ""),
            "ok": 1 if data.get("ok") else 0,
            "error": str(data.get("error") or ""),
            "save_path": str(data.get("save_path") or ""),
            "operator": str(data.get("operator") or ""),
        }
        conn = self.connect()
        with conn:
            cur = conn.execute(
                f"INSERT INTO nac_records ({', '.join(values)}) "
                f"VALUES ({', '.join('?' for _ in values)})",
                list(values.values()),
            )
        return int(cur.lastrowid)

    def list_records(self, page: int = 1, page_size: int = 20, keyword: str = "",
                     ok: str = "") -> dict:
        page = max(1, int(page or 1))
        page_size = min(200, max(1, int(page_size or 20)))
        clauses, params = [], []
        keyword = (keyword or "").strip()
        if keyword:
            clauses.append("(mac LIKE ? OR device_name LIKE ? OR device_ip LIKE ? "
                           "OR template_name LIKE ?)")
            params.extend(["%" + keyword + "%"] * 4)
        if ok in ("0", "1"):
            clauses.append("ok = ?")
            params.append(int(ok))
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        conn = self.connect()
        total = conn.execute("SELECT COUNT(*) FROM nac_records" + where, params).fetchone()[0]
        rows = conn.execute(
            "SELECT * FROM nac_records" + where + " ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?",
            params + [page_size, (page - 1) * page_size],
        ).fetchall()
        return {"total": total, "page": page, "page_size": page_size,
                "items": [dict(row) for row in rows]}

    def delete_records(self, days: int = 90) -> int:
        cut = now_ts() - max(1, int(days or 90)) * 86400
        conn = self.connect()
        with conn:
            cur = conn.execute("DELETE FROM nac_records WHERE ts < ?", (cut,))
        return cur.rowcount

    # ------------------------------------------------------------ Portal 认证
    # 一个 portal 服务器 = 一台设备 + 一个用户组；页面上一个选项卡对应一条记录。
    def list_portals(self) -> list:
        rows = self.connect().execute(
            "SELECT * FROM nac_portals ORDER BY id").fetchall()
        return [self._portal_row(row) for row in rows]

    def get_portal(self, portal_id: int) -> dict | None:
        row = self.connect().execute(
            "SELECT * FROM nac_portals WHERE id = ?", (int(portal_id or 0),)).fetchone()
        return self._portal_row(row) if row else None

    @staticmethod
    def _portal_row(row) -> dict:
        item = dict(row)
        item["last_ok"] = bool(item.get("last_ok"))
        return item

    def save_portal(self, data: dict, portal_id: int | None = None) -> int:
        """新建 / 保存一个 portal 服务器；同一台设备 + 同一个用户组只留一个。"""
        device_id = int(data.get("device_id") or 0)
        group = str(data.get("user_group") or "system").strip() or "system"
        if device_id <= 0:
            raise ValueError("请选择设备")
        if len(group) > 64:
            raise ValueError("用户组名太长了")
        device_name = str(data.get("device_name") or "").strip()
        conn = self.connect()
        hit = conn.execute(
            "SELECT id FROM nac_portals WHERE device_id = ? AND user_group = ?",
            (device_id, group)).fetchone()
        if hit and int(hit["id"]) != int(portal_id or 0):
            raise ValueError("这台设备的「%s」用户组已经加过了" % group)
        with conn:
            if portal_id:
                conn.execute(
                    "UPDATE nac_portals SET device_id = ?, device_name = ?, user_group = ? "
                    "WHERE id = ?", (device_id, device_name, group, int(portal_id)))
                return int(portal_id)
            cur = conn.execute(
                "INSERT INTO nac_portals (device_id, device_name, user_group, created_at) "
                "VALUES (?, ?, ?, ?)", (device_id, device_name, group, now_text()))
        return int(cur.lastrowid)

    def delete_portal(self, portal_id: int) -> bool:
        conn = self.connect()
        with conn:
            conn.execute("DELETE FROM nac_portal_users WHERE portal_id = ?",
                         (int(portal_id),))
            cur = conn.execute("DELETE FROM nac_portals WHERE id = ?", (int(portal_id),))
        return cur.rowcount > 0

    def portal_users(self, portal_id: int) -> list:
        rows = self.connect().execute(
            "SELECT * FROM nac_portal_users WHERE portal_id = ? "
            "ORDER BY online DESC, username, ip, mac", (int(portal_id),)).fetchall()
        items = []
        for row in rows:
            item = dict(row)
            item["online"] = bool(item.get("online"))
            item["in_group"] = bool(item.get("in_group", 1))
            items.append(item)
        return items

    # ---------------------------------------------- Portal 用户名 → 姓名对照
    def portal_name_map(self) -> dict:
        """{小写用户名: 姓名}：给列表每一行补「姓名」用，比对时不分大小写。"""
        rows = self.connect().execute(
            "SELECT username, name FROM nac_portal_names WHERE name <> ''").fetchall()
        return {str(row["username"] or "").strip().lower(): str(row["name"] or "")
                for row in rows if str(row["username"] or "").strip()}

    def list_portal_names(self) -> list:
        """对照表：Portal 里出现过、但还没映射姓名的用户名排在前面（unmapped=True）。

        没映射的用户名从 Portal 用户表里取（同步回来的都是真实登录过的账号），
        这样不用先手工加一行才知道有谁没对上；已映射的按用户名排在后面。
        """
        conn = self.connect()
        rows = conn.execute(
            "SELECT username, name, updated_at FROM nac_portal_names "
            "ORDER BY username").fetchall()
        items = [dict(row, unmapped=False) for row in rows]
        known = {str(item["username"] or "").strip().lower()
                 for item in items if str(item["name"] or "").strip()}
        missing = []
        for row in conn.execute(
                "SELECT DISTINCT TRIM(username) FROM nac_portal_users "
                "WHERE TRIM(username) <> '' ORDER BY TRIM(username)").fetchall():
            user = str(row[0] or "").strip()
            if user and user.lower() not in known:
                missing.append({"username": user, "name": "", "updated_at": "",
                                "unmapped": True})
        return missing + items

    def save_portal_name(self, username: str, name: str) -> dict:
        """新增/修改一条映射；姓名留空等于把这条映射删掉。"""
        user = str(username or "").strip()
        item = str(name or "").strip()
        if not user:
            raise ValueError("用户名不能为空")
        if len(user) > 64:
            raise ValueError("用户名最多 64 个字符")
        conn = self.connect()
        with conn:
            if not item:
                conn.execute("DELETE FROM nac_portal_names WHERE username = ?", (user,))
                return {"username": user, "name": "", "removed": True}
            conn.execute(
                "INSERT OR REPLACE INTO nac_portal_names (username, name, updated_at) "
                "VALUES (?, ?, ?)", (user, item[:64], now_text()))
        return {"username": user, "name": item[:64], "removed": False}

    def save_portal_names(self, pairs) -> dict:
        """批量导入：一次事务写完整批，返回新增 / 改动 / 没变的条数。"""
        existing = {str(row["username"]): str(row["name"] or "") for row in
                    self.connect().execute("SELECT username, name FROM nac_portal_names")}
        added = updated = same = 0
        stamp = now_text()
        conn = self.connect()
        with conn:
            for username, name in pairs:
                user = str(username or "").strip()
                item = str(name or "").strip()
                if not user or not item:
                    continue
                if user not in existing:
                    added += 1
                elif existing[user] != item[:64]:
                    updated += 1
                else:
                    same += 1
                conn.execute(
                    "INSERT OR REPLACE INTO nac_portal_names (username, name, updated_at) "
                    "VALUES (?, ?, ?)", (user, item[:64], stamp))
        return {"added": added, "updated": updated, "same": same}

    def save_portal_sync(self, portal_id: int, rows: list, ok: bool, error: str = "",
                         raw: str = "", total: int = 0, online: int = 0) -> None:
        """整表替换：一次同步就是一个完整快照，先删后插，不留上次的半截数据。"""
        conn = self.connect()
        with conn:
            conn.execute("DELETE FROM nac_portal_users WHERE portal_id = ?",
                         (int(portal_id),))
            conn.executemany(
                "INSERT INTO nac_portal_users (portal_id, username, ip, mac, online, in_group) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                [(int(portal_id), str(item.get("username") or ""),
                  str(item.get("ip") or ""), str(item.get("mac") or ""),
                  1 if item.get("online") else 0, 1 if item.get("in_group") else 0)
                 for item in rows],
            )
            conn.execute(
                "UPDATE nac_portals SET last_ts = ?, last_ok = ?, last_error = ?, "
                "last_total = ?, last_online = ?, last_raw = ? WHERE id = ?",
                (int(now_ts()), 1 if ok else 0, str(error or "")[:500], int(total),
                 int(online), str(raw or "")[:20000], int(portal_id)),
            )

    # ------------------------------------------- Portal 行操作（命令模板按钮）
    def list_portal_actions(self) -> list:
        rows = self.connect().execute(
            "SELECT * FROM nac_portal_actions ORDER BY id").fetchall()
        return [dict(row) for row in rows]

    def get_portal_action(self, action_id: int) -> dict | None:
        row = self.connect().execute(
            "SELECT * FROM nac_portal_actions WHERE id = ?", (int(action_id or 0),)).fetchone()
        return dict(row) if row else None

    def save_portal_action(self, data: dict, action_id: int | None = None) -> int:
        """挂一个按钮：按钮文字 + 模板；同名按钮直接拒掉，行内挤不下两个同名的。"""
        label = str(data.get("label") or "").strip()
        if not label:
            raise ValueError("按钮文字不能为空")
        if len(label) > 12:
            raise ValueError("按钮文字最多 12 个字")
        template_id = int(data.get("template_id") or 0)
        if not template_id:
            raise ValueError("请选择一条命令模板")
        template_name = str(data.get("template_name") or "")
        hit = self.connect().execute(
            "SELECT id FROM nac_portal_actions WHERE label = ?", (label,)).fetchone()
        if hit and int(hit["id"]) != int(action_id or 0):
            raise ValueError("已经有一个叫「%s」的按钮了" % label)
        conn = self.connect()
        with conn:
            if action_id:
                conn.execute(
                    "UPDATE nac_portal_actions SET label = ?, template_id = ?, "
                    "template_name = ? WHERE id = ?",
                    (label, template_id, template_name, int(action_id)))
                return int(action_id)
            cur = conn.execute(
                "INSERT INTO nac_portal_actions (label, template_id, template_name, created_at) "
                "VALUES (?, ?, ?, ?)", (label, template_id, template_name, now_text()))
        return int(cur.lastrowid)

    def delete_portal_action(self, action_id: int) -> bool:
        conn = self.connect()
        with conn:
            cur = conn.execute("DELETE FROM nac_portal_actions WHERE id = ?",
                               (int(action_id or 0),))
        return cur.rowcount > 0
