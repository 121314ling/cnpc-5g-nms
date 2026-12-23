# -*- coding: utf-8 -*-
"""
中国石油工业5G独立专网 - 总部统一综合网管平台
数据库初始化与模拟数据种子
"""
import os
import random
import sqlite3
from datetime import datetime, timedelta

from werkzeug.security import generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "nms.db")

random.seed(20261215)


def get_conn():
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


# ===================== 建表 =====================
SCHEMA = """
CREATE TABLE IF NOT EXISTS branches (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    code TEXT NOT NULL UNIQUE,
    location TEXT
);

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    real_name TEXT NOT NULL,
    role TEXT NOT NULL,              -- admin/ops/viewer
    branch_id INTEGER,               -- NULL 表示总部级账号
    status TEXT NOT NULL DEFAULT 'active',  -- active/disabled
    created_time TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS devices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    branch_id INTEGER NOT NULL,
    device_name TEXT NOT NULL,
    device_code TEXT NOT NULL,
    device_type TEXT NOT NULL,       -- core/radio/transport
    device_model TEXT,
    vendor TEXT,
    location TEXT,
    ip TEXT,
    status TEXT NOT NULL DEFAULT 'online',  -- online/alarm/fault/offline
    created_time TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS terminals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    branch_id INTEGER NOT NULL,
    terminal_name TEXT NOT NULL,
    terminal_code TEXT NOT NULL,
    terminal_type TEXT NOT NULL,     -- 摄像头/PLC/传感器/智能仪表/对讲终端
    vendor TEXT,
    location TEXT,
    sim_no TEXT,
    status TEXT NOT NULL DEFAULT 'online',
    device_id INTEGER,               -- 接入的基站/网元
    created_time TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS businesses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    branch_id INTEGER NOT NULL,
    business_name TEXT NOT NULL,
    business_scene TEXT NOT NULL,    -- 视频监控/远程控制/数据采集/人员定位/语音调度
    status TEXT NOT NULL DEFAULT 'running',  -- running/degraded/fault/stopped
    latency_ms REAL,
    throughput_mbps REAL,
    loss_rate REAL,
    availability REAL,
    sla_latency_ms REAL,
    sla_throughput_mbps REAL,
    device_ids TEXT DEFAULT ''       -- JSON 数组：关联网元
);

CREATE TABLE IF NOT EXISTS alarms (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    branch_id INTEGER NOT NULL,
    device_id INTEGER,
    alarm_title TEXT NOT NULL,
    std_alarm_name TEXT,
    alarm_level TEXT NOT NULL,       -- critical/major/minor/info
    alarm_reason TEXT,
    alarm_time TEXT NOT NULL,
    clear_time TEXT,
    status TEXT NOT NULL DEFAULT 'active'  -- active/cleared
);

CREATE TABLE IF NOT EXISTS faults (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    branch_id INTEGER NOT NULL,
    device_id INTEGER,
    fault_time TEXT NOT NULL,
    fault_type TEXT NOT NULL,        -- 设备故障/链路中断/质量劣化/终端故障
    fault_content TEXT NOT NULL,
    fault_status TEXT NOT NULL DEFAULT 'pending',  -- pending/processing/recovered/archived
    business_impact TEXT
);

CREATE TABLE IF NOT EXISTS work_orders (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    branch_id INTEGER NOT NULL,
    order_no TEXT NOT NULL UNIQUE,
    fault_id INTEGER,
    source TEXT NOT NULL DEFAULT 'auto',   -- auto/manual
    priority TEXT NOT NULL DEFAULT 'general',  -- urgent/important/general
    fault_time TEXT,
    fault_type TEXT,
    fault_device TEXT,
    fault_content TEXT,
    business_impact TEXT,
    assignee_id INTEGER,
    assignee_name TEXT,
    status TEXT NOT NULL DEFAULT 'created',  -- created/dispatched/processing/feedback/closed/archived
    created_time TEXT NOT NULL,
    dispatched_time TEXT,
    closed_time TEXT,
    archive_time TEXT,
    remark TEXT
);

CREATE TABLE IF NOT EXISTS work_order_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    work_order_id INTEGER NOT NULL,
    operator_name TEXT NOT NULL,
    action TEXT NOT NULL,            -- 创建/派发/接单/处理反馈/催办/备注/审核闭环/归档
    detail TEXT,
    created_time TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alert_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_name TEXT NOT NULL,
    device_type TEXT NOT NULL,       -- core/radio/transport
    metric_name TEXT NOT NULL,
    condition TEXT NOT NULL,         -- > < >= <=
    threshold REAL NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_time TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS notify_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_name TEXT NOT NULL,
    device_type TEXT NOT NULL,
    notify_person TEXT NOT NULL,
    notify_channel TEXT NOT NULL,    -- email/wecom/sms
    enabled INTEGER NOT NULL DEFAULT 1,
    created_time TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS resources (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    branch_id INTEGER NOT NULL,
    resource_type TEXT NOT NULL,     -- slice/bandwidth/port
    resource_name TEXT NOT NULL,
    resource_code TEXT NOT NULL,
    network_type TEXT NOT NULL,      -- core/radio/transport
    capacity REAL,
    used REAL,
    unit TEXT,
    status TEXT NOT NULL DEFAULT 'normal',  -- normal/alarm/full
    location TEXT
);

CREATE TABLE IF NOT EXISTS perf_data (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id INTEGER NOT NULL,
    metric_name TEXT NOT NULL,       -- cpu_usage/mem_usage/latency_ms/loss_rate
    metric_value REAL NOT NULL,
    collect_time TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    username TEXT,
    branch_id INTEGER,
    branch_name TEXT,
    action_type TEXT NOT NULL,       -- login/device_op/business_change/workorder/rule/permission/other
    action TEXT NOT NULL,
    detail TEXT,
    ip TEXT,
    result TEXT NOT NULL DEFAULT '成功',
    created_time TEXT NOT NULL
);
"""


def dt(days_ago=0, hours_ago=0, minutes_ago=0):
    t = datetime.now() - timedelta(days=days_ago, hours=hours_ago, minutes=minutes_ago)
    return t.strftime("%Y-%m-%d %H:%M:%S")


# ===================== 模拟数据 =====================
BRANCHES = [
    ("乌鲁木齐石化", "URUMQI", "新疆乌鲁木齐"),
    ("长庆油田", "CHANGQING", "陕西西安"),
    ("锦西石化", "JINXI", "辽宁葫芦岛"),
    ("蓝海新材料", "HAILAN", "江苏南通通州"),
]

CORE_MODELS = [("AMF-5100", "华为"), ("SMF-5200", "华为"), ("UPF-5300", "中兴"), ("UDM-5400", "中兴")]
RADIO_MODELS = [("BBU-5900", "华为"), ("RRU-5301", "华为"), ("AAU-5613", "中兴"), ("BBU-5900", "中兴")]
TRANS_MODELS = [("OSN-9800", "华为"), ("OSN-1800", "烽火"), ("CX600-X16", "华为")]

TERMINAL_TYPES = ["防爆摄像头", "PLC控制器", "压力传感器", "温度传感器", "智能仪表", "对讲终端", "巡检机器人", "AGV车载终端"]
BIZ_TEMPLATES = [
    ("厂区视频监控业务", "视频监控", 60, 8),
    ("装置远程控制业务", "远程控制", 20, 2),
    ("生产数据采集业务", "数据采集", 100, 4),
    ("作业人员定位业务", "人员定位", 80, 2),
    ("应急语音调度业务", "语音调度", 150, 1),
]

BUSINESS_IMPACTS = [
    "影响厂区东装置区视频监控，存在安全监管盲区",
    "影响2套装置远程控制指令下发，需转人工现场操作",
    "影响生产数据实时上报，数据可由边缘缓存补偿",
    "影响作业人员定位刷新，人员安全监护能力下降",
    "影响应急语音调度通信，需启用备用通信手段",
]


def seed_branch_data(conn, branch_id, code, prefix):
    """为一个分支机构生成网元、终端、业务、告警、故障等数据"""
    now = datetime.now()
    device_ids = []

    def pick_dev_status():
        r = random.random()
        if r < 0.87:
            return "online"
        if r < 0.94:
            return "alarm"
        if r < 0.98:
            return "fault"
        return "offline"

    # 网元设备：核心网4 + 无线8 + 传输5
    for i, (model, vendor) in enumerate(CORE_MODELS):
        status = pick_dev_status()
        conn.execute(
            "INSERT INTO devices (branch_id, device_name, device_code, device_type, device_model, vendor, location, ip, status, created_time) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (branch_id, f"{prefix}-核心网-{model.split('-')[0]}-{i+1:02d}", f"{code}-5GC-{i+1:02d}", "core", model, vendor,
             f"{BRANCHES[branch_id-1][2]}·中心机房", f"10.{branch_id}.1.{10+i}", status, dt(180)))
        device_ids.append(conn.execute("SELECT last_insert_rowid()").fetchone()[0])
    for i in range(8):
        model, vendor = RADIO_MODELS[i % len(RADIO_MODELS)]
        status = pick_dev_status()
        name = f"{prefix}-无线网-BBU{i+1:02d}" if "BBU" in model else f"{prefix}-无线网-{model.split('-')[0]}-{i+1:02d}"
        conn.execute(
            "INSERT INTO devices (branch_id, device_name, device_code, device_type, device_model, vendor, location, ip, status, created_time) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (branch_id, name, f"{code}-5G-R{i+1:02d}", "radio", model, vendor,
             f"{BRANCHES[branch_id-1][2]}·{['东装置区','西罐区','中控楼','码头区','热电区','原料区','成品区','办公区'][i]}", f"10.{branch_id}.2.{10+i}", status, dt(180)))
        device_ids.append(conn.execute("SELECT last_insert_rowid()").fetchone()[0])
    for i in range(5):
        model, vendor = TRANS_MODELS[i % len(TRANS_MODELS)]
        status = pick_dev_status()
        conn.execute(
            "INSERT INTO devices (branch_id, device_name, device_code, device_type, device_model, vendor, location, ip, status, created_time) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (branch_id, f"{prefix}-传输网-OTN-{i+1:02d}", f"{code}-OTN-{i+1:02d}", "transport", model, vendor,
             f"{BRANCHES[branch_id-1][2]}·传输机房{i+1}", f"10.{branch_id}.3.{10+i}", status, dt(180)))
        device_ids.append(conn.execute("SELECT last_insert_rowid()").fetchone()[0])

    # 终端：每分支 10 台
    for i in range(10):
        ttype = TERMINAL_TYPES[i % len(TERMINAL_TYPES)]
        tr = random.random()
        if tr < 0.85:
            t_status = "online"
        elif tr < 0.93:
            t_status = "alarm"
        elif tr < 0.97:
            t_status = "offline"
        else:
            t_status = "fault"
        conn.execute(
            "INSERT INTO terminals (branch_id, terminal_name, terminal_code, terminal_type, vendor, location, sim_no, status, device_id, created_time) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (branch_id, f"{prefix}-{ttype}-{i+1:02d}", f"{code}-UE-{i+1:03d}", ttype,
             random.choice(["华为", "中兴", "海康威视", "和利时"]),
             random.choice(["东装置区", "西罐区", "中控楼", "码头区", "热电区"]),
             f"1064{branch_id:02d}{1000+i}", t_status, random.choice(device_ids[4:12]), dt(120)))

    # 业务：每分支 4 条
    biz_ids = []
    for bi, (bname, scene, lat, thr) in enumerate(BIZ_TEMPLATES[:4]):
        b_status = "running"
        avail = round(random.uniform(99.90, 99.999), 3)
        if bi == 1:
            b_status = random.choice(["running", "degraded"])
            if b_status == "degraded":
                avail = round(random.uniform(99.0, 99.7), 3)
        conn.execute(
            "INSERT INTO businesses (branch_id, business_name, business_scene, status, latency_ms, throughput_mbps, loss_rate, availability, sla_latency_ms, sla_throughput_mbps, device_ids) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (branch_id, f"{prefix}{bname}", scene, b_status,
             round(lat * random.uniform(0.6, 1.5), 1), round(thr * random.uniform(0.8, 1.4), 1),
             round(random.uniform(0.0001, 0.05), 4), avail, lat, thr,
             str(random.sample(device_ids, 5))))
        biz_ids.append(conn.execute("SELECT last_insert_rowid()").fetchone()[0])

    # 告警：活跃 4-6 条 + 近30日历史 14 条
    alarm_templates = [
        ("小区退服告警", "CellOutage", "critical", "radio"),
        ("UPF 会话建立失败率超限", "SessionSetupFail", "critical", "core"),
        ("传输链路中断", "LinkDown", "critical", "transport"),
        ("基站驻波比超限", "VSWROverLimit", "major", "radio"),
        ("网元CPU利用率过高", "CpuOverload", "major", "core"),
        ("光功率异常衰减", "OpticalPowerAbnormal", "major", "transport"),
        ("小区切换成功率下降", "HoFailRateHigh", "minor", "radio"),
        ("网元内存利用率过高", "MemOverload", "minor", "core"),
        ("端口误码率超限", "BerOverLimit", "minor", "transport"),
        ("板卡温度偏高", "BoardTempHigh", "info", "transport"),
        ("终端接入失败率上升", "UeAttachFail", "minor", "radio"),
        ("链路时延抖动增大", "JitterHigh", "minor", "transport"),
    ]
    n_active = random.randint(4, 6)
    for ai in range(n_active + 14):
        tpl = random.choice(alarm_templates)
        is_active = ai < n_active
        a_time = dt(hours_ago=random.randint(1, 36)) if is_active else dt(days_ago=random.randint(1, 28), hours_ago=random.randint(0, 20))
        clear_time = None if is_active else (datetime.strptime(a_time, "%Y-%m-%d %H:%M:%S") + timedelta(minutes=random.randint(15, 300))).strftime("%Y-%m-%d %H:%M:%S")
        dev_id = random.choice([d for d in device_ids if conn.execute("SELECT device_type FROM devices WHERE id=?", (d,)).fetchone()[0] == tpl[3]])
        conn.execute(
            "INSERT INTO alarms (branch_id, device_id, alarm_title, std_alarm_name, alarm_level, alarm_reason, alarm_time, clear_time, status) VALUES (?,?,?,?,?,?,?,?,?)",
            (branch_id, dev_id, tpl[0], tpl[1], tpl[2], random.choice(["设备老化", "光缆施工影响", "负载突增", "配置异常", "外部供电波动", "软件缺陷"]),
             a_time, clear_time, "active" if is_active else "cleared"))

    # 故障：4 条（1 待处理 + 1 处理中 + 1 已恢复 + 1 已归档）
    fault_specs = [
        ("设备故障", "UPF 网元业务进程异常重启，会话建立失败率突增", "pending"),
        ("链路中断", "传输网 OTN 光缆被施工挖断，环网倒换生效", "processing"),
        ("质量劣化", "无线小区干扰增大，视频业务卡顿率上升", "recovered"),
        ("终端故障", "防爆摄像头终端掉线，无法重新注册入网", "archived"),
    ]
    fault_ids = []
    for fi, (ftype, fcontent, fstatus) in enumerate(fault_specs):
        dev_id = random.choice(device_ids)
        f_time = dt(days_ago=fi + 1, hours_ago=random.randint(1, 10))
        impact = random.choice(BUSINESS_IMPACTS)
        conn.execute(
            "INSERT INTO faults (branch_id, device_id, fault_time, fault_type, fault_content, fault_status, business_impact) VALUES (?,?,?,?,?,?,?)",
            (branch_id, dev_id, f_time, ftype, fcontent, fstatus, impact))
        fault_ids.append(conn.execute("SELECT last_insert_rowid()").fetchone()[0])
    return device_ids, fault_ids


def seed():
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)
    conn = get_conn()
    conn.executescript(SCHEMA)

    # 分支机构
    for name, code, loc in BRANCHES:
        conn.execute("INSERT INTO branches (name, code, location) VALUES (?,?,?)", (name, code, loc))

    # 用户：总部管理员 + 各分支运维/查看
    users = [
        ("admin", "admin123", "总部管理员", "admin", None),
        ("hq_ops", "hq123456", "总部运维张工", "ops", None),
        ("hq_view", "view123456", "总部查看员", "viewer", None),
    ]
    for bi, (name, code, loc) in enumerate(BRANCHES, start=1):
        users.append((f"{code.lower()}_ops", "ops123456", f"{name}运维-李工", "ops", bi))
        users.append((f"{code.lower()}_view", "view123456", f"{name}查看员", "viewer", bi))
    for username, pwd, real_name, role, branch_id in users:
        conn.execute(
            "INSERT INTO users (username, password_hash, real_name, role, branch_id, status, created_time) VALUES (?,?,?,?,?,?,?)",
            (username, generate_password_hash(pwd), real_name, role, branch_id, "active", dt(90)))

    # 分支数据
    all_fault_ids = {}
    branch_devs = {}
    for bi, (name, code, loc) in enumerate(BRANCHES, start=1):
        prefix = name[:4] if len(name) > 4 else name
        device_ids, fault_ids = seed_branch_data(conn, bi, code, prefix)
        all_fault_ids[bi] = fault_ids
        branch_devs[bi] = device_ids

    # 工单：每个分支的 4 条故障对应工单，覆盖不同状态
    for bi, fault_ids in all_fault_ids.items():
        for fi, fault_id in enumerate(fault_ids):
            fault = conn.execute("SELECT * FROM faults WHERE id=?", (fault_id,)).fetchone()
            dev = conn.execute("SELECT device_name FROM devices WHERE id=?", (fault["device_id"],)).fetchone()
            branch = conn.execute("SELECT name FROM branches WHERE id=?", (bi,)).fetchone()
            priority = random.choice(["urgent", "important", "general"]) if fi > 0 else "urgent"
            source = "auto" if fi < 3 else "manual"
            status_map = {0: "archived", 1: "processing", 2: "feedback", 3: "dispatched"}
            status = status_map[fi]
            created = fault["fault_time"]
            wo_no = f"WO{created[:10].replace('-', '')}{bi:02d}{fi+1:02d}"
            assignee_id, assignee_name = None, None
            dispatched = closed = archive = None
            if status != "created":
                u = conn.execute("SELECT id, real_name FROM users WHERE branch_id=? AND role='ops'", (bi,)).fetchone()
                assignee_id, assignee_name = u["id"], u["real_name"]
                dispatched = (datetime.strptime(created, "%Y-%m-%d %H:%M:%S") + timedelta(minutes=12)).strftime("%Y-%m-%d %H:%M:%S")
            if status in ("feedback", "archived"):
                closed = (datetime.strptime(created, "%Y-%m-%d %H:%M:%S") + timedelta(hours=random.randint(1, 6))).strftime("%Y-%m-%d %H:%M:%S")
            if status == "archived":
                archive = (datetime.strptime(closed, "%Y-%m-%d %H:%M:%S") + timedelta(hours=2)).strftime("%Y-%m-%d %H:%M:%S")
            conn.execute(
                "INSERT INTO work_orders (branch_id, order_no, fault_id, source, priority, fault_time, fault_type, fault_device, fault_content, business_impact, assignee_id, assignee_name, status, created_time, dispatched_time, closed_time, archive_time, remark) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (bi, wo_no, fault_id, source, priority, fault["fault_time"], fault["fault_type"], dev["device_name"],
                 fault["fault_content"], fault["business_impact"], assignee_id, assignee_name, status,
                 created, dispatched, closed, archive,
                 "超时未恢复，已升级督办" if status == "processing" and priority == "urgent" else None))
            wo_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
            conn.execute("INSERT INTO work_order_logs (work_order_id, operator_name, action, detail, created_time) VALUES (?,?,?,?,?)",
                         (wo_id, "系统自动" if source == "auto" else "总部运维张工", "创建",
                          "匹配故障规则自动创建工单" if source == "auto" else "手工录入特殊故障工单", created))
            if dispatched:
                conn.execute("INSERT INTO work_order_logs (work_order_id, operator_name, action, detail, created_time) VALUES (?,?,?,?,?)",
                             (wo_id, "总部管理员", "派发", f"派发至 {branch['name']} 运维班组 {assignee_name}", dispatched))
            if status in ("processing", "feedback", "archived"):
                conn.execute("INSERT INTO work_order_logs (work_order_id, operator_name, action, detail, created_time) VALUES (?,?,?,?,?)",
                             (wo_id, assignee_name, "接单", "现场排查中，初步定位为硬件/链路问题", dispatched))
            if closed:
                conn.execute("INSERT INTO work_order_logs (work_order_id, operator_name, action, detail, created_time) VALUES (?,?,?,?,?)",
                             (wo_id, assignee_name, "处理反馈", "故障已处理，业务恢复正常，请审核", closed))
            if archive:
                conn.execute("INSERT INTO work_order_logs (work_order_id, operator_name, action, detail, created_time) VALUES (?,?,?,?,?)",
                             (wo_id, "总部管理员", "归档", "故障验证恢复，审核闭环归档", archive))

    # 告警规则 & 推送规则
    rules = [
        ("核心网CPU过载告警", "core", "cpu_usage", ">", 85),
        ("核心网会话失败率告警", "core", "session_fail_rate", ">", 1.0),
        ("基站退服告警", "radio", "cell_status", "=", 0),
        ("基站驻波比告警", "radio", "vswr", ">", 1.5),
        ("传输光功率异常告警", "transport", "optical_power", "<", -28),
        ("传输误码率超限告警", "transport", "ber", ">", 0.0001),
    ]
    for rname, dtype, metric, cond, thr in rules:
        conn.execute("INSERT INTO alert_rules (rule_name, device_type, metric_name, condition, threshold, enabled, created_time) VALUES (?,?,?,?,?,1,?)",
                     (rname, dtype, metric, cond, thr, dt(60)))
    nrules = [
        ("紧急告警推送-总部监控中心", "core", "总部管理员、总部运维张工", "email"),
        ("无线紧急告警推送-属地班组", "radio", "各分支运维班组", "wecom"),
        ("传输告警推送-传输专业组", "transport", "传输专业负责人", "email"),
        ("重要告警短信推送", "core", "值班调度", "sms"),
    ]
    for rname, dtype, person, channel in nrules:
        conn.execute("INSERT INTO notify_rules (rule_name, device_type, notify_person, notify_channel, enabled, created_time) VALUES (?,?,?,?,1,?)",
                     (rname, dtype, person, channel, dt(60)))

    # 资源台账：每分支切片 3、带宽 4、端口 5
    for bi, (name, code, loc) in enumerate(BRANCHES, start=1):
        for si in range(3):
            cap, used = random.choice([(100, random.randint(30, 95)), (200, random.randint(60, 190))])
            r_status = "full" if used >= cap * 0.9 else ("alarm" if used >= cap * 0.8 else "normal")
            conn.execute("INSERT INTO resources (branch_id, resource_type, resource_name, resource_code, network_type, capacity, used, unit, status, location) VALUES (?,?,?,?,?,?,?,?,?,?)",
                         (bi, "slice", f"{name[:4]}eMBB切片-{si+1}", f"{code}-SL-{si+1:02d}", "core", cap, used, "Mbps", r_status, "核心网资源池"))
        for si in range(4):
            cap, used = random.choice([(1000, random.randint(200, 950)), (10000, random.randint(3000, 9800))])
            r_status = "full" if used >= cap * 0.9 else ("alarm" if used >= cap * 0.8 else "normal")
            conn.execute("INSERT INTO resources (branch_id, resource_type, resource_name, resource_code, network_type, capacity, used, unit, status, location) VALUES (?,?,?,?,?,?,?,?,?,?)",
                         (bi, "bandwidth", f"{name[:4]}传输带宽-链路{si+1}", f"{code}-BW-{si+1:02d}", "transport", cap, used, "Mbps", r_status, f"传输机房{si%3+1}"))
        for si in range(5):
            r_status = "normal" if si < 3 else random.choice(["alarm", "full"])
            conn.execute("INSERT INTO resources (branch_id, resource_type, resource_name, resource_code, network_type, capacity, used, unit, status, location) VALUES (?,?,?,?,?,?,?,?,?,?)",
                         (bi, "port", f"{name[:4]}基站上联端口-{si+1}", f"{code}-PT-{si+1:02d}", "radio", 10000, random.randint(1000, 9800), "Mbps", r_status, f"基站机房{si%3+1}"))

    # 性能数据：每分支取 2 台核心网 + 2 台无线 + 2 台传输，4 项指标 × 24 小时
    metric_base = {"cpu_usage": (45, 12), "mem_usage": (60, 10), "latency_ms": (18, 6), "loss_rate": (0.01, 0.01)}
    for bi in range(1, 5):
        devs = conn.execute("SELECT id, device_type FROM devices WHERE branch_id=? AND device_type='core' LIMIT 1", (bi,)).fetchall()
        devs += conn.execute("SELECT id, device_type FROM devices WHERE branch_id=? AND device_type='radio' LIMIT 1", (bi,)).fetchall()
        devs += conn.execute("SELECT id, device_type FROM devices WHERE branch_id=? AND device_type='transport' LIMIT 1", (bi,)).fetchall()
        for d in devs:
            for h in range(24, 0, -1):
                ct = (datetime.now() - timedelta(hours=h)).strftime("%Y-%m-%d %H:00:00")
                for m, (base, noise) in metric_base.items():
                    if d["device_type"] == "core":
                        val = random.gauss(base, noise)
                    elif d["device_type"] == "radio":
                        val = random.gauss(base * 1.2, noise * 1.5)
                    else:
                        val = random.gauss(base * 0.8, noise)
                    val = max(val, 0.001)
                    conn.execute("INSERT INTO perf_data (device_id, metric_name, metric_value, collect_time) VALUES (?,?,?,?)",
                                 (d["id"], m, round(val, 3), ct))

    # 审计日志：生成 60 条历史记录
    ops_pool = [
        ("login", "账号登录", "用户登录系统"),
        ("device_op", "设备操作", "网元参数修改"),
        ("device_op", "设备操作", "网元配置下发"),
        ("business_change", "业务变更", "专网业务新增/修改"),
        ("business_change", "业务变更", "SLA策略调整"),
        ("workorder", "工单操作", "工单派发/闭环"),
        ("rule", "规则操作", "告警规则新增/修改"),
        ("permission", "权限调整", "账号权限变更"),
        ("other", "其他操作", "日志导出"),
    ]
    for _ in range(60):
        u = random.choice(users)
        action_type, action, detail = random.choice(ops_pool)
        branch_name = "总部" if u[4] is None else BRANCHES[u[4]-1][0]
        conn.execute(
            "INSERT INTO audit_logs (user_id, username, branch_id, branch_name, action_type, action, detail, ip, result, created_time) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (random.randint(1, len(users)), u[0], u[4], branch_name, action_type, action, detail,
             f"10.0.{random.randint(1,10)}.{random.randint(2,254)}",
             random.choice(["成功"] * 9 + ["失败"]), dt(days_ago=random.randint(0, 25), hours_ago=random.randint(0, 23))))

    conn.commit()
    conn.close()
    print("数据库初始化完成:", DB_PATH)


if __name__ == "__main__":
    seed()