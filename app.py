# -*- coding: utf-8 -*-
"""
中国石油工业5G独立专网 - 总部统一综合网管平台
基于方案《中国石油工业5G独立专网试点建设方案》"管理平台建设方案"章节实现
六大能力：全景态势 / 质量监测 / 故障管控 / 资源统筹 / 运维分析 / 权限审计
"""
import csv
import io
import json
import os
from datetime import datetime, timedelta
from functools import wraps

from flask import (Flask, Response, abort, flash, g, redirect, render_template,
                   request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

from database import DB_PATH, get_conn

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")
os.makedirs(UPLOAD_DIR, exist_ok=True)

app = Flask(__name__)
app.secret_key = "cnpc-5g-nms-prototype-secret-key"


def db():
    if "nms_conn" not in g:
        g.nms_conn = get_conn()
    return g.nms_conn


@app.teardown_appcontext
def close_db(exc):
    conn = g.pop("nms_conn", None)
    if conn is not None:
        if exc is None:
            conn.commit()
        conn.close()

BRANCH_NAME = {1: "乌鲁木齐石化", 2: "长庆油田", 3: "锦西石化", 4: "蓝海新材料"}

# 总部与试点地理位置、下属厂区（用于中国地图拓扑展示）
HQ_INFO = {"name": "中国石油管道局通信公司", "city": "河北·廊坊", "lng": 116.68, "lat": 39.54}
BRANCH_GEO = {
    "URUMQI": {"city": "新疆·乌鲁木齐", "lng": 87.62, "lat": 43.82, "plants": [
        {"name": "厂集中区", "lng": 87.60, "lat": 43.83},
        {"name": "装卸车区", "lng": 87.68, "lat": 43.78},
        {"name": "炼油厂区", "lng": 87.55, "lat": 43.80},
        {"name": "化工罐区", "lng": 87.65, "lat": 43.86},
    ]},
    "CHANGQING": {"city": "陕西·西安", "lng": 108.94, "lat": 34.34, "plants": [
        {"name": "榆林分厂", "lng": 109.74, "lat": 38.29},
        {"name": "延安分厂", "lng": 109.49, "lat": 36.58},
        {"name": "鄂尔多斯分厂", "lng": 109.78, "lat": 39.61},
        {"name": "乌审旗作业区", "lng": 108.84, "lat": 38.60},
        {"name": "庆阳作业区", "lng": 107.64, "lat": 35.71},
    ]},
    "JINXI": {"city": "辽宁·葫芦岛", "lng": 120.84, "lat": 40.71, "plants": [
        {"name": "主厂区", "lng": 120.85, "lat": 40.72},
        {"name": "热电生产部", "lng": 120.90, "lat": 40.68},
        {"name": "污水二期厂区", "lng": 120.80, "lat": 40.66},
        {"name": "兴海厂区", "lng": 120.92, "lat": 40.75},
        {"name": "碧海厂区", "lng": 120.78, "lat": 40.75},
    ]},
    "HAILAN": {"city": "江苏·南通通州", "lng": 121.07, "lat": 32.08, "plants": [
        {"name": "主厂区", "lng": 121.05, "lat": 32.10},
        {"name": "码头区", "lng": 121.18, "lat": 32.02},
        {"name": "乙烯装置区", "lng": 121.02, "lat": 32.04},
        {"name": "公用工程区", "lng": 121.12, "lat": 32.13},
    ]},
}

DEVICE_TYPE_NAMES = {"core": "核心网", "radio": "无线网", "transport": "传输网"}
ALARM_LEVEL_NAMES = {"critical": "紧急", "major": "重要", "minor": "次要", "info": "提示"}
WO_STATUS_NAMES = {"created": "待派发", "dispatched": "已派发", "processing": "处理中",
                   "feedback": "待审核", "closed": "已闭环", "archived": "已归档"}
WO_PRIORITY_NAMES = {"urgent": "紧急", "important": "重要", "general": "一般"}
# 工单处理时限（方案：紧急 15min 响应 / 2h 解决；重要 30min / 4h；一般 2h / 8h）
WO_SLA = {"urgent": (15, 120), "important": (30, 240), "general": (120, 480)}


# ===================== 工具与权限 =====================
def now_str():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def write_audit(action_type, action, detail="", result="成功"):
    if not session.get("user_id"):
        return
    conn = db()
    branch_id = session.get("branch_id")
    branch_name = "总部" if branch_id is None else BRANCH_NAME.get(branch_id, "未知")
    conn.execute(
        "INSERT INTO audit_logs (user_id, username, branch_id, branch_name, action_type, action, detail, ip, result, created_time)"
        " VALUES (?,?,?,?,?,?,?,?,?,?)",
        (session["user_id"], session["username"], branch_id, branch_name,
         action_type, action, detail[:500], request.remote_addr or "-", result, now_str()))


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("user_id"):
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def ops_required(view):
    """操作权限：管理员 / 运维人员可操作；查看人员只读"""
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("user_id"):
            return redirect(url_for("login"))
        if session.get("role") == "viewer":
            abort(403)
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("user_id"):
            return redirect(url_for("login"))
        if session.get("role") != "admin":
            abort(403)
        return view(*args, **kwargs)
    return wrapped


def branch_where(table_alias="t", column="branch_id"):
    """按登录身份返回 SQL 分支过滤片段与参数"""
    branch_id = session.get("branch_id")
    if branch_id is None:
        return "", []
    return f" AND {table_alias}.{column} = ? ", [branch_id]


def get_branch_condition():
    """返回 (条件前缀, 参数)，供 WHERE 直接拼接"""
    branch_id = session.get("branch_id")
    if branch_id is None:
        return "1=1", []
    return "t.branch_id = ?", [branch_id]


@app.before_request
def load_g_user():
    g.username = session.get("username")
    g.real_name = session.get("real_name")
    g.role = session.get("role")
    g.branch_id = session.get("branch_id")
    g.branch_name = "总部" if g.branch_id is None else BRANCH_NAME.get(g.branch_id, "")


@app.errorhandler(403)
def forbidden(e):
    return render_template("403.html"), 403


@app.after_request
def add_no_cache(resp):
    """HTML 页面禁用缓存，确保界面更新即时生效"""
    if resp.mimetype == "text/html":
        resp.headers["Cache-Control"] = "no-store, must-revalidate"
    return resp


@app.errorhandler(404)
def page_not_found(e):
    return render_template("404.html"), 404


# ===================== 登录 =====================
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        conn = db()
        user = conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        if user and user["status"] == "active" and check_password_hash(user["password_hash"], password):
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["real_name"] = user["real_name"]
            session["role"] = user["role"]
            session["branch_id"] = user["branch_id"]
            write_audit("login", "账号登录", f"用户 {username} 登录系统")
            return redirect(url_for("dashboard"))
        write_audit("login", "账号登录", f"用户 {username} 登录失败", "失败") if user else None
        flash("用户名或密码错误，或账号已停用", "danger")
    return render_template("login.html")


@app.route("/logout")
def logout():
    write_audit("login", "退出登录", f"用户 {session.get('username')} 退出系统")
    session.clear()
    return redirect(url_for("login"))


# ===================== 1. 全网专网全景态势 =====================
def device_stats(conn, extra_where="", params=()):
    """按全网设备 / 网络设备 / 终端设备三类统计"""
    stats = {}
    sql_net = ("SELECT COUNT(*) total, SUM(status='online') online, SUM(status='fault') fault,"
               " SUM(status='alarm') alarm, SUM(status='offline') offline FROM devices t WHERE 1=1")
    sql_term = ("SELECT COUNT(*) total, SUM(status='online') online, SUM(status='fault') fault,"
                " SUM(status='alarm') alarm, SUM(status='offline') offline FROM terminals t WHERE 1=1")
    for key, sql in (("network", sql_net), ("terminal", sql_term)):
        row = conn.execute(sql + extra_where, params).fetchone()
        total = row["total"] or 0
        online = row["online"] or 0
        stats[key] = {
            "total": total, "online": online, "fault": row["fault"] or 0,
            "alarm": row["alarm"] or 0, "offline": row["offline"] or 0,
            "rate": round(online / total * 100, 2) if total else 0.0,
        }
    t = dict(stats["network"])
    e = dict(stats["terminal"])
    stats["all"] = {k: t[k] + e[k] for k in t}
    total, online = stats["all"]["total"], stats["all"]["online"]
    stats["all"]["rate"] = round(online / total * 100, 2) if total else 0.0
    return stats


@app.route("/")
@login_required
def dashboard():
    conn = db()
    cond, params = get_branch_condition()

    stats = device_stats(conn, f" AND {cond}", params)
    tcond = cond.replace("t.", "t.")
    pcond = cond.replace("t.", "")

    # 告警统计：活跃 / 近7日 / 近30日
    active_cnt = conn.execute("SELECT COUNT(*) c FROM alarms t WHERE t.status='active'" + f" AND {cond}", params).fetchone()["c"]
    d7 = (datetime.now() - timedelta(days=7)).strftime("%Y-%m-%d %H:%M:%S")
    d30 = (datetime.now() - timedelta(days=30)).strftime("%Y-%m-%d %H:%M:%S")
    w7 = conn.execute("SELECT COUNT(*) c FROM alarms t WHERE t.alarm_time>=?" + f" AND {cond}", [d7] + params).fetchone()["c"]
    w30 = conn.execute("SELECT COUNT(*) c FROM alarms t WHERE t.alarm_time>=?" + f" AND {cond}", [d30] + params).fetchone()["c"]

    active_alarms = conn.execute(
        "SELECT a.*, d.device_name, b.name branch_name FROM alarms t"
        " JOIN alarms a ON a.id = t.id"
        " LEFT JOIN devices d ON d.id = a.device_id"
        " LEFT JOIN branches b ON b.id = a.branch_id"
        f" WHERE a.status='active' AND {cond.replace('t.', 'a.')}"
        " ORDER BY a.alarm_time DESC LIMIT 12", params).fetchall()

    # 设备状态分布（网络+终端合并）
    status_dist = {"online": 0, "alarm": 0, "fault": 0, "offline": 0}
    for sql in ("SELECT status, COUNT(*) c FROM devices t WHERE 1=1" + f" AND {cond} GROUP BY status",
                "SELECT status, COUNT(*) c FROM terminals t WHERE 1=1" + f" AND {cond} GROUP BY status"):
        for r in conn.execute(sql, params).fetchall():
            status_dist[r["status"]] = status_dist.get(r["status"], 0) + r["c"]

    # 活跃告警级别分布
    alarm_level_dist = {"critical": 0, "major": 0, "minor": 0, "info": 0}
    for r in conn.execute(
            "SELECT alarm_level, COUNT(*) c FROM alarms t WHERE t.status='active'"
            + f" AND {cond} GROUP BY alarm_level", params).fetchall():
        alarm_level_dist[r["alarm_level"]] = r["c"]

    # 近7日告警趋势
    alarm_trend_7d = [dict(r) for r in conn.execute(
        "SELECT substr(t.alarm_time,1,10) d, COUNT(*) c FROM alarms t WHERE t.alarm_time>=?"
        + f" AND {cond} GROUP BY substr(t.alarm_time,1,10) ORDER BY d", [d7] + params).fetchall()]

    # 设备类型统计（核心/无线/传输）
    dev_type_dist = {"core": 0, "radio": 0, "transport": 0}
    for r in conn.execute("SELECT device_type, COUNT(*) c FROM devices t WHERE 1=1"
                          + f" AND {cond} GROUP BY device_type", params).fetchall():
        dev_type_dist[r["device_type"]] = r["c"]

    # 业务汇总 + 场景分布
    biz_sum = conn.execute(
        "SELECT COUNT(*) total, SUM(bu.status='running') running,"
        " SUM(bu.status!='running') abnormal, ROUND(AVG(bu.availability),3) avail"
        " FROM businesses t JOIN businesses bu ON bu.id=t.id WHERE " + cond, params).fetchone()
    biz_scene_dist = [dict(r) for r in conn.execute(
        "SELECT bu.business_scene scene, COUNT(*) c FROM businesses t"
        " JOIN businesses bu ON bu.id=t.id WHERE " + cond
        + " GROUP BY bu.business_scene ORDER BY c DESC", params).fetchall()]

    # 资源汇总 + 使用率 TOP5
    res_sum = conn.execute(
        "SELECT COUNT(*) total, SUM(r.status='alarm' OR r.status='full') abnormal,"
        " ROUND(SUM(r.used)*100.0/SUM(r.capacity),1) avg_usage"
        " FROM resources t JOIN resources r ON r.id=t.id WHERE " + cond, params).fetchone()
    top_res = [dict(r) for r in conn.execute(
        "SELECT r.resource_name, r.resource_type, r.used, r.capacity, ROUND(r.used*100.0/r.capacity,1) pct,"
        " b.name branch_name FROM resources t JOIN resources r ON r.id=t.id"
        " LEFT JOIN branches b ON b.id=r.branch_id WHERE " + cond
        + " ORDER BY pct DESC LIMIT 5", params).fetchall()]

    # 工单汇总
    wo_sum = conn.execute(
        "SELECT COUNT(*) total, SUM(w.source='auto') auto_cnt,"
        " SUM(w.status IN ('closed','archived')) closed_cnt,"
        " SUM(w.status NOT IN ('closed','archived')) open_cnt"
        " FROM work_orders t JOIN work_orders w ON w.id=t.id WHERE " + cond, params).fetchone()
    wo_total = wo_sum["total"] or 0
    wo_closed = wo_sum["closed_cnt"] or 0
    wo_metrics = {
        "total": wo_total,
        "open": wo_sum["open_cnt"] or 0,
        "close_rate": round(wo_closed / wo_total * 100, 1) if wo_total else 0,
        "auto_rate": round((wo_sum["auto_cnt"] or 0) / wo_total * 100, 1) if wo_total else 0,
    }

    branches = conn.execute("SELECT * FROM branches ORDER BY id").fetchall()
    per_branch = []
    for b in branches:
        bstats = device_stats(conn, " AND t.branch_id=?", [b["id"]])
        b_alarm = conn.execute("SELECT COUNT(*) c FROM alarms WHERE branch_id=? AND status='active'", (b["id"],)).fetchone()["c"]
        b_fault = conn.execute("SELECT COUNT(*) c FROM faults WHERE branch_id=? AND fault_status IN ('pending','processing')", (b["id"],)).fetchone()["c"]
        b_biz = conn.execute("SELECT COUNT(*) total, SUM(status='running') running, ROUND(AVG(availability),3) avail"
                             " FROM businesses WHERE branch_id=?", (b["id"],)).fetchone()
        b_wo = conn.execute("SELECT COUNT(*) c FROM work_orders WHERE branch_id=? AND status NOT IN ('closed','archived')",
                            (b["id"],)).fetchone()["c"]
        per_branch.append({"branch": b, "stats": bstats, "alarm": b_alarm, "fault": b_fault,
                           "biz_total": b_biz["total"] or 0, "biz_running": b_biz["running"] or 0,
                           "biz_avail": b_biz["avail"] or 0, "wo_open": b_wo})

    businesses = conn.execute(
        "SELECT bu.*, b.name branch_name FROM businesses t"
        " JOIN businesses bu ON bu.id = t.id"
        " LEFT JOIN branches b ON b.id = bu.branch_id"
        f" WHERE {cond} ORDER BY bu.branch_id, bu.id", params).fetchall()

    biz_by_status = {}
    for biz in businesses:
        biz_by_status[biz["status"]] = biz_by_status.get(biz["status"], 0) + 1

    # 工单状态分布
    wo_status_dist = {"created": 0, "dispatched": 0, "processing": 0, "feedback": 0,
                      "closed": 0, "archived": 0}
    for r in conn.execute("SELECT w.status, COUNT(*) c FROM work_orders t JOIN work_orders w ON w.id=t.id"
                          " WHERE " + cond + " GROUP BY w.status", params).fetchall():
        wo_status_dist[r["status"]] = r["c"]

    kpi = {
        "device_total": stats["all"]["total"],
        "device_rate": stats["all"]["rate"],
        "terminal_online": stats["terminal"]["online"],
        "terminal_total": stats["terminal"]["total"],
        "active_alarm": active_cnt,
        "open_fault": sum(i["fault"] for i in per_branch),
        "biz_total": biz_sum["total"] or 0,
        "biz_running": biz_sum["running"] or 0,
        "biz_avail": biz_sum["avail"] or 0,
        "wo_open": wo_metrics["open"],
        "wo_close_rate": wo_metrics["close_rate"],
        "res_avg_usage": res_sum["avg_usage"] or 0,
        "res_abnormal": res_sum["abnormal"] or 0,
        "w30": w30,
    }

    return render_template(
        "dashboard.html",
        stats=stats, active_cnt=active_cnt, w7=w7, w30=w30,
        active_alarms=active_alarms, branches=branches, per_branch=per_branch,
        businesses=businesses, biz_by_status=biz_by_status,
        device_type_names=DEVICE_TYPE_NAMES,
        status_dist=status_dist, alarm_level_dist=alarm_level_dist,
        alarm_trend_7d=alarm_trend_7d, dev_type_dist=dev_type_dist,
        biz_sum=biz_sum, biz_scene_dist=biz_scene_dist,
        res_sum=res_sum, top_res=top_res, wo_metrics=wo_metrics,
        wo_status_dist=wo_status_dist, kpi=kpi,
        now_str=now_str(), geo_map=BRANCH_GEO, hq_info=HQ_INFO,
        branch_scope=session.get("branch_id"))


@app.route("/api/nms_topology")
@login_required
def api_nms_topology():
    """总部—四试点 地理拓扑（中国地图）：总部位于河北廊坊，四试点分布全国，含下属厂区"""
    conn = db()
    params = []
    branches = conn.execute(
        "SELECT b.*, (SELECT COUNT(*) FROM devices WHERE branch_id=b.id) dev_total,"
        " (SELECT COUNT(*) FROM devices WHERE branch_id=b.id AND status='online') dev_online,"
        " (SELECT COUNT(*) FROM devices WHERE branch_id=b.id AND status='alarm') dev_alarm,"
        " (SELECT COUNT(*) FROM devices WHERE branch_id=b.id AND status IN ('fault','offline')) dev_fault,"
        " (SELECT COUNT(*) FROM terminals WHERE branch_id=b.id) term_total,"
        " (SELECT COUNT(*) FROM terminals WHERE branch_id=b.id AND status='online') term_online,"
        " (SELECT COUNT(*) FROM alarms WHERE branch_id=b.id AND status='active') active_alarm,"
        " (SELECT ROUND(AVG(availability),3) FROM businesses WHERE branch_id=b.id) biz_avail"
        " FROM branches b WHERE 1=1" + ("" if session.get("branch_id") is None else " AND b.id=?")
        + " ORDER BY b.id", params).fetchall()
    items = []
    for b in branches:
        d = dict(b)
        d["geo"] = BRANCH_GEO.get(b["code"], {})
        items.append(d)
    return {"hq": HQ_INFO, "branches": items}


@app.route("/api/topology")
@login_required
def api_topology():
    """设备级全网拓扑：分支 → 网元 两级图，hover 展示名称/类型/状态/位置"""
    conn = db()
    cond, params = get_branch_condition()
    devices = conn.execute(
        "SELECT d.*, b.name branch_name FROM devices t"
        " JOIN devices d ON d.id = t.id LEFT JOIN branches b ON b.id = d.branch_id"
        f" WHERE {cond} ORDER BY d.branch_id, d.device_type", params).fetchall()

    status_color = {"online": "#28a745", "alarm": "#ffc107", "fault": "#dc3545", "offline": "#adb5bd"}
    nodes, links = [], []
    branch_nodes = {}
    for d in devices:
        if d["branch_id"] not in branch_nodes:
            bid = f"branch-{d['branch_id']}"
            branch_nodes[d["branch_id"]] = bid
            nodes.append({"id": bid, "name": d["branch_name"], "category": 0,
                          "symbolSize": 58, "itemStyle": {"color": "#0d6efd"},
                          "branchId": d["branch_id"]})
        color = status_color.get(d["status"], "#adb5bd")
        nodes.append({
            "id": f"dev-{d['id']}", "name": d["device_name"], "category": 1,
            "symbolSize": 20,
            "itemStyle": {"color": color},
            "tooltip": {
                "设备名称": d["device_name"], "设备类型": DEVICE_TYPE_NAMES.get(d["device_type"]),
                "设备型号": d["device_model"], "厂商": d["vendor"],
                "部署位置": d["location"], "设备状态": d["status"],
            },
            "deviceId": d["id"],
        })
        links.append({"source": branch_nodes[d["branch_id"]], "target": f"dev-{d['id']}"})
    return {"nodes": nodes, "links": links}


# ===================== 2. 端到端质量监测 =====================
@app.route("/quality")
@login_required
def quality():
    conn = db()
    cond, params = get_branch_condition()
    businesses = conn.execute(
        "SELECT bu.*, b.name branch_name FROM businesses t"
        " JOIN businesses bu ON bu.id = t.id LEFT JOIN branches b ON b.id = bu.branch_id"
        f" WHERE {cond} ORDER BY bu.branch_id, bu.id", params).fetchall()
    branches = conn.execute("SELECT * FROM branches").fetchall()
    branch_filter = request.args.get("branch_id", "")
    status_filter = request.args.get("status", "")
    rows = businesses
    if branch_filter:
        rows = [r for r in rows if str(r["branch_id"]) == branch_filter]
    if status_filter:
        rows = [r for r in rows if r["status"] == status_filter]
    return render_template("quality.html", businesses=rows, branches=branches,
                           branch_filter=branch_filter, status_filter=status_filter,
                           branch_scope=session.get("branch_id"))


@app.route("/quality/business/<int:biz_id>")
@login_required
def quality_business(biz_id):
    """业务详情：反查依赖的全部网元设备与链路"""
    conn = db()
    biz = conn.execute("SELECT bu.*, b.name branch_name FROM businesses bu"
                       " LEFT JOIN branches b ON b.id = bu.branch_id WHERE bu.id=?", (biz_id,)).fetchone()
    if not biz:
        abort(404)
    if session.get("branch_id") and biz["branch_id"] != session["branch_id"]:
        abort(403)
    device_ids = json.loads(biz["device_ids"] or "[]")
    devices = []
    if device_ids:
        qmarks = ",".join("?" * len(device_ids))
        devices = conn.execute(f"SELECT * FROM devices WHERE id IN ({qmarks})", device_ids).fetchall()
    dev_alarm_cnt = {}
    for d in devices:
        dev_alarm_cnt[d["id"]] = conn.execute(
            "SELECT COUNT(*) c FROM alarms WHERE device_id=? AND status='active'", (d["id"],)).fetchone()["c"]
    return render_template("quality_business.html", biz=biz, devices=devices,
                           dev_alarm_cnt=dev_alarm_cnt,
                           device_type_names=DEVICE_TYPE_NAMES)


@app.route("/quality/device/<int:device_id>")
@login_required
def quality_device(device_id):
    """网元详情：正向查受影响业务 + 24h 性能趋势"""
    conn = db()
    dev = conn.execute("SELECT d.*, b.name branch_name FROM devices d"
                       " LEFT JOIN branches b ON b.id = d.branch_id WHERE d.id=?", (device_id,)).fetchone()
    if not dev:
        abort(404)
    if session.get("branch_id") and dev["branch_id"] != session["branch_id"]:
        abort(403)
    # 正查：该网元参与承载的业务
    businesses = conn.execute("SELECT bu.*, b.name branch_name FROM businesses bu"
                              " LEFT JOIN branches b ON b.id = bu.branch_id").fetchall()
    affected = [b for b in businesses if device_id in json.loads(b["device_ids"] or "[]")]
    alarms = conn.execute("SELECT * FROM alarms WHERE device_id=? ORDER BY alarm_time DESC LIMIT 8",
                          (device_id,)).fetchall()
    perf = {}
    for metric in ("cpu_usage", "mem_usage", "latency_ms", "loss_rate"):
        rows = conn.execute(
            "SELECT metric_value, collect_time FROM perf_data WHERE device_id=? AND metric_name=?"
            " ORDER BY collect_time", (device_id, metric)).fetchall()
        if rows:
            perf[metric] = {"times": [r["collect_time"][11:16] for r in rows],
                            "values": [r["metric_value"] for r in rows]}
    return render_template("quality_device.html", dev=dev, affected=affected, alarms=alarms,
                           perf=perf, device_type_names=DEVICE_TYPE_NAMES,
                           alarm_level_names=ALARM_LEVEL_NAMES)


# ===================== 3. 告警规则与推送规则 =====================
@app.route("/rules")
@login_required
def rules():
    conn = db()
    alert_rules = conn.execute(
        "SELECT r.*, CASE r.device_type WHEN 'core' THEN '核心网' WHEN 'radio' THEN '无线网'"
        " WHEN 'transport' THEN '传输网' END type_name FROM alert_rules r ORDER BY r.id").fetchall()
    notify_rules = conn.execute(
        "SELECT r.*, CASE r.device_type WHEN 'core' THEN '核心网' WHEN 'radio' THEN '无线网'"
        " WHEN 'transport' THEN '传输网' END type_name FROM notify_rules r ORDER BY r.id").fetchall()
    return render_template("rules.html", alert_rules=alert_rules, notify_rules=notify_rules,
                           device_type_names=DEVICE_TYPE_NAMES)


@app.route("/rules/alert/add", methods=["POST"])
@ops_required
def rule_alert_add():
    rule_name = request.form.get("rule_name", "").strip()
    device_type = request.form.get("device_type", "")
    metric_name = request.form.get("metric_name", "").strip()
    condition = request.form.get("condition", "")
    threshold = request.form.get("threshold", type=float)
    if not rule_name or device_type not in DEVICE_TYPE_NAMES or threshold is None:
        flash("规则名称、设备类型与触发阈值均为必填项", "danger")
        return redirect(url_for("rules"))
    conn = db()
    conn.execute("INSERT INTO alert_rules (rule_name, device_type, metric_name, condition, threshold, enabled, created_time)"
                 " VALUES (?,?,?,?,?,1,?)", (rule_name, device_type, metric_name, condition, threshold, now_str()))
    write_audit("rule", "规则新增", f"新增告警规则：{rule_name}")
    flash("告警规则新增成功", "success")
    return redirect(url_for("rules"))


@app.route("/rules/alert/<int:rule_id>/toggle", methods=["POST"])
@ops_required
def rule_alert_toggle(rule_id):
    conn = db()
    rule = conn.execute("SELECT * FROM alert_rules WHERE id=?", (rule_id,)).fetchone()
    if rule:
        new_val = 0 if rule["enabled"] else 1
        conn.execute("UPDATE alert_rules SET enabled=? WHERE id=?", (new_val, rule_id))
        write_audit("rule", "规则修改", f"告警规则 [{rule['rule_name']}] {'启用' if new_val else '停用'}")
        flash("规则状态已更新", "success")
    return redirect(url_for("rules"))


@app.route("/rules/alert/<int:rule_id>/delete", methods=["POST"])
@ops_required
def rule_alert_delete(rule_id):
    conn = db()
    rule = conn.execute("SELECT * FROM alert_rules WHERE id=?", (rule_id,)).fetchone()
    if rule:
        conn.execute("DELETE FROM alert_rules WHERE id=?", (rule_id,))
        write_audit("rule", "规则删除", f"删除告警规则：{rule['rule_name']}")
        flash("告警规则已删除", "success")
    return redirect(url_for("rules"))


@app.route("/rules/notify/add", methods=["POST"])
@ops_required
def rule_notify_add():
    rule_name = request.form.get("rule_name", "").strip()
    device_type = request.form.get("device_type", "")
    notify_person = request.form.get("notify_person", "").strip()
    notify_channel = request.form.get("notify_channel", "email")
    if not rule_name or device_type not in DEVICE_TYPE_NAMES or not notify_person:
        flash("规则名称、设备类型与通知人均为必填项", "danger")
        return redirect(url_for("rules"))
    conn = db()
    conn.execute("INSERT INTO notify_rules (rule_name, device_type, notify_person, notify_channel, enabled, created_time)"
                 " VALUES (?,?,?,?,1,?)", (rule_name, device_type, notify_person, notify_channel, now_str()))
    write_audit("rule", "规则新增", f"新增告警推送规则：{rule_name}")
    flash("推送规则新增成功", "success")
    return redirect(url_for("rules"))


@app.route("/rules/notify/<int:rule_id>/delete", methods=["POST"])
@ops_required
def rule_notify_delete(rule_id):
    conn = db()
    rule = conn.execute("SELECT * FROM notify_rules WHERE id=?", (rule_id,)).fetchone()
    if rule:
        conn.execute("DELETE FROM notify_rules WHERE id=?", (rule_id,))
        write_audit("rule", "规则删除", f"删除推送规则：{rule['rule_name']}")
        flash("推送规则已删除", "success")
    return redirect(url_for("rules"))


# ===================== 4. 故障集中管控 =====================
@app.route("/faults")
@login_required
def faults():
    conn = db()
    cond, params = get_branch_condition()
    rows = conn.execute(
        "SELECT f.*, d.device_name, d.device_type, d.device_code, b.name branch_name"
        " FROM faults t JOIN faults f ON f.id = t.id"
        " LEFT JOIN devices d ON d.id = f.device_id"
        " LEFT JOIN branches b ON b.id = f.branch_id"
        f" WHERE {cond} ORDER BY f.fault_time DESC", params).fetchall()
    # 按网元设备类型统计
    type_stats = conn.execute(
        "SELECT d.device_type, COUNT(DISTINCT d.id) total,"
        " SUM(d.status IN ('online','alarm')) in_net,"
        " SUM(d.status='alarm') alarm, SUM(d.status='fault') fault"
        " FROM devices t JOIN devices d ON d.id=t.id"
        f" WHERE {cond} GROUP BY d.device_type", params).fetchall()
    branch_filter = request.args.get("branch_id", "")
    status_filter = request.args.get("fault_status", "")
    type_filter = request.args.get("fault_type", "")
    shown = rows
    if branch_filter:
        shown = [r for r in shown if str(r["branch_id"]) == branch_filter]
    if status_filter:
        shown = [r for r in shown if r["fault_status"] == status_filter]
    if type_filter:
        shown = [r for r in shown if r["fault_type"] == type_filter]
    branches = conn.execute("SELECT * FROM branches").fetchall()
    # 故障 -> 已生成工单
    wo_map = {}
    for f in shown:
        wo = conn.execute("SELECT id, order_no, status FROM work_orders WHERE fault_id=?", (f["id"],)).fetchone()
        wo_map[f["id"]] = wo
    fault_type_names = ["设备故障", "链路中断", "质量劣化", "终端故障"]
    return render_template("faults.html", faults=shown, branches=branches, wo_map=wo_map,
                           type_stats=type_stats, device_type_names=DEVICE_TYPE_NAMES,
                           fault_type_names=fault_type_names,
                           branch_filter=branch_filter, status_filter=status_filter,
                           type_filter=type_filter, branch_scope=session.get("branch_id"))


@app.route("/faults/<int:fault_id>/create_order", methods=["POST"])
@ops_required
def fault_create_order(fault_id):
    """由故障手动生成工单（自动生成已在种子/演示中体现）"""
    conn = db()
    fault = conn.execute("SELECT * FROM faults WHERE id=?", (fault_id,)).fetchone()
    if not fault:
        abort(404)
    if session.get("branch_id") and fault["branch_id"] != session["branch_id"]:
        abort(403)
    exists = conn.execute("SELECT id FROM work_orders WHERE fault_id=?", (fault_id,)).fetchone()
    if exists:
        flash("该故障已生成工单，请勿重复建单", "warning")
        return redirect(url_for("faults"))
    dev = conn.execute("SELECT device_name FROM devices WHERE id=?", (fault["device_id"],)).fetchone()
    dev_name = dev["device_name"] if dev else "未关联设备"
    priority = request.form.get("priority", "important")
    if priority not in WO_PRIORITY_NAMES:
        priority = "important"
    order_no = "WO" + datetime.now().strftime("%Y%m%d%H%M%S") + f"{fault_id:03d}"
    conn.execute(
        "INSERT INTO work_orders (branch_id, order_no, fault_id, source, priority, fault_time, fault_type,"
        " fault_device, fault_content, business_impact, status, created_time)"
        " VALUES (?,?,?,?,?,?,?,?,?,?, 'created', ?)",
        (fault["branch_id"], order_no, fault_id, "manual", priority, fault["fault_time"],
         fault["fault_type"], dev_name, fault["fault_content"], fault["business_impact"], now_str()))
    wo_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
    conn.execute("INSERT INTO work_order_logs (work_order_id, operator_name, action, detail, created_time)"
                 " VALUES (?,?,?,?,?)", (wo_id, g.real_name, "创建", "手工录入工单信息", now_str()))
    write_audit("workorder", "工单创建", f"由故障 #{fault_id} 手动创建工单 {order_no}")
    flash(f"工单 {order_no} 创建成功", "success")
    return redirect(url_for("workorder_detail", wo_id=wo_id))


# ===================== 5. 工单管理 =====================
@app.route("/workorders")
@login_required
def workorders():
    conn = db()
    cond, params = get_branch_condition()
    rows = conn.execute(
        "SELECT w.*, b.name branch_name FROM work_orders t"
        " JOIN work_orders w ON w.id = t.id LEFT JOIN branches b ON b.id = w.branch_id"
        f" WHERE {cond} ORDER BY w.created_time DESC", params).fetchall()
    total = len(rows)
    auto_cnt = sum(1 for r in rows if r["source"] == "auto")
    archived_cnt = sum(1 for r in rows if r["status"] == "archived")
    closed_cnt = sum(1 for r in rows if r["status"] in ("closed", "archived"))
    status_filter = request.args.get("status", "")
    priority_filter = request.args.get("priority", "")
    shown = rows
    if status_filter:
        shown = [r for r in shown if r["status"] == status_filter]
    if priority_filter:
        shown = [r for r in shown if r["priority"] == priority_filter]
    stats = {
        "total": total,
        "auto_rate": round(auto_cnt / total * 100, 1) if total else 0,
        "archive_rate": round(archived_cnt / total * 100, 1) if total else 0,
        "closed_rate": round(closed_cnt / total * 100, 1) if total else 0,
        "open": total - closed_cnt,
    }
    return render_template("workorders.html", workorders=shown, stats=stats,
                           status_filter=status_filter, priority_filter=priority_filter,
                           status_names=WO_STATUS_NAMES, priority_names=WO_PRIORITY_NAMES,
                           branch_scope=session.get("branch_id"))


@app.route("/workorders/create", methods=["GET", "POST"])
@ops_required
def workorder_create():
    """手动创建工单（运维人员补充特殊故障、线下发现问题）"""
    if request.method == "POST":
        fault_device = request.form.get("fault_device", "").strip()
        fault_content = request.form.get("fault_content", "").strip()
        if not fault_device or not fault_content:
            conn = db()
            branches = conn.execute("SELECT * FROM branches").fetchall()
            flash("故障设备与故障内容为必填项", "danger")
            return render_template("workorder_create.html", priority_names=WO_PRIORITY_NAMES,
                                   branch_list=branches)
        branch_id = session.get("branch_id")
        if branch_id is None:
            branch_id = request.form.get("branch_id", type=int) or 1
        priority = request.form.get("priority", "general")
        if priority not in WO_PRIORITY_NAMES:
            priority = "general"
        order_no = "WO" + datetime.now().strftime("%Y%m%d%H%M%S") + "M"
        conn = db()
        conn.execute(
            "INSERT INTO work_orders (branch_id, order_no, fault_id, source, priority, fault_time, fault_type,"
            " fault_device, fault_content, business_impact, status, created_time)"
            " VALUES (?,?,?,?,?,?,?,?,?,?, 'created', ?)",
            (branch_id, order_no, None, "manual", priority, now_str(),
             request.form.get("fault_type", "设备故障"), fault_device, fault_content,
             request.form.get("business_impact", ""), now_str()))
        wo_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
        conn.execute("INSERT INTO work_order_logs (work_order_id, operator_name, action, detail, created_time)"
                     " VALUES (?,?,?,?,?)", (wo_id, g.real_name, "创建", "手工录入工单信息", now_str()))
        write_audit("workorder", "工单创建", f"手动创建工单 {order_no}")
        flash(f"工单 {order_no} 创建成功", "success")
        return redirect(url_for("workorder_detail", wo_id=wo_id))
    conn = db()
    branches = conn.execute("SELECT * FROM branches").fetchall()
    return render_template("workorder_create.html", priority_names=WO_PRIORITY_NAMES,
                           branch_list=branches)


@app.route("/workorders/<int:wo_id>")
@login_required
def workorder_detail(wo_id):
    conn = db()
    wo = conn.execute("SELECT w.*, b.name branch_name FROM work_orders w"
                      " LEFT JOIN branches b ON b.id = w.branch_id WHERE w.id=?", (wo_id,)).fetchone()
    if not wo:
        abort(404)
    if session.get("branch_id") and wo["branch_id"] != session["branch_id"]:
        abort(403)
    logs = conn.execute("SELECT * FROM work_order_logs WHERE work_order_id=? ORDER BY created_time",
                        (wo_id,)).fetchall()
    ops_users = conn.execute(
        "SELECT id, real_name FROM users WHERE role='ops' AND status='active'"
        + (" AND branch_id=%d" % wo["branch_id"] if wo["branch_id"] else "")).fetchall()
    # 时限与超时计算
    resp_limit, solve_limit = WO_SLA.get(wo["priority"], (120, 480))
    resp_min = solve_min = None
    resp_ok = solve_ok = True
    if wo["dispatched_time"] and wo["created_time"]:
        resp_min = int((datetime.strptime(wo["dispatched_time"], "%Y-%m-%d %H:%M:%S")
                        - datetime.strptime(wo["created_time"], "%Y-%m-%d %H:%M:%S")).total_seconds() // 60)
        resp_ok = resp_min <= resp_limit
    if wo["closed_time"] and wo["created_time"]:
        solve_min = int((datetime.strptime(wo["closed_time"], "%Y-%m-%d %H:%M:%S")
                         - datetime.strptime(wo["created_time"], "%Y-%m-%d %H:%M:%S")).total_seconds() // 60)
        solve_ok = solve_min <= solve_limit
    return render_template("workorder_detail.html", wo=wo, logs=logs, ops_users=ops_users,
                           status_names=WO_STATUS_NAMES, priority_names=WO_PRIORITY_NAMES,
                           resp_limit=resp_limit, solve_limit=solve_limit,
                           resp_min=resp_min, solve_min=solve_min,
                           resp_ok=resp_ok, solve_ok=solve_ok)


@app.route("/workorders/<int:wo_id>/action", methods=["POST"])
@ops_required
def workorder_action(wo_id):
    action = request.form.get("action", "")
    detail = request.form.get("detail", "").strip()
    conn = db()
    wo = conn.execute("SELECT * FROM work_orders WHERE id=?", (wo_id,)).fetchone()
    if not wo:
        abort(404)
    if session.get("branch_id") and wo["branch_id"] != session["branch_id"]:
        abort(403)

    ts = now_str()
    if action == "dispatch":
        assignee_id = request.form.get("assignee_id", type=int)
        u = conn.execute("SELECT real_name FROM users WHERE id=?", (assignee_id,)).fetchone()
        if not u:
            flash("请选择工单责任人", "danger")
            return redirect(url_for("workorder_detail", wo_id=wo_id))
        conn.execute("UPDATE work_orders SET status='dispatched', assignee_id=?, assignee_name=?, dispatched_time=? WHERE id=?",
                     (assignee_id, u["real_name"], ts, wo_id))
        conn.execute("INSERT INTO work_order_logs (work_order_id, operator_name, action, detail, created_time)"
                     " VALUES (?,?,?,?,?)", (wo_id, g.real_name, "派发", f"派发至责任人 {u['real_name']}", ts))
        write_audit("workorder", "工单派发", f"工单 {wo['order_no']} 派发至 {u['real_name']}")
    elif action == "accept":
        conn.execute("UPDATE work_orders SET status='processing' WHERE id=?", (wo_id,))
        conn.execute("INSERT INTO work_order_logs (work_order_id, operator_name, action, detail, created_time)"
                     " VALUES (?,?,?,?,?)", (wo_id, g.real_name, "接单", detail or "开始现场处置", ts))
        write_audit("workorder", "工单接单", f"工单 {wo['order_no']} 接单")
    elif action == "feedback":
        conn.execute("UPDATE work_orders SET status='feedback', closed_time=? WHERE id=?", (ts, wo_id))
        conn.execute("INSERT INTO work_order_logs (work_order_id, operator_name, action, detail, created_time)"
                     " VALUES (?,?,?,?,?)", (wo_id, g.real_name, "处理反馈", detail or "故障已处理，请审核闭环", ts))
        # 处置截图（演示环境保存在 uploads 目录）
        f = request.files.get("evidence")
        if f and f.filename:
            fname = f"wo{wo_id}_{datetime.now().strftime('%Y%m%d%H%M%S')}_{f.filename}"
            f.save(os.path.join(UPLOAD_DIR, fname))
            conn.execute("INSERT INTO work_order_logs (work_order_id, operator_name, action, detail, created_time)"
                         " VALUES (?,?,?,?,?)", (wo_id, g.real_name, "备注", f"上传处置截图/日志：{fname}", ts))
        write_audit("workorder", "工单处理反馈", f"工单 {wo['order_no']} 提交处理反馈")
    elif action == "urge":
        conn.execute("INSERT INTO work_order_logs (work_order_id, operator_name, action, detail, created_time)"
                     " VALUES (?,?,?,?,?)", (wo_id, g.real_name, "催办", detail or "工单催办提醒", ts))
        write_audit("workorder", "工单催办", f"工单 {wo['order_no']} 催办")
    elif action == "remark":
        if not detail:
            flash("备注内容不能为空", "warning")
            return redirect(url_for("workorder_detail", wo_id=wo_id))
        conn.execute("INSERT INTO work_order_logs (work_order_id, operator_name, action, detail, created_time)"
                     " VALUES (?,?,?,?,?)", (wo_id, g.real_name, "备注", detail, ts))
        conn.execute("UPDATE work_orders SET remark=? WHERE id=?", (detail, wo_id))
        write_audit("workorder", "工单备注", f"工单 {wo['order_no']} 添加备注")
    elif action == "archive":
        conn.execute("UPDATE work_orders SET status='archived', archive_time=? WHERE id=?", (ts, wo_id))
        conn.execute("INSERT INTO work_order_logs (work_order_id, operator_name, action, detail, created_time)"
                     " VALUES (?,?,?,?,?)", (wo_id, g.real_name, "归档", "故障验证恢复，审核闭环归档", ts))
        # 故障同步归档
        if wo["fault_id"]:
            conn.execute("UPDATE faults SET fault_status='archived' WHERE id=?", (wo["fault_id"],))
        write_audit("workorder", "工单归档", f"工单 {wo['order_no']} 审核闭环归档")
    else:
        flash("未知操作类型", "danger")
        return redirect(url_for("workorder_detail", wo_id=wo_id))
    flash("工单操作成功", "success")
    return redirect(url_for("workorder_detail", wo_id=wo_id))


# ===================== 6. 资源统筹管理 =====================
@app.route("/resources")
@login_required
def resources():
    conn = db()
    cond, params = get_branch_condition()
    rows = conn.execute(
        "SELECT r.*, b.name branch_name FROM resources t"
        " JOIN resources r ON r.id = t.id LEFT JOIN branches b ON b.id = r.branch_id"
        f" WHERE {cond} ORDER BY r.branch_id, r.resource_type, r.id", params).fetchall()
    branches = conn.execute("SELECT * FROM branches").fetchall()
    # 总览统计：按分支机构 / 网络类型 / 资源类型
    overview = {}
    for r in rows:
        key = (r["branch_name"], r["resource_type"])
        overview.setdefault(key, {"total": 0, "normal": 0, "alarm": 0, "full": 0})
        overview[key]["total"] += 1
        overview[key][r["status"]] = overview[key].get(r["status"], 0) + 1
    type_names = {"slice": "切片资源", "bandwidth": "带宽资源", "port": "端口资源"}
    branch_filter = request.args.get("branch_id", "")
    type_filter = request.args.get("resource_type", "")
    shown = rows
    if branch_filter:
        shown = [r for r in shown if str(r["branch_id"]) == branch_filter]
    if type_filter:
        shown = [r for r in shown if r["resource_type"] == type_filter]
    branch_map = {b["name"]: b["id"] for b in branches}
    return render_template("resources.html", resources=shown, branches=branches,
                           overview=overview, type_names=type_names, branch_map=branch_map,
                           branch_filter=branch_filter, type_filter=type_filter,
                           branch_scope=session.get("branch_id"))


@app.route("/resources/<int:res_id>")
@login_required
def resource_detail(res_id):
    """资源详情：运行情况 + 关联业务/告警/故障/历史工单"""
    conn = db()
    res = conn.execute("SELECT r.*, b.name branch_name FROM resources r"
                       " LEFT JOIN branches b ON b.id = r.branch_id WHERE r.id=?", (res_id,)).fetchone()
    if not res:
        abort(404)
    if session.get("branch_id") and res["branch_id"] != session["branch_id"]:
        abort(403)
    # 同分支下模拟关联数据（原型按分支维度关联展示）
    bid = res["branch_id"]
    related_biz = conn.execute(
        "SELECT bu.*, b.name branch_name FROM businesses bu LEFT JOIN branches b ON b.id=bu.branch_id"
        " WHERE bu.branch_id=? LIMIT 3", (bid,)).fetchall()
    related_alarms = conn.execute(
        "SELECT a.*, d.device_name FROM alarms a LEFT JOIN devices d ON d.id=a.device_id"
        " WHERE a.branch_id=? ORDER BY a.alarm_time DESC LIMIT 5", (bid,)).fetchall()
    related_faults = conn.execute(
        "SELECT * FROM faults WHERE branch_id=? ORDER BY fault_time DESC LIMIT 5", (bid,)).fetchall()
    related_wo = conn.execute(
        "SELECT * FROM work_orders WHERE branch_id=? ORDER BY created_time DESC LIMIT 5", (bid,)).fetchall()
    return render_template("resource_detail.html", res=res,
                           related_biz=related_biz, related_alarms=related_alarms,
                           related_faults=related_faults, related_wo=related_wo,
                           status_names=WO_STATUS_NAMES)


# ===================== 7. 运维统计与分析 =====================
@app.route("/reports")
@login_required
def reports():
    conn = db()
    cond, params = get_branch_condition()
    period = request.args.get("period", "day")  # day/week/month

    # 业务可用率（按分支）
    biz_rows = conn.execute(
        "SELECT bu.branch_id, b.name branch_name, COUNT(*) biz_total,"
        " SUM(bu.status='running') biz_running,"
        " SUM(bu.status!='running') biz_fault,"
        " ROUND(AVG(bu.availability), 3) avg_avail"
        " FROM businesses t JOIN businesses bu ON bu.id=t.id"
        " LEFT JOIN branches b ON b.id=bu.branch_id"
        f" WHERE {cond} GROUP BY bu.branch_id", params).fetchall()

    # 故障多维统计：分支 / 设备类型 / 厂商 / 故障密度
    period_days = {"day": 1, "week": 7, "month": 30}[period]
    start = (datetime.now() - timedelta(days=period_days)).strftime("%Y-%m-%d %H:%M:%S")
    fault_by_branch = conn.execute(
        "SELECT b.name branch_name, COUNT(*) c FROM faults t"
        " JOIN faults f ON f.id=t.id LEFT JOIN branches b ON b.id=f.branch_id"
        f" WHERE {cond} AND f.fault_time>=? GROUP BY f.branch_id", params + [start]).fetchall()
    fault_by_type = conn.execute(
        "SELECT f.fault_type, COUNT(*) c FROM faults t JOIN faults f ON f.id=t.id"
        f" WHERE {cond} AND f.fault_time>=? GROUP BY f.fault_type", params + [start]).fetchall()
    fault_by_vendor = conn.execute(
        "SELECT d.vendor, COUNT(*) c FROM faults t JOIN faults f ON f.id=t.id"
        " LEFT JOIN devices d ON d.id=f.device_id"
        f" WHERE {cond} AND f.fault_time>=? GROUP BY d.vendor", params + [start]).fetchall()
    alarm_trend = conn.execute(
        "SELECT substr(a.alarm_time, 1, 10) day, COUNT(*) c FROM alarms t"
        " JOIN alarms a ON a.id=t.id"
        f" WHERE {cond.replace('t.', 'a.')} AND a.alarm_time>=?"
        " GROUP BY substr(a.alarm_time, 1, 10) ORDER BY day", params + [start]).fetchall()

    # 工单闭环效率
    wo_stats = conn.execute(
        "SELECT COUNT(*) total, SUM(source='auto') auto_cnt,"
        " SUM(status='archived') archived_cnt,"
        " SUM(status IN ('closed','archived')) closed_cnt"
        " FROM work_orders t" + f" WHERE {cond}", params).fetchone()
    total = wo_stats["total"] or 0
    auto_cnt = wo_stats["auto_cnt"] or 0
    archived_cnt = wo_stats["archived_cnt"] or 0
    closed_cnt = wo_stats["closed_cnt"] or 0
    wo_summary = {
        "total": total,
        "auto_rate": round(auto_cnt / total * 100, 1) if total else 0,
        "archive_rate": round(archived_cnt / total * 100, 1) if total else 0,
        "closed_rate": round(closed_cnt / total * 100, 1) if total else 0,
    }
    period_names = {"day": "日报", "week": "周报", "month": "月报"}
    return render_template("reports.html", period=period, period_name=period_names[period],
                           biz_rows=biz_rows, fault_by_branch=fault_by_branch,
                           fault_by_type=fault_by_type, fault_by_vendor=fault_by_vendor,
                           alarm_trend=alarm_trend, wo_summary=wo_summary,
                           branch_scope=session.get("branch_id"))


@app.route("/reports/export")
@login_required
def reports_export():
    """运维分析报表 CSV 导出"""
    conn = db()
    cond, params = get_branch_condition()
    biz_rows = conn.execute(
        "SELECT b.name, COUNT(*) biz_total, SUM(bu.status='running') biz_running,"
        " SUM(bu.status!='running') biz_fault, ROUND(AVG(bu.availability),3) avg_avail"
        " FROM businesses t JOIN businesses bu ON bu.id=t.id"
        " LEFT JOIN branches b ON b.id=bu.branch_id"
        f" WHERE {cond} GROUP BY bu.branch_id", params).fetchall()
    wo = conn.execute("SELECT COUNT(*) total, SUM(source='auto') a, SUM(status='archived') ar,"
                      " SUM(status IN ('closed','archived')) c FROM work_orders t"
                      f" WHERE {cond}", params).fetchone()
    buf = io.StringIO()
    buf.write('\ufeff')  # BOM 防 Excel 中文乱码
    writer = csv.writer(buf)
    writer.writerow(["中国石油工业5G独立专网 运维分析报表"])
    writer.writerow(["生成时间", now_str()])
    writer.writerow([])
    writer.writerow(["分支机构", "业务总数", "运行中业务", "故障业务", "平均可用率(%)"])
    for r in biz_rows:
        writer.writerow([r["name"], r["biz_total"], r["biz_running"] or 0, r["biz_fault"] or 0, r["avg_avail"]])
    writer.writerow([])
    writer.writerow(["工单总数", "自动建单数", "自动建单率(%)", "归档完成数", "归档完成率(%)"])
    total = wo["total"] or 0
    writer.writerow([total, wo["a"] or 0,
                     round((wo["a"] or 0) / total * 100, 1) if total else 0,
                     wo["ar"] or 0,
                     round((wo["ar"] or 0) / total * 100, 1) if total else 0])
    write_audit("other", "日志导出", "导出运维分析报表 CSV")
    out = io.BytesIO(buf.getvalue().encode("utf-8-sig"))
    out.seek(0)
    from urllib.parse import quote
    filename = f"运维分析报表_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
    quoted = quote(filename)
    return Response(out, mimetype="text/csv",
                    headers={"Content-Disposition": f"attachment; filename*=UTF-8''{quoted}"})


# ===================== 8. 分级权限与安全审计 =====================
@app.route("/audit")
@login_required
def audit():
    conn = db()
    cond, params = get_branch_condition()
    branch_filter = request.args.get("branch_id", "")
    user_filter = request.args.get("username", "").strip()
    type_filter = request.args.get("action_type", "")
    start = request.args.get("start", "")
    end = request.args.get("end", "")

    sql = ("SELECT al.*, b.name bname FROM audit_logs al"
           " LEFT JOIN branches b ON b.id = al.branch_id WHERE 1=1")
    qparams = []
    if session.get("branch_id"):
        sql += " AND al.branch_id = ?"
        qparams.append(session["branch_id"])
    if branch_filter:
        sql += " AND al.branch_id = ?"
        qparams.append(int(branch_filter))
    if user_filter:
        sql += " AND al.username LIKE ?"
        qparams.append(f"%{user_filter}%")
    if type_filter:
        sql += " AND al.action_type = ?"
        qparams.append(type_filter)
    if start:
        sql += " AND al.created_time >= ?"
        qparams.append(start + " 00:00:00")
    if end:
        sql += " AND al.created_time <= ?"
        qparams.append(end + " 23:59:59")
    sql += " ORDER BY al.created_time DESC LIMIT 200"
    logs = conn.execute(sql, qparams).fetchall()

    branches = conn.execute("SELECT * FROM branches").fetchall()
    type_cnt = dict(conn.execute(
        "SELECT action_type, COUNT(*) c FROM audit_logs WHERE 1=1"
        + (" AND branch_id=?" if session.get("branch_id") else "")
        + " GROUP BY action_type",
        [session["branch_id"]] if session.get("branch_id") else []).fetchall())
    type_names = {"login": "账号登录", "device_op": "设备操作", "business_change": "业务变更",
                  "workorder": "工单操作", "rule": "规则操作", "permission": "权限调整", "other": "其他"}
    return render_template("audit.html", logs=logs, branches=branches, type_cnt=type_cnt,
                           type_names=type_names, branch_filter=branch_filter,
                           user_filter=user_filter, type_filter=type_filter,
                           start=start, end=end, branch_scope=session.get("branch_id"))


@app.route("/audit/export")
@login_required
def audit_export():
    conn = db()
    cond, params = get_branch_condition()
    logs = conn.execute(
        "SELECT al.*, b.name bname FROM audit_logs al LEFT JOIN branches b ON b.id=al.branch_id"
        f" WHERE {cond} ORDER BY al.created_time DESC LIMIT 5000", params).fetchall()
    buf = io.StringIO()
    buf.write("\ufeff")
    writer = csv.writer(buf)
    writer.writerow(["审计日志导出", "生成时间：" + now_str()])
    writer.writerow(["时间", "账号", "所属机构", "操作类型", "操作", "详情", "IP", "结果"])
    for l in logs:
        writer.writerow([l["created_time"], l["username"], l["bname"] or "总部", l["action_type"],
                         l["action"], l["detail"], l["ip"], l["result"]])
    write_audit("other", "日志导出", "导出审计日志 CSV")
    out = io.BytesIO(buf.getvalue().encode("utf-8-sig"))
    out.seek(0)
    filename = f"审计日志_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
    return Response(out, mimetype="text/csv",
                    headers={"Content-Disposition": f"attachment; filename={filename.encode('ascii', 'ignore').decode()}"})


@app.route("/users")
@admin_required
def users():
    conn = db()
    rows = conn.execute(
        "SELECT u.*, b.name branch_name FROM users u LEFT JOIN branches b ON b.id=u.branch_id"
        " ORDER BY u.branch_id IS NULL DESC, u.branch_id, u.id").fetchall()
    branches = conn.execute("SELECT * FROM branches").fetchall()
    role_names = {"admin": "管理员", "ops": "运维人员", "viewer": "查看人员"}
    return render_template("users.html", users=rows, branches=branches, role_names=role_names)


@app.route("/users/add", methods=["POST"])
@admin_required
def users_add():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    real_name = request.form.get("real_name", "").strip()
    role = request.form.get("role", "viewer")
    branch_id = request.form.get("branch_id", type=int)
    if role not in ("admin", "ops", "viewer"):
        role = "viewer"
    if role == "admin":
        branch_id = None
    if not username or len(password) < 6 or not real_name:
        flash("用户名、姓名必填，密码长度不少于6位", "danger")
        return redirect(url_for("users"))
    conn = db()
    exists = conn.execute("SELECT id FROM users WHERE username=?", (username,)).fetchone()
    if exists:
        flash("用户名已存在", "warning")
        return redirect(url_for("users"))
    conn.execute("INSERT INTO users (username, password_hash, real_name, role, branch_id, status, created_time)"
                 " VALUES (?,?,?,?,?, 'active', ?)",
                 (username, generate_password_hash(password), real_name, role, branch_id, now_str()))
    write_audit("permission", "权限调整", f"新增账号 {username}（角色：{role}）")
    flash("账号创建成功", "success")
    return redirect(url_for("users"))


@app.route("/users/<int:user_id>/toggle", methods=["POST"])
@admin_required
def users_toggle(user_id):
    conn = db()
    u = conn.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
    if u:
        new_status = "disabled" if u["status"] == "active" else "active"
        conn.execute("UPDATE users SET status=? WHERE id=?", (new_status, user_id))
        write_audit("permission", "权限调整", f"账号 {u['username']} 已{'停用' if new_status == 'disabled' else '启用'}")
        flash("账号状态已更新", "success")
    return redirect(url_for("users"))


# ===================== 9. AI 运维小助理 =====================
def build_monitor_context(conn):
    """汇总监控大屏全部关键数据，供 AI 助手问答与日报使用"""
    cond, params = get_branch_condition()
    stats = device_stats(conn, f" AND {cond}", params)
    d7 = (datetime.now() - timedelta(days=7)).strftime("%Y-%m-%d %H:%M:%S")
    d30 = (datetime.now() - timedelta(days=30)).strftime("%Y-%m-%d %H:%M:%S")
    active_cnt = conn.execute("SELECT COUNT(*) c FROM alarms t WHERE t.status='active'" + f" AND {cond}", params).fetchone()["c"]
    w7 = conn.execute("SELECT COUNT(*) c FROM alarms t WHERE t.alarm_time>=?" + f" AND {cond}", [d7] + params).fetchone()["c"]
    w30 = conn.execute("SELECT COUNT(*) c FROM alarms t WHERE t.alarm_time>=?" + f" AND {cond}", [d30] + params).fetchone()["c"]

    status_dist = {"online": 0, "alarm": 0, "fault": 0, "offline": 0}
    for sql in ("SELECT status, COUNT(*) c FROM devices t WHERE 1=1" + f" AND {cond} GROUP BY status",
                "SELECT status, COUNT(*) c FROM terminals t WHERE 1=1" + f" AND {cond} GROUP BY status"):
        for r in conn.execute(sql, params).fetchall():
            status_dist[r["status"]] = status_dist.get(r["status"], 0) + r["c"]
    alarm_level_dist = {"critical": 0, "major": 0, "minor": 0, "info": 0}
    for r in conn.execute("SELECT alarm_level, COUNT(*) c FROM alarms t WHERE t.status='active'"
                          + f" AND {cond} GROUP BY alarm_level", params).fetchall():
        alarm_level_dist[r["alarm_level"]] = r["c"]
    dev_type_dist = {"core": 0, "radio": 0, "transport": 0}
    for r in conn.execute("SELECT device_type, COUNT(*) c FROM devices t WHERE 1=1"
                          + f" AND {cond} GROUP BY device_type", params).fetchall():
        dev_type_dist[r["device_type"]] = r["c"]
    biz_sum = conn.execute(
        "SELECT COUNT(*) total, SUM(bu.status='running') running, SUM(bu.status!='running') abnormal,"
        " ROUND(AVG(bu.availability),3) avail FROM businesses t JOIN businesses bu ON bu.id=t.id WHERE "
        + cond, params).fetchone()
    biz_scene = [dict(r) for r in conn.execute(
        "SELECT bu.business_scene scene, COUNT(*) c FROM businesses t JOIN businesses bu ON bu.id=t.id WHERE "
        + cond + " GROUP BY bu.business_scene ORDER BY c DESC", params).fetchall()]
    res_sum = conn.execute(
        "SELECT COUNT(*) total, SUM(r.status='alarm' OR r.status='full') abnormal,"
        " ROUND(SUM(r.used)*100.0/SUM(r.capacity),1) avg_usage FROM resources t JOIN resources r ON r.id=t.id WHERE "
        + cond, params).fetchone()
    top_res = [dict(r) for r in conn.execute(
        "SELECT r.resource_name, ROUND(r.used*100.0/r.capacity,1) pct, b.name branch_name"
        " FROM resources t JOIN resources r ON r.id=t.id LEFT JOIN branches b ON b.id=r.branch_id WHERE "
        + cond + " ORDER BY pct DESC LIMIT 5", params).fetchall()]
    wo_sum = conn.execute(
        "SELECT COUNT(*) total, SUM(w.status IN ('closed','archived')) closed_cnt,"
        " SUM(w.status NOT IN ('closed','archived')) open_cnt FROM work_orders t JOIN work_orders w ON w.id=t.id WHERE "
        + cond, params).fetchone()
    wo_status = {"created": 0, "dispatched": 0, "processing": 0, "feedback": 0, "closed": 0, "archived": 0}
    for r in conn.execute("SELECT w.status, COUNT(*) c FROM work_orders t JOIN work_orders w ON w.id=t.id WHERE "
                          + cond + " GROUP BY w.status", params).fetchall():
        wo_status[r["status"]] = r["c"]

    bl_params = [] if session.get("branch_id") is None else [session["branch_id"]]
    bl = conn.execute("SELECT * FROM branches" + ("" if session.get("branch_id") is None else " WHERE id=?")
                      + " ORDER BY id", bl_params).fetchall()
    branches = []
    for b in bl:
        bstats = device_stats(conn, " AND t.branch_id=?", [b["id"]])
        b_alarm = conn.execute("SELECT COUNT(*) c FROM alarms WHERE branch_id=? AND status='active'", (b["id"],)).fetchone()["c"]
        b_fault = conn.execute("SELECT COUNT(*) c FROM faults WHERE branch_id=? AND fault_status IN ('pending','processing')", (b["id"],)).fetchone()["c"]
        b_wo = conn.execute("SELECT COUNT(*) c FROM work_orders WHERE branch_id=? AND status NOT IN ('closed','archived')", (b["id"],)).fetchone()["c"]
        b_biz = conn.execute("SELECT COUNT(*) total, ROUND(AVG(availability),3) avail FROM businesses WHERE branch_id=?", (b["id"],)).fetchone()
        geo = BRANCH_GEO.get(b["code"], {})
        branches.append({
            "name": b["name"], "city": geo.get("city", b["location"]),
            "plants": [p["name"] for p in geo.get("plants", [])],
            "device_total": bstats["all"]["total"], "online_rate": bstats["all"]["rate"],
            "active_alarm": b_alarm, "open_fault": b_fault, "wo_open": b_wo,
            "biz_total": b_biz["total"] or 0, "biz_avail": b_biz["avail"] or 0})
    alarms = [dict(r) for r in conn.execute(
        "SELECT a.alarm_title title, a.alarm_level level, a.alarm_time time, b.name branch, d.device_name device"
        " FROM alarms t JOIN alarms a ON a.id=t.id LEFT JOIN branches b ON b.id=a.branch_id"
        " LEFT JOIN devices d ON d.id=a.device_id"
        " WHERE a.status='active' AND " + cond.replace("t.", "a.")
        + " ORDER BY a.alarm_time DESC LIMIT 8", params).fetchall()]

    wo_total = wo_sum["total"] or 0
    return {
        "updated": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "kpi": {
            "device_total": stats["all"]["total"], "device_rate": stats["all"]["rate"],
            "network_rate": stats["network"]["rate"], "network_total": stats["network"]["total"],
            "terminal_online": stats["terminal"]["online"], "terminal_total": stats["terminal"]["total"],
            "active_alarm": active_cnt, "w7": w7, "w30": w30,
            "biz_total": biz_sum["total"] or 0, "biz_running": biz_sum["running"] or 0,
            "biz_abnormal": biz_sum["abnormal"] or 0, "biz_avail": biz_sum["avail"] or 0,
            "wo_total": wo_total, "wo_open": wo_sum["open_cnt"] or 0,
            "wo_close_rate": round((wo_sum["closed_cnt"] or 0) / wo_total * 100, 1) if wo_total else 0,
            "res_total": res_sum["total"] or 0, "res_abnormal": res_sum["abnormal"] or 0,
            "res_avg_usage": res_sum["avg_usage"] or 0,
            "open_fault": sum(x["open_fault"] for x in branches),
        },
        "status_dist": status_dist, "alarm_level_dist": alarm_level_dist,
        "dev_type_dist": dev_type_dist, "biz_scene": biz_scene, "wo_status": wo_status,
        "top_res": top_res, "branches": branches, "active_alarms": alarms,
    }


LEVEL_CN = {"critical": "紧急", "major": "重要", "minor": "次要", "info": "提示"}
WO_STATUS_CN = {"created": "待派发", "dispatched": "已派发", "processing": "处理中",
                "feedback": "待审核", "closed": "已闭环", "archived": "已归档"}


def build_daily_report(ctx, short=False):
    k = ctx["kpi"]
    al = ctx["alarm_level_dist"]
    if short:
        return (f"总体：设备在线率 {k['device_rate']}%，活跃告警 {k['active_alarm']} 条"
                f"（紧急 {al['critical']}、重要 {al['major']}），未闭环故障 {k['open_fault']} 起，"
                f"未闭环工单 {k['wo_open']} 单，业务平均可用率 {k['biz_avail']}%。")
    lines = [
        "# 5G 专网监控大屏 · 运维日报", "",
        f"生成时间：{ctx['updated']}（AI 运维小助理自动生成）", "",
        "## 一、总体运行概况",
        f"- 全网设备 {k['device_total']} 台，整体在线率 **{k['device_rate']}%**，网络设备在线率 {k['network_rate']}%",
        f"- 活跃告警 **{k['active_alarm']} 条**（紧急 {al['critical']}、重要 {al['major']}、次要 {al['minor']}、提示 {al['info']}），近7日 {k['w7']} 条、近30日 {k['w30']} 条",
        f"- 未闭环故障 **{k['open_fault']} 起**；未闭环工单 {k['wo_open']} 单，工单闭环率 {k['wo_close_rate']}%",
        f"- 专网业务运行中 {k['biz_running']}/{k['biz_total']} 条，平均可用率 **{k['biz_avail']}%**",
        f"- 资源 {k['res_total']} 项，平均负载 {k['res_avg_usage']}%，高负载 {k['res_abnormal']} 项", "",
        "## 二、各试点运行情况", "",
        "| 试点 | 城市 | 设备在线率 | 活跃告警 | 未闭环故障 | 业务可用率 | 未闭环工单 |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for b in ctx["branches"]:
        lines.append(f"| {b['name']} | {b['city']} | {b['online_rate']}% | {b['active_alarm']} | "
                     f"{b['open_fault']} | {b['biz_avail']}% | {b['wo_open']} |")
    lines += ["", "## 三、重点告警"]
    if ctx["active_alarms"]:
        for a in ctx["active_alarms"][:6]:
            lines.append(f"- 【{LEVEL_CN.get(a['level'], a['level'])}】{a['branch']} · {a['title']} · {a['device'] or '-'} · {a['time']}")
    else:
        lines.append("- 当前无活跃告警")
    lines += ["", "## 四、资源使用率 TOP5"]
    for x in ctx["top_res"]:
        lines.append(f"- {x['branch_name']} · {x['resource_name']}：{x['pct']}%")
    lines += ["", "## 五、研判与建议"]
    adv = []
    if al["critical"] > 0:
        adv.append(f"当前存在 {al['critical']} 条紧急告警，建议优先处置，确保关键业务连续性。")
    if k["open_fault"] > 0:
        adv.append(f"有 {k['open_fault']} 起故障未闭环，建议督促属地班组按工单时限加快恢复。")
    if k["res_abnormal"] > 0:
        adv.append(f"{k['res_abnormal']} 项资源处于高负载，建议评估扩容或调度优化。")
    if k["biz_abnormal"] > 0:
        adv.append(f"{k['biz_abnormal']} 条业务异常，建议核查对应链路质量与 SLA。")
    if not adv:
        adv.append("全网运行平稳，建议保持常态化监控与巡检。")
    for a in adv:
        lines.append(f"- {a}")
    return "\n".join(lines)


def answer_question(q, ctx):
    k = ctx["kpi"]
    sd = ctx["status_dist"]
    al = ctx["alarm_level_dist"]
    br = ctx["branches"]
    qq = (q or "").replace(" ", "")
    if not qq:
        return "你好，我是 AI 运维小助理。可以询问：设备运行情况、当前告警、故障、工单闭环、业务可用率、资源负载、各试点情况，或让我生成今日运维日报。"
    if any(w in qq for w in ["日报", "报告", "总结", "汇报", "汇总"]):
        return "可以，点击下方「生成今日日报」即可查看并下载完整日报。这里先给你概要：\n" + build_daily_report(ctx, short=True)
    if "告警" in qq:
        lvl = f"紧急 {al['critical']}、重要 {al['major']}、次要 {al['minor']}、提示 {al['info']}"
        s = f"当前活跃告警共 {k['active_alarm']} 条（{lvl}），近7日 {k['w7']} 条、近30日 {k['w30']} 条。"
        if br:
            top = sorted(br, key=lambda x: x["active_alarm"], reverse=True)[0]
            s += f"其中 {top['name']} 活跃告警最多（{top['active_alarm']} 条）。"
        if ctx["active_alarms"]:
            s += "\n重点告警：\n" + "\n".join(
                f"· [{LEVEL_CN.get(a['level'], a['level'])}] {a['branch']} {a['title']}（{a['time'][5:16]}）"
                for a in ctx["active_alarms"][:5])
        return s
    if "故障" in qq:
        pend = [f"{b['name']} {b['open_fault']} 起" for b in br if b["open_fault"]]
        return f"当前未闭环故障共 {k['open_fault']} 起。" + ("分布：" + "、".join(pend) + "。" if pend else "各试点均无未闭环故障。")
    if "工单" in qq:
        detail = "、".join(f"{WO_STATUS_CN.get(x, x)} {v}" for x, v in ctx["wo_status"].items())
        return f"工单总数 {k['wo_total']} 单，未闭环 {k['wo_open']} 单，闭环率 {k['wo_close_rate']}%。\n状态分布：{detail}。"
    if any(w in qq for w in ["业务", "可用率", "sla", "质量"]):
        return (f"专网业务共 {k['biz_total']} 条，运行中 {k['biz_running']} 条，异常 {k['biz_abnormal']} 条，"
                f"平均可用率 {k['biz_avail']}%。业务场景：" + "、".join(f"{x['scene']} {x['c']} 条" for x in ctx["biz_scene"]) + "。")
    if any(w in qq for w in ["资源", "负载", "切片", "带宽", "端口"]):
        tr = "；".join(f"{x['branch_name']} {x['resource_name']} {x['pct']}%" for x in ctx["top_res"][:3])
        return f"资源共 {k['res_total']} 项，平均负载 {k['res_avg_usage']}%，高负载 {k['res_abnormal']} 项。使用率 TOP3：{tr}。"
    if any(w in qq for w in ["设备", "网元", "终端", "在线率"]):
        return (f"全网设备 {k['device_total']} 台，整体在线率 {k['device_rate']}%（网络设备在线率 {k['network_rate']}%）。"
                f"状态：在线 {sd['online']}、告警 {sd['alarm']}、故障 {sd['fault']}、离线 {sd['offline']}。"
                f"终端在线 {k['terminal_online']}/{k['terminal_total']}。")
    for b in br:
        if b["name"] in qq or b["name"][:2] in qq:
            return (f"{b['name']}（{b['city']}）：设备 {b['device_total']} 台，在线率 {b['online_rate']}%，"
                    f"活跃告警 {b['active_alarm']} 条，未闭环故障 {b['open_fault']} 起，"
                    f"业务 {b['biz_total']} 条平均可用率 {b['biz_avail']}%，未闭环工单 {b['wo_open']} 单。"
                    f"下属厂区：{'、'.join(b['plants'])}。")
    if any(w in qq for w in ["分支", "试点", "对比", "总部", "地图", "拓扑", "厂区"]):
        rows = "\n".join(f"· {b['name']}（{b['city']}）：在线率 {b['online_rate']}%，告警 {b['active_alarm']}，"
                         f"故障 {b['open_fault']}，可用率 {b['biz_avail']}%" for b in br)
        return "各试点运行情况：\n" + rows
    return ("当前整体概况：设备在线率 " + str(k['device_rate']) + "%，活跃告警 " + str(k['active_alarm']) +
            " 条，未闭环故障 " + str(k['open_fault']) + " 起，运行中业务 " + str(k['biz_running']) + "/" + str(k['biz_total']) +
            "，业务平均可用率 " + str(k['biz_avail']) + "%。\n你可以问：设备运行情况、当前告警、工单闭环、各试点情况，或让我生成今日日报。")


@app.route("/api/assistant/context")
@login_required
def assistant_context():
    conn = db()
    return build_monitor_context(conn)


@app.route("/api/assistant/ask", methods=["POST"])
@login_required
def assistant_ask():
    payload = request.get_json(silent=True) or {}
    q = (payload.get("question") or "").strip()
    conn = db()
    ctx = build_monitor_context(conn)
    ans = answer_question(q, ctx)
    write_audit("other", "AI助手问答", q[:120] or "（空）")
    return {"answer": ans, "updated": ctx["updated"]}


@app.route("/api/assistant/report")
@login_required
def assistant_report():
    conn = db()
    ctx = build_monitor_context(conn)
    md = build_daily_report(ctx)
    write_audit("other", "AI生成日报", "生成 5G 专网运维日报")
    fname = "5G专网运维日报_" + datetime.now().strftime("%Y%m%d") + ".md"
    return {"markdown": md, "filename": fname, "updated": ctx["updated"]}


if __name__ == "__main__":
    if not os.path.exists(DB_PATH):
        from database import seed
        seed()
    # 云端沙箱通过 PORT 注入端口并要求绑定 0.0.0.0；本地直接运行默认 5001
    port = int(os.environ.get("PORT", "5001"))
    app.run(debug=False, host="0.0.0.0", port=port, use_reloader=False)