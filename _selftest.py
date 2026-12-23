# -*- coding: utf-8 -*-
"""平台自测：登录、六大模块页面、数据权限隔离、工单全流程"""
import json
import re
import sys

sys.path.insert(0, ".")
from app import app  # noqa: E402

c = app.test_client()
PASS, FAIL = [], []


def check(name, ok, extra=""):
    (PASS if ok else FAIL).append(f"{name} {extra}")


def login(username, password):
    return c.post("/login", data={"username": username, "password": password},
                  follow_redirects=True)


# ---------- 未登录拦截 ----------
r = c.get("/")
check("未登录访问首页被拦截", r.status_code == 302 and "/login" in r.headers["Location"])
r = c.get("/audit", follow_redirects=False)
check("未登录访问审计被拦截", r.status_code == 302)

# ---------- 总部管理员 ----------
r = login("admin", "admin123")
check("admin 登录成功", "运行驾驶舱" in r.get_data(as_text=True))
for url in ["/", "/quality", "/rules", "/faults", "/workorders", "/resources",
            "/reports", "/reports?period=week", "/reports?period=month", "/audit", "/users",
            "/workorders/create"]:
    r = c.get(url)
    check(f"admin 访问 {url}", r.status_code == 200, f"-> {r.status_code}")
    if r.status_code != 200:
        print(r.get_data(as_text=True)[:500])

# 拓扑接口
r = c.get("/api/topology")
data = r.get_json()
check("api/topology 返回节点", r.status_code == 200 and len(data["nodes"]) > 60 and len(data["links"]) > 60)
has_tooltip = all("tooltip" in n for n in data["nodes"] if n.get("deviceId"))
check("拓扑节点带名称/类型/状态/位置 tooltip", has_tooltip)

# 业务详情与设备详情
import sqlite3
conn = sqlite3.connect("nms.db")
conn.row_factory = sqlite3.Row
biz = conn.execute("SELECT id, branch_id FROM businesses WHERE branch_id=1 LIMIT 1").fetchone()
dev = conn.execute("SELECT id FROM devices WHERE branch_id=1 AND status='online' LIMIT 1").fetchone()
res = conn.execute("SELECT id FROM resources WHERE branch_id=1 LIMIT 1").fetchone()
wo = conn.execute("SELECT id FROM work_orders WHERE status='processing' AND branch_id=1 LIMIT 1").fetchone()
fault = conn.execute("SELECT id FROM faults WHERE branch_id=1 AND fault_status='pending' LIMIT 1").fetchone()
branch2_res = conn.execute("SELECT id FROM resources WHERE branch_id=2 LIMIT 1").fetchone()
conn.close()

r = c.get(f"/quality/business/{biz['id']}")
check("业务端到端链路反查页", r.status_code == 200 and "业务承载路径" in r.get_data(as_text=True))
r = c.get(f"/quality/device/{dev['id']}")
check("网元详情页（正向查业务+趋势）", r.status_code == 200 and "受影响业务" in r.get_data(as_text=True))
r = c.get(f"/resources/{res['id']}")
check("资源详情页（关联业务/告警/故障/工单）", r.status_code == 200 and "历史工单" in r.get_data(as_text=True))
r = c.get(f"/workorders/{wo['id']}")
check("工单详情流转页", r.status_code == 200 and "流转记录" in r.get_data(as_text=True))

# 报表导出 / 审计导出
r = c.get("/reports/export")
check("运维报表 CSV 导出", r.status_code == 200 and "运维分析报表" in r.get_data(as_text=True))
r = c.get("/audit/export")
check("审计日志 CSV 导出", r.status_code == 200)

# 工单全流程：手动建单 -> 派发 -> 接单 -> 反馈 -> 归档
r = c.post("/workorders/create", data={
    "branch_id": "1", "priority": "urgent", "fault_type": "设备故障",
    "fault_device": "测试设备-X1", "fault_content": "自测流程工单"}, follow_redirects=True)
html = r.get_data(as_text=True)
m = re.search(r"工单 (WO\d+M) 创建成功", html)
check("手动创建工单", bool(m))
wo_id = None
conn = sqlite3.connect("nms.db")
wo_id = conn.execute("SELECT id FROM work_orders ORDER BY id DESC LIMIT 1").fetchone()[0]
conn.close()
for action, kw in [("dispatch", "派发工单"), ("accept", "确认接单"),
                   ("feedback", "提交处理反馈"), ("archive", "审核闭环归档")]:
    data = {"action": action, "detail": f"自测{action}"}
    if action == "dispatch":
        conn = sqlite3.connect("nms.db")
        assignee = conn.execute("SELECT id FROM users WHERE username='urumqi_ops'").fetchone()
        conn.close()
        data["assignee_id"] = str(assignee[0])
    r = c.post(f"/workorders/{wo_id}/action", data=data, follow_redirects=True)
    check(f"工单流转 {action}", r.status_code == 200)
conn = sqlite3.connect("nms.db")
st = conn.execute("SELECT status FROM work_orders WHERE id=?", (wo_id,)).fetchone()[0]
nlog = conn.execute("SELECT COUNT(*) FROM work_order_logs WHERE work_order_id=?", (wo_id,)).fetchone()[0]
conn.close()
check("工单最终归档且全程留痕", st == "archived" and nlog >= 5, f"status={st} logs={nlog}")

# 规则增删
r = c.post("/rules/alert/add", data={
    "rule_name": "自测规则", "device_type": "core", "metric_name": "cpu_usage",
    "condition": ">", "threshold": "90"}, follow_redirects=True)
check("新增告警规则", "自测规则" in r.get_data(as_text=True))
conn = sqlite3.connect("nms.db")
rid = conn.execute("SELECT id FROM alert_rules WHERE rule_name='自测规则'").fetchone()[0]
conn.close()
r = c.post(f"/rules/alert/{rid}/delete", follow_redirects=True)
check("删除告警规则", r.status_code == 200)

# 故障生成工单（种子故障均已建单，先插入一条无工单故障再测）
conn = sqlite3.connect("nms.db")
conn.execute("INSERT INTO faults (branch_id, device_id, fault_time, fault_type, fault_content, fault_status, business_impact)"
             " VALUES (1, NULL, ?, '设备故障', '自测无工单故障', 'pending', '自测影响')",
             ("2026-12-15 10:00:00",))
new_fault_id = conn.execute("SELECT last_insert_rowid()").fetchone()[0]
conn.commit()
conn.close()
r = c.post(f"/faults/{new_fault_id}/create_order", data={"priority": "important"}, follow_redirects=True)
check("故障手动生成工单", "创建成功" in r.get_data(as_text=True))

# ---------- 数据权限隔离：分支账号 ----------
c.get("/logout")
r = login("urumqi_ops", "ops123456")
html = r.get_data(as_text=True)
check("分支账号登录成功", "乌鲁木齐石化" in html)
r = c.get("/quality")
html = r.get_data(as_text=True)
check("分支账号业务列表仅本分支", "长庆油田" not in html and "锦西石化" not in html)
r = c.get(f"/resources/{branch2_res['id']}")
check("分支账号访问他分支资源被拒 403", r.status_code == 403, f"-> {r.status_code}")
r = c.get("/faults")
html = r.get_data(as_text=True)
check("分支账号故障列表仅本分支", "锦西石化" not in html)
r = c.get("/audit")
html = r.get_data(as_text=True)
check("分支账号审计日志仅本分支", "锦西石化" not in html)
r = c.get("/users")
check("分支账号访问用户管理被拒 403", r.status_code == 403)
r = c.get("/api/topology")
data = r.get_json()
branch_names = {n["name"] for n in data["nodes"] if n.get("category") == 0}
check("分支账号拓扑仅本分支节点", branch_names == {"乌鲁木齐石化"}, f"-> {branch_names}")

# 查看人员只读
c.get("/logout")
login("changqing_view", "view123456")
r = c.get("/faults")
check("viewer 可看故障列表", r.status_code == 200)
r = c.post(f"/faults/{fault['id']}/create_order", data={"priority": "important"}, follow_redirects=False)
check("viewer 生成工单被拒 403", r.status_code == 403)
r = c.get("/rules")
check("viewer 可看规则页", r.status_code == 200)
r = c.get("/users")
check("viewer 用户管理被拒 403", r.status_code == 403)

# 错误密码 / 停用账号
c.get("/logout")
r = login("admin", "wrongpass")
check("错误密码登录失败", "用户名或密码错误" in r.get_data(as_text=True))

print(f"\n===== PASS {len(PASS)} / FAIL {len(FAIL)} =====")
for f in FAIL:
    print("FAIL:", f)
sys.exit(1 if FAIL else 0)