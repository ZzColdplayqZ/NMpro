"""命令模板的「渲染 + 下发」共用核心。

预览、手工下发、定时任务三处共用这一份实现，保证"看到的"和"发出去的"永远一致：

1. ``resolve_devices``：设备 id 列表 → 能连的 / 连不了的分开（附原因）；
2. ``build_plan``：按模板渲染出逐台设备的命令清单（变量自动填、缺值的设备标 blocked）；
3. ``execute_plan``：逐台 SSH 下发、逐台写 NAC 执行记录，回调里可挂告警。

Web 接口（``/api/nac/preview``、``/api/nac/execute``）与定时调度器都只是薄薄一层壳。
"""

from __future__ import annotations

import time

from . import nac
from . import nac_output
from . import sysinfo


def resolve_devices(nac_store, monitor_store, device_ids: list) -> tuple:
    """把设备 id 列表分成"可以连的"和"连不了的（附原因）"。"""
    ready, blocked = [], []
    for raw in device_ids or []:
        try:
            device_id = int(raw)
        except (TypeError, ValueError):
            continue
        device = monitor_store.get_device(device_id, reveal=True)
        if not device:
            blocked.append({"device_id": device_id, "device_name": "", "device_ip": "",
                            "reason": "设备不存在"})
            continue
        name = device.get("name") or device.get("ip") or ""
        ip = device.get("ip") or ""
        creds = nac_store.device_ssh_credentials(device)
        reason = ""
        if not creds.get("host"):
            reason = "设备地址为空"
        elif not (creds.get("username") or "").strip():
            reason = "还没配置 SSH 登录凭据"
        if reason:
            blocked.append({"device_id": device_id, "device_name": name,
                            "device_ip": ip, "reason": reason})
        else:
            ready.append({"device": device, "creds": creds, "device_id": device_id,
                          "device_name": name, "device_ip": ip})
    return ready, blocked


def build_plan(nac_store, monitor_store, payload: dict, tftp_bind: str = "",
               local_ips: list | None = None) -> dict:
    """渲染 + 校验，产出"到底要下发什么"的清单。

    变量里的 MAC / 当前时间 / 设备信息 / TFTP 服务器地址都在这里自动填；后两类
    取自目标设备自身或本机网卡，所以用到它们的模板要逐台渲染，每台的命令可能不同。
    变量缺值的设备不是整批失败，而是单独标 blocked 并写明原因。
    """
    template = nac_store.get_template(int(payload.get("template_id") or 0))
    if not template:
        raise nac.NacError("模板不存在，请先在命令模板里选一个")

    raw_mac = str(payload.get("mac") or "").strip()
    try:
        mac = nac.normalize_mac(raw_mac) if raw_mac else ""
    except ValueError as exc:
        # normalize_mac 报的是 ValueError，转成面向界面的错误再往上抛
        raise nac.NacError(str(exc)) from exc

    values = payload.get("values") if isinstance(payload.get("values"), dict) else {}
    manual = {key: value for key, value in values.items() if value not in (None, "")}
    # 一次下发里所有设备共用同一个时间戳（预览与真正下发各取一次当下时间）
    now = time.time()
    # 本机地址只探一次：{tftp_server} 靠它在多网卡里挑跟设备同网段的那个
    if local_ips is None:
        local_ips = sysinfo.local_ipv4_list()

    def render_commands(device: dict) -> tuple:
        """给某台设备渲染命令；变量缺值就抛 NacError，由调用方决定报错还是跳过。"""
        merged = nac.auto_values(template["variables"], mac=mac, device=device, now=now,
                                 tftp_bind=tftp_bind, local_ips=local_ips)
        merged.update(manual)
        try:
            content = nac.render_template(template["content"], merged)
        except ValueError as exc:
            raise nac.NacError(str(exc)) from exc
        commands = nac.split_commands(content)
        if not commands:
            raise nac.NacError("模板里没有可执行的命令")
        return merged, commands

    ready, blocked = resolve_devices(nac_store, monitor_store,
                                     payload.get("device_ids") or [])
    # 模板里用到「设备信息」或「TFTP 服务器地址」变量时，每台设备的命令都可能不一样
    # （设备名 / 地址不同、挑中的本机网卡也可能不同），得逐台渲染；
    # 都没用到的（纯 MAC / 时间）各台结果相同，只算一次复用
    per_device = any(isinstance(item, dict) and str(item.get("type") or "")
                     in ("device", "tftp_server")
                     for item in template["variables"])
    plans, shared = [], None
    for item in ready:
        device = item["device"]
        if per_device or shared is None:
            try:
                merged, commands = render_commands(device)
            except nac.NacError as exc:
                # 例如设备资料里没填序列号：这台跳过，别把整批下发带崩
                blocked.append({"device_id": item["device_id"],
                                "device_name": item["device_name"],
                                "device_ip": item["device_ip"],
                                "reason": "变量填不上：" + str(exc)})
                continue
        else:
            merged, commands = shared
        plans.append({"device_id": item["device_id"], "device_name": item["device_name"],
                      "device_ip": item["device_ip"], "ready": True, "reason": "",
                      "commands": commands, "values": merged,
                      "_device": device, "_creds": item["creds"]})
        if shared is None:
            shared = (merged, commands)
    for item in blocked:
        # 跳过的设备不下发，命令留空，原因写在 reason 里给界面显示
        item["ready"] = False
        item["commands"] = []
        plans.append(item)
    if not plans:
        raise nac.NacError("请先选择要下发的设备")

    # 勾了「保存输出结果」的模板：预览时就把每台设备的落盘路径算出来（同名自动
    # 补 -2/-3），这样界面上看到的就是真正会写下的文件名，下发时不再另算一遍
    if template.get("save_output"):
        used, out_root = set(), nac_output.default_root(nac_store.db.path)
        for item in plans:
            if not item.get("ready"):
                continue
            try:
                item["save_path"] = nac_output.allocate_path(
                    nac_output.build_path(
                        item.get("values") or {},
                        template.get("save_dir") or "",
                        template.get("save_name") or "",
                        out_root,
                        nac_output.fallback_name(item.get("device_name") or "",
                                                 item.get("device_ip") or ""),
                    ),
                    used,
                )
            except nac_output.OutputError as exc:
                item["save_error"] = str(exc)

    warnings, seen = [], set()
    for item in plans:
        for command in item.get("commands") or []:
            if command in seen:
                continue
            seen.add(command)
            for label in nac.command_warnings(command):
                warnings.append({"command": command, "label": label})
    return {"template": template, "mac": mac, "values": (shared or ({}, []))[0],
            "commands": plans[0]["commands"], "warnings": warnings, "plans": plans,
            "ready_count": sum(1 for item in plans if item.get("ready"))}


def plan_view(plan: dict) -> dict:
    """回给前端的预览视图（下划线开头的内部字段一律不发出去）。"""
    return {
        "mac": plan["mac"],
        "values": plan["values"],
        "template_id": plan["template"]["id"],
        "template_name": plan["template"]["name"],
        "template_kind": plan["template"]["kind"],
        "template_kind_label": plan["template"]["kind_label"],
        "commands": plan["commands"],
        "warnings": plan["warnings"],
        "ready_count": plan["ready_count"],
        "plans": [{key: value for key, value in item.items()
                   if not key.startswith("_")} for item in plan["plans"]],
    }


def _save_output(template: dict, item: dict, output: str, used: set,
                 out_root: str) -> tuple:
    """按模板的「保存输出结果」把回显写进文件，返回 (路径, 出错说明)。

    路径在 ``build_plan`` 里就算好了（预览所见即所得），这里只管真正落盘；写出去的
    是完整回显（执行记录里那份会截断，文件不截）。写不进去不算下发失败 —— 命令已经
    发出去了，把原因记下来让人知道就行。
    """
    if not template.get("save_output") or not (output or "").strip():
        return "", ""
    path = str(item.get("save_path") or "")
    try:
        if not path:
            # 计划里通常已经算过；真漏了就按同一套规则补算，仍在同一批里避让
            path = nac_output.allocate_path(
                nac_output.build_path(
                    item.get("values") or {},
                    template.get("save_dir") or "",
                    template.get("save_name") or "",
                    out_root,
                    nac_output.fallback_name(item.get("device_name") or "",
                                             item.get("device_ip") or ""),
                ),
                used,
            )
        nac_output.write_output(path, output)
        return path, ""
    except (nac_output.OutputError, OSError) as exc:
        return "", f"输出没保存成：{exc}"


def execute_plan(nac_store, plan: dict, operator: str = "", on_device=None) -> dict:
    """逐台下发并入库；每台结束调一次 on_device(result)，给定时任务留的告警口。

    单台失败不影响后面的设备：记录照写、失败原因照记，最后统计总数。
    """
    template = plan["template"]
    results, success = [], 0
    out_root = nac_output.default_root(nac_store.db.path)
    # 计划里已经算好的落盘路径；万一有设备漏算，这里接着在同一批里往下避让
    used_paths = {item.get("save_path") for item in plan["plans"] if item.get("save_path")}
    for item in plan["plans"]:
        base = {"device_id": item.get("device_id") or 0,
                "device_name": item.get("device_name") or "",
                "device_ip": item.get("device_ip") or "",
                "ready": bool(item.get("ready"))}
        # 用到「设备信息」/「TFTP 服务器地址」变量时每台设备的命令不一样，取各自那份
        commands = item.get("commands") or plan["commands"]
        commands_text = "\n".join(commands)
        if not base["ready"]:
            reason = item.get("reason") or "设备不可用"
            record_id = nac_store.add_record({
                "kind": template["kind"], "mac": plan["mac"],
                "device_id": base["device_id"], "device_name": base["device_name"],
                "device_ip": base["device_ip"], "template_id": template["id"],
                "template_name": template["name"], "commands": commands_text,
                "output": "", "ok": False, "error": reason, "operator": operator,
            })
            result = dict(base, ok=False, error=reason, errors=[], output="",
                          record_id=record_id, skipped=True, commands=[])
            results.append(result)
            if on_device is not None:
                on_device(result)
            continue
        device, creds = item["_device"], item["_creds"]
        output, errors, error_text, ok = "", [], "", False
        try:
            outcome = nac.execute_commands(creds, commands)
            output = outcome.get("output") or ""
            errors = outcome.get("errors") or []
            ok = bool(outcome.get("ok"))
            if not ok and errors:
                error_text = "；".join(f"{e['command']} → {e['label']}"
                                      for e in errors[:5])
        except nac.NacError as exc:
            error_text = str(exc)
        except Exception as exc:  # noqa: BLE001 - 设备侧异常统一兜住
            error_text = f"下发失败：{exc}"
        saved_path, save_error = _save_output(template, item, output, used_paths, out_root)
        # 保存失败不算下发失败（命令已经发出去了）：记录里并进「失败原因」一栏，
        # 结果里单独给 save_error —— 界面上两处都显示，但不会出现同一句话两遍
        record_error = (f"{error_text}；{save_error}" if (error_text and save_error)
                        else (error_text or save_error))
        nac_store.mark_device_ssh(int(device["id"]), ok, "" if ok else error_text)
        record_id = nac_store.add_record({
            "kind": template["kind"], "mac": plan["mac"],
            "device_id": int(device["id"]),
            "device_name": device.get("name") or device.get("ip") or "",
            "device_ip": device.get("ip") or "",
            "template_id": template["id"], "template_name": template["name"],
            "commands": commands_text, "output": output[:20000],
            "ok": ok, "error": record_error, "save_path": saved_path,
            "operator": operator,
        })
        if ok:
            success += 1
        # commands 一并带出来：飞书结果卡要把「这台设备到底敲了什么」原样贴出来
        result = dict(base, ok=ok, error=error_text, errors=errors, output=output,
                      record_id=record_id, skipped=False, commands=commands,
                      save_path=saved_path, save_error=save_error)
        results.append(result)
        if on_device is not None:
            on_device(result)
    return {"results": results, "total": len(results), "success": success,
            "failed": len(results) - success}
