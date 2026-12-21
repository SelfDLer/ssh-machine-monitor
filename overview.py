import re


def summarize(resources):
    data = resources or {}
    devices = data.get("devices", [])
    if not devices:
        error_kind = data.get("error_kind")
        warning = data.get("warning", "")
        if error_kind == "driver_hang" or ("D 状态" in warning and "npu-smi" in warning):
            return ("驱动卡死", "—", "—", "—", "—", "—")
        if error_kind == "npu_error" or warning:
            return ("采集异常", "—", "—", "—", "—", "—")
        return ("未知", "—", "—", "—", "—", "—")
    occupied = sum(device["occupation"] == "被占用" for device in devices)
    active = sum(device["occupation"] == "有负载，进程未报告" for device in devices)
    if occupied:
        state = "有进程占用"
    elif active:
        state = "有负载"
    else:
        state = "未发现占用"
    if any(device["health"] != "OK" for device in devices):
        state += " · 健康异常"
    utilization = [float(device["utilization"]) for device in devices
                   if re.fullmatch(r"\d+(?:\.\d+)?", device["utilization"])]
    average = f"{sum(utilization) / len(utilization):.1f}%" if len(utilization) == len(devices) else "未知"
    memory = [re.fullmatch(r"(\d+)\s*/\s*(\d+)", device["memory"]) for device in devices]
    memory_text = "未知"
    if all(memory):
        used = sum(int(pair[1]) for pair in memory)
        total = sum(int(pair[2]) for pair in memory)
        memory_text = f"{used / 1024:.1f} / {total / 1024:.1f}"
    processes = len({process["pid"] for process in resources.get("processes", [])})
    return (state, f"{occupied} / {len(devices)}", str(active), average, memory_text, str(processes))
