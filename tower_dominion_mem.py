# -*- coding: utf-8 -*-
"""
Tower Dominion 内存修改助手（单文件版）
====================================================================
适用游戏: Tower Dominion (Unity IL2CPP 塔防，进程 tower-dominion.exe)
资源: 补给 / 侦察 / 技术
功能:
  ① 首扫   输入资源当前值 -> 全内存扫描所有候选地址（快速模式只扫数据区）
  ② 收敛   游戏内消耗/获得一次资源后，输入新值 -> 差异筛选上一轮候选
  ③ 判定写入 对候选写不同大值(9999/8888/7777/6666)，游戏内看 UI 显示哪个值即真源
  ④ 全部写目标值 / ⑤ 写选中项（默认目标 9999）
  ⑥ 保存地址 收敛确认真源后点「保存当前候选」，固化到 tower_dominion_mem.json（跨启动保留）
  ⑦ 直接写入  选资源 -> 输入目标值 -> 「写入已保存地址」，无需再扫描/收敛
  双击候选地址可读取当前内存值

特点:
  * 单文件即用，扫描/收敛全程在内存中，不写任何文件
  * 同时扫描 int32 与 float32 两种存储格式（游戏数值可能是整数或小数）
  * 每次游戏开局地址随机，需重新首扫；地址不可固化
  * 启动后自动隐藏命令行窗口（也可用 pythonw tower_dominion_mem.py 运行）

注意事项:
  * OpenProcess 权限用 0x0430（VM_READ|VM_WRITE|QUERY_INFORMATION）
  * 资源存在双活/多活副本，写不同大值由游戏 UI 判定真源
  * 资源 UI 为事件驱动刷新，写入后需在游戏内消耗/获得一次才生效
"""

import ctypes
import ctypes.wintypes as wt
import json
import os
import struct
import threading
import time
import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext

kernel32 = ctypes.windll.kernel32

# 权限: PROCESS_QUERY_INFORMATION|PROCESS_VM_READ|PROCESS_VM_WRITE
PROC_ACCESS = 0x0430

# 可读内存页保护类型
_PAGE_SET = {
    0x02,  # PAGE_READONLY
    0x04,  # PAGE_READWRITE
    0x08,  # PAGE_WRITECOPY
    0x20,  # PAGE_EXECUTE_READ
    0x40,  # PAGE_EXECUTE_READWRITE
    0x80,  # PAGE_EXECUTE_WRITECOPY
}
MEM_COMMIT = 0x1000


class _PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wt.DWORD), ("cntUsage", wt.DWORD), ("th32ProcessID", wt.DWORD),
        ("th32DefaultHeapID", ctypes.POINTER(ctypes.c_ulong)), ("th32ModuleID", wt.DWORD),
        ("cntThreads", wt.DWORD), ("th32ParentProcessID", wt.DWORD),
        ("pcPriClassBase", ctypes.c_long), ("dwFlags", wt.DWORD),
        ("szExeFile", ctypes.c_wchar * 260),
    ]


class _MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_size_t), ("AllocationBase", ctypes.c_size_t),
        ("AllocationProtect", wt.DWORD), ("PartitionId", wt.DWORD),
        ("RegionSize", ctypes.c_size_t), ("State", wt.DWORD),
        ("Protect", wt.DWORD), ("Type", wt.DWORD),
    ]


# ---------------- 底层内存函数 ----------------

def _default_threads():
    """默认并发线程数：ReadProcessMemory 是 IO 型调用（会释放 GIL），
    用 CPU 核数 * 2，上限 8，兼顾速度与系统开销"""
    return min(8, (os.cpu_count() or 4) * 2)

def find_pid(proc_name="tower-dominion.exe"):
    """按进程名查找 PID，返回 int 或 None"""
    TH32CS_SNAPPROCESS = 0x00000002
    snap = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snap == -1:
        return None
    pe = _PROCESSENTRY32W()
    pe.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
    ok = kernel32.Process32FirstW(snap, ctypes.byref(pe))
    while ok:
        if pe.szExeFile.lower() == proc_name.lower():
            kernel32.CloseHandle(snap)
            return pe.th32ProcessID
        ok = kernel32.Process32NextW(snap, ctypes.byref(pe))
    kernel32.CloseHandle(snap)
    return None


def open_process(pid):
    """打开进程，返回句柄"""
    return kernel32.OpenProcess(PROC_ACCESS, False, pid)


def _readable_regions(handle, protect_set=None):
    """枚举可读 MEM_COMMIT 区域，返回 [(base, size), ...]；protect_set 非空时仅保留该保护类型"""
    regions = []
    addr = 0
    mbi = _MEMORY_BASIC_INFORMATION()
    while True:
        r = kernel32.VirtualQueryEx(
            handle, ctypes.c_void_p(addr), ctypes.byref(mbi), ctypes.sizeof(mbi)
        )
        if not r:
            break
        prot = mbi.Protect & 0xFF
        if mbi.State == MEM_COMMIT and prot in _PAGE_SET and mbi.RegionSize > 0:
            if protect_set is None or prot in protect_set:
                regions.append((mbi.BaseAddress, mbi.RegionSize))
        addr = mbi.BaseAddress + mbi.RegionSize
        if addr <= 0 or addr >= 0x7FFFFFFFFFFFFFFF:
            break
    return regions


def _scan_patterns(value):
    """根据输入值生成待扫描的 (类型名, 字节模式) 列表：
    整数同时扫 int32/float32/int64，小数只扫 float32"""
    patterns = []
    fv = float(value)
    if fv == int(fv):
        iv = int(fv)
        if -2147483648 <= iv <= 2147483647:
            patterns.append(("int", iv.to_bytes(4, "little", signed=True)))
        if -9223372036854775808 <= iv <= 9223372036854775807:
            patterns.append(("int64", iv.to_bytes(8, "little", signed=True)))
    try:
        patterns.append(("float", struct.pack("<f", fv)))
    except struct.error:
        pass
    return patterns


def scan_all(pid, value, fast=True, threads=None):
    """
    全内存扫描 int32 / int64 / float32 == value 的所有候选地址（纯内存返回，不写文件）。
    候选格式: (addr, vtype)，vtype 为 "int" / "int64" / "float"。
    fast=True  只扫数据区(PAGE_READWRITE/WRITECOPY)，跳过代码/只读段；
    fast=False 扫全部可读页（兼容极端情况）。
    threads=None 时自动取 CPU 核数*2（上限 8）。
    """
    if threads is None:
        threads = _default_threads()
    handle = open_process(pid)
    if not handle:
        raise RuntimeError("OpenProcess 失败，请确认 PID 有效")
    patterns = _scan_patterns(value)
    protect_set = ({0x04, 0x08} if fast else None)  # RW / WC
    regions = _readable_regions(handle, protect_set)
    CHUNK = 8 * 1024 * 1024  # 8MB 块，减少系统调用次数
    tasks = []
    for base, size in regions:
        off = 0
        while off < size:
            length = min(CHUNK, size - off)
            tasks.append((base + off, length))
            off += length

    def _scan_chunk(start, length):
        buf = ctypes.create_string_buffer(length)
        n = ctypes.c_size_t(0)
        if not kernel32.ReadProcessMemory(
            handle, ctypes.c_void_p(start), buf, length, ctypes.byref(n)
        ):
            return []
        data = buf.raw[: n.value]
        out = []
        for vtype, pat in patterns:
            pos = 0
            while True:
                pos = data.find(pat, pos)
                if pos == -1:
                    break
                out.append((start + pos, vtype))
                pos += 1
        return out

    hits = []
    t0 = time.time()
    if threads > 1 and len(tasks) > 1:
        from concurrent.futures import ThreadPoolExecutor

        with ThreadPoolExecutor(max_workers=threads) as ex:
            for chunk_hits in ex.map(lambda t: _scan_chunk(*t), tasks):
                hits.extend(chunk_hits)
    else:
        for start, length in tasks:
            hits.extend(_scan_chunk(start, length))
    kernel32.CloseHandle(handle)
    hits.sort(key=lambda h: h[0])
    mode = "快速" if fast else "全量"
    type_cnt = {}
    for _a, vt in hits:
        type_cnt[vt] = type_cnt.get(vt, 0) + 1
    detail = ", ".join("%s:%d" % (k, v) for k, v in sorted(type_cnt.items()))
    print("扫描耗时(秒): %.1f [%s模式, %d线程, 可读%.2fGB], 值=%s 命中数: %d (%s)"
          % (time.time() - t0, mode, threads, sum(s for _, s in regions) / 1024**3, value, len(hits), detail))
    return hits


def read_value(pid, addr, vtype="int"):
    """读取指定地址当前值（int / int64 / float32）"""
    handle = open_process(pid)
    if not handle:
        raise RuntimeError("OpenProcess 失败")
    size = 8 if vtype == "int64" else 4
    if vtype == "float":
        rdv = ctypes.c_float(0.0)
    elif vtype == "int64":
        rdv = ctypes.c_int64(0)
    else:
        rdv = ctypes.c_int32(0)
    n = ctypes.c_size_t(0)
    ok = kernel32.ReadProcessMemory(
        handle, ctypes.c_void_p(addr), ctypes.byref(rdv), size, ctypes.byref(n)
    )
    kernel32.CloseHandle(handle)
    return (rdv.value if ok else None)


def diff_filter(pid, old_cands, new_value, threads=None):
    """
    差异收敛：只重读旧候选集（内存列表），筛出当前值 == new_value 的地址。
    old_cands 为 [(addr, vtype), ...]，返回格式相同。
    优化：候选按所在页合并为连续段（上限 16MB），整段批量 ReadProcessMemory
    （把逐地址系统调用降为段级调用），段内逐候选偏移提取字节比较，段间并行读取。
    threads=None 时自动取 CPU 核数*2（上限 8）。
    """
    if threads is None:
        threads = _default_threads()
    old_set = set(old_cands)
    if not old_set:
        return []
    handle = open_process(pid)
    if not handle:
        raise RuntimeError("OpenProcess 失败")
    PAGE = 0x1000
    CHUNK = 16 * 1024 * 1024

    pages = {}
    for a, _ in old_set:
        pages.setdefault(a & ~(PAGE - 1), []).append(a)
    page_list = sorted(pages.items())

    segments = []
    seg_start = seg_end = page_list[0][0]
    seg_cands = list(page_list[0][1])
    for p, pcands in page_list[1:]:
        if p - seg_end <= PAGE and (p + PAGE - seg_start) <= CHUNK:
            seg_end = p
            seg_cands.extend(pcands)
        else:
            segments.append((seg_start, seg_end + PAGE - seg_start, seg_cands))
            seg_start = seg_end = p
            seg_cands = list(pcands)
    segments.append((seg_start, seg_end + PAGE - seg_start, seg_cands))

    # 地址 -> 存储类型 的 O(1) 查找表（避免在段内对每个候选线性遍历旧集合）
    type_map = {}
    for a, vt in old_cands:
        type_map[a] = vt

    def _read_segment(seg):
        start, length, scands = seg
        buf = ctypes.create_string_buffer(length)
        n = ctypes.c_size_t(0)
        if not kernel32.ReadProcessMemory(
            handle, ctypes.c_void_p(start), buf, length, ctypes.byref(n)
        ):
            return []
        data = buf.raw[: n.value]
        out = []
        for a in scands:
            off = a - start
            vtype = type_map.get(a, "int")
            size = 8 if vtype == "int64" else 4
            if off + size <= len(data):
                if vtype == "float":
                    v = struct.unpack("<f", data[off:off + 4])[0]
                elif vtype == "int64":
                    v = int.from_bytes(data[off:off + 8], "little", signed=True)
                else:
                    v = int.from_bytes(data[off:off + 4], "little", signed=True)
                if v == new_value:
                    out.append((a, vtype))
        return out

    hits = []
    t0 = time.time()
    if threads > 1 and len(segments) > 1:
        from concurrent.futures import ThreadPoolExecutor

        with ThreadPoolExecutor(max_workers=threads) as ex:
            for seg_hits in ex.map(_read_segment, segments):
                hits.extend(seg_hits)
    else:
        for seg in segments:
            hits.extend(_read_segment(seg))
    kernel32.CloseHandle(handle)
    hits.sort(key=lambda h: h[0])
    print("差异收敛: 旧候选 %d (合并 %d 段, %d线程) -> 当前匹配 %d, 耗时 %.1f 秒"
          % (len(old_set), len(segments), threads, len(hits), time.time() - t0))
    return hits


def write_value(pid, addr, value, vtype="int"):
    """向指定地址写入 int32 / int64 / float32 值并回读确认"""
    handle = open_process(pid)
    if not handle:
        raise RuntimeError("OpenProcess 失败")
    if vtype == "float":
        wrv = struct.pack("<f", float(value))
        size = 4
    elif vtype == "int64":
        wrv = int(value).to_bytes(8, "little", signed=True)
        size = 8
    else:
        wrv = int(value).to_bytes(4, "little", signed=True)
        size = 4
    written = ctypes.c_size_t(0)
    ok = kernel32.WriteProcessMemory(
        handle, ctypes.c_void_p(addr), wrv, size, ctypes.byref(written)
    )
    rdv = ctypes.c_int64(0)
    n = ctypes.c_size_t(0)
    r = kernel32.ReadProcessMemory(
        handle, ctypes.c_void_p(addr), ctypes.byref(rdv), size, ctypes.byref(n)
    )
    kernel32.CloseHandle(handle)
    return ok, (rdv.value if r else None)


# ---------------- 图形界面 ----------------

RESOURCES = {
    "补给": "supply",
    "侦察": "recon",
    "技术": "tech",
}


def _saved_path():
    """保存地址的 JSON 文件路径（与脚本同目录，跨启动保留）"""
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "tower_dominion_mem.json")


def load_saved():
    """读取已保存地址，返回扁平列表 [(资源, addr, vtype), ...]"""
    try:
        with open(_saved_path(), "r", encoding="utf-8") as f:
            data = json.load(f)
        entries = []
        for res in RESOURCES:
            for item in data.get(res, []):
                addr, vt = int(item[0]), item[1]
                entries.append((res, addr, vt))
        return entries
    except Exception:
        return []


def save_saved(entries):
    """把扁平列表持久化到 JSON（按资源分组）"""
    data = {}
    for res, addr, vt in entries:
        data.setdefault(res, []).append([addr, vt])
    try:
        with open(_saved_path(), "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        return True
    except Exception as e:
        print("保存失败: %s" % e)
        return False


class TowerDominionGUI:
    def __init__(self, root):
        self.root = root
        root.title("Tower Dominion 内存修改助手")
        root.geometry("860x620")
        root.minsize(760, 540)

        self.pid = None
        self.candidates = []   # [(addr, vtype), ...]
        self.last_addrs = None  # [(addr, vtype), ...]
        self.res_key = "补给"
        self.saved_entries = load_saved()  # [(资源, addr, vtype), ...] 跨启动保留

        self._build_ui()
        self._refresh_saved_list()
        self.refresh_pid()

    # ---------- UI ----------
    def _build_ui(self):
        top = ttk.Frame(self.root, padding=(10, 8))
        top.pack(fill="x")

        ttk.Label(top, text="资源:").pack(side="left")
        self.res_var = tk.StringVar(value="补给")
        res_combo = ttk.Combobox(top, textvariable=self.res_var, values=list(RESOURCES.keys()),
                                 state="readonly", width=8)
        res_combo.pack(side="left", padx=(4, 16))
        res_combo.bind("<<ComboboxSelected>>", self._on_res_change)

        ttk.Label(top, text="进程PID:").pack(side="left")
        self.pid_var = tk.StringVar(value="-")
        ttk.Label(top, textvariable=self.pid_var, width=10, relief="sunken").pack(side="left", padx=(4, 8))
        ttk.Button(top, text="刷新", command=self.refresh_pid).pack(side="left")

        scan = ttk.LabelFrame(self.root, text="扫描定位", padding=(10, 8))
        scan.pack(fill="x", padx=10, pady=(4, 0))

        ttk.Label(scan, text="当前值:").grid(row=0, column=0, sticky="w")
        self.scan_val = tk.StringVar()
        ttk.Entry(scan, textvariable=self.scan_val, width=10).grid(row=0, column=1, padx=4)
        ttk.Button(scan, text="① 首扫", command=self.do_scan).grid(row=0, column=2, padx=4)

        ttk.Label(scan, text="新值:").grid(row=0, column=3, sticky="w", padx=(20, 0))
        self.new_val = tk.StringVar()
        ttk.Entry(scan, textvariable=self.new_val, width=10).grid(row=0, column=4, padx=4)
        ttk.Button(scan, text="② 收敛", command=self.do_filter).grid(row=0, column=5, padx=4)

        wr = ttk.LabelFrame(self.root, text="写入修改", padding=(10, 8))
        wr.pack(fill="x", padx=10, pady=(4, 0))

        ttk.Button(wr, text="③ 判定写入(9999/8888/7777...)", command=self.do_judge_write).grid(row=0, column=0, padx=4)
        self.target_val = tk.StringVar(value="9999")
        ttk.Entry(wr, textvariable=self.target_val, width=8).grid(row=0, column=1, padx=4)
        ttk.Button(wr, text="④ 全部写目标值", command=self.do_write_all).grid(row=0, column=2, padx=4)
        ttk.Button(wr, text="⑤ 写选中项", command=self.do_write_selected).grid(row=0, column=3, padx=4)

        mid = ttk.Panedwindow(self.root, orient="horizontal")
        mid.pack(fill="both", expand=True, padx=10, pady=6)

        left = ttk.Frame(mid)
        mid.add(left, weight=1)
        ttk.Label(left, text="候选地址（双击读取当前值）").pack(anchor="w")
        self.listbox = tk.Listbox(left, font=("Consolas", 10))
        self.listbox.pack(fill="both", expand=True)
        self.listbox.bind("<Double-Button-1>", self.on_double_click)

        right = ttk.Frame(mid)
        mid.add(right, weight=1)

        saved = ttk.LabelFrame(right, text="已保存地址（收敛后点「保存当前候选」，下次直接写）", padding=(6, 4))
        saved.pack(fill="x")
        self.saved_listbox = tk.Listbox(saved, height=5, font=("Consolas", 9))
        self.saved_listbox.pack(fill="x")
        srow = ttk.Frame(saved)
        srow.pack(fill="x", pady=(4, 0))
        ttk.Button(srow, text="保存当前候选", command=self.do_save_current).pack(side="left", padx=2)
        ttk.Button(srow, text="写入已保存地址", command=self.do_write_saved).pack(side="left", padx=2)
        ttk.Button(srow, text="删除选中", command=self.do_del_saved).pack(side="left", padx=2)
        ttk.Button(srow, text="清空本资源", command=self.do_clear_saved).pack(side="left", padx=2)

        ttk.Label(right, text="日志").pack(anchor="w", pady=(6, 0))
        self.log_text = scrolledtext.ScrolledText(right, height=10, font=("Consolas", 9), state="disabled")
        self.log_text.pack(fill="both", expand=True)

        self.status_var = tk.StringVar(value="就绪")
        ttk.Label(self.root, textvariable=self.status_var, relief="sunken", anchor="w").pack(fill="x", side="bottom")

    # ---------- 基础操作 ----------
    def refresh_pid(self):
        self.pid = find_pid()
        if self.pid:
            self.pid_var.set("%d (0x%X)" % (self.pid, self.pid))
            self.log("已连接进程 PID=%d" % self.pid)
        else:
            self.pid_var.set("-")
            self.log("未找到 tower-dominion.exe，请先启动游戏再点「刷新」")

    def _on_res_change(self, _evt=None):
        self.res_key = self.res_var.get()
        self.candidates = []
        self.last_addrs = None
        self.listbox.delete(0, tk.END)
        self.log("切换资源: %s（需重新首扫）" % self.res_key)

    def _set_candidates(self, cands):
        self.candidates = list(cands)
        self.listbox.delete(0, tk.END)
        MAX_SHOW = 500
        for a, vt in self.candidates[:MAX_SHOW]:
            self.listbox.insert(tk.END, "0x%X [%s]" % (a, vt))
        if len(self.candidates) > MAX_SHOW:
            self.listbox.insert(tk.END, "... 共 %d 个候选，仅显示前 %d 个（收敛后自动变少）" % (len(self.candidates), MAX_SHOW))
        self.status_var.set("候选 %d 个" % len(self.candidates))

    def _refresh_saved_list(self):
        """刷新右侧已保存地址列表"""
        self.saved_listbox.delete(0, tk.END)
        for res, addr, vt in self.saved_entries:
            self.saved_listbox.insert(tk.END, "%s: 0x%X [%s]" % (res, addr, vt))
        if not self.saved_entries:
            self.saved_listbox.insert(tk.END, "（暂无已保存地址）")

    def do_save_current(self):
        """把当前候选固化为该资源的已保存地址（下次启动直接写，不用再扫）"""
        if not self.candidates:
            messagebox.showwarning("提示", "当前没有候选，请先扫描/收敛")
            return
        # 替换该资源旧的已保存地址，保留其他资源
        self.saved_entries = [(r, a, v) for (r, a, v) in self.saved_entries if r != self.res_key]
        for a, vt in self.candidates:
            self.saved_entries.append((self.res_key, a, vt))
        if save_saved(self.saved_entries):
            self._refresh_saved_list()
            self.log("已保存 %d 个地址到「%s」（写入 tower_dominion_mem.json，下次启动直接可用）" % (len(self.candidates), self.res_key))
            self._notify("保存成功", "「%s」的 %d 个地址已保存。\n下次修改时：选资源 -> 输入目标值 -> 点「写入已保存地址」即可，无需再扫描。" % (self.res_key, len(self.candidates)))
        else:
            self.log("保存失败（文件写入错误）")

    def do_write_saved(self):
        """直接向已保存地址写入目标值（无需再扫描/收敛）"""
        targets = [(a, vt) for (r, a, vt) in self.saved_entries if r == self.res_key]
        if not targets:
            messagebox.showwarning("提示", "「%s」还没有已保存地址。\n请先完成一次扫描收敛，再点「保存当前候选」。" % self.res_key)
            return
        try:
            v = self._parse_num(self.target_val.get())
        except Exception:
            messagebox.showerror("输入错误", "目标值必须是数字（整数或小数）")
            return
        self.log("写入已保存地址: %s=%s 共 %d 个" % (self.res_key, v, len(targets)))
        self.status_var.set("写入中...")

        def work():
            try:
                ok_cnt = 0
                for a, vt in targets:
                    ok, cur = write_value(self.pid, a, v, vt)
                    if ok:
                        ok_cnt += 1
                    self.log("  0x%X [%s] 写入%s (写入前值=%s)" % (a, vt, "成功" if ok else "失败", cur))
                self.log("写入完成: %d/%d 成功，请到游戏内消耗一次%s触发UI刷新" % (ok_cnt, len(targets), self.res_key))
                if ok_cnt < len(targets):
                    self.log("部分地址写入失败——游戏可能已重启（地址随机化），需重新首扫收敛后再保存")
            except Exception as e:
                self.log("写入失败: %s" % e)
            fin