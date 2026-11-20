#!/usr/bin/env python3
"""UDP 分片协议与重组缓存（proxy/ 与 receiver/ 各有一份，内容必须保持一致）。

链路约束：代理与接收器之间的每个 UDP 数据报（含分片头）不得超过 LINK_MTU 字节。
因此把 1 字节到 MAX_MESSAGE 字节的原始报文切片传输，接收端拼齐后再处理；
终端与代理之间的链路不受此限，终端始终用单个数据报收发原始报文。

数据报格式（大端，HEADER_LEN = 16 字节）：
  0..3   magic = b"FRG1"
  4..11  msg_id    uint64  同一报文的所有片相同；不同报文取随机值区分
  12..13 total_len uint16  原始报文总字节数（1..MAX_MESSAGE）
  14..15 offset    uint16  本片数据在原文中的偏移（CHUNK 的整数倍）
  16..   payload           本片数据：非末片必须正好 CHUNK 字节，末片 1..CHUNK 字节

CHUNK = LINK_MTU - HEADER_LEN = 512 - 16 = 496 字节，16 KiB 报文最多 34 片。
magic 不匹配或头部字段非法的数据报一律视为普通报文（按透传处理）。
"""

import struct
import time

LINK_MTU = 512            # 链路上每个 UDP 负载（含分片头）的最大字节数
MAX_MESSAGE = 16 * 1024   # 原始诊断报文最大字节数（16 KiB）
MAGIC = b"FRG1"
_HEADER = struct.Struct(">4sQHH")   # magic, msg_id, total_len, offset
HEADER_LEN = _HEADER.size           # 16
CHUNK = LINK_MTU - HEADER_LEN       # 496：每片最多携带的原始数据

REASSEMBLY_TIMEOUT = 2.0   # 首片到达满该秒数仍缺片 -> 丢弃本条报文
FINISHED_IGNORE = 2.0      # 拼齐或丢弃后，该时长内忽略同一报文后续到达的片
CACHE_BUDGET = 1 << 20     # 每个进程为待拼报文分配的缓存上限：1 MiB


def fragment_count(total_len):
    """total_len 字节的报文需要的片数。"""
    return -(-total_len // CHUNK)


def make_fragments(msg_id, data):
    """把一条完整报文切成若干数据报，每个（含分片头）都不超过 LINK_MTU 字节。"""
    total = len(data)
    if not 1 <= total <= MAX_MESSAGE:
        raise ValueError(f"报文长度 {total} 超出 1..{MAX_MESSAGE} 范围")
    return [
        _HEADER.pack(MAGIC, msg_id, total, off) + data[off:off + CHUNK]
        for off in range(0, total, CHUNK)
    ]


def parse_fragment(dgram):
    """解析一个数据报；是合法分片则返回 (msg_id, total_len, offset, payload)，否则 None。

    magic 不匹配或头部字段非法都返回 None，调用方按普通报文透传处理。
    """
    if not HEADER_LEN < len(dgram) <= LINK_MTU:
        return None
    magic, msg_id, total, offset = _HEADER.unpack(dgram[:HEADER_LEN])
    if magic != MAGIC:
        return None
    payload = dgram[HEADER_LEN:]
    if not 1 <= total <= MAX_MESSAGE:
        return None
    if offset >= total or offset % CHUNK != 0:
        return None
    if not 1 <= len(payload) <= CHUNK:
        return None
    if offset + len(payload) > total:
        return None
    if offset + len(payload) < total and len(payload) != CHUNK:
        return None  # 非末片必须满载
    return msg_id, total, offset, payload


class _Entry:
    __slots__ = ("total_len", "created", "buf", "chunks", "got")

    def __init__(self, total_len, created):
        self.total_len = total_len
        self.created = created          # 首片到达时刻（monotonic）
        self.buf = bytearray(total_len)
        self.chunks = set()             # 已收到的片序号（重复片只计一次）
        self.got = 0                    # 已收到的去重字节数


class Reassembler:
    """按 key 分别拼接报文。key 由调用方决定（如 (对端地址, msg_id) 或 (会话ID, msg_id)），
    因此不同会话、不同报文互不影响。

    规则：
    - 分片可乱序到达，重复片只计一次；
    - 所有待拼报文的缓存总额不超过 budget（默认 1 MiB），放不下时丢弃新报文；
    - 首片到达满 timeout 秒（默认 2）仍缺片 -> 丢弃本条报文；
    - 拼齐或丢弃后 ignore_after 秒（默认 2）内，同 key 后续到达的片一律忽略。
    """

    def __init__(self, budget=CACHE_BUDGET, timeout=REASSEMBLY_TIMEOUT,
                 ignore_after=FINISHED_IGNORE, clock=time.monotonic):
        self.budget = budget
        self.timeout = timeout
        self.ignore_after = ignore_after
        self.clock = clock
        self.pending = {}    # key -> _Entry（待拼报文）
        self.finished = {}   # key -> 忽略截止时刻（拼齐或丢弃后）
        self.used = 0        # 待拼报文已分配的字节数

    def feed(self, key, total_len, offset, payload):
        """喂入一片（须先经 parse_fragment 校验）。返回 (status, assembled)：

        complete    拼齐，assembled 为完整报文
        pending     已收下（含重复片），还没齐
        ignored     处于拼齐/丢弃后的忽略期，直接忽略
        cache_full  重组缓存放不下，本条报文已丢弃（并进入忽略期）
        conflict    与缓存中的同 key 报文头部不一致，忽略该片
        """
        now = self.clock()
        until = self.finished.get(key)
        if until is not None:
            if now < until:
                return "ignored", None
            del self.finished[key]
        entry = self.pending.get(key)
        if entry is None:
            if total_len > self.budget or self.used + total_len > self.budget:
                self.finished[key] = now + self.ignore_after  # 放不下：丢弃本条报文
                return "cache_full", None
            entry = _Entry(total_len, now)
            self.pending[key] = entry
            self.used += total_len
        elif entry.total_len != total_len:
            return "conflict", None
        idx = offset // CHUNK
        if idx in entry.chunks:
            return "pending", None  # 重复片只计一次
        entry.chunks.add(idx)
        entry.buf[offset:offset + len(payload)] = payload
        entry.got += len(payload)
        if entry.got < entry.total_len:
            return "pending", None
        del self.pending[key]
        self.used -= entry.total_len
        self.finished[key] = now + self.ignore_after  # 拼齐后进入忽略期
        return "complete", bytes(entry.buf)

    def sweep(self):
        """清理超时缺片的待拼报文与过期的忽略记录；返回本次被丢弃的 key 列表。"""
        now = self.clock()
        dropped = []
        for key, entry in list(self.pending.items()):
            if now - entry.created >= self.timeout:
                del self.pending[key]
                self.used -= entry.total_len
                self.finished[key] = now + self.ignore_after
                dropped.append(key)
        for key, until in list(self.finished.items()):
            if now >= until:
                del self.finished[key]
        return dropped

    def drop_key(self, key):
        """主动撤掉一条待拼报文（如会话关闭），释放其缓存。"""
        entry = self.pending.pop(key, None)
        if entry is not None:
            self.used -= entry.total_len
