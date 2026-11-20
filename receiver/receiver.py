#!/usr/bin/env python3
"""本地遥测接收器：原样回显报文，可延迟回包；支持 UDP 分片协议。

分片（始终启用，按数据报内容自动识别，协议见 fragproto.py）：
- 收到合法分片：按 (对端地址, 报文ID) 分别拼接，拼齐原文后才按原规则回显；
  回包同样分片发送，保证与代理之间的链路上每个 UDP 负载（含分片头）≤ 512 字节；
- 分片可乱序到达，重复片只计一次；首片到达满 2 秒仍缺片即丢弃本条报文；
  拼齐或丢弃后 2 秒内忽略同一报文后续到达的片；
- 本进程为待拼报文分配的缓存最多 1 MiB，放不下时丢弃新报文；
- 收到普通数据报：原样透传回显（兼容关闭分片模式的代理）。

延迟来源（优先级从高到低）：
1. 报文以 "DELAY:<秒>:" 开头时，按该秒数延迟（回包仍包含完整原始报文）；
2. 否则用环境变量 REPLY_DELAY（秒，默认 0）。

环境变量：
  RECEIVER_NAME         显示名（默认 receiver）
  LISTEN_PORT           监听端口（默认 9001）
  REPLY_DELAY           默认回包延迟秒数（默认 0）
  REASSEMBLY_CACHE_MAX  重组缓存上限字节数（默认 1048576 = 1 MiB）
  REASSEMBLY_TIMEOUT    首片后重组超时秒数（默认 2）
"""

import asyncio
import os
import random
import re

import fragproto

NAME = os.environ.get("RECEIVER_NAME", "receiver")
PORT = int(os.environ.get("LISTEN_PORT", "9001"))
DEFAULT_DELAY = float(os.environ.get("REPLY_DELAY", "0"))
MAX_DELAY = float(os.environ.get("MAX_DELAY", "60"))

REASM = fragproto.Reassembler(
    budget=int(os.environ.get("REASSEMBLY_CACHE_MAX", str(fragproto.CACHE_BUDGET))),
    timeout=float(os.environ.get("REASSEMBLY_TIMEOUT", str(fragproto.REASSEMBLY_TIMEOUT))),
)

DELAY_RE = re.compile(rb"^DELAY:([0-9]+(?:\.[0-9]+)?):")


class ReceiverProtocol(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        parsed = fragproto.parse_fragment(data)
        if parsed is None:
            self._schedule_reply(data, addr, fragmented=False)
            return
        msg_id, total, offset, payload = parsed
        # 不同会话（对端地址不同）或不同报文（msg_id 不同）分别拼接
        status, assembled = REASM.feed((addr, msg_id), total, offset, payload)
        if status == "complete":
            print(f"[{NAME}] 拼齐分片报文 {msg_id:016X}（{len(assembled)}B）"
                  f"来自 {addr[0]}:{addr[1]}", flush=True)
            self._schedule_reply(assembled, addr, fragmented=True)
        elif status == "cache_full":
            print(f"[{NAME}] 重组缓存已满，丢弃 {addr[0]}:{addr[1]} 的报文 {msg_id:016X}",
                  flush=True)
        # pending / ignored / conflict：等齐或忽略，不打日志

    def _schedule_reply(self, data, addr, fragmented):
        delay = DEFAULT_DELAY
        m = DELAY_RE.match(data)
        if m:
            delay = min(float(m.group(1)), MAX_DELAY)
        print(f"[{NAME}] 收到 {len(data)}B 来自 {addr[0]}:{addr[1]}，{delay}s 后回包", flush=True)
        asyncio.get_running_loop().call_later(delay, self._reply, data, addr, fragmented)

    def _reply(self, data, addr, fragmented):
        try:
            if fragmented:
                # 回包同样分片：链路上每个数据报含分片头 ≤ 512 字节
                msg_id = random.getrandbits(64)
                for frag in fragproto.make_fragments(msg_id, data):
                    self.transport.sendto(frag, addr)
                print(f"[{NAME}] 已分片回包 {len(data)}B 到 {addr[0]}:{addr[1]}", flush=True)
            else:
                self.transport.sendto(data, addr)  # 原样回显
                print(f"[{NAME}] 已回包 {len(data)}B 到 {addr[0]}:{addr[1]}", flush=True)
        except Exception as exc:
            print(f"[{NAME}] 回包失败: {exc}", flush=True)


async def _sweeper():
    while True:
        await asyncio.sleep(0.25)
        for addr, msg_id in REASM.sweep():
            print(f"[{NAME}] 首片到达满 {REASM.timeout:g} 秒仍缺片，"
                  f"丢弃 {addr[0]}:{addr[1]} 的报文 {msg_id:016X}", flush=True)


async def main():
    loop = asyncio.get_running_loop()
    await loop.create_datagram_endpoint(
        lambda: ReceiverProtocol(), local_addr=("0.0.0.0", PORT)
    )
    loop.create_task(_sweeper())
    print(f"[{NAME}] UDP 监听 0.0.0.0:{PORT}，默认延迟 {DEFAULT_DELAY}s，"
          f"分片协议已启用（重组缓存上限 {REASM.budget}B，超时 {REASM.timeout:g}s）", flush=True)
    await asyncio.Event().wait()


if __name__ == "__main__":
    asyncio.run(main())
