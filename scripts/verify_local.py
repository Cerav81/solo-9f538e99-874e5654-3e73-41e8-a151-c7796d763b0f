#!/usr/bin/env python3
"""本地端到端验证：不依赖 Docker，直接以子进程启动两个接收器和代理，
逐项验证需求行为（含分片模式）。用法：python3 scripts/verify_local.py
"""

import json
import os
import random
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROXY_PY = os.path.join(ROOT, "proxy", "app.py")
RECEIVER_PY = os.path.join(ROOT, "receiver", "receiver.py")
sys.path.insert(0, os.path.join(ROOT, "receiver"))
import fragproto  # noqa: E402  分片协议（proxy/ 与 receiver/ 内容一致）

UDP_PORT = 19000
HTTP_PORT = 18080
BASE = f"http://127.0.0.1:{HTTP_PORT}"

_failures = []


def check(name, cond, detail=""):
    mark = "PASS" if cond else "FAIL"
    print(f"[{mark}] {name}" + (f"  -- {detail}" if detail and not cond else ""))
    if not cond:
        _failures.append(name)


def http_get(path):
    with urllib.request.urlopen(BASE + path, timeout=10) as r:
        return json.load(r)


def http_post(path, data):
    with urllib.request.urlopen(
        BASE + path, data=urllib.parse.urlencode(data).encode(), timeout=40
    ) as r:
        return r.status


def wait_http_up(timeout=20):
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            http_get("/api/state")
            return True
        except Exception:
            time.sleep(0.3)
    return False


def udp_client():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.connect(("127.0.0.1", UDP_PORT))
    return s


def send_recv(sock, payload: bytes, timeout=5.0):
    sock.settimeout(timeout)
    sock.send(payload)
    return sock.recv(65535)


def recv_assembled(sock, timeout=5.0):
    """从 socket 收分片并拼齐，返回完整报文；收到普通报文直接返回；超时返回 None。"""
    sock.settimeout(timeout)
    parts_by_id = {}
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            d = sock.recv(65535)
        except socket.timeout:
            return None
        parsed = fragproto.parse_fragment(d)
        if parsed is None:
            return d
        msg_id, total, offset, payload = parsed
        entry = parts_by_id.setdefault(msg_id, {"total": total, "parts": {}})
        entry["parts"][offset] = payload
        if sum(len(p) for p in entry["parts"].values()) == total:
            return b"".join(entry["parts"][o] for o in sorted(entry["parts"]))
    return None


def log_entries(client=None, direction=None, text=None):
    msgs = http_get("/api/state")["messages"]
    out = []
    for m in msgs:
        if client and m["client"] != client:
            continue
        if direction and m["direction"] != direction:
            continue
        if text and text not in m["payload"] and text not in m["note"]:
            continue
        out.append(m)
    return out


def start_receiver(name, port, logdir):
    env = dict(os.environ, RECEIVER_NAME=name, LISTEN_PORT=str(port), REPLY_DELAY="0")
    log = open(os.path.join(logdir, f"receiver-{name}.log"), "w")
    return subprocess.Popen([sys.executable, RECEIVER_PY], env=env,
                            stdout=log, stderr=subprocess.STDOUT)


def start_proxy(db_path, logdir, tag):
    env = dict(
        os.environ,
        UDP_LISTEN_PORT=str(UDP_PORT), HTTP_PORT=str(HTTP_PORT),
        RECEIVER_A_HOST="127.0.0.1", RECEIVER_A_PORT="19001",
        RECEIVER_B_HOST="127.0.0.1", RECEIVER_B_PORT="19002",
        SESSION_IDLE_TIMEOUT="5", DB_PATH=db_path,
    )
    log = open(os.path.join(logdir, f"proxy-{tag}.log"), "w")
    return subprocess.Popen([sys.executable, PROXY_PY], env=env,
                            stdout=log, stderr=subprocess.STDOUT)


def check_fragproto_unit():
    """分片协议与重组缓存的单元验证（假时钟，不打网络）。"""
    print("--- 分片协议单元验证 ---")
    msg = bytes((i * 31 + i // 7) % 256 for i in range(16384))
    frags = fragproto.make_fragments(12345, msg)
    check("16 KiB 报文分 34 片且每片 ≤512 字节",
          len(frags) == 34 and all(len(f) <= 512 for f in frags))
    check("单片数据 496 字节（16 字节分片头）",
          len(frags[0]) == 512 and len(frags[-1]) == 512 - 496 + 16384 % 496)
    check("1 字节报文分 1 片", len(fragproto.make_fragments(1, b"x")) == 1)
    check("空报文与超长报文拒绝分片",
          _raises(lambda: fragproto.make_fragments(1, b""))
          and _raises(lambda: fragproto.make_fragments(1, b"y" * 16385)))
    check("普通报文不被误判为分片",
          fragproto.parse_fragment(b"hello world") is None
          and fragproto.parse_fragment(b"FRG1-short") is None
          and fragproto.parse_fragment(b"x" * 600) is None)

    clock = [1000.0]
    new = lambda **kw: fragproto.Reassembler(clock=lambda: clock[0], **kw)

    # 乱序 + 重复片：拼齐且只计一次
    r = new()
    seq = list(range(len(frags)))
    random.Random(7).shuffle(seq)
    parsed = [fragproto.parse_fragment(frags[i]) for i in seq]
    st, assembled = feed_parsed(r, "k", parsed[0])
    st, assembled = feed_parsed(r, "k", parsed[0])  # 重复片
    for p in parsed[1:]:
        st, assembled = feed_parsed(r, "k", p)
    check("乱序+重复片拼齐原文", st == "complete" and assembled == msg)
    st, _ = feed_parsed(r, "k", parsed[0])
    check("拼齐后 2 秒内忽略同报文后续片", st == "ignored")
    clock[0] += 2.5
    st, _ = feed_parsed(r, "k", parsed[0])
    check("忽略期过后同 ID 片按新报文处理", st == "pending")

    # 首片满 2 秒仍缺片：丢弃；丢弃后 2 秒内忽略后续片
    clock[0] = 2000.0
    r2 = new(timeout=2.0, ignore_after=2.0)
    p0 = fragproto.parse_fragment(fragproto.make_fragments(777, b"x" * 1000)[0])
    feed_parsed(r2, "t", p0)
    clock[0] += 1.9
    check("未满 2 秒不清除", r2.sweep() == [])
    clock[0] += 0.2
    check("首片满 2 秒仍缺片即丢弃", r2.sweep() == ["t"] and r2.used == 0)
    st, _ = feed_parsed(r2, "t", p0)
    check("丢弃后 2 秒内忽略同报文后续片", st == "ignored")
    clock[0] += 2.5
    st, _ = feed_parsed(r2, "t", p0)
    check("丢弃忽略期过后可重新拼接", st == "pending")

    # 重组缓存预算：放不下即丢弃本条
    r3 = new(budget=1024)
    big = fragproto.parse_fragment(fragproto.make_fragments(1, b"a" * 1024)[0])
    small = fragproto.parse_fragment(fragproto.make_fragments(2, b"b")[0])
    check("缓存预算内可收", feed_parsed(r3, "m1", big)[0] == "pending" and r3.used == 1024)
    check("缓存放不下即丢弃本条报文", feed_parsed(r3, "m2", small)[0] == "cache_full")
    check("待拼缓存不超预算", r3.used <= 1024)
    st, _ = feed_parsed(r3, "m2", small)
    check("缓存满丢弃后同报文片被忽略", st == "ignored")

    # 不同会话/报文分别拼接
    r4 = new()
    ma = b"A" * 1000
    mb = b"B" * 1500
    fa = [fragproto.parse_fragment(x) for x in fragproto.make_fragments(11, ma)]
    fb = [fragproto.parse_fragment(x) for x in fragproto.make_fragments(22, mb)]
    got = {}
    for i in range(max(len(fa), len(fb))):
        if i < len(fa):
            st, asm = feed_parsed(r4, ("s1", 11), fa[i])
            if st == "complete":
                got["a"] = asm
        if i < len(fb):
            st, asm = feed_parsed(r4, ("s2", 22), fb[i])
            if st == "complete":
                got["b"] = asm
    check("不同会话/报文分别拼接", got.get("a") == ma and got.get("b") == mb)


def _raises(fn):
    try:
        fn()
        return False
    except ValueError:
        return True


def feed_parsed(reasm, key, parsed):
    """把 parse_fragment 的结果（去掉 msg_id）喂给重组器。"""
    _, total, offset, payload = parsed
    return reasm.feed(key, total, offset, payload)


def main():
    check_fragproto_unit()

    tmp = tempfile.mkdtemp(prefix="proxy-verify-")
    db_path = os.path.join(tmp, "proxy.db")
    procs = [start_receiver("A", 19001, tmp), start_receiver("B", 19002, tmp)]
    proxy = start_proxy(db_path, tmp, "run1")
    procs.append(proxy)
    try:
        if not wait_http_up():
            check("代理启动", False, f"日志见 {tmp}")
            return 1
        print(f"--- 环境就绪（日志目录 {tmp}）---")

        # 1. 初始目标为 A，报文原样往返
        st = http_get("/api/state")
        check("初始目标为 A", st["target"] == "A")
        check("初始分片模式为关", st["fragmentation"] is False)
        c1 = udp_client()
        client1 = f"127.0.0.1:{c1.getsockname()[1]}"
        m1 = b"m1-hello"
        check("报文原样回传", send_recv(c1, m1) == m1)
        time.sleep(0.2)
        e = log_entries(client1, "客户端→接收器", "m1-hello")
        check("m1 实际去向为接收器 A", e and e[0]["receiver"] == "A", str(e))

        # 2. 二进制原样透传
        blob = bytes(range(256))
        check("二进制报文原样透传", send_recv(c1, blob) == blob)

        # 3. 网页切换目标到 B
        http_post("/switch", {"target": "B"})
        check("切换后当前目标为 B", http_get("/api/state")["target"] == "B")

        # 4. 旧会话（空闲超时内）仍走原接收器 A
        m2 = b"m2-stick"
        check("旧会话报文仍有回包", send_recv(c1, m2) == m2)
        time.sleep(0.2)
        e = log_entries(client1, "客户端→接收器", "m2-stick")
        check("切换后旧会话继续走接收器 A", e and e[0]["receiver"] == "A", str(e))

        # 5. 空闲 5 秒过期后，同 IP:端口 重建会话走新接收器 B
        print("--- 等待 6 秒让会话空闲过期 ---")
        time.sleep(6)
        m3 = b"m3-newsession"
        check("新会话报文有回包", send_recv(c1, m3) == m3)
        time.sleep(0.2)
        e = log_entries(client1, "客户端→接收器", "m3-newsession")
        check("过期重建的新会话走接收器 B", e and e[0]["receiver"] == "B", str(e))

        # 6. 旧会话迟到的回包：同 IP:端口 重建会话也收不到
        c2 = udp_client()
        client2 = f"127.0.0.1:{c2.getsockname()[1]}"
        t0 = time.time()
        c2.send(b"DELAY:7:late1")          # 接收器 7 秒后才回包；会话 5 秒即过期
        time.sleep(6 - (time.time() - t0))  # 等到会话过期之后
        check("过期后新会话报文有回包", send_recv(c2, b"ping2", timeout=3) == b"ping2")
        # 旧回包在 t0+7 到达，等到 t0+9 确认没有迟到回包送进来
        got_late = False
        c2.settimeout(0.2)
        while time.time() - t0 < 9:
            try:
                if b"late1" in c2.recv(65535):
                    got_late = True
            except socket.timeout:
                pass
        check("旧会话迟到的回包未送达重建的会话", not got_late)
        time.sleep(0.3)
        e = log_entries(client2, "接收器→客户端", "late1")
        check("日志中无 late1 的回包下发记录", not e, str(e))

        # 7. 网页试传报文
        http_post("/test", {"payload": "webtest1", "wait": "5", "delay": "0",
                            "client_port": ""})
        time.sleep(0.2)
        lt = http_get("/api/state")["last_test"]
        check("网页试传成功且回包一致",
              lt and lt["ok"] and lt["reply"] == "webtest1" and lt["match"], str(lt))
        check("网页试传显示实际去向为 B", lt and lt["receiver"] == "B", str(lt))

        # 8. 重启：目标保留、会话清空
        c3 = udp_client()
        c3.send(b"before-restart")
        c3.settimeout(3)
        c3.recv(65535)
        proxy.terminate()
        proxy.wait(timeout=10)
        proxy = start_proxy(db_path, tmp, "run2")
        procs.append(proxy)
        check("代理重启后恢复", wait_http_up())
        st = http_get("/api/state")
        check("重启后目标保留为 B", st["target"] == "B")
        check("重启后会话已清空", st["sessions"] == [])
        c3.send(b"after-restart")  # 旧会话若未清空仍在 5 秒空闲窗口内
        c3.settimeout(3)
        c3.recv(65535)
        time.sleep(0.2)
        e = log_entries(f"127.0.0.1:{c3.getsockname()[1]}", "事件", "会话建立")
        check("重启后同客户端重建了全新会话", len(e) >= 1, str(e))

        # 9. 分片模式：开启并持久化
        http_post("/fragmentation", {"mode": "on"})
        check("分片模式已开启", http_get("/api/state")["fragmentation"] is True)
        proxy.terminate()
        proxy.wait(timeout=10)
        proxy = start_proxy(db_path, tmp, "run3")
        procs.append(proxy)
        check("代理重启后恢复（分片）", wait_http_up())
        check("重启后分片模式保留为开", http_get("/api/state")["fragmentation"] is True)

        # 10. 分片模式 1 字节 ~ 16 KiB 原样往返（目标仍为 B）
        cf = udp_client()
        clientf = f"127.0.0.1:{cf.getsockname()[1]}"
        for n in (1, 100, 496, 497, 512, 1000, 4096, 16384):
            payload = bytes((i * 31 + n) % 256 for i in range(n))
            try:
                got = send_recv(cf, payload, timeout=5)
                check(f"分片往返 {n}B", got == payload)
            except Exception as exc:
                check(f"分片往返 {n}B", False, str(exc))
        time.sleep(0.2)
        e = log_entries(clientf, "客户端→接收器", "分片模式")
        check("分片报文日志记录片数与去向 B",
              e and "片" in e[0]["note"] and e[0]["receiver"] == "B", str(e[:1]))
        e = log_entries(clientf, "接收器→客户端", "分片重组完成")
        check("代理拼齐回包才交给会话", bool(e), str(e[:1]))

        # 11. 分片模式下切换 A/B 仍只影响新会话
        http_post("/switch", {"target": "A"})
        m = bytes((i * 17) % 256 for i in range(2000))
        check("切 A 后旧会话分片报文仍有回包", send_recv(cf, m, timeout=5) == m)
        time.sleep(0.2)
        e = log_entries(clientf, "客户端→接收器", "分片模式")
        check("分片模式下旧会话仍走原接收器 B", e and e[0]["receiver"] == "B", str(e[:1]))
        print("--- 等待 6 秒让会话空闲过期 ---")
        time.sleep(6)
        check("新会话分片报文有回包", send_recv(cf, m, timeout=5) == m)
        time.sleep(0.2)
        e = log_entries(clientf, "客户端→接收器", "分片模式")
        check("分片模式下新会话走接收器 A", e and e[0]["receiver"] == "A", str(e[:1]))

        # 12. 网页试传 >512 字节报文：显示回包字节数与一致性
        big_payload = "遥测报文" * 800 + "END"  # 9603 字节 UTF-8
        http_post("/test", {"payload": big_payload, "wait": "10", "delay": "0",
                            "client_port": ""})
        time.sleep(0.2)
        lt = http_get("/api/state")["last_test"]
        want = len(big_payload.encode())
        check("网页试传 >512B 成功且显示字节数一致",
              lt and lt["ok"] and lt["sent_bytes"] == want
              and lt["reply_bytes"] == want and lt["match"], str(lt))
        check("网页试传实际去向为 A", lt and lt["receiver"] == "A", str(lt))

        # 13. 超过 16 KiB：网页拒绝、直连丢弃
        http_post("/test", {"payload": "Y" * 17000, "wait": "5", "delay": "0",
                            "client_port": ""})
        time.sleep(0.2)
        lt = http_get("/api/state")["last_test"]
        check("超过 16 KiB 的网页试传被拒绝",
              lt and not lt["ok"] and "16 KiB" in lt["error"], str(lt))
        cf.settimeout(1.0)
        cf.send(b"Z" * 16385)
        got = None
        try:
            got = cf.recv(65535)
        except socket.timeout:
            pass
        check("分片模式超过 16 KiB 直接丢弃无回包", got is None)

        # 14. 关闭分片模式：恢复原有透传
        http_post("/fragmentation", {"mode": "off"})
        check("分片模式已关闭", http_get("/api/state")["fragmentation"] is False)
        check("关闭后恢复透传", send_recv(cf, b"plain-after-off", timeout=5)
              == b"plain-after-off")
        time.sleep(0.2)
        e = log_entries(clientf, "客户端→接收器", "plain-after-off")
        check("关闭后不再分片", e and "分片" not in e[0]["note"], str(e[:1]))

        # 15. 接收器侧（直连 19001，绕开代理）：乱序/重复/忽略期/超时/并发/缓存上限
        raw = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        raw.connect(("127.0.0.1", 19001))
        msg = bytes((i * 13 + 5) % 256 for i in range(1500))
        mid = random.getrandbits(64)
        frags = fragproto.make_fragments(mid, msg)  # 4 片
        for f in (frags[2], frags[0], frags[3], frags[0], frags[1]):  # 乱序+重复
            raw.send(f)
        check("接收器乱序+重复片拼齐回显", recv_assembled(raw, 5) == msg)
        raw.send(frags[1])  # 拼齐后 2 秒内的后续片
        raw.settimeout(1.5)
        extra = None
        try:
            extra = raw.recv(65535)
        except socket.timeout:
            pass
        check("拼齐后忽略同报文后续片", extra is None)

        mid2 = random.getrandbits(64)
        f2 = fragproto.make_fragments(mid2, b"partial-" + b"q" * 990)
        raw.send(f2[0])  # 只发首片，等超时丢弃
        check("缺片报文超时丢弃无回包", recv_assembled(raw, 3) is None)
        raw.send(f2[1])  # 丢弃后 2 秒内的后续片
        raw.send(f2[2])
        raw.settimeout(1.0)
        got3 = None
        try:
            got3 = raw.recv(65535)
        except socket.timeout:
            pass
        check("丢弃后 2 秒内后续片被忽略", got3 is None)

        raw2 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        raw2.connect(("127.0.0.1", 19001))
        ma = b"S1-" + bytes((i * 7) % 256 for i in range(1200))
        mb = b"S2-" + bytes((i * 11) % 256 for i in range(1800))
        ga = fragproto.make_fragments(random.getrandbits(64), ma)
        gb = fragproto.make_fragments(random.getrandbits(64), mb)
        for i in range(max(len(ga), len(gb))):  # 两个“会话”的片交错到达
            if i < len(ga):
                raw.send(ga[i])
            if i < len(gb):
                raw2.send(gb[i])
        check("并发会话 1 分别拼齐", recv_assembled(raw, 5) == ma)
        check("并发会话 2 分别拼齐", recv_assembled(raw2, 5) == mb)

        # 每进程重组缓存 1 MiB：64 条 16 KiB 待拼即占满，第 65 条被丢弃
        for i in range(64):
            raw.send(fragproto.make_fragments(random.getrandbits(64), b"f" * 16384)[0])
        raw.send(fragproto.make_fragments(random.getrandbits(64), b"o" * 16384)[0])
        time.sleep(0.5)
        with open(os.path.join(tmp, "receiver-A.log")) as fh:
            rlog = fh.read()
        check("重组缓存满 1 MiB 即丢弃新报文", "重组缓存已满" in rlog)

        # 16. 切换保存失败时保留原目标（进程内模拟数据库故障）
        sys.path.insert(0, os.path.join(ROOT, "proxy"))
        os.environ["DB_PATH"] = os.path.join(tmp, "other.db")
        import importlib
        import app as proxy_app
        importlib.reload(proxy_app)
        s = proxy_app.Store(os.path.join(tmp, "t.db"))
        s.set_target("B")
        s._conn.close()  # 模拟存储故障
        failed = False
        try:
            s.set_target("A")
        except Exception:
            failed = True
        check("保存失败时切换报错且保留原目标", failed and s.get_target() == "B")
        s2 = proxy_app.Store(os.path.join(tmp, "t2.db"))
        s2.set_frag_mode(True)
        s2._conn.close()  # 模拟存储故障
        failed = False
        try:
            s2.set_frag_mode(False)
        except Exception:
            failed = True
        check("保存失败时分片模式保持原状态", failed and s2.get_frag_mode() is True)

    finally:
        for p in procs:
            try:
                p.terminate()
            except Exception:
                pass
        for p in procs:
            try:
                p.wait(timeout=5)
            except Exception:
                p.kill()

    print("---")
    if _failures:
        print(f"共 {len(_failures)} 项失败: {_failures}")
        return 1
    print("全部验证通过")
    return 0


if __name__ == "__main__":
    sys.exit(main())
