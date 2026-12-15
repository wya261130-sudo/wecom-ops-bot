"""企业微信智能机器人 WebSocket 长连接客户端。

协议要点：
- 连接地址：wss://openws.work.weixin.qq.com
- 鉴权订阅：aibot_subscribe (bot_id, secret)
- 心跳保活：每 30 秒发送 ping
- 接收消息：aibot_msg_callback（单聊 & 群聊 @机器人）
- 流式回复：aibot_respond_msg (msgtype=stream, stream.content 为累计全量内容)
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import logging
import math
import urllib.request
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

import websockets

logger = logging.getLogger(__name__)


@dataclass
class IncomingImage:
    """企业微信长连接回调中的图片资源（url + 每图独立的 aeskey）。"""

    url: str
    aeskey: str = ""
    source: str = "direct"  # "direct" | "mixed" | "quote"


@dataclass
class IncomingWeComMessage:
    req_id: str
    msgid: str
    chattype: str  # "single" or "group"
    chatid: str
    userid: str
    text: str
    images: list[IncomingImage] = field(default_factory=list)
    quoted_text: str = ""

    @property
    def session_key(self) -> str:
        if self.chattype == "group" and self.chatid:
            return f"group:{self.chatid}"
        return f"single:{self.userid}"

    @property
    def target_chatid(self) -> str:
        """主动推送 (aibot_send_msg) 的目标 chatid：群聊为 chatid，单聊为 userid。"""
        if self.chattype == "group" and self.chatid:
            return self.chatid
        return self.userid


def detect_image_suffix(data: bytes) -> str:
    """根据文件魔数判断图片真实后缀名。"""
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return ".png"
    if data.startswith(b"\xff\xd8\xff"):
        return ".jpg"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return ".gif"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return ".webp"
    if data.startswith(b"BM"):
        return ".bmp"
    return ".png"


def _is_known_image_magic(data: bytes) -> bool:
    return (
        data.startswith(b"\x89PNG\r\n\x1a\n")
        or data.startswith(b"\xff\xd8\xff")
        or data.startswith((b"GIF87a", b"GIF89a"))
        or (len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP")
    )


def _unpad_pkcs7(data: bytes, max_block: int = 32) -> bytes:
    if not data:
        return data
    pad = data[-1]
    if 1 <= pad <= max_block and len(data) >= pad and all(b == pad for b in data[-pad:]):
        return data[:-pad]
    return data


def decrypt_wecom_media(encrypted: bytes, aeskey: str) -> bytes:
    """使用企微长连接提供的单图 aeskey 执行 AES-256-CBC 解密（兼容 43 位无等号 Base64 与明文直出）。"""
    if not aeskey or not aeskey.strip():
        return encrypted
    if _is_known_image_magic(encrypted):
        return encrypted

    raw_key = aeskey.strip()
    pad_len = (-len(raw_key)) % 4
    key_bytes = base64.b64decode(raw_key + ("=" * pad_len))
    if len(key_bytes) not in {16, 24, 32}:
        raise ValueError(f"非法的企微 aeskey 解码长度: {len(key_bytes)} bytes")
    iv = key_bytes[:16]

    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    cipher = Cipher(algorithms.AES(key_bytes), modes.CBC(iv))
    decryptor = cipher.decryptor()
    plain = decryptor.update(encrypted) + decryptor.finalize()
    return _unpad_pkcs7(plain, max_block=32)


def download_and_decrypt_image(
    img: IncomingImage,
    save_dir: Path,
    timeout: int = 20,
) -> Path:
    """下载企微回调图片并解密保存到本地目录（长连接链接 5 分钟有效，收到后需立即落盘）。"""
    req = urllib.request.Request(
        img.url,
        headers={"User-Agent": "wecom-ops-bot/1.0"},
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw_bytes = resp.read()
    plain_bytes = decrypt_wecom_media(raw_bytes, img.aeskey) if img.aeskey else raw_bytes
    suffix = detect_image_suffix(plain_bytes)
    save_dir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    file_path = save_dir / f"img_{ts}_{uuid.uuid4().hex[:8]}{suffix}"
    file_path.write_bytes(plain_bytes)
    return file_path


StreamCallback = Callable[[str, bool], Awaitable[None]]
MessageHandler = Callable[[IncomingWeComMessage, StreamCallback], Awaitable[None]]
ConnectedCallback = Callable[[], Awaitable[None]]


class WeComAIBotClient:
    """企业微信智能机器人长连接客户端，内置心跳、自动重连与主动推送。"""

    def __init__(
        self,
        bot_id: str,
        secret: str,
        ws_url: str = "wss://openws.work.weixin.qq.com",
        heartbeat_interval: int = 30,
    ) -> None:
        self.bot_id = bot_id
        self.secret = secret
        self.ws_url = ws_url
        self.heartbeat_interval = heartbeat_interval
        self._stop_event = asyncio.Event()
        self._ws: Any = None
        self._ws_ready = asyncio.Event()
        self._proactive_lock = asyncio.Lock()
        self._pending_responses: dict[str, asyncio.Future[dict[str, Any]]] = {}

    def stop(self) -> None:
        self._stop_event.set()

    async def _send_and_wait_ack(
        self,
        ws: Any,
        frame: dict[str, Any],
        timeout: float = 30.0,
    ) -> dict[str, Any]:
        """发送带 req_id 的长连接帧并等待企微网关对应 ACK 响应。"""
        req_id = str((frame.get("headers") or {}).get("req_id") or f"req_{uuid.uuid4().hex[:12]}")
        frame.setdefault("headers", {})["req_id"] = req_id
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[dict[str, Any]] = loop.create_future()
        self._pending_responses[req_id] = fut
        try:
            await ws.send(json.dumps(frame, ensure_ascii=False))
            resp = await asyncio.wait_for(fut, timeout=timeout)
        finally:
            self._pending_responses.pop(req_id, None)
        errcode = resp.get("errcode")
        if errcode not in (None, 0):
            raise RuntimeError(f"企微接口返回错误 errcode={errcode}, errmsg={resp.get('errmsg', '')}")
        return resp

    async def upload_media_file(self, file_path: Path, media_type: str = "file") -> str:
        """通过企微长连接三阶段分片上传临时素材（有效期 3 天），返回 media_id。"""
        await self._ws_ready.wait()
        ws = self._ws
        if ws is None:
            raise RuntimeError("企微长连接尚未就绪，无法上传文件")

        raw = file_path.read_bytes()
        total_size = len(raw)
        if total_size == 0:
            raise ValueError("待上传文件内容为空")
        chunk_size = 512 * 1024  # 单片最大 512KB
        total_chunks = max(1, math.ceil(total_size / chunk_size))
        file_md5 = hashlib.md5(raw).hexdigest()

        async with self._proactive_lock:
            init_resp = await self._send_and_wait_ack(
                ws,
                {
                    "cmd": "aibot_upload_media_init",
                    "headers": {"req_id": f"up_init_{uuid.uuid4().hex[:10]}"},
                    "body": {
                        "type": media_type,
                        "filename": file_path.name,
                        "total_size": total_size,
                        "total_chunks": total_chunks,
                        "md5": file_md5,
                    },
                },
                timeout=30.0,
            )
            init_body = init_resp.get("body") or {}
            upload_id = str(init_body.get("upload_id") or init_resp.get("upload_id") or "")
            if not upload_id:
                raise RuntimeError(f"上传初始化未返回 upload_id: {init_resp}")

            for idx in range(total_chunks):
                chunk_bytes = raw[idx * chunk_size : (idx + 1) * chunk_size]
                await self._send_and_wait_ack(
                    ws,
                    {
                        "cmd": "aibot_upload_media_chunk",
                        "headers": {"req_id": f"up_chk_{idx}_{uuid.uuid4().hex[:8]}"},
                        "body": {
                            "upload_id": upload_id,
                            "chunk_index": idx,
                            "base64_data": base64.b64encode(chunk_bytes).decode("ascii"),
                        },
                    },
                    timeout=30.0,
                )

            finish_resp = await self._send_and_wait_ack(
                ws,
                {
                    "cmd": "aibot_upload_media_finish",
                    "headers": {"req_id": f"up_fin_{uuid.uuid4().hex[:10]}"},
                    "body": {"upload_id": upload_id},
                },
                timeout=30.0,
            )
            fin_body = finish_resp.get("body") or {}
            media_id = str(fin_body.get("media_id") or finish_resp.get("media_id") or "")
            if not media_id:
                raise RuntimeError(f"上传完成未返回 media_id: {finish_resp}")
            logger.info("已通过企微长连接上传文件 %s (%d bytes, media_id=%s)", file_path.name, total_size, media_id[:16])
            return media_id

    async def send_proactive_file(self, chatid: str, chattype: str, file_path: Path) -> str:
        """上传离线文件并通过 aibot_send_msg (msgtype=file) 推送到指定企微会话。"""
        media_id = await self.upload_media_file(file_path, media_type="file")
        await self._ws_ready.wait()
        ws = self._ws
        if ws is None:
            raise RuntimeError("企微长连接尚未就绪，无法发送文件")
        chat_type_int = 2 if chattype == "group" else 1
        async with self._proactive_lock:
            await self._send_and_wait_ack(
                ws,
                {
                    "cmd": "aibot_send_msg",
                    "headers": {"req_id": f"file_{uuid.uuid4().hex[:12]}"},
                    "body": {
                        "chatid": chatid,
                        "chat_type": chat_type_int,
                        "msgtype": "file",
                        "file": {"media_id": media_id},
                    },
                },
                timeout=20.0,
            )
            logger.info("已向 %s (%s) 推送离线文档 %s", chatid, chattype, file_path.name)
        return media_id

    async def send_proactive_markdown(self, chatid: str, chattype: str, content: str) -> None:
        """通过 aibot_send_msg 主动向指定单聊/群聊推送 Markdown 消息（自动按字节上限分段）。"""
        await self._ws_ready.wait()
        ws = self._ws
        if ws is None:
            raise RuntimeError("企微长连接尚未就绪，无法主动推送")

        chat_type_int = 2 if chattype == "group" else 1
        chunks = self._split_by_utf8_bytes(content, max_bytes=16000)

        async with self._proactive_lock:
            for idx, part in enumerate(chunks):
                if idx > 0:
                    await asyncio.sleep(1.0)
                frame = {
                    "cmd": "aibot_send_msg",
                    "headers": {"req_id": f"push_{uuid.uuid4().hex[:12]}"},
                    "body": {
                        "chatid": chatid,
                        "chat_type": chat_type_int,
                        "msgtype": "markdown",
                        "markdown": {"content": part},
                    },
                }
                await ws.send(json.dumps(frame, ensure_ascii=False))
                logger.info("已主动推送消息到 %s (%s, 分片 %d/%d)", chatid, chattype, idx + 1, len(chunks))

    @staticmethod
    def _split_by_utf8_bytes(text: str, max_bytes: int = 16000) -> list[str]:
        if len(text.encode("utf-8")) <= max_bytes:
            return [text]
        parts: list[str] = []
        buf: list[str] = []
        buf_bytes = 0
        for line in text.splitlines(keepends=True):
            lb = len(line.encode("utf-8"))
            if buf and buf_bytes + lb > max_bytes:
                parts.append("".join(buf))
                buf = [line]
                buf_bytes = lb
            else:
                buf.append(line)
                buf_bytes += lb
        if buf:
            parts.append("".join(buf))
        return parts

    async def run_forever(
        self,
        on_message: MessageHandler,
        on_connected: ConnectedCallback | None = None,
    ) -> None:
        if not self.bot_id or not self.secret:
            raise ValueError("缺少 WECOM_BOT_ID 或 WECOM_BOT_SECRET，请先在 .env 中配置。")

        backoff = 2
        while not self._stop_event.is_set():
            try:
                logger.info("正在连接企业微信智能机器人网关: %s", self.ws_url)
                async with websockets.connect(
                    self.ws_url,
                    ping_interval=None,  # 由协议层 ping 帧控制心跳
                    close_timeout=10,
                    max_size=4 * 1024 * 1024,
                ) as ws:
                    backoff = 2
                    await self._subscribe(ws)
                    self._ws = ws
                    self._ws_ready.set()
                    if on_connected is not None:
                        asyncio.create_task(on_connected())
                    heartbeat_task = asyncio.create_task(self._heartbeat_loop(ws))
                    try:
                        await self._recv_loop(ws, on_message)
                    finally:
                        self._ws_ready.clear()
                        self._ws = None
                        heartbeat_task.cancel()
                        try:
                            await heartbeat_task
                        except asyncio.CancelledError:
                            pass
            except asyncio.CancelledError:
                break
            except Exception as exc:
                self._ws_ready.clear()
                self._ws = None
                logger.warning("企微长连接断开 (%s)，%s 秒后重连...", exc, backoff)
                await asyncio.sleep(backoff)
                backoff = min(backoff * 2, 60)

    async def _subscribe(self, ws: Any) -> None:
        frame = {
            "cmd": "aibot_subscribe",
            "headers": {"req_id": f"sub_{uuid.uuid4().hex[:12]}"},
            "body": {
                "bot_id": self.bot_id,
                "secret": self.secret,
            },
        }
        await ws.send(json.dumps(frame, ensure_ascii=False))
        logger.info("已发送 aibot_subscribe 订阅鉴权帧 (bot_id=%s)", self.bot_id)

    async def _heartbeat_loop(self, ws: Any) -> None:
        while not self._stop_event.is_set():
            await asyncio.sleep(self.heartbeat_interval)
            frame = {
                "cmd": "ping",
                "headers": {"req_id": f"ping_{uuid.uuid4().hex[:10]}"},
            }
            await ws.send(json.dumps(frame, ensure_ascii=False))

    async def _recv_loop(self, ws: Any, on_message: MessageHandler) -> None:
        async for raw in ws:
            try:
                data = json.loads(raw)
            except json.JSONDecodeError:
                logger.debug("收到非 JSON 帧: %r", raw)
                continue

            cmd = data.get("cmd", "")
            req_id = str((data.get("headers") or {}).get("req_id") or "")
            if req_id and req_id in self._pending_responses:
                fut = self._pending_responses.get(req_id)
                if fut is not None and not fut.done():
                    fut.set_result(data)
                continue

            if cmd in {"pong", ""}:
                if data.get("errcode") not in (None, 0):
                    logger.error("企微网关返回错误: %s", data)
                continue

            if cmd == "aibot_event_callback":
                asyncio.create_task(self._handle_event(ws, data))
                continue

            if cmd == "aibot_msg_callback":
                msg = self._parse_message(data)
                if msg is not None:
                    asyncio.create_task(self._dispatch_message(ws, msg, on_message))
                continue

            logger.debug("未处理的企微指令 cmd=%s", cmd)

    async def _handle_event(self, ws: Any, data: dict[str, Any]) -> None:
        req_id = data.get("headers", {}).get("req_id", f"evt_{uuid.uuid4().hex[:10]}")
        body = data.get("body", {})
        event_type = body.get("event", {}).get("eventtype") or body.get("eventtype", "")
        if event_type == "enter_chat":
            welcome = {
                "cmd": "aibot_respond_welcome_msg",
                "headers": {"req_id": req_id},
                "body": {
                    "msgtype": "text",
                    "text": {
                        "content": (
                            "你好，我是只读运维定位助手。\n"
                            "发送环境信息、问题与需求（如：排查定位问题）即可触发自动只读定位；"
                            "默认 SSH 凭据已预置，现场环境全程只读。"
                        )
                    },
                },
            }
            await ws.send(json.dumps(welcome, ensure_ascii=False))

    @staticmethod
    def _extract_images_and_text(
        container: dict[str, Any],
        source_prefix: str = "direct",
    ) -> tuple[str, list[IncomingImage]]:
        """从消息体或 quote 引用体中递归提取文本与加密图片列表。"""
        msgtype = str(container.get("msgtype") or "").lower()
        texts: list[str] = []
        images: list[IncomingImage] = []

        if msgtype == "text":
            c = str((container.get("text") or {}).get("content") or "").strip()
            if c:
                texts.append(c)
        elif msgtype == "image":
            img_obj = container.get("image") or {}
            url = str(img_obj.get("url") or "").strip()
            aeskey = str(img_obj.get("aeskey") or "").strip()
            if url:
                images.append(IncomingImage(url=url, aeskey=aeskey, source=source_prefix))
        elif msgtype == "mixed":
            items = (container.get("mixed") or {}).get("msg_item") or []
            for it in items:
                if not isinstance(it, dict):
                    continue
                it_type = str(it.get("msgtype") or "").lower()
                if it_type == "text":
                    c = str((it.get("text") or {}).get("content") or "").strip()
                    if c:
                        texts.append(c)
                elif it_type == "image":
                    img_obj = it.get("image") or {}
                    url = str(img_obj.get("url") or "").strip()
                    aeskey = str(img_obj.get("aeskey") or "").strip()
                    if url:
                        src = "quote" if source_prefix == "quote" else "mixed"
                        images.append(IncomingImage(url=url, aeskey=aeskey, source=src))

        return "\n".join(texts), images

    @classmethod
    def _parse_message(cls, data: dict[str, Any]) -> IncomingWeComMessage | None:
        headers = data.get("headers") or {}
        body = data.get("body") or {}
        msgtype = str(body.get("msgtype") or "").lower()

        if msgtype not in {"text", "image", "mixed"}:
            logger.info("暂不支持的消息类型 msgtype=%s", msgtype)
            return None

        text_content, images = cls._extract_images_and_text(body, source_prefix="direct")

        # 解析引用消息（群聊中“右键引用截图 + @机器人”的核心链路）
        quoted_text = ""
        quote_obj = body.get("quote")
        if isinstance(quote_obj, dict) and quote_obj:
            q_text, q_images = cls._extract_images_and_text(quote_obj, source_prefix="quote")
            quoted_text = q_text
            for qi in q_images:
                if not any(existing.url == qi.url for existing in images):
                    images.append(qi)

        if not text_content.strip() and not images:
            return None

        return IncomingWeComMessage(
            req_id=headers.get("req_id") or f"msg_{uuid.uuid4().hex[:10]}",
            msgid=body.get("msgid", ""),
            chattype=body.get("chattype", "single"),
            chatid=body.get("chatid", ""),
            userid=(body.get("from") or {}).get("userid", "unknown"),
            text=text_content,
            images=images,
            quoted_text=quoted_text,
        )

    async def _dispatch_message(
        self,
        ws: Any,
        msg: IncomingWeComMessage,
        on_message: MessageHandler,
    ) -> None:
        stream_id = f"st_{uuid.uuid4().hex[:12]}"
        send_lock = asyncio.Lock()
        started_at = asyncio.get_running_loop().time()
        last_sent_at = 0.0
        stream_closed = False
        loop = asyncio.get_running_loop()
        # 企微流式气泡硬上限 10 分钟 (600s)，9 分钟 (540s) 时主动封存并转为主动推送
        stream_max_age = 540.0

        async def _send_stream_frame(content: str, finish: bool) -> None:
            nonlocal last_sent_at
            now = loop.time()
            min_gap = 0.8 if finish else 1.5
            wait_s = min_gap - (now - last_sent_at)
            if last_sent_at > 0 and wait_s > 0:
                await asyncio.sleep(wait_s)
            frame = {
                "cmd": "aibot_respond_msg",
                "headers": {"req_id": msg.req_id},
                "body": {
                    "msgid": msg.msgid,
                    "msgtype": "stream",
                    "stream": {
                        "id": stream_id,
                        "finish": finish,
                        "content": content,
                    },
                },
            }
            await ws.send(json.dumps(frame, ensure_ascii=False))
            last_sent_at = loop.time()

        async def send_stream(full_content: str, finish: bool) -> None:
            nonlocal stream_closed
            async with send_lock:
                age = loop.time() - started_at

                # 流式气泡已封存：非结束进度忽略，最终结果直接走主动推送 (aibot_send_msg)
                if stream_closed:
                    if finish:
                        await self.send_proactive_markdown(
                            chatid=msg.target_chatid,
                            chattype=msg.chattype,
                            content=full_content,
                        )
                    return

                # 接近 10 分钟硬上限：先优雅封存旧气泡，最终结果到达时自动发新消息推送
                if age >= stream_max_age:
                    if not finish:
                        await _send_stream_frame(
                            full_content
                            + "\n\n---\n> ⏳ 本次排查较深入，已接近单条气泡 10 分钟刷新上限；排查仍在后台继续，完成后将自动发送新消息推送最终报告。",
                            True,
                        )
                        stream_closed = True
                        return
                    stream_closed = True
                    await self.send_proactive_markdown(
                        chatid=msg.target_chatid,
                        chattype=msg.chattype,
                        content=full_content,
                    )
                    return

                await _send_stream_frame(full_content, finish)
                if finish:
                    stream_closed = True

        try:
            await on_message(msg, send_stream)
        except Exception as exc:
            logger.exception("处理企微消息失败: %s", exc)
            await send_stream(f"排查执行过程中出现异常：{exc}", True)
