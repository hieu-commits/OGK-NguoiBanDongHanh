"""Quan ly ket noi WebSocket cho lenh khan (< 5 giay) va thong bao real-time."""
from __future__ import annotations

import json
from typing import Any
from fastapi import WebSocket


class AgentWSManager:
    def __init__(self) -> None:
        self._connections: dict[str, WebSocket] = {}

    async def connect(self, device_id: str, websocket: WebSocket) -> None:
        await websocket.accept()
        self._connections[device_id] = websocket

    def disconnect(self, device_id: str) -> None:
        self._connections.pop(device_id, None)

    def is_connected(self, device_id: str) -> bool:
        return device_id in self._connections

    async def send_command(self, device_id: str, message: dict[str, Any]) -> bool:
        ws = self._connections.get(device_id)
        if ws is None:
            return False
        try:
            await ws.send_text(json.dumps(message, ensure_ascii=False))
            return True
        except Exception:
            self.disconnect(device_id)
            return False


ws_manager = AgentWSManager()
