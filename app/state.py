"""两侧实例的运行态：源端制件存档、隔离端当前交接件。"""
from __future__ import annotations

import os
import threading
import uuid

from . import package as pkg


class SourceStore:
    """源端：制件落盘，供下载。"""

    def __init__(self, data_dir: str):
        self.dir = os.path.join(data_dir, "artifacts")
        os.makedirs(self.dir, exist_ok=True)

    def save(self, blob: bytes) -> str:
        aid = uuid.uuid4().hex
        tmp = os.path.join(self.dir, aid + ".tmp")
        with open(tmp, "wb") as f:
            f.write(blob)
        os.replace(tmp, os.path.join(self.dir, aid + ".sympkg.gz"))
        return aid

    def path(self, aid: str) -> str | None:
        if not aid or not aid.isalnum():
            return None
        p = os.path.join(self.dir, aid + ".sympkg.gz")
        return p if os.path.isfile(p) else None


class IsolatedStore:
    """隔离端：只认校验通过的交接件；坏件绝不替换当前可查件。"""

    def __init__(self, data_dir: str):
        os.makedirs(data_dir, exist_ok=True)
        self.path = os.path.join(data_dir, "current.sympkg.gz")
        self._lock = threading.Lock()
        self.current: dict | None = None  # parse_package 的结果
        self._load_disk()

    def _load_disk(self) -> None:
        if os.path.isfile(self.path):
            try:
                with open(self.path, "rb") as f:
                    self.current = pkg.parse_package(f.read())
            except pkg.PackageError:
                self.current = None  # 盘上件损坏则视为无件，等待重新导入

    def import_package(self, blob: bytes) -> dict:
        """校验通过才替换当前件；否则抛 PackageError，旧件保留。"""
        parsed = pkg.parse_package(blob)  # 损坏/缺模块在此抛错
        with self._lock:
            tmp = self.path + ".tmp"
            with open(tmp, "wb") as f:
                f.write(blob)
            os.replace(tmp, self.path)
            self.current = parsed
        return parsed
